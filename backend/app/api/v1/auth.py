import uuid
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, Unauthorized, get_principal
from app.core.security import create_access_token, create_refresh_token, decode_token, verify_password
from app.models.entities import Organization, RefreshToken, User
from app.schemas.common import LoginIn, OrganizationOut, RefreshIn, TokenOut, UserOut

router = APIRouter(prefix="/auth", tags=["auth"])
# One message for a wrong password, an unknown email and a locked account, so the
# response never confirms that an account exists.
_LOGIN_FAILED = "Invalid credentials, or the account is temporarily locked after repeated failures"
_DUMMY_HASH = "$2b$12$/A8dVuYKs0R5NzLhyBwgrum7UXsZQVTTAzdRrvYuW5k0u2cKn5uxG"


def _issue(db: Session, user: User) -> TokenOut:
    s = get_settings()
    rt = RefreshToken(user_id=user.id, expires_at=datetime.now(UTC) + timedelta(days=s.refresh_token_days))
    db.add(rt)
    db.flush()
    return TokenOut(
        access_token=create_access_token(user.id, user.organization_id, user.role.value),
        refresh_token=create_refresh_token(user.id, rt.id, rt.expires_at),
        expires_in=s.access_token_minutes * 60,
    )


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    s = get_settings()
    ip = request.client.host if request.client else None
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    now = datetime.now(UTC)
    if user and user.locked_until and user.locked_until > now:
        audit(db, action="auth.login_locked", resource_type="user", resource_id=user.id, org_id=user.organization_id, source_ip=ip)
        db.commit()
        raise Unauthorized(_LOGIN_FAILED)
    ok = verify_password(body.password, user.password_hash if user else _DUMMY_HASH)  # constant-ish time
    if not user or not ok or not user.is_active:
        if user:
            user.failed_logins += 1
            if user.failed_logins >= s.login_max_attempts:
                user.locked_until = now + timedelta(minutes=s.login_lockout_minutes)
                user.failed_logins = 0
            audit(db, action="auth.login_failed", resource_type="user", resource_id=user.id, org_id=user.organization_id, source_ip=ip)
        db.commit()
        raise Unauthorized(_LOGIN_FAILED)
    user.failed_logins = 0
    user.locked_until = None
    tokens = _issue(db, user)
    audit(db, action="auth.login", resource_type="user", resource_id=user.id, org_id=user.organization_id, user_id=user.id, source_ip=ip)
    db.commit()
    return tokens


@router.post("/refresh", response_model=TokenOut)
def refresh(body: RefreshIn, db: Session = Depends(get_db)) -> TokenOut:
    try:
        claims = decode_token(body.refresh_token, "refresh")
    except jwt.PyJWTError as exc:
        raise Unauthorized("Invalid refresh token") from exc
    rt = db.get(RefreshToken, uuid.UUID(claims["jti"]))
    if rt is not None and rt.revoked:
        # A rotated token was presented again: assume theft and end every session of this user.
        db.execute(update(RefreshToken).where(RefreshToken.user_id == rt.user_id).values(revoked=True))
        db.commit()
        raise Unauthorized("Refresh token reuse detected; all sessions revoked")
    if rt is None or rt.expires_at < datetime.now(UTC):
        raise Unauthorized("Refresh token revoked or expired")
    user = db.get(User, rt.user_id)
    if user is None or not user.is_active:
        raise Unauthorized("Inactive user")
    rt.revoked = True  # rotation
    tokens = _issue(db, user)
    db.commit()
    return tokens


@router.post("/logout", status_code=204)
def logout(body: RefreshIn, p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> None:
    try:
        claims = decode_token(body.refresh_token, "refresh")
        rt = db.get(RefreshToken, uuid.UUID(claims["jti"]))
        if rt and rt.user_id == p.user.id:
            rt.revoked = True
    except jwt.PyJWTError:
        pass
    audit(db, action="auth.logout", resource_type="user", resource_id=p.user.id, org_id=p.org_id, user_id=p.user.id, source_ip=p.source_ip)
    db.commit()


@router.get("/me")
def me(p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> dict:
    org = db.get(Organization, p.org_id)
    return {
        "user": UserOut.model_validate(p.user).model_dump(mode="json"),
        "organization": OrganizationOut.model_validate(org).model_dump(mode="json"),
    }
