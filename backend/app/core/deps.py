"""Request dependencies: authentication, authorization and tenant isolation."""

import uuid
from dataclasses import dataclass

import jwt
from fastapi import Depends, Header, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.errors import DomainError, Forbidden, NotFound
from app.core.rbac import has_permission
from app.core.security import decode_oidc_token, decode_token
from app.models.entities import Environment, Role, User


class Unauthorized(DomainError):
    status_code = 401
    code = "unauthorized"


@dataclass
class Principal:
    user: User
    source_ip: str | None

    @property
    def org_id(self) -> uuid.UUID:
        return self.user.organization_id

    @property
    def role(self) -> Role:
        return self.user.role


def _bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Unauthorized("Missing bearer token")
    return authorization[7:].strip()


def get_principal(
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Principal:
    token = _bearer(authorization)
    user: User | None = None
    try:
        claims = decode_token(token, "access")
        user = db.get(User, uuid.UUID(claims["sub"]))
    except jwt.PyJWTError:
        if get_settings().oidc_issuer:
            try:
                claims = decode_oidc_token(token)
            except jwt.PyJWTError as exc:
                raise Unauthorized("Invalid token") from exc
            user = db.scalar(select(User).where(User.identity_provider_id == claims["sub"]))
        else:
            raise Unauthorized("Invalid or expired token") from None
    if user is None or not user.is_active:
        raise Unauthorized("Unknown or inactive user")
    ip = request.client.host if request.client else None
    return Principal(user=user, source_ip=ip)


def require(permission: str):
    def _dep(p: Principal = Depends(get_principal)) -> Principal:
        if not has_permission(p.role, permission):
            raise Forbidden(f"Role '{p.role.value}' lacks '{permission}' permission")
        return p

    return _dep


def get_environment(db: Session, principal: Principal, environment_id: uuid.UUID) -> Environment:
    """Load an environment only if it belongs to the caller's organization.
    Returning 404 (not 403) avoids leaking existence across tenants."""
    env = db.get(Environment, environment_id)
    if env is None or env.organization_id != principal.org_id:
        raise NotFound("Environment not found")
    return env


def env_ids_for(db: Session, principal: Principal) -> list[uuid.UUID]:
    return list(db.scalars(select(Environment.id).where(Environment.organization_id == principal.org_id)))
