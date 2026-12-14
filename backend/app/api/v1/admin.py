"""Organizations, users, audit logs, notifications."""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.helpers import log_action
from app.core.db import get_db
from app.core.deps import Principal, get_principal, require
from app.core.errors import Conflict, Forbidden, NotFound
from app.core.pagination import Page, PageParams, paginate
from app.core.rbac import ADMIN, AUDIT
from app.core.security import hash_password
from app.models.entities import AuditLog, Notification, Organization, RefreshToken, Role, User
from app.schemas.common import OrganizationCreate, OrganizationOut, UserCreate, UserOut, UserUpdate

router = APIRouter(tags=["administration"])


@router.get("/organizations/current", response_model=OrganizationOut)
def current_org(p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> Organization:
    return db.get(Organization, p.org_id)  # type: ignore[return-value]


@router.post("/organizations", response_model=OrganizationOut, status_code=201)
def create_org(body: OrganizationCreate, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> Organization:
    if p.role != Role.SUPER_ADMIN:
        raise Forbidden("Only a super administrator can create organizations")
    if db.scalar(select(Organization).where(Organization.slug == body.slug)):
        raise Conflict("Organization slug already exists")
    if db.scalar(select(User).where(User.email == body.admin_email.lower())):
        raise Conflict("A user with that email already exists")
    org = Organization(name=body.name, slug=body.slug)
    db.add(org)
    db.flush()
    db.add(
        User(
            organization_id=org.id,
            email=body.admin_email.lower(),
            password_hash=hash_password(body.admin_password),
            full_name="Organization administrator",
            role=Role.ORG_ADMIN,
        )
    )
    log_action(db, p, "organization.create", "organization", org.id, slug=org.slug)
    db.commit()
    return org


@router.get("/users", response_model=list[UserOut])
def list_users(p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> list[User]:
    return list(db.scalars(select(User).where(User.organization_id == p.org_id).order_by(User.email)))


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> User:
    if body.role == Role.SUPER_ADMIN and p.role != Role.SUPER_ADMIN:
        raise Forbidden("Only a super administrator can grant super administrator")
    if not body.password and not body.identity_provider_id:
        raise Conflict("Provide a password or an identity_provider_id (OIDC subject)")
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise Conflict("A user with that email already exists")
    u = User(
        organization_id=p.org_id,
        email=body.email.lower(),
        full_name=body.full_name,
        role=body.role,
        password_hash=hash_password(body.password) if body.password else None,
        identity_provider_id=body.identity_provider_id,
    )
    db.add(u)
    db.flush()
    log_action(db, p, "user.create", "user", u.id, role=u.role.value)
    db.commit()
    return u


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> User:
    u = db.get(User, user_id)
    if u is None or u.organization_id != p.org_id:
        raise NotFound("User not found")
    if Role.SUPER_ADMIN in (body.role, u.role) and p.role != Role.SUPER_ADMIN:
        # Otherwise an organization administrator could reset a super administrator's
        # password and sign in as them, or deactivate or demote them.
        raise Forbidden("Only a super administrator can change a super administrator")
    if u.id == p.user.id and (body.role or body.is_active is False):
        raise Forbidden("You cannot change your own role or deactivate yourself")
    changes = body.model_dump(exclude_unset=True)
    end_sessions = False
    if "password" in changes:
        pw = changes.pop("password")
        if pw:
            u.password_hash = hash_password(pw)
            end_sessions = True
    if ("role" in changes and changes["role"] not in (None, u.role)) or changes.get("is_active") is False:
        end_sessions = True
    for k, v in changes.items():
        setattr(u, k, v)
    if end_sessions:
        # A reset password, new role or deactivation must not leave old sessions signed in.
        db.execute(update(RefreshToken).where(RefreshToken.user_id == u.id, RefreshToken.revoked.is_(False)).values(revoked=True))
    log_action(db, p, "user.update", "user", u.id, fields=sorted(body.model_dump(exclude_unset=True)))
    db.commit()
    return u


@router.get("/audit-logs", response_model=Page[dict])
def audit_logs(
    action: str | None = None,
    resource_type: str | None = None,
    page: PageParams = Depends(),
    p: Principal = Depends(require(AUDIT)),
    db: Session = Depends(get_db),
) -> Page[dict]:
    stmt = select(AuditLog).where(AuditLog.organization_id == p.org_id).order_by(AuditLog.timestamp.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    rows, total = paginate(db, stmt, page)
    items = [
        {
            "id": str(r.id),
            "timestamp": r.timestamp.isoformat(),
            "user_id": str(r.user_id) if r.user_id else None,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "source_ip": r.source_ip,
            "metadata": r.meta,
        }
        for r in rows
    ]
    return Page(items=items, total=total, limit=page.limit, offset=page.offset)


@router.get("/notifications")
def notifications(unread: bool = Query(False), p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> list[dict]:
    stmt = select(Notification).where(Notification.organization_id == p.org_id).order_by(Notification.created_at.desc()).limit(100)
    if unread:
        stmt = stmt.where(Notification.read.is_(False))
    return [
        {
            "id": str(n.id),
            "kind": n.kind,
            "title": n.title,
            "body": n.body,
            "severity": n.severity,
            "read": n.read,
            "created_at": n.created_at.isoformat(),
        }
        for n in db.scalars(stmt)
    ]


@router.post("/notifications/{nid}/read", status_code=204)
def mark_read(nid: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> None:
    n = db.get(Notification, nid)
    if n is None or n.organization_id != p.org_id:
        raise NotFound("Notification not found")
    n.read = True
    db.commit()
