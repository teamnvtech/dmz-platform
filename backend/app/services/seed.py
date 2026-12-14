"""Idempotent seeding: compliance catalog and first-run super administrator."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings, is_placeholder
from app.core.security import hash_password
from app.models.entities import ComplianceControl, ComplianceFramework, Organization, Role, User
from app.services.compliance.mapper import catalog

MIN_PASSWORD_LENGTH = 12


def seed_compliance(db: Session) -> None:
    for fw in catalog()["frameworks"]:
        row = db.scalar(select(ComplianceFramework).where(ComplianceFramework.key == fw["key"]))
        if row is None:
            row = ComplianceFramework(key=fw["key"], name=fw["name"], version=fw["version"])
            db.add(row)
            db.flush()
        for c in fw["controls"]:
            ctrl = db.scalar(
                select(ComplianceControl).where(ComplianceControl.framework_id == row.id, ComplianceControl.control_id == c["id"])
            )
            if ctrl is None:
                db.add(ComplianceControl(framework_id=row.id, control_id=c["id"], title=c["title"]))
            else:
                ctrl.title = c["title"]
    db.flush()


def create_admin(db: Session, email: str, password: str, org_name: str = "Default Organization", org_slug: str = "default") -> User:
    org = db.scalar(select(Organization).where(Organization.slug == org_slug))
    if org is None:
        org = Organization(name=org_name, slug=org_slug)
        db.add(org)
        db.flush()
    u = User(
        organization_id=org.id,
        email=email.lower(),
        password_hash=hash_password(password),
        full_name="Super Administrator",
        role=Role.SUPER_ADMIN,
    )
    db.add(u)
    db.flush()
    return u


def check_bootstrap_password(password: str) -> None:
    """The first super administrator must not get the published example password."""
    if is_placeholder(password) or len(password) < MIN_PASSWORD_LENGTH:
        raise RuntimeError(
            f"DMZ_BOOTSTRAP_ADMIN_PASSWORD must be your own password of {MIN_PASSWORD_LENGTH}+ characters, "
            "not the CHANGE-ME placeholder from .env.example"
        )


def bootstrap(db: Session) -> None:
    seed_compliance(db)
    s = get_settings()
    if s.bootstrap_admin_email and s.bootstrap_admin_password and db.scalar(select(User.id).limit(1)) is None:
        password = s.bootstrap_admin_password.get_secret_value()
        check_bootstrap_password(password)
        create_admin(db, s.bootstrap_admin_email, password)
    db.commit()
