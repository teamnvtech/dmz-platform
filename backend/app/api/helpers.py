import uuid
from typing import Any, TypeVar

from sqlalchemy import ColumnElement, case
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.deps import Principal, env_ids_for, get_environment
from app.core.errors import NotFound
from app.models.entities import Environment, SecurityFinding

T = TypeVar("T")


def scoped(db: Session, p: Principal, model: type[T], obj_id: uuid.UUID, label: str | None = None) -> T:
    """Fetch an environment-scoped object, enforcing tenant isolation."""
    obj = db.get(model, obj_id)
    env_id = getattr(obj, "environment_id", None) if obj is not None else None
    env = db.get(Environment, env_id) if env_id else None
    if obj is None or env is None or env.organization_id != p.org_id:
        raise NotFound(f"{label or model.__name__} not found")
    return obj


def env_filter(db: Session, p: Principal, environment_id: uuid.UUID | None) -> list[uuid.UUID]:
    if environment_id:
        return [get_environment(db, p, environment_id).id]
    return env_ids_for(db, p)


def log_action(db: Session, p: Principal, action: str, resource_type: str, resource_id: Any = None, **meta: Any) -> None:
    audit(
        db,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        org_id=p.org_id,
        user_id=p.user.id,
        source_ip=p.source_ip,
        meta=meta,
    )


SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def severity_rank() -> ColumnElement[int]:
    """Sort key for findings: critical, high, medium, low, info. Severity is stored
    as text, so ordering by the column itself would be alphabetical."""
    return case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=SecurityFinding.severity, else_=len(SEVERITY_ORDER))


def by_severity(counts: dict[str, int]) -> dict[str, int]:
    return {s: counts[s] for s in SEVERITY_ORDER if s in counts}
