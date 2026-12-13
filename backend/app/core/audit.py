import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import AuditLog


def audit(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: object | None = None,
    org_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    source_ip: str | None = None,
    meta: dict[str, Any] | None = None,
) -> None:
    db.add(
        AuditLog(
            organization_id=org_id,
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id is not None else None,
            source_ip=source_ip,
            meta=meta or {},
        )
    )
