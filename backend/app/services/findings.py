"""Finding lifecycle: idempotent upserts, status history and auto-resolution."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    ComplianceControl,
    ComplianceFramework,
    FindingControlMapping,
    FindingStatus,
    FindingStatusHistory,
    FindingType,
    SecurityFinding,
    Severity,
)
from app.services.compliance.mapper import controls_for, rationale

CLOSED = {FindingStatus.RESOLVED, FindingStatus.MITIGATED, FindingStatus.FALSE_POSITIVE}
AUTO_REOPEN = {FindingStatus.RESOLVED, FindingStatus.MITIGATED}


def fingerprint(*parts: object) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


def upsert_finding(
    db: Session, environment_id: uuid.UUID, fp: str, *, finding_type: FindingType, title: str, severity: str, source: str, **fields: Any
) -> SecurityFinding:
    now = datetime.now(UTC)
    f = db.scalar(select(SecurityFinding).where(SecurityFinding.environment_id == environment_id, SecurityFinding.fingerprint == fp))
    if f is None:
        f = SecurityFinding(
            environment_id=environment_id,
            fingerprint=fp,
            finding_type=finding_type,
            title=title,
            severity=Severity(severity),
            source=source,
            first_detected_at=now,
            last_detected_at=now,
            **fields,
        )
        db.add(f)
        db.flush()
        db.add(FindingStatusHistory(finding_id=f.id, from_status=None, to_status=FindingStatus.OPEN.value, comment=f"Detected by {source}"))
        map_controls(db, f)
        return f
    f.title, f.severity, f.last_detected_at = title, Severity(severity), now
    for k, v in fields.items():
        setattr(f, k, v)
    if f.status in AUTO_REOPEN:
        change_status(db, f, FindingStatus.OPEN, None, f"Re-detected by {source}")
    return f


def change_status(db: Session, f: SecurityFinding, new: FindingStatus, user_id: uuid.UUID | None, comment: str = "") -> None:
    if f.status == new:
        return
    db.add(FindingStatusHistory(finding_id=f.id, from_status=f.status.value, to_status=new.value, changed_by_id=user_id, comment=comment))
    f.status = new
    f.resolved_at = datetime.now(UTC) if new in CLOSED else None


def resolve_missing(db: Session, environment_id: uuid.UUID, source: str, seen: set[str]) -> int:
    """Findings from ``source`` that a complete re-analysis no longer produces are resolved."""
    n = 0
    stmt = select(SecurityFinding).where(SecurityFinding.environment_id == environment_id, SecurityFinding.source == source)
    for f in db.scalars(stmt):
        if f.fingerprint not in seen and f.status not in CLOSED and f.status != FindingStatus.ACCEPTED_RISK:
            change_status(db, f, FindingStatus.RESOLVED, None, f"No longer detected by {source}")
            n += 1
    return n


def map_controls(db: Session, f: SecurityFinding) -> None:
    for fw_key, ctrl in controls_for(f.finding_type.value, f.check_id):
        c = db.scalar(
            select(ComplianceControl)
            .join(ComplianceFramework)
            .where(ComplianceFramework.key == fw_key, ComplianceControl.control_id == ctrl)
        )
        if c and not db.scalar(
            select(FindingControlMapping).where(FindingControlMapping.finding_id == f.id, FindingControlMapping.control_id == c.id)
        ):
            db.add(
                FindingControlMapping(
                    finding_id=f.id, control_id=c.id, mapping_rationale=rationale(f.finding_type.value, f.check_id, fw_key, ctrl)
                )
            )
