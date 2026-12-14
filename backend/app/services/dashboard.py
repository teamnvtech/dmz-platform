from __future__ import annotations

import uuid
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    Asset,
    FindingStatusHistory,
    FindingType,
    NetworkZone,
    RemediationTask,
    SecurityFinding,
)
from app.services.findings import CLOSED

POSTURE_NOTE = (
    "Heuristic, not a measurement: 100 minus bounded penalties for open vulnerabilities per asset (max 40), "
    "firewall and segmentation findings (max 30) and exposure scenarios (max 30). See docs/risk-model.md."
)
SEV_W = {"critical": 10, "high": 5, "medium": 2, "low": 0.5, "info": 0}

SEV_ORDER = ("critical", "high", "medium", "low", "info")


def _findings(db: Session, env_ids: list[uuid.UUID], zone_id: uuid.UUID | None = None) -> list[SecurityFinding]:
    stmt = select(SecurityFinding).where(SecurityFinding.environment_id.in_(env_ids))
    if zone_id:
        stmt = stmt.join(Asset, SecurityFinding.asset_id == Asset.id).where(Asset.network_zone_id == zone_id)
    return list(db.scalars(stmt))


def summary(db: Session, env_ids: list[uuid.UUID], zone_id: uuid.UUID | None = None) -> dict[str, Any]:
    astmt = select(Asset).where(Asset.environment_id.in_(env_ids))
    if zone_id:
        astmt = astmt.where(Asset.network_zone_id == zone_id)
    assets = list(db.scalars(astmt))
    fs = [f for f in _findings(db, env_ids, zone_id) if f.status not in CLOSED]
    vulns = [f for f in fs if f.finding_type in {FindingType.VULNERABILITY, FindingType.WEB}]
    sev = Counter(f.severity.value for f in vulns)
    # Posture score: 100 minus weighted open risk per asset, bounded. Documented in docs/risk-model.md.
    # Three bounded penalties so one noisy source (e.g. many firewall findings
    # across overlapping rule bases) cannot zero the score on its own.
    scen = [f for f in fs if f.finding_type == FindingType.EXPOSURE_SCENARIO]
    vuln_w = sum(SEV_W[f.severity.value] for f in vulns)
    cfg_w = sum(SEV_W[f.severity.value] for f in fs if f.finding_type in {FindingType.FIREWALL, FindingType.SEGMENTATION})
    vuln_pen = min(40.0, vuln_w / max(1, len(assets)) * 4)
    cfg_pen = min(30.0, (cfg_w**0.5) * 2)
    scen_pen = min(30.0, sum(10 if f.severity.value in {"critical", "high"} else 5 for f in scen))
    posture = round(max(0.0, 100 - vuln_pen - cfg_pen - scen_pen), 1)
    return {
        "total_assets": len(assets),
        "active_assets": sum(a.lifecycle_status != "retired" for a in assets),
        "authorized_assets": sum(a.authorized for a in assets),
        "internet_facing_assets": sum(a.internet_exposed for a in assets),
        "open_vulnerabilities": len(vulns),
        "critical": sev.get("critical", 0),
        "high": sev.get("high", 0),
        "medium": sev.get("medium", 0),
        "low": sev.get("low", 0),
        "firewall_findings": sum(f.finding_type == FindingType.FIREWALL for f in fs),
        "segmentation_findings": sum(f.finding_type == FindingType.SEGMENTATION for f in fs),
        "unresolved_exposure_paths": len(scen),
        "posture_score": posture,
        "posture_score_note": POSTURE_NOTE,
    }


def severity(db: Session, env_ids: list[uuid.UUID]) -> dict[str, Any]:
    fs = [f for f in _findings(db, env_ids) if f.status not in CLOSED]
    by_type: dict[str, Counter] = defaultdict(Counter)
    for f in fs:
        by_type[f.finding_type.value][f.severity.value] += 1
    return {
        "by_type": {k: {sv: v[sv] for sv in SEV_ORDER if sv in v} for k, v in by_type.items()},
        "top_recurring": Counter(f.check_id for f in fs if f.check_id).most_common(10),
    }


def trends(db: Session, env_ids: list[uuid.UUID], days: int = 90) -> list[dict[str, Any]]:
    start = datetime.now(UTC) - timedelta(days=days)
    fs = {f.id: f for f in _findings(db, env_ids)}
    hist = list(
        db.scalars(
            select(FindingStatusHistory)
            .join(SecurityFinding, FindingStatusHistory.finding_id == SecurityFinding.id)
            .where(SecurityFinding.environment_id.in_(env_ids), FindingStatusHistory.changed_at >= start)
        )
    )
    opened: Counter[date] = Counter()
    closed: Counter[date] = Counter()
    for h in hist:
        d = h.changed_at.date()
        if h.from_status is None or h.to_status == "open":
            opened[d] += 1
        elif h.to_status in {s.value for s in CLOSED}:
            closed[d] += 1
    out, running = [], sum(1 for f in fs.values() if f.status not in CLOSED and f.first_detected_at < start)
    for i in range(days + 1):
        d = (start + timedelta(days=i)).date()
        running += opened[d] - closed[d]
        out.append({"date": d.isoformat(), "opened": opened[d], "resolved": closed[d], "open_total": max(running, 0)})
    return out


def exposure(db: Session, env_ids: list[uuid.UUID]) -> list[dict[str, Any]]:
    zones = {z.id: z for z in db.scalars(select(NetworkZone).where(NetworkZone.environment_id.in_(env_ids)))}
    assets = list(db.scalars(select(Asset).where(Asset.environment_id.in_(env_ids))))
    fs = [f for f in _findings(db, env_ids) if f.status not in CLOSED and f.asset_id]
    by_asset = Counter(f.asset_id for f in fs)
    crit_asset = Counter(f.asset_id for f in fs if f.severity.value == "critical")
    rows: dict[str, dict[str, Any]] = {}
    for a in assets:
        z = zones.get(a.network_zone_id)
        key = z.name if z else "Unassigned"
        r = rows.setdefault(
            key,
            {
                "zone": key,
                "zone_type": z.zone_type.value if z else None,
                "assets": 0,
                "internet_facing": 0,
                "open_findings": 0,
                "critical_findings": 0,
                "critical_business_assets": 0,
            },
        )
        r["assets"] += 1
        r["internet_facing"] += a.internet_exposed
        r["open_findings"] += by_asset.get(a.id, 0)
        r["critical_findings"] += crit_asset.get(a.id, 0)
        r["critical_business_assets"] += a.business_criticality >= 4
    return sorted(rows.values(), key=lambda r: -r["open_findings"])


def remediation(db: Session, env_ids: list[uuid.UUID]) -> dict[str, Any]:
    fs = _findings(db, env_ids)
    ids = [f.id for f in fs]
    tasks = (
        list(db.scalars(select(RemediationTask).join(SecurityFinding).where(SecurityFinding.environment_id.in_(env_ids)))) if ids else []
    )
    today = date.today()
    resolved = [f for f in fs if f.resolved_at]
    mttr = (sum((f.resolved_at - f.first_detected_at).total_seconds() for f in resolved) / len(resolved) / 86400) if resolved else None
    return {
        "tasks_by_status": dict(Counter(t.status for t in tasks)),
        "overdue_tasks": sum(1 for t in tasks if t.due_date and t.due_date < today and t.status not in {"done", "cancelled"}),
        "resolved_findings": len(resolved),
        "mean_time_to_resolve_days": round(mttr, 1) if mttr is not None else None,
        "status_distribution": dict(Counter(f.status.value for f in fs)),
    }
