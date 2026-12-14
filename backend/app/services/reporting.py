"""Assemble report data from the database (no hardcoded metrics)."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.entities import (
    Assessment,
    Asset,
    ComplianceControl,
    ComplianceFramework,
    Environment,
    FindingControlMapping,
    FindingType,
    FirewallDevice,
    NetworkZone,
    RemediationTask,
    ScanScope,
    SecurityFinding,
    User,
    Vulnerability,
)
from app.services.findings import CLOSED
from app.services.reports.render import REPORT_TYPES
from app.services.risk.scoring import DISCLAIMER

TYPE_FILTER = {
    "vulnerability": [FindingType.VULNERABILITY, FindingType.WEB],
    "firewall": [FindingType.FIREWALL, FindingType.DRIFT],
    "segmentation": [FindingType.SEGMENTATION],
    "exposure": [FindingType.EXPOSURE_SCENARIO],
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def build_report_data(db: Session, env: Environment, report_type: str) -> dict[str, Any]:
    eid = env.id
    assets = list(db.scalars(select(Asset).where(Asset.environment_id == eid)))
    zones = {z.id: z for z in db.scalars(select(NetworkZone).where(NetworkZone.environment_id == eid))}
    devices = {d.id: d for d in db.scalars(select(FirewallDevice).where(FirewallDevice.environment_id == eid))}
    rows = db.execute(
        select(SecurityFinding, Vulnerability.cve_id)
        .outerjoin(Vulnerability, SecurityFinding.vulnerability_id == Vulnerability.id)
        .where(SecurityFinding.environment_id == eid)
    ).all()
    asset_names = {a.id: a.hostname or a.ip_address for a in assets}
    open_rows = [(f, cve) for f, cve in rows if f.status not in CLOSED]
    sev = Counter(f.severity.value for f, _ in open_rows if f.finding_type != FindingType.EXPOSURE_SCENARIO)
    scopes = list(db.scalars(select(ScanScope).where(ScanScope.environment_id == eid, ScanScope.is_active)))
    period = db.execute(
        select(func.min(Assessment.started_at), func.max(Assessment.completed_at)).where(Assessment.environment_id == eid)
    ).one()

    def frow(f: SecurityFinding, cve: str | None) -> dict[str, Any]:
        return {
            "id": str(f.id),
            "finding_type": f.finding_type.value,
            "check_id": f.check_id,
            "title": f.title,
            "severity": f.severity.value,
            "contextual_risk_score": f.contextual_risk_score,
            "confidence": f.confidence,
            "status": f.status.value,
            "asset": asset_names.get(f.asset_id, ""),
            "cve": cve,
            "device": devices[f.firewall_device_id].hostname if f.firewall_device_id in devices else "",
            "first_detected_at": f.first_detected_at.isoformat(),
            "last_detected_at": f.last_detected_at.isoformat(),
            "remediation": f.remediation,
        }

    selected = [
        (f, c)
        for f, c in (rows if report_type == "remediation" else open_rows)
        if report_type not in TYPE_FILTER or f.finding_type in TYPE_FILTER[report_type]
    ]
    if report_type == "executive":
        selected = [
            (f, c) for f, c in open_rows if f.severity.value in {"critical", "high"} and f.finding_type != FindingType.EXPOSURE_SCENARIO
        ]
    selected.sort(key=lambda fc: (SEV_ORDER[fc[0].severity.value], -(fc[0].contextual_risk_score or 0)))
    scenarios = sorted(
        [f for f, _ in open_rows if f.finding_type == FindingType.EXPOSURE_SCENARIO], key=lambda f: -(f.contextual_risk_score or 0)
    )
    open_by_asset = Counter(f.asset_id for f, _ in open_rows if f.asset_id)
    data: dict[str, Any] = {
        "report_type": report_type,
        "title": REPORT_TYPES[report_type],
        "environment": env.name,
        "environment_description": env.description,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "scope": {
            "description": "; ".join(
                f"{s.name}: {', '.join(s.allowed_cidrs + s.allowed_hostnames)}"
                + (f" (excluding {', '.join(s.excluded_cidrs)})" if s.excluded_cidrs else "")
                for s in scopes
            )
            or "No approved scan scope recorded; results come from imports only.",
            "period": f"{period[0] or 'n/a'} to {period[1] or 'n/a'}",
        },
        "summary": {
            "total_assets_assessed": sum(1 for a in assets if a.last_assessed_at),
            "total_assets": len(assets),
            "internet_facing_assets": sum(a.internet_exposed for a in assets),
            "open_findings": len([1 for f, _ in open_rows if f.finding_type != FindingType.EXPOSURE_SCENARIO]),
            **{f"{k}_findings": sev.get(k, 0) for k in ("critical", "high", "medium", "low")},
            "firewall_findings": sum(1 for f, _ in open_rows if f.finding_type == FindingType.FIREWALL),
            "segmentation_findings": sum(1 for f, _ in open_rows if f.finding_type == FindingType.SEGMENTATION),
            "exposure_scenarios": len(scenarios),
        },
        "findings": [frow(f, c) for f, c in selected],
        "scenarios": [
            {
                "id": str(s.id),
                "title": s.title,
                "severity": s.severity.value,
                "contextual_risk_score": s.contextual_risk_score,
                "confidence": s.confidence,
                "status": s.status.value,
                "path": s.description,
            }
            for s in scenarios
        ],
        "assets": [
            {
                "id": str(a.id),
                "hostname": a.hostname,
                "ip_address": a.ip_address,
                "asset_type": a.asset_type,
                "zone": zones[a.network_zone_id].name if a.network_zone_id in zones else "unassigned",
                "internet_exposed": a.internet_exposed,
                "business_criticality": a.business_criticality,
                "lifecycle_status": a.lifecycle_status,
                "open_findings": open_by_asset.get(a.id, 0),
                "last_seen_at": a.last_seen_at.isoformat(),
            }
            for a in assets
        ]
        if report_type in {"inventory", "executive"}
        else [],
        "disclaimer": DISCLAIMER + " Control mappings indicate relevance of evidence and are not compliance certifications.",
    }
    if report_type == "executive":
        data["management_summary"] = [
            f"{data['summary']['total_assets']} assets are inventoried in '{env.name}', "
            f"{data['summary']['internet_facing_assets']} of them internet-facing.",
            f"There are {sev.get('critical', 0)} critical and {sev.get('high', 0)} high open findings, and "
            f"{len(scenarios)} correlated exposure scenarios linking vulnerabilities, firewall rules and segmentation.",
        ]
        data["recommendations"] = [s.title for s in scenarios[:5]] + [f.title for f, _ in selected[:5]]
    if report_type == "compliance":
        q = (
            select(FindingControlMapping, ComplianceControl, ComplianceFramework, SecurityFinding)
            .join(ComplianceControl, FindingControlMapping.control_id == ComplianceControl.id)
            .join(ComplianceFramework, ComplianceControl.framework_id == ComplianceFramework.id)
            .join(SecurityFinding, FindingControlMapping.finding_id == SecurityFinding.id)
            .where(SecurityFinding.environment_id == eid)
        )
        data["control_mappings"] = [
            {
                "framework": f"{fw.name} {fw.version}",
                "control_id": c.control_id,
                "control_title": c.title,
                "finding_id": str(f.id),
                "finding_title": f.title,
                "assessment_status": m.assessment_status,
                "mapping_rationale": m.mapping_rationale,
            }
            for m, c, fw, f in db.execute(q)
        ]
    if report_type == "remediation":
        users = {u.id: u.email for u in db.scalars(select(User).where(User.organization_id == env.organization_id))}
        titles = {f.id: (f.title, f.severity.value) for f, _ in rows}
        tasks = [
            t
            for t in db.scalars(select(RemediationTask).join(SecurityFinding).where(SecurityFinding.environment_id == env.id))
            if t.finding_id in titles
        ]
        data["remediation_tasks"] = [
            {
                "finding_id": str(t.finding_id),
                "finding_title": titles[t.finding_id][0],
                "severity": titles[t.finding_id][1],
                "assigned_to": users.get(t.assigned_to_id),
                "status": t.status,
                "due_date": t.due_date.isoformat() if t.due_date else None,
                "remediation_description": t.remediation_description,
                "completed_at": t.completed_at.isoformat() if t.completed_at else None,
            }
            for t in tasks
        ]
    lim = []
    never = [a for a in assets if not a.last_assessed_at]
    if never:
        lim.append(
            f"{len(never)} assets have never been actively assessed: "
            + ", ".join(a.hostname or a.ip_address for a in never[:10])
            + ("…" if len(never) > 10 else "")
        )
    unz = [a for a in assets if not a.network_zone_id]
    if unz:
        lim.append(f"{len(unz)} assets are not assigned to a network zone, so segmentation and exposure analysis is incomplete for them.")
    nocfg = [d.hostname for d in devices.values() if not d.configuration_version]
    if nocfg:
        lim.append(f"No configuration has been imported for firewalls: {', '.join(nocfg)}.")
    if not devices:
        lim.append("No firewall configurations were assessed; exposure is based on asset flags and observations only.")
    unc = sum(1 for f, _ in open_rows if f.confidence == "uncertain")
    if unc:
        lim.append(f"{unc} findings could not be fully evaluated (unresolved objects or unsupported syntax).")
    noint = db.scalar(
        select(func.count())
        .select_from(Vulnerability)
        .where(Vulnerability.cve_id.is_not(None), Vulnerability.last_intelligence_update.is_(None))
    )
    if noint:
        lim.append(f"{noint} CVEs have not been enriched with NVD/KEV/EPSS intelligence yet.")
    lim.append(
        "Configured reachability shows what firewall policy permits; it does not prove a connection works. "
        "Unreachable results do not prove absence of exposure."
    )
    data["limitations"] = lim
    return data
