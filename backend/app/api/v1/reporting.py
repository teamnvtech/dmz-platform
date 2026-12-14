"""Compliance, reports, dashboard, integrations, intelligence and the assistant."""

import json
import uuid

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped
from app.core.config import get_settings
from app.core.crypto import get_box
from app.core.db import get_db
from app.core.deps import Principal, get_environment, require
from app.core.errors import DomainError, Forbidden, NotFound
from app.core.rbac import ADMIN, READ, WRITE
from app.models.entities import (
    ComplianceControl,
    ComplianceFramework,
    FindingControlMapping,
    Integration,
    Report,
    Role,
    SecurityFinding,
    Vulnerability,
)
from app.schemas.common import AskIn, IntegrationIn, IntegrationOut, ReportIn, ReportOut
from app.services import dashboard as dash
from app.services.assistant.explain import answer, explain
from app.services.intel.feeds import parse_epss_csv, parse_kev, parse_nvd
from app.services.plugins.registry import PLUGINS
from app.services.reporting import build_report_data
from app.services.reports.render import FORMATS, REPORT_TYPES, render
from app.workers import tasks

router = APIRouter(tags=["reporting"])


# ------------------------------------------------------------- compliance
@router.get("/compliance/frameworks")
def frameworks(p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[dict]:
    out = []
    for fw in db.scalars(select(ComplianceFramework).order_by(ComplianceFramework.name)):
        ctrls = db.scalars(select(ComplianceControl).where(ComplianceControl.framework_id == fw.id).order_by(ComplianceControl.control_id))
        out.append(
            {
                "key": fw.key,
                "name": fw.name,
                "version": fw.version,
                "controls": [{"id": str(c.id), "control_id": c.control_id, "title": c.title} for c in ctrls],
            }
        )
    return out


@router.get("/compliance/summary")
def compliance_summary(
    environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)
) -> list[dict]:
    """Per control: number of related open findings (evidence), not a pass/fail verdict."""
    ids = env_filter(db, p, environment_id)
    rows = db.execute(
        select(
            ComplianceFramework.name,
            ComplianceControl.control_id,
            ComplianceControl.title,
            SecurityFinding.id,
            SecurityFinding.severity,
            SecurityFinding.status,
        )
        .join(ComplianceControl, ComplianceControl.framework_id == ComplianceFramework.id)
        .join(FindingControlMapping, FindingControlMapping.control_id == ComplianceControl.id)
        .join(SecurityFinding, FindingControlMapping.finding_id == SecurityFinding.id)
        .where(SecurityFinding.environment_id.in_(ids))
    ).all()
    agg: dict[tuple, dict] = {}
    for fw, cid, title, _fid, sev, status in rows:
        a = agg.setdefault(
            (fw, cid),
            {"framework": fw, "control_id": cid, "title": title, "open_findings": 0, "closed_findings": 0, "highest_open_severity": None},
        )
        if status.value in {"resolved", "mitigated", "false_positive"}:
            a["closed_findings"] += 1
        else:
            a["open_findings"] += 1
            order = ["critical", "high", "medium", "low", "info"]
            cur = a["highest_open_severity"]
            if cur is None or order.index(sev.value) < order.index(cur):
                a["highest_open_severity"] = sev.value
    return sorted(agg.values(), key=lambda a: (-a["open_findings"], a["framework"], a["control_id"]))


@router.patch("/compliance/mappings/{mapping_id}")
def update_mapping(
    mapping_id: uuid.UUID,
    assessment_status: str = Query(..., pattern="^(needs_review|relevant|not_applicable|evidence_accepted)$"),
    assessor_comment: str = "",
    p: Principal = Depends(require(WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    m = db.get(FindingControlMapping, mapping_id)
    if m is None:
        raise NotFound("Mapping not found")
    scoped(db, p, SecurityFinding, m.finding_id, "Mapping")
    m.assessment_status, m.assessor_comment = assessment_status, assessor_comment
    log_action(db, p, "compliance.mapping_update", "finding_control_mapping", m.id, status=assessment_status)
    db.commit()
    return {"id": str(m.id), "assessment_status": m.assessment_status, "assessor_comment": m.assessor_comment}


# ---------------------------------------------------------------- reports
@router.get("/reports", response_model=list[ReportOut])
def list_reports(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    return list(
        db.scalars(
            select(Report)
            .where(Report.environment_id.in_(env_filter(db, p, environment_id)))
            .order_by(Report.generated_at.desc())
            .limit(200)
        )
    )


@router.get("/reports/types")
def report_types(p: Principal = Depends(require(READ))) -> dict:
    return {"types": REPORT_TYPES, "formats": list(FORMATS)}


@router.post("/reports", response_model=ReportOut, status_code=201)
def create_report(body: ReportIn, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Report:
    env = get_environment(db, p, body.environment_id)
    data = build_report_data(db, env, body.report_type)
    r = Report(
        environment_id=env.id,
        report_type=body.report_type,
        format=body.format,
        title=data["title"],
        content=render(data, body.format),
        generated_by_id=p.user.id,
    )
    db.add(r)
    db.flush()
    log_action(db, p, "report.generate", "report", r.id, type=body.report_type, format=body.format)
    db.commit()
    return r


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Report:
    return scoped(db, p, Report, report_id, "Report")


@router.get("/reports/{report_id}/download")
def download(report_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Response:
    r = scoped(db, p, Report, report_id, "Report")
    log_action(db, p, "report.download", "report", r.id)
    db.commit()
    name = f"{r.report_type}-{r.generated_at:%Y%m%d-%H%M}.{r.format}"
    return Response(
        r.content,
        media_type=FORMATS[r.format],
        headers={
            "Content-Disposition": f'attachment; filename="{name}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        },
    )


# -------------------------------------------------------------- dashboard
@router.get("/dashboard/summary")
def d_summary(
    environment_id: uuid.UUID | None = None,
    zone_id: uuid.UUID | None = None,
    p: Principal = Depends(require(READ)),
    db: Session = Depends(get_db),
) -> dict:
    return dash.summary(db, env_filter(db, p, environment_id), zone_id)


@router.get("/dashboard/severity")
def d_severity(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    return dash.severity(db, env_filter(db, p, environment_id))


@router.get("/dashboard/trends")
def d_trends(
    environment_id: uuid.UUID | None = None,
    days: int = Query(90, ge=7, le=365),
    p: Principal = Depends(require(READ)),
    db: Session = Depends(get_db),
) -> list[dict]:
    return dash.trends(db, env_filter(db, p, environment_id), days)


@router.get("/dashboard/exposure")
def d_exposure(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[dict]:
    return dash.exposure(db, env_filter(db, p, environment_id))


@router.get("/dashboard/remediation")
def d_remediation(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    return dash.remediation(db, env_filter(db, p, environment_id))


# ----------------------------------------------------------- integrations
def _iout(i: Integration) -> IntegrationOut:
    return IntegrationOut(
        id=i.id, plugin=i.plugin, name=i.name, enabled=i.enabled, config=i.config, has_secrets=i.encrypted_secrets is not None
    )


@router.get("/integrations", response_model=list[IntegrationOut])
def list_integrations(p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[IntegrationOut]:
    return [_iout(i) for i in db.scalars(select(Integration).where(Integration.organization_id == p.org_id))]


@router.post("/integrations", response_model=IntegrationOut, status_code=201)
def add_integration(body: IntegrationIn, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> IntegrationOut:
    if body.plugin not in PLUGINS:
        raise DomainError(f"Unknown plugin. Available: {', '.join(PLUGINS)}")
    errors = PLUGINS[body.plugin]().validate_configuration(body.config)
    if errors:
        raise DomainError("; ".join(errors))
    i = Integration(
        organization_id=p.org_id,
        plugin=body.plugin,
        name=body.name,
        enabled=body.enabled,
        config=body.config,
        encrypted_secrets=get_box().encrypt(json.dumps(body.secrets).encode()) if body.secrets else None,
    )
    db.add(i)
    db.flush()
    log_action(db, p, "integration.create", "integration", i.id, plugin=i.plugin)  # secrets never logged
    db.commit()
    return _iout(i)


@router.delete("/integrations/{integration_id}", status_code=204)
def del_integration(integration_id: uuid.UUID, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> None:
    i = db.get(Integration, integration_id)
    if i is None or i.organization_id != p.org_id:
        raise NotFound("Integration not found")
    db.delete(i)
    log_action(db, p, "integration.delete", "integration", integration_id)
    db.commit()


# ----------------------------------------------------------- intelligence
INTEL_MAX_BYTES = 200 * 1024 * 1024


def _require_super_admin(p: Principal) -> None:
    if p.role != Role.SUPER_ADMIN:
        raise Forbidden("Vulnerability intelligence is shared by all organizations: only a super administrator can change it")


@router.post("/intel/sync", status_code=202)
def intel_sync(p: Principal = Depends(require(ADMIN))) -> dict:
    _require_super_admin(p)
    if get_settings().offline_mode:
        raise DomainError("Offline mode: upload NVD/KEV/EPSS files to /intel/import instead")
    res = tasks.enrich_intelligence.delay()
    return {"task_id": res.id}


@router.post("/intel/import")
def intel_import(
    feed: str = Form(..., pattern="^(nvd|kev|epss)$"),
    file: UploadFile = File(...),
    p: Principal = Depends(require(ADMIN)),
    db: Session = Depends(get_db),
) -> dict:
    """Offline (air-gapped) intelligence import: NVD API JSON, CISA KEV JSON, or FIRST EPSS CSV(.gz).
    Vulnerability intelligence is shared by every organization, so only a super
    administrator may change it."""
    from datetime import UTC, datetime

    _require_super_admin(p)
    data = file.file.read(INTEL_MAX_BYTES + 1)
    if len(data) > INTEL_MAX_BYTES:
        raise DomainError(f"File too large (limit {INTEL_MAX_BYTES // (1024 * 1024)} MB)")
    try:
        return _apply_intel(db, p, feed, data, datetime.now(UTC))
    except (ValueError, KeyError, TypeError) as exc:  # malformed JSON/CSV, or a gzip over the size limit
        db.rollback()
        raise DomainError(f"Could not read the {feed} file: {exc}") from exc


def _apply_intel(db: Session, p: Principal, feed: str, data: bytes, now) -> dict:
    n = 0
    if feed == "nvd":
        for c in parse_nvd(json.loads(data)):
            v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == c.cve_id)) or Vulnerability(cve_id=c.cve_id)
            v.title, v.description, v.cvss_score, v.cvss_vector = c.title, c.description, c.cvss_score, c.cvss_vector
            v.cwe_ids, v.references, v.published_at, v.last_intelligence_update = c.cwe_ids, c.references, c.published_at, now
            db.add(v)
            n += 1
    elif feed == "kev":
        kev = {k.cve_id: k for k in parse_kev(json.loads(data))}
        for v in db.scalars(select(Vulnerability).where(Vulnerability.cve_id.is_not(None))):
            k = kev.get(v.cve_id or "")
            v.kev_status, v.kev_due_date = k is not None, k.due_date if k else None
            n += k is not None
    else:
        known = {v.cve_id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.cve_id.is_not(None)))}
        for cve, score, pct in parse_epss_csv(data):
            if cve in known:
                known[cve].epss_score, known[cve].epss_percentile = score, pct
                n += 1
    log_action(db, p, "intel.import", "vulnerability", None, feed=feed, records=n)
    db.commit()
    return {"feed": feed, "records_applied": n}


# -------------------------------------------------------------- assistant
@router.get("/findings/{finding_id}/explain")
def explain_finding(
    finding_id: uuid.UUID, use_llm: bool = False, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)
) -> dict:
    f = scoped(db, p, SecurityFinding, finding_id, "Finding")
    return explain(db, f, use_llm=use_llm)


@router.post("/assistant/ask")
def ask(body: AskIn, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    return answer(db, env_filter(db, p, body.environment_id), body.question)
