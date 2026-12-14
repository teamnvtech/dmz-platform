"""Discovery jobs (scoped scans) and offline scanner-report imports."""

import uuid

from fastapi import APIRouter, Depends, File, Form, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, get_environment, require
from app.core.errors import DomainError, NotFound
from app.core.pagination import Page, PageParams, paginate
from app.core.rbac import READ, SCAN, WRITE
from app.models.entities import Assessment, AssessmentStatus, Asset, NetworkZone, ScanScope
from app.schemas.common import AssessmentOut, BatchCancelOut, JobIn, ValidateIn
from app.services.assessments import cancel_assessments, revoke_tasks
from app.services.ingest import ingest
from app.services.plugins.base import PluginError
from app.services.plugins.registry import PLUGINS, get_plugin
from app.services.scope import plan_jobs, scope_targets, validate_targets
from app.services.scopes_service import active_scope
from app.workers import tasks

router = APIRouter(tags=["discovery"])


@router.post("/discovery/jobs", response_model=AssessmentOut, status_code=202)
def create_job(body: JobIn, p: Principal = Depends(require(SCAN)), db: Session = Depends(get_db)) -> Assessment:
    get_environment(db, p, body.environment_id)
    scope_row = scoped(db, p, ScanScope, body.scope_id, "Scope")
    if scope_row.environment_id != body.environment_id:
        raise DomainError("Scope belongs to a different environment")
    scope = active_scope(scope_row)
    # Fail fast: every address is scope-checked before anything is queued, and
    # each job is re-validated by the worker when it runs.
    requested = scope_targets(scope) if body.whole_scope else body.targets
    plan = plan_jobs(scope, requested, max_total=get_settings().scan_max_hosts_per_request)
    plugin = get_plugin(body.plugin)
    errors = plugin.validate_configuration(body.options)
    if errors:
        raise DomainError("; ".join(errors))
    # The scope's rate limit is a ceiling for every plugin (Nmap --max-rate, Nuclei -rl).
    cap = scope_row.max_rate
    opts = {**body.options, "max_rate": min(int(body.options.get("max_rate", cap)), cap)}
    if body.plugin == "nuclei":
        opts["rate_limit"] = min(int(body.options.get("rate_limit", min(50, cap))), cap)
    batch_id = str(uuid.uuid4())
    jobs: list[Assessment] = []
    for index, job_targets in enumerate(plan, start=1):
        config: dict = {"plugin": body.plugin, "options": opts}
        if len(plan) > 1:
            config["batch"] = {"id": batch_id, "index": index, "count": len(plan)}
        a = Assessment(
            environment_id=body.environment_id,
            scope_id=scope_row.id,
            assessment_type="discovery" if body.plugin == "nmap" else body.plugin,
            targets=job_targets,
            configuration=config,
            initiated_by_id=p.user.id,
        )
        db.add(a)
        jobs.append(a)
    db.flush()
    log_action(
        db,
        p,
        "assessment.create",
        "assessment",
        jobs[0].id,
        plugin=body.plugin,
        scope=str(scope_row.id),
        jobs=len(jobs),
        whole_scope=body.whole_scope,
        targets=body.targets[:50] if not body.whole_scope else [],
    )
    db.commit()
    for a in jobs:
        a.task_id = tasks.run_assessment.delay(str(a.id)).id
    db.commit()
    db.refresh(jobs[0])
    return jobs[0]


@router.get("/discovery/jobs", response_model=Page[AssessmentOut])
def list_jobs(
    environment_id: uuid.UUID | None = None,
    page: PageParams = Depends(),
    p: Principal = Depends(require(READ)),
    db: Session = Depends(get_db),
) -> Page:
    stmt = select(Assessment).where(Assessment.environment_id.in_(env_filter(db, p, environment_id))).order_by(Assessment.created_at.desc())
    rows, total = paginate(db, stmt, page)
    return Page(items=[AssessmentOut.model_validate(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/discovery/jobs/{job_id}", response_model=AssessmentOut)
def get_job(job_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Assessment:
    return scoped(db, p, Assessment, job_id, "Job")


@router.post("/discovery/jobs/{job_id}/cancel", response_model=AssessmentOut)
def cancel_job(job_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> Assessment:
    """Stop one job. Pending jobs never start; a running scan is stopped within
    about a second. Finished jobs are returned unchanged."""
    a = scoped(db, p, Assessment, job_id, "Job")
    db.refresh(a, with_for_update=True)
    previous = a.status.value
    changed = cancel_assessments([a])
    if changed:
        b = a.configuration.get("batch") or {}
        log_action(
            db, p, "assessment.cancel", "assessment", a.id, previous_status=previous, batch_id=b.get("id"), batch_index=b.get("index")
        )
    db.commit()
    revoke_tasks(changed)
    db.refresh(a)
    return a


@router.post("/discovery/batches/{batch_id}/cancel", response_model=BatchCancelOut)
def cancel_batch(batch_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> dict:
    """Stop every pending or running job of one discovery request (a request
    larger than one job is split into several jobs that share a batch id)."""
    rows = list(
        db.scalars(
            select(Assessment)
            .where(
                Assessment.environment_id.in_(env_filter(db, p, None)),
                Assessment.configuration["batch"]["id"].as_string() == str(batch_id),
            )
            .with_for_update()
        )
    )
    if not rows:
        raise NotFound("Discovery request not found")
    changed = cancel_assessments(rows)
    if changed:
        log_action(
            db,
            p,
            "assessment.batch_cancel",
            "assessment",
            changed[0].id,
            batch_id=str(batch_id),
            jobs_cancelled=len(changed),
            jobs_total=len(rows),
            job_ids=[str(a.id) for a in changed],
        )
    db.commit()
    revoke_tasks(changed)
    return {"batch_id": batch_id, "cancelled": len(changed), "total": len(rows), "job_ids": [a.id for a in changed]}


@router.get("/discovery/jobs/{job_id}/results")
def job_results(job_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    a = scoped(db, p, Assessment, job_id, "Job")
    assets = []
    if a.completed_at and a.started_at:
        assets = [
            {
                "id": str(x.id),
                "ip_address": x.ip_address,
                "hostname": x.hostname,
                "authorized": x.authorized,
                "lifecycle_status": x.lifecycle_status,
            }
            for x in db.scalars(select(Asset).where(Asset.environment_id == a.environment_id, Asset.last_seen_at >= a.started_at))
        ]
    return {"status": a.status.value, "summary": a.result_summary, "error": a.error, "assets_seen": assets}


@router.get("/integrations/plugins")
def plugins(p: Principal = Depends(require(READ))) -> list[dict]:
    return [
        {**cls().health_check(), "executes_network_traffic": cls.executes_network_traffic, "accepted_formats": list(cls.accepted_formats)}
        for cls in PLUGINS.values()
    ]


@router.post("/imports")
def import_results(
    environment_id: uuid.UUID = Form(...),
    plugin: str = Form(...),
    file: UploadFile = File(...),
    asset_ip: str | None = Form(None),
    analyze: bool = Form(True),
    p: Principal = Depends(require(WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    """Import a report produced by an external scanner (Nmap XML, Nuclei JSONL,
    Trivy JSON, Greenbone XML, ZAP JSON). Imported assets are marked
    'discovered' and unauthorized until confirmed. When uploading many files,
    pass analyze=false on all but the last to re-run correlation only once."""
    get_environment(db, p, environment_id)
    raw = file.file.read(get_settings().max_upload_bytes + 1)
    if len(raw) > get_settings().max_upload_bytes:
        raise DomainError("File too large")
    try:
        result = get_plugin(plugin).normalize_results(raw)
    except PluginError as exc:
        raise DomainError(str(exc)) from exc
    if plugin == "trivy" and not asset_ip:
        raise DomainError("Trivy results describe software, not hosts: supply asset_ip")
    a = Assessment(
        environment_id=environment_id,
        assessment_type="import",
        status=AssessmentStatus.COMPLETED,
        configuration={"plugin": plugin, "filename": file.filename},
        initiated_by_id=p.user.id,
    )
    db.add(a)
    stats = ingest(db, environment_id, result, source=f"import:{plugin}", default_asset_ip=asset_ip)
    a.result_summary = {**stats, "warnings": result.warnings}
    log_action(db, p, "import.scanner", "assessment", None, plugin=plugin, filename=file.filename, **stats)
    db.commit()
    if analyze:
        tasks.run_analysis.delay(str(environment_id))
    return {"assessment_id": str(a.id), **stats, "warnings": result.warnings}


@router.post("/connectivity/validate", response_model=AssessmentOut, status_code=202)
def validate(body: ValidateIn, p: Principal = Depends(require(SCAN)), db: Session = Depends(get_db)) -> Assessment:
    get_environment(db, p, body.environment_id)
    scope_row = scoped(db, p, ScanScope, body.scope_id, "Scope")
    scope = active_scope(scope_row)
    scoped(db, p, NetworkZone, body.source_zone_id, "Zone")
    checks = []
    for c in body.checks:
        port = int(c.get("port", 0))
        if not 1 <= port <= 65535:
            raise DomainError("Each check needs a port between 1 and 65535")
        if c.get("asset_id"):
            asset = scoped(db, p, Asset, uuid.UUID(str(c["asset_id"])), "Asset")
            ip = asset.ip_address
        else:
            ip = str(c.get("ip", ""))
        validate_targets(scope, [ip])
        checks.append({"ip": ip, "port": port, "asset_id": str(c.get("asset_id")) if c.get("asset_id") else None})
    a = Assessment(
        environment_id=body.environment_id,
        scope_id=scope_row.id,
        assessment_type="connectivity",
        targets=[c["ip"] for c in checks],
        initiated_by_id=p.user.id,
        configuration={"checks": checks, "source_zone_id": str(body.source_zone_id)},
    )
    db.add(a)
    db.flush()
    log_action(db, p, "connectivity.validate", "assessment", a.id, checks=len(checks))
    db.commit()
    tasks.validate_connectivity.delay(str(a.id))
    db.refresh(a)
    return a
