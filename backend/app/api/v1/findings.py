import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped, severity_rank
from app.core.config import get_settings
from app.core.crypto import get_box
from app.core.db import get_db
from app.core.deps import Principal, require
from app.core.errors import DomainError, NotFound
from app.core.pagination import Page, PageParams, paginate
from app.core.rbac import READ, WRITE
from app.models.entities import (
    ComplianceControl,
    ComplianceFramework,
    EvidenceAttachment,
    FindingControlMapping,
    FindingRelationship,
    FindingStatus,
    FindingStatusHistory,
    RemediationTask,
    SecurityFinding,
    User,
    Vulnerability,
)
from app.schemas.common import (
    FindingOut,
    FindingUpdate,
    RemediationIn,
    RemediationOut,
    RemediationUpdate,
    VulnerabilityOut,
)
from app.services.findings import change_status

router = APIRouter(tags=["vulnerabilities & findings"])
_RISK_DESC = SecurityFinding.contextual_risk_score.desc().nulls_last()
SORTS: dict[str, tuple] = {
    "risk": (_RISK_DESC, severity_rank()),
    "severity": (severity_rank(), _RISK_DESC),
    "newest": (SecurityFinding.first_detected_at.desc(),),
    "updated": (SecurityFinding.last_detected_at.desc(),),
}


@router.get("/vulnerabilities", response_model=Page[VulnerabilityOut])
def list_vulns(
    q: str | None = None,
    kev: bool | None = None,
    page: PageParams = Depends(),
    p: Principal = Depends(require(READ)),
    db: Session = Depends(get_db),
) -> Page:
    # Only vulnerabilities that affect this organization's assets are listed.
    ids = env_filter(db, p, None)
    stmt = select(Vulnerability).where(
        Vulnerability.id.in_(select(SecurityFinding.vulnerability_id).where(SecurityFinding.environment_id.in_(ids)))
    )
    if q:
        stmt = stmt.where(or_(Vulnerability.cve_id.ilike(f"%{q}%"), Vulnerability.title.ilike(f"%{q}%")))
    if kev is not None:
        stmt = stmt.where(Vulnerability.kev_status == kev)
    rows, total = paginate(db, stmt.order_by(Vulnerability.cvss_score.desc().nulls_last()), page)
    return Page(items=[VulnerabilityOut.model_validate(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def get_vuln(vuln_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Vulnerability:
    v = db.get(Vulnerability, vuln_id)
    if v is None or not db.scalar(
        select(SecurityFinding.id)
        .where(SecurityFinding.vulnerability_id == vuln_id, SecurityFinding.environment_id.in_(env_filter(db, p, None)))
        .limit(1)
    ):
        raise NotFound("Vulnerability not found")
    return v


@router.get("/findings", response_model=Page[FindingOut])
def list_findings(
    environment_id: uuid.UUID | None = None,
    finding_type: list[str] | None = Query(None),
    severity: list[str] | None = Query(None),
    status: list[str] | None = Query(None),
    asset_id: uuid.UUID | None = None,
    firewall_device_id: uuid.UUID | None = None,
    check_id: str | None = None,
    q: str | None = None,
    open_only: bool = False,
    sort: str = Query("risk", pattern="^(risk|severity|newest|updated)$"),
    page: PageParams = Depends(),
    p: Principal = Depends(require(READ)),
    db: Session = Depends(get_db),
) -> Page:
    stmt = select(SecurityFinding).where(SecurityFinding.environment_id.in_(env_filter(db, p, environment_id)))
    if finding_type:
        stmt = stmt.where(SecurityFinding.finding_type.in_(finding_type))
    if severity:
        stmt = stmt.where(SecurityFinding.severity.in_(severity))
    if status:
        stmt = stmt.where(SecurityFinding.status.in_(status))
    if open_only:
        stmt = stmt.where(SecurityFinding.status.not_in(["resolved", "mitigated", "false_positive", "accepted_risk"]))
    if asset_id:
        stmt = stmt.where(SecurityFinding.asset_id == asset_id)
    if firewall_device_id:
        stmt = stmt.where(SecurityFinding.firewall_device_id == firewall_device_id)
    if check_id:
        stmt = stmt.where(SecurityFinding.check_id == check_id)
    if q:
        stmt = stmt.where(SecurityFinding.title.ilike(f"%{q}%"))
    rows, total = paginate(db, stmt.order_by(*SORTS[sort], SecurityFinding.id), page)
    return Page(items=[FindingOut.model_validate(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    f = scoped(db, p, SecurityFinding, finding_id, "Finding")
    history = db.scalars(
        select(FindingStatusHistory).where(FindingStatusHistory.finding_id == f.id).order_by(FindingStatusHistory.changed_at)
    )
    rels = db.scalars(
        select(FindingRelationship).where(or_(FindingRelationship.finding_id == f.id, FindingRelationship.related_finding_id == f.id))
    )
    mappings = db.execute(
        select(FindingControlMapping, ComplianceControl, ComplianceFramework)
        .join(ComplianceControl, FindingControlMapping.control_id == ComplianceControl.id)
        .join(ComplianceFramework, ComplianceControl.framework_id == ComplianceFramework.id)
        .where(FindingControlMapping.finding_id == f.id)
    )
    tasks = db.scalars(select(RemediationTask).where(RemediationTask.finding_id == f.id))
    atts = db.scalars(select(EvidenceAttachment).where(EvidenceAttachment.finding_id == f.id))
    vuln = db.get(Vulnerability, f.vulnerability_id) if f.vulnerability_id else None
    return {
        "finding": FindingOut.model_validate(f).model_dump(mode="json"),
        "vulnerability": VulnerabilityOut.model_validate(vuln).model_dump(mode="json") if vuln else None,
        "history": [
            {
                "from": h.from_status,
                "to": h.to_status,
                "by": str(h.changed_by_id) if h.changed_by_id else None,
                "comment": h.comment,
                "at": h.changed_at.isoformat(),
            }
            for h in history
        ],
        "relationships": [
            {"finding_id": str(r.finding_id), "related_finding_id": str(r.related_finding_id), "type": r.relationship_type} for r in rels
        ],
        "controls": [
            {
                "mapping_id": str(m.id),
                "framework": fw.name,
                "framework_version": fw.version,
                "control_id": c.control_id,
                "title": c.title,
                "rationale": m.mapping_rationale,
                "assessment_status": m.assessment_status,
                "assessor_comment": m.assessor_comment,
            }
            for m, c, fw in mappings
        ],
        "remediation_tasks": [RemediationOut.model_validate(t).model_dump(mode="json") for t in tasks],
        "attachments": [
            {"id": str(a.id), "filename": a.filename, "comment": a.comment, "uploaded_at": a.uploaded_at.isoformat()} for a in atts
        ],
    }


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: uuid.UUID, body: FindingUpdate, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)
) -> SecurityFinding:
    f = scoped(db, p, SecurityFinding, finding_id, "Finding")
    if body.status in {FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE} and not body.comment.strip():
        raise DomainError("A justification comment is required to accept risk or mark a false positive")
    if body.status:
        change_status(db, f, body.status, p.user.id, body.comment)
    elif body.comment:
        db.add(
            FindingStatusHistory(
                finding_id=f.id, from_status=f.status.value, to_status=f.status.value, changed_by_id=p.user.id, comment=body.comment
            )
        )
    if body.owner is not None:
        f.owner = body.owner
    log_action(db, p, "finding.update", "security_finding", f.id, status=body.status.value if body.status else None)
    db.commit()
    return f


@router.post("/findings/{finding_id}/remediation", response_model=RemediationOut, status_code=201)
def add_task(
    finding_id: uuid.UUID, body: RemediationIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)
) -> RemediationTask:
    f = scoped(db, p, SecurityFinding, finding_id, "Finding")
    if body.assigned_to_id:
        u = db.get(User, body.assigned_to_id)
        if u is None or u.organization_id != p.org_id:
            raise NotFound("Assignee not found")
    t = RemediationTask(finding_id=f.id, **body.model_dump())
    db.add(t)
    if f.status == FindingStatus.OPEN:
        change_status(db, f, FindingStatus.IN_PROGRESS, p.user.id, "Remediation task created")
    db.flush()
    log_action(db, p, "remediation.create", "remediation_task", t.id, finding=str(f.id))
    db.commit()
    return t


@router.get("/remediation-tasks", response_model=list[RemediationOut])
def list_tasks(
    environment_id: uuid.UUID | None = None, mine: bool = False, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)
) -> list[RemediationTask]:
    stmt = select(RemediationTask).join(SecurityFinding).where(SecurityFinding.environment_id.in_(env_filter(db, p, environment_id)))
    if mine:
        stmt = stmt.where(RemediationTask.assigned_to_id == p.user.id)
    return list(db.scalars(stmt.order_by(RemediationTask.due_date.nulls_last())))


@router.patch("/remediation-tasks/{task_id}", response_model=RemediationOut)
def update_task(
    task_id: uuid.UUID, body: RemediationUpdate, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)
) -> RemediationTask:
    t = db.get(RemediationTask, task_id)
    if t is None:
        raise NotFound("Task not found")
    f = scoped(db, p, SecurityFinding, t.finding_id, "Task")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(t, k, v)
    if body.status == "done":
        t.completed_at = datetime.now(UTC)
        change_status(db, f, FindingStatus.MITIGATED, p.user.id, "Remediation task completed; finding will reopen if detected again")
    log_action(db, p, "remediation.update", "remediation_task", t.id, status=body.status)
    db.commit()
    return t


@router.post("/findings/{finding_id}/evidence", status_code=201)
async def add_evidence(
    finding_id: uuid.UUID,
    file: UploadFile = File(...),
    comment: str = Form(""),
    p: Principal = Depends(require(WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    f = scoped(db, p, SecurityFinding, finding_id, "Finding")
    data = await file.read(get_settings().max_upload_bytes + 1)
    if len(data) > get_settings().max_upload_bytes:
        raise DomainError("File too large")
    a = EvidenceAttachment(
        finding_id=f.id,
        filename=(file.filename or "evidence")[:255],
        content_type="application/octet-stream",
        encrypted_content=get_box().encrypt(data),
        comment=comment,
        uploaded_by_id=p.user.id,
    )
    db.add(a)
    db.flush()
    log_action(db, p, "evidence.upload", "evidence_attachment", a.id, finding=str(f.id))
    db.commit()
    return {"id": str(a.id), "filename": a.filename}


@router.get("/evidence/{attachment_id}")
def download_evidence(attachment_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Response:
    a = db.get(EvidenceAttachment, attachment_id)
    if a is None:
        raise NotFound("Attachment not found")
    scoped(db, p, SecurityFinding, a.finding_id, "Attachment")
    safe = "".join(c for c in a.filename if c.isalnum() or c in "._-") or "evidence"
    return Response(
        get_box().decrypt(a.encrypted_content),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe}"', "X-Content-Type-Options": "nosniff"},
    )
