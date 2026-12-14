"""Background jobs. Scanner tasks run on the isolated `scanner` queue
(scanner-worker container) which is the only component with network access
to assessment targets."""

from __future__ import annotations

import logging
import socket
import uuid
from datetime import UTC, datetime

from sqlalchemy import select, update

from app.core.audit import audit
from app.core.db import SessionLocal
from app.models.entities import (
    Assessment,
    AssessmentStatus,
    Asset,
    ConnectivityRelationship,
    Environment,
    EvidenceType,
    FindingType,
    ScanScope,
    SecurityFinding,
    Service,
    Vulnerability,
)
from app.services.analysis import run_environment_analysis
from app.services.findings import CLOSED
from app.services.firewall_collection import collect_device
from app.services.ingest import ingest
from app.services.intel.feeds import IntelClient
from app.services.notify import notify
from app.services.plugins.base import Cancelled, NormalizedVuln, ScanResult
from app.services.plugins.registry import get_plugin
from app.services.scope import ip_in_scope
from app.services.scopes_service import active_scope
from app.workers.celery_app import celery

log = logging.getLogger(__name__)


@celery.task(name="app.workers.tasks.run_assessment")
def run_assessment(assessment_id: str) -> dict:
    with SessionLocal() as db:
        a = db.get(Assessment, uuid.UUID(assessment_id))
        if a is None or a.status == AssessmentStatus.CANCELLED:
            return {"skipped": True}
        env = db.get(Environment, a.environment_id)
        scope_row = db.get(ScanScope, a.scope_id) if a.scope_id else None
        # Claim the job only if it is still active (running = redelivered after a
        # worker restart), so a cancel that lands between the read above and
        # this write is never overwritten.
        claimed = db.execute(
            update(Assessment)
            .where(Assessment.id == a.id, Assessment.status.in_([AssessmentStatus.PENDING, AssessmentStatus.RUNNING]))
            .values(status=AssessmentStatus.RUNNING, started_at=datetime.now(UTC))
        ).rowcount
        db.commit()
        if not claimed:
            return {"skipped": True}
        db.refresh(a)
        plugin_name = a.configuration.get("plugin", "nmap")

        def cancelled() -> bool:
            with SessionLocal() as s2:
                st = s2.get(Assessment, a.id)
                return st is None or st.status == AssessmentStatus.CANCELLED

        try:
            if scope_row is None:
                raise RuntimeError("assessment has no approved scope")
            scope = active_scope(scope_row)  # re-validated at execution time
            result = get_plugin(plugin_name).execute_assessment(scope, a.targets, a.configuration.get("options", {}), cancelled)
            stats = ingest(db, a.environment_id, result, source=plugin_name)
            a.result_summary = {**stats, "hosts_up": len(result.hosts), "warnings": result.warnings}
            a.status = AssessmentStatus.COMPLETED
        except Cancelled:
            a.status = AssessmentStatus.CANCELLED
        except Exception as exc:  # recorded on the assessment; never crash the worker
            log.exception("assessment %s failed", assessment_id)
            db.rollback()
            a = db.get(Assessment, uuid.UUID(assessment_id))
            a.status, a.error = AssessmentStatus.FAILED, str(exc)[:4000]
        a.completed_at = datetime.now(UTC)
        audit(
            db,
            action=f"assessment.{a.status.value}",
            resource_type="assessment",
            resource_id=a.id,
            org_id=env.organization_id if env else None,
            meta={"plugin": plugin_name, "targets": a.targets},
        )
        db.commit()
    if a.status == AssessmentStatus.COMPLETED:
        version_match.delay(str(a.environment_id))
    return {"status": a.status.value}


@celery.task(name="app.workers.tasks.validate_connectivity")
def validate_connectivity(assessment_id: str) -> dict:
    """Narrow, non-destructive TCP connect checks from the scanner worker to approved endpoints."""
    with SessionLocal() as db:
        a = db.get(Assessment, uuid.UUID(assessment_id))
        scope = active_scope(db.get(ScanScope, a.scope_id))
        a.status, a.started_at = AssessmentStatus.RUNNING, datetime.now(UTC)
        results = []
        for chk in a.configuration["checks"]:
            ip, port = chk["ip"], int(chk["port"])
            if not ip_in_scope(scope, ip):
                results.append({**chk, "status": "rejected_out_of_scope"})
                continue
            try:
                with socket.create_connection((ip, port), timeout=3):
                    status = "reachable"
            except OSError:
                status = "unreachable"
            results.append({**chk, "status": status})
            db.add(
                ConnectivityRelationship(
                    environment_id=a.environment_id,
                    source_zone_id=uuid.UUID(a.configuration["source_zone_id"]),
                    destination_asset_id=uuid.UUID(chk["asset_id"]) if chk.get("asset_id") else None,
                    destination_cidr=ip,
                    protocol="tcp",
                    port=str(port),
                    evidence_type=EvidenceType.OBSERVED,
                    status=status,
                    confidence="high" if status == "reachable" else "low",
                    evidence={
                        "assessment_id": str(a.id),
                        "method": "tcp-connect from scanner worker",
                        "note": "unreachable does not prove absence of exposure",
                    },
                )
            )
        a.result_summary = {"checks": results}
        a.status, a.completed_at = AssessmentStatus.COMPLETED, datetime.now(UTC)
        db.commit()
    return {"checks": len(results)}


@celery.task(name="app.workers.tasks.collect_firewall")
def collect_firewall(device_id: str, user_id: str | None = None) -> dict:
    """Pull a firewall's live configuration over its management API. Runs on
    the scanner queue because it is the component placed on management networks."""
    from app.core.errors import DomainError
    from app.models.entities import FirewallDevice

    with SessionLocal() as db:
        d = db.get(FirewallDevice, uuid.UUID(device_id))
        if d is None:
            return {"error": "device not found"}
        env = db.get(Environment, d.environment_id)
        try:
            result = collect_device(db, d, uuid.UUID(user_id) if user_id else None)
        except DomainError as exc:
            audit(
                db,
                action="firewall.collect_failed",
                resource_type="firewall_device",
                resource_id=d.id,
                org_id=env.organization_id,
                user_id=uuid.UUID(user_id) if user_id else None,
                meta={"error": str(exc)[:500]},
            )
            db.commit()
            return {"error": str(exc)}
        audit(
            db,
            action="firewall.collect",
            resource_type="firewall_device",
            resource_id=d.id,
            org_id=env.organization_id,
            user_id=uuid.UUID(user_id) if user_id else None,
            meta={"version": result["version"], "rules": result.get("rules"), "unchanged": result.get("unchanged", False)},
        )
        db.commit()
    run_analysis.delay(str(d.environment_id))
    return result


@celery.task(name="app.workers.tasks.collect_all_firewalls")
def collect_all_firewalls() -> dict:
    """Scheduled pull for every firewall that has a stored connection."""
    from app.models.entities import FirewallDevice

    with SessionLocal() as db:
        ids = [str(d.id) for d in db.scalars(select(FirewallDevice)) if (d.connection or {}).get("url")]
    for i in ids:
        collect_firewall.delay(i)
    return {"queued": len(ids)}


@celery.task(name="app.workers.tasks.version_match")
def version_match(environment_id: str) -> dict:
    """Match detected service CPEs to NVD CVEs. Results are version-based
    inferences and are recorded with medium confidence."""
    try:
        client = IntelClient()
    except RuntimeError:
        return {"skipped": "offline mode"}
    eid = uuid.UUID(environment_id)
    with SessionLocal() as db:
        rows = db.execute(select(Service, Asset).join(Asset).where(Asset.environment_id == eid, Service.cpe != "")).all()
        cache: dict[str, list] = {}
        result = ScanResult()
        for svc, asset in rows:
            if svc.cpe.count(":") < 4:  # needs a version component to be meaningful
                continue
            if svc.cpe not in cache:
                try:
                    cache[svc.cpe] = client.cves_for_cpe(svc.cpe)
                except Exception as exc:
                    log.warning("NVD lookup failed for %s: %s", svc.cpe, exc)
                    cache[svc.cpe] = []
            for c in cache[svc.cpe]:
                result.vulns.append(
                    NormalizedVuln(
                        target_ip=asset.ip_address,
                        port=svc.port,
                        protocol=svc.protocol,
                        title=c.title or c.cve_id,
                        severity=c.cvss_severity or "medium",
                        source="version-match",
                        cve_ids=[c.cve_id],
                        description=c.description,
                        cvss=c.cvss_score,
                        cwe_ids=c.cwe_ids,
                        references=c.references,
                        component=f"{svc.product} {svc.service_version} ({svc.cpe})",
                        confidence="medium",
                        remediation=f"Upgrade {svc.product or svc.service_name} to a version not affected by {c.cve_id}.",
                    )
                )
        stats = ingest(db, eid, result, source="version-match")
        db.commit()
    enrich_intelligence.delay()
    run_analysis.delay(environment_id)
    return stats


@celery.task(name="app.workers.tasks.enrich_intelligence")
def enrich_intelligence() -> dict:
    try:
        client = IntelClient()
    except RuntimeError:
        return {"skipped": "offline mode"}
    with SessionLocal() as db:
        vulns = list(db.scalars(select(Vulnerability).where(Vulnerability.cve_id.is_not(None))))
        ids = [v.cve_id for v in vulns if v.cve_id]
        kev = {k.cve_id: k for k in client.kev()}
        epss = client.epss(ids) if ids else {}
        missing = [v.cve_id for v in vulns if v.cvss_score is None and v.cve_id][:50]
        nvd = {c.cve_id: c for c in client.cves_by_id(missing)} if missing else {}
        now = datetime.now(UTC)
        for v in vulns:
            k = kev.get(v.cve_id or "")
            v.kev_status = k is not None
            v.kev_due_date = k.due_date if k else None
            if k:
                v.exploit_available = True
            if v.cve_id in epss:
                v.epss_score, v.epss_percentile = epss[v.cve_id]
            if v.cve_id in nvd:
                c = nvd[v.cve_id]
                # NVD is authoritative for shared CVE records: replace any scanner-supplied text.
                v.cvss_score, v.cvss_vector, v.description = c.cvss_score, c.cvss_vector, c.description or v.description
                v.title = c.title or v.title
                v.references, v.cwe_ids = c.references, c.cwe_ids
            v.last_intelligence_update = now
        db.commit()
    return {"cves": len(ids), "kev_matches": sum(1 for i in ids if i in kev), "epss": len(epss)}


@celery.task(name="app.workers.tasks.sync_intelligence")
def sync_intelligence() -> dict:
    return enrich_intelligence()


@celery.task(name="app.workers.tasks.run_analysis")
def run_analysis(environment_id: str) -> dict:
    eid = uuid.UUID(environment_id)
    with SessionLocal() as db:
        env = db.get(Environment, eid)
        before = set(db.scalars(select(SecurityFinding.id).where(SecurityFinding.environment_id == eid)))
        stats = run_environment_analysis(db, eid)
        new = [
            f
            for f in db.scalars(
                select(SecurityFinding).where(
                    SecurityFinding.environment_id == eid,
                    SecurityFinding.status.not_in(CLOSED),
                    SecurityFinding.severity.in_(["critical", "high"]),
                )
            )
            if f.id not in before
        ]
        for f in new[:20]:
            notify(db, env.organization_id, f"finding.{f.finding_type.value}", f.title, f.description[:500], f.severity.value)
        db.commit()
    return stats


@celery.task(name="app.workers.tasks.reanalyze_all")
def reanalyze_all() -> int:
    """Continuous monitoring: recompute segmentation and correlation for every environment."""
    with SessionLocal() as db:
        ids = list(db.scalars(select(Environment.id)))
    for eid in ids:
        run_analysis.delay(str(eid))
    return len(ids)


__all__ = [
    "run_assessment",
    "validate_connectivity",
    "version_match",
    "enrich_intelligence",
    "run_analysis",
    "reanalyze_all",
    "FindingType",
]
