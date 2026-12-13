"""Persist normalized scanner results: assets, services, vulnerabilities and findings."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    Asset,
    AssetVulnerability,
    FindingType,
    Service,
    Severity,
    Vulnerability,
)
from app.services.findings import fingerprint, upsert_finding
from app.services.plugins.base import NormalizedVuln, ScanResult
from app.services.zones_service import zone_context, zone_for_ip


def get_or_create_asset(db: Session, environment_id: uuid.UUID, ip: str, hostname: str = "") -> tuple[Asset, bool]:
    a = db.scalar(select(Asset).where(Asset.environment_id == environment_id, Asset.ip_address == ip))
    if a:
        return a, False
    ctx, _ = zone_context(db, environment_id)
    a = Asset(
        environment_id=environment_id,
        ip_address=ip,
        hostname=hostname,
        network_zone_id=zone_for_ip(ctx, ip),
        lifecycle_status="discovered",
        authorized=False,
    )
    db.add(a)
    db.flush()
    return a, True


def upsert_vulnerability(db: Session, v: NormalizedVuln, cve: str | None) -> Vulnerability:
    key_col = Vulnerability.cve_id if cve else Vulnerability.external_id
    key = cve or v.external_id or f"{v.source}:{v.title[:150]}"
    vuln = db.scalar(select(Vulnerability).where(key_col == key))
    if vuln is None:
        vuln = Vulnerability(
            cve_id=cve,
            external_id=None if cve else key,
            title=v.title[:500],
            description=v.description,
            cvss_score=v.cvss,
            cvss_severity=Severity(v.severity),
            cwe_ids=v.cwe_ids,
            references=v.references,
            remediation=v.remediation,
        )
        db.add(vuln)
        db.flush()
    else:
        vuln.title = vuln.title or v.title[:500]
        vuln.description = vuln.description or v.description
        if vuln.cvss_score is None and v.cvss is not None:
            vuln.cvss_score = v.cvss
        vuln.remediation = vuln.remediation or v.remediation
    return vuln


def ingest(
    db: Session, environment_id: uuid.UUID, result: ScanResult, *, source: str, default_asset_ip: str | None = None
) -> dict[str, int]:
    now = datetime.now(UTC)
    stats = {"assets_created": 0, "assets_updated": 0, "services": 0, "findings": 0}
    for h in result.hosts:
        a, created = get_or_create_asset(db, environment_id, h.ip, h.hostname)
        stats["assets_created" if created else "assets_updated"] += 1
        a.last_seen_at = now
        a.last_assessed_at = now
        a.hostname = a.hostname or h.hostname
        a.mac_address = a.mac_address or h.mac
        if h.os and not a.operating_system:
            a.operating_system = h.os
        for s in h.services:
            svc = db.scalar(select(Service).where(Service.asset_id == a.id, Service.port == s.port, Service.protocol == s.protocol))
            if svc is None:
                svc = Service(asset_id=a.id, port=s.port, protocol=s.protocol)
                db.add(svc)
            svc.service_name, svc.product, svc.service_version = s.name, s.product, s.version
            svc.cpe, svc.detection_source, svc.last_seen_at = s.cpe, source, now
            stats["services"] += 1
    db.flush()
    for v in result.vulns:
        ip = v.target_ip or default_asset_ip
        if not ip:
            continue
        a, created = get_or_create_asset(db, environment_id, ip, v.target_hostname)
        if created:
            stats["assets_created"] += 1
        svc = None
        if v.port:
            svc = db.scalar(select(Service).where(Service.asset_id == a.id, Service.port == v.port, Service.protocol == v.protocol))
        for cve in v.cve_ids or [None]:
            vuln = upsert_vulnerability(db, v, cve)
            fp = fingerprint("vuln", a.id, vuln.id, v.port, v.component)
            ftype = FindingType.WEB if v.finding_type == "web" else FindingType.VULNERABILITY
            f = upsert_finding(
                db,
                environment_id,
                fp,
                finding_type=ftype,
                title=f"{cve + ': ' if cve else ''}{v.title}"[:500],
                severity=v.severity,
                source=source,
                check_id=cve or v.external_id,
                description=v.description,
                remediation=v.remediation,
                confidence=v.confidence,
                asset_id=a.id,
                vulnerability_id=vuln.id,
                evidence={
                    "detected_by": source,
                    "port": v.port,
                    "protocol": v.protocol,
                    "component": v.component,
                    "service_id": str(svc.id) if svc else None,
                    "references": v.references[:5],
                },
            )
            av = db.scalar(
                select(AssetVulnerability).where(
                    AssetVulnerability.asset_id == a.id,
                    AssetVulnerability.vulnerability_id == vuln.id,
                    AssetVulnerability.affected_component == (v.component or "")[:300],
                )
            )
            if av is None:
                db.add(
                    AssetVulnerability(
                        asset_id=a.id,
                        vulnerability_id=vuln.id,
                        finding_id=f.id,
                        service_id=svc.id if svc else None,
                        detection_source=source,
                        affected_component=(v.component or "")[:300],
                    )
                )
            else:
                av.last_detected_at = now
            stats["findings"] += 1
    db.flush()
    return stats
