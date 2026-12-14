"""Persist normalized scanner results: assets, services, vulnerabilities and findings."""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import (
    Asset,
    AssetVulnerability,
    Environment,
    FindingType,
    Service,
    Severity,
    Vulnerability,
)
from app.services.findings import fingerprint, upsert_finding
from app.services.plugins.base import NormalizedVuln, ScanResult
from app.services.zones_service import zone_context, zone_for_ip

CHUNK = 5000


def _chunks(items: list, n: int = CHUNK) -> Iterator[list]:
    for i in range(0, len(items), n):
        yield items[i : i + n]


class AssetCache:
    """Bulk get-or-create for one ingest run: a handful of set-based queries
    instead of one lookup per host and service (matters from ~1,000 hosts up)."""

    def __init__(self, db: Session, environment_id: uuid.UUID, ips: Iterable[str]) -> None:
        self.db, self.environment_id = db, environment_id
        self.ctx, _ = zone_context(db, environment_id)
        self.assets: dict[str, Asset] = {}
        for part in _chunks(sorted(set(ips))):
            for a in db.scalars(select(Asset).where(Asset.environment_id == environment_id, Asset.ip_address.in_(part))):
                self.assets[a.ip_address] = a
        self.services: dict[tuple[uuid.UUID, int, str], Service] = {}
        for part in _chunks([a.id for a in self.assets.values()]):
            for s in db.scalars(select(Service).where(Service.asset_id.in_(part))):
                self.services[(s.asset_id, s.port, s.protocol)] = s

    def asset(self, ip: str, hostname: str = "") -> tuple[Asset, bool]:
        a = self.assets.get(ip)
        if a is not None:
            return a, False
        a = Asset(
            id=uuid.uuid4(),
            environment_id=self.environment_id,
            ip_address=ip,
            hostname=hostname,
            network_zone_id=zone_for_ip(self.ctx, ip),
            lifecycle_status="discovered",
            authorized=False,
        )
        self.db.add(a)
        self.assets[ip] = a
        return a, True

    def service(self, asset: Asset, port: int, protocol: str, create: bool = True) -> Service | None:
        key = (asset.id, port, protocol)
        svc = self.services.get(key)
        if svc is None and create:
            svc = Service(id=uuid.uuid4(), asset_id=asset.id, port=port, protocol=protocol)
            self.db.add(svc)
            self.services[key] = svc
        return svc


def upsert_vulnerability(db: Session, v: NormalizedVuln, cve: str | None, org_id: uuid.UUID | None = None) -> Vulnerability:
    """CVE records are shared intelligence (NVD data overwrites scanner text).
    Non-CVE scanner findings are keyed per organization, so one tenant's import
    can never change the text or score another tenant sees."""
    key_col = Vulnerability.cve_id if cve else Vulnerability.external_id
    key = cve or f"{org_id or 'global'}:{v.external_id or f'{v.source}:{v.title[:150]}'}"[:200]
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
    org_id = db.scalar(select(Environment.organization_id).where(Environment.id == environment_id))
    stats = {"assets_created": 0, "assets_updated": 0, "services": 0, "findings": 0}
    cache = AssetCache(db, environment_id, [h.ip for h in result.hosts] + [v.target_ip or default_asset_ip or "" for v in result.vulns])
    for h in result.hosts:
        a, created = cache.asset(h.ip, h.hostname)
        stats["assets_created" if created else "assets_updated"] += 1
        a.last_seen_at = now
        a.last_assessed_at = now
        a.hostname = a.hostname or h.hostname
        a.mac_address = a.mac_address or h.mac
        if h.os and not a.operating_system:
            a.operating_system = h.os
        for s in h.services:
            svc = cache.service(a, s.port, s.protocol)
            svc.service_name, svc.product, svc.service_version = s.name, s.product, s.version
            svc.cpe, svc.detection_source, svc.last_seen_at = s.cpe, source, now
            stats["services"] += 1
    db.flush()
    for v in result.vulns:
        ip = v.target_ip or default_asset_ip
        if not ip:
            continue
        a, created = cache.asset(ip, v.target_hostname)
        if created:
            stats["assets_created"] += 1
            db.flush()
        svc = cache.service(a, v.port, v.protocol, create=False) if v.port else None
        for cve in v.cve_ids or [None]:
            vuln = upsert_vulnerability(db, v, cve, org_id)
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
