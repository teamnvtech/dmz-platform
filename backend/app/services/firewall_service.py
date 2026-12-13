"""Firewall configuration workflow (blueprint 3.4): validate -> encrypt and
store -> parse -> persist normalized rules -> analyze -> findings -> drift."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.crypto import get_box
from app.core.errors import DomainError
from app.models.entities import (
    FindingType,
    FirewallConfiguration,
    FirewallDevice,
    FirewallRule,
)
from app.services.findings import fingerprint, resolve_missing, upsert_finding
from app.services.firewall.analyzer import AnalysisResult, analyze, diff_rules
from app.services.firewall.model import ParsedConfig
from app.services.firewall.parsers.base import ConfigParseError
from app.services.firewall.parsers.registry import get_parser
from app.services.zones_service import zone_context


def latest_config(db: Session, device: FirewallDevice) -> FirewallConfiguration | None:
    return db.scalar(
        select(FirewallConfiguration)
        .where(FirewallConfiguration.firewall_device_id == device.id)
        .order_by(FirewallConfiguration.version.desc())
        .limit(1)
    )


def parse_device(db: Session, device: FirewallDevice) -> ParsedConfig | None:
    cfg = latest_config(db, device)
    if cfg is None:
        return None
    return get_parser(device.vendor).parse_bytes(get_box().decrypt(cfg.encrypted_content))


def import_configuration(db: Session, device: FirewallDevice, filename: str, data: bytes, user_id: uuid.UUID | None) -> dict[str, Any]:
    try:
        parsed = get_parser(device.vendor).parse_bytes(data)
    except ConfigParseError as exc:
        raise DomainError(f"Configuration rejected: {exc}") from exc
    previous = [r.normalized_configuration for r in db.scalars(select(FirewallRule).where(FirewallRule.firewall_device_id == device.id))]
    device.configuration_version += 1
    version = device.configuration_version
    db.add(
        FirewallConfiguration(
            firewall_device_id=device.id,
            version=version,
            filename=filename[:255],
            sha256=hashlib.sha256(data).hexdigest(),
            encrypted_content=get_box().encrypt(data),
            parse_warnings=parsed.warnings,
            imported_by_id=user_id,
        )
    )
    db.execute(delete(FirewallRule).where(FirewallRule.firewall_device_id == device.id))
    for r in parsed.rules:
        db.add(
            FirewallRule(
                firewall_device_id=device.id,
                configuration_version=version,
                sequence=r.sequence,
                rule_identifier=r.rule_id[:200],
                rule_set=r.rule_set[:200],
                source=r.source.describe(),
                destination=r.destination.describe(),
                source_zones=r.source_zones,
                destination_zones=r.destination_zones,
                protocol=",".join(sorted({s.protocol for s in r.services})) or "any",
                ports=r.service_strings(),
                action=r.action,
                enabled=r.enabled,
                logging_enabled=bool(r.logging),
                description=r.description,
                normalized_configuration=r.to_dict(),
            )
        )
    if parsed.hostname and not device.hostname:
        device.hostname = parsed.hostname
    device.last_imported_at = datetime.now(UTC)
    db.flush()
    drift = diff_rules(previous, parsed.rules) if previous else None
    if drift and any(drift.values()):
        upsert_finding(
            db,
            device.environment_id,
            fingerprint("drift", device.id, version),
            finding_type=FindingType.DRIFT,
            title=f"Firewall {device.hostname}: policy changed in configuration v{version}",
            severity="info",
            source=f"drift:{device.id}",
            check_id="DRIFT-001",
            firewall_device_id=device.id,
            confidence="high",
            description=f"{len(drift['added'])} rules added, {len(drift['removed'])} removed, {len(drift['modified'])} modified.",
            evidence={"diff": drift, "version": version},
            remediation="Confirm each change maps to an approved change request.",
        )
    result = analyze_device(db, device, parsed)
    return {
        "version": version,
        "rules": len(parsed.rules),
        "nat_rules": len(parsed.nat_rules),
        "warnings": parsed.warnings,
        "drift": drift,
        "analysis": result.stats,
    }


def analyze_device(db: Session, device: FirewallDevice, parsed: ParsedConfig | None = None) -> AnalysisResult:
    parsed = parsed or parse_device(db, device)
    if parsed is None:
        raise DomainError("No configuration imported for this firewall")
    ctx, _ = zone_context(db, device.environment_id)
    result = analyze(parsed, ctx)
    rules = {
        (r.rule_set, r.rule_identifier): r.id for r in db.scalars(select(FirewallRule).where(FirewallRule.firewall_device_id == device.id))
    }
    source = f"firewall:{device.id}"
    seen: set[str] = set()
    for f in result.findings:
        fp = fingerprint(source, f.fingerprint_key)
        seen.add(fp)
        rule_id = rules.get((f.rule.rule_set, f.rule.rule_id[:200])) if f.rule else None
        upsert_finding(
            db,
            device.environment_id,
            fp,
            finding_type=FindingType.FIREWALL,
            title=f"{device.hostname}: {f.title}"[:500],
            severity=f.severity,
            source=source,
            check_id=f.check_id,
            description=f.explanation,
            remediation=f.remediation,
            confidence=f.confidence,
            firewall_device_id=device.id,
            firewall_rule_id=rule_id,
            evidence=f.evidence(device.hostname),
        )
    resolve_missing(db, device.environment_id, source, seen)
    db.flush()
    return result
