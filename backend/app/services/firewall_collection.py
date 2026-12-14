"""Live collection workflow: stored connection -> scope check -> collect ->
import_configuration (parse, encrypt, version, drift) -> analysis."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.crypto import get_box
from app.core.errors import DomainError, ScopeViolation
from app.models.entities import FirewallDevice, ScanScope
from app.services.firewall.collectors import CollectionError, ConnectionSettings, collect, methods_for, validate_url
from app.services.firewall_service import import_configuration, latest_config
from app.services.scope import default_resolver, validate_target
from app.services.scopes_service import active_scope


def _stable(vendor: str, data: bytes) -> bytes:
    """Remove volatile parts of live output (iptables-save timestamps and
    packet counters) so an unchanged ruleset hashes the same on every pull."""
    if vendor != "iptables":
        return data
    lines = [re.sub(rb"\[\d+:\d+\]", b"[0:0]", ln) for ln in data.splitlines() if not ln.startswith(b"#")]
    return b"\n".join(lines) + b"\n"


def set_connection(db: Session, device: FirewallDevice, body: dict[str, Any], secret: str | None) -> None:
    try:
        validate_url(body["url"])
    except CollectionError as exc:
        raise DomainError(str(exc)) from exc
    if body.get("method", "auto") not in methods_for(device.vendor):
        raise DomainError(f"Method must be one of {methods_for(device.vendor)} for {device.vendor}")
    scope = db.get(ScanScope, uuid.UUID(str(body["scope_id"])))
    if scope is None or scope.environment_id != device.environment_id:
        raise DomainError("Scope not found in this environment")
    device.connection = {k: (str(v) if k == "scope_id" else v) for k, v in body.items()}
    if secret is not None:
        device.encrypted_connection_secret = get_box().encrypt(secret.encode()) if secret else None
    device.last_collection_error = ""


def connection_view(device: FirewallDevice) -> dict[str, Any]:
    return {**device.connection, "has_secret": device.encrypted_connection_secret is not None, "methods": methods_for(device.vendor)}


def collect_device(
    db: Session, device: FirewallDevice, user_id: uuid.UUID | None, resolver=default_resolver, transport=None
) -> dict[str, Any]:
    """Pull and import the device's live configuration. Raises DomainError on
    failure after recording the error on the device."""
    conn = device.connection or {}
    if not conn.get("url"):
        raise DomainError("No connection configured for this firewall")
    try:
        scope_row = db.get(ScanScope, uuid.UUID(conn["scope_id"]))
        if scope_row is None or scope_row.environment_id != device.environment_id:
            raise ScopeViolation("The connection's scope no longer exists")
        settings = ConnectionSettings(
            url=conn["url"],
            username=conn.get("username", ""),
            secret=get_box().decrypt(device.encrypted_connection_secret).decode() if device.encrypted_connection_secret else "",
            verify_tls=bool(conn.get("verify_tls", True)),
            method=conn.get("method", "auto"),
            options=conn.get("options") or {},
        )
        # The management address must be inside an approved, unexpired scope,
        # exactly like a scan target (hostnames: every resolved address).
        target = validate_target(active_scope(scope_row), settings.host, resolver)
        pinned = str(target.networks[0].network_address)  # connect to the checked address, not a fresh lookup
        filename, data = collect(device.vendor, settings, transport=transport, pinned_ip=pinned)
    except (CollectionError, ScopeViolation) as exc:
        device.last_collection_error = str(exc)[:2000]
        db.commit()
        raise DomainError(f"Collection failed: {exc}") from exc
    data = _stable(device.vendor, data)
    latest = latest_config(db, device)
    if latest is not None and latest.sha256 == hashlib.sha256(data).hexdigest():
        # Unchanged since the last import: record the check, keep the version.
        device.last_collected_at = datetime.now(UTC)
        device.last_collection_error = ""
        return {"version": device.configuration_version, "unchanged": True, "drift": None}
    try:
        result = import_configuration(db, device, f"live:{filename}", data, user_id)
    except DomainError as exc:
        db.rollback()
        device = db.get(FirewallDevice, device.id) or device
        device.last_collection_error = str(exc)[:2000]
        db.commit()
        raise
    device.last_collected_at = datetime.now(UTC)
    device.last_collection_error = ""
    return result
