from __future__ import annotations

from datetime import UTC, datetime

from app.core.config import get_settings
from app.core.errors import ScopeViolation
from app.models.entities import ScanScope
from app.services.scope import ScopeDefinition


def active_scope(scope: ScanScope) -> ScopeDefinition:
    if not scope.is_active or scope.approved_at is None:
        raise ScopeViolation("Scan scope is not approved")
    if scope.valid_until and scope.valid_until < datetime.now(UTC):
        raise ScopeViolation("Scan scope authorization has expired")
    return ScopeDefinition(
        scope.allowed_cidrs, scope.allowed_hostnames, scope.excluded_cidrs, scope.allow_public_ips, get_settings().scan_max_hosts_per_job
    )
