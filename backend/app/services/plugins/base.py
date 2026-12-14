"""Scanner plugin interface (blueprint 9.4). Every integration validates its
configuration, enforces the approved scope, applies timeouts and returns
normalized results. Import-only plugins parse reports produced elsewhere."""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import tempfile
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.services.scope import ScopeDefinition, ip_in_scope

log = logging.getLogger(__name__)


@dataclass
class NormalizedService:
    port: int
    protocol: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    cpe: str = ""


@dataclass
class NormalizedHost:
    ip: str
    hostname: str = ""
    mac: str | None = None
    os: str = ""
    services: list[NormalizedService] = field(default_factory=list)


@dataclass
class NormalizedVuln:
    target_ip: str | None
    title: str
    severity: str
    source: str
    target_hostname: str = ""
    port: int | None = None
    protocol: str = "tcp"
    cve_ids: list[str] = field(default_factory=list)
    external_id: str = ""
    description: str = ""
    cvss: float | None = None
    cwe_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    component: str = ""
    remediation: str = ""
    finding_type: str = "vulnerability"  # or "web"
    confidence: str = "high"


@dataclass
class ScanResult:
    hosts: list[NormalizedHost] = field(default_factory=list)
    vulns: list[NormalizedVuln] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    raw_summary: dict[str, Any] = field(default_factory=dict)

    def restrict_to_scope(self, scope: ScopeDefinition | None) -> ScanResult:
        """Drop anything outside the approved scope. Results never expand scope."""
        if scope is None:
            return self
        kept = [h for h in self.hosts if ip_in_scope(scope, h.ip)]
        dropped = len(self.hosts) - len(kept)
        vulns = [v for v in self.vulns if v.target_ip is None or ip_in_scope(scope, v.target_ip)]
        warnings = list(self.warnings)
        if dropped or len(vulns) != len(self.vulns):
            warnings.append(f"Discarded {dropped} hosts and {len(self.vulns) - len(vulns)} findings outside the approved scope")
        return ScanResult(kept, vulns, warnings, self.raw_summary)


class PluginError(RuntimeError):
    pass


def int_option(options: dict[str, Any], key: str, low: int, high: int, errors: list[str]) -> None:
    """Validate an optional integer option (bool is rejected: it is an int subclass)."""
    if key not in options:
        return
    v = options[key]
    if isinstance(v, bool) or not isinstance(v, int) or not low <= v <= high:
        errors.append(f"{key} must be an integer between {low} and {high}")


def job_timeout(options: dict[str, Any]) -> int:
    """The job's timeout, never above the configured maximum."""
    from app.core.config import get_settings

    cap = get_settings().scan_job_timeout_seconds
    try:
        return max(1, min(int(options.get("timeout_seconds", cap)), cap))
    except (TypeError, ValueError):
        return cap


class Cancelled(PluginError):
    pass


class ScannerPlugin(ABC):
    name: str
    version: str = "1.0"
    executes_network_traffic: bool = False
    accepted_formats: tuple[str, ...] = ()

    def validate_configuration(self, config: dict[str, Any]) -> list[str]:
        return []

    def execute_assessment(
        self, scope: ScopeDefinition, targets: list[str], options: dict[str, Any], should_cancel: Callable[[], bool] = lambda: False
    ) -> ScanResult:
        raise PluginError(f"{self.name} is import-only")

    @abstractmethod
    def normalize_results(self, results: bytes) -> ScanResult: ...

    def health_check(self) -> dict[str, Any]:
        return {"plugin": self.name, "version": self.version, "status": "ok"}


def _stop_group(proc: subprocess.Popen, grace: float = 10) -> None:
    """SIGTERM the scanner's whole process group, then SIGKILL it if it has
    not exited within ``grace`` seconds, so a cancelled scan never keeps sending traffic."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(grace)
            return
        except subprocess.TimeoutExpired:
            continue


def run_bounded(cmd: list[str], timeout: int, should_cancel: Callable[[], bool], stdin: bytes | None = None) -> bytes:
    """Run a scanner binary with a hard timeout and cooperative cancellation.
    No shell is involved; the process group is killed on timeout/cancel."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = subprocess.Popen(cmd, stdout=out, stderr=err, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, start_new_session=True)
        if stdin:
            assert proc.stdin is not None
            proc.stdin.write(stdin)
            proc.stdin.close()
        deadline = time.monotonic() + timeout
        try:
            while proc.poll() is None:
                if should_cancel():
                    raise Cancelled("assessment cancelled by user")
                if time.monotonic() > deadline:
                    raise PluginError(f"{cmd[0]} exceeded timeout of {timeout}s")
                time.sleep(1)
        except PluginError:
            _stop_group(proc)
            raise
        out.seek(0)
        err.seek(0)
        if proc.returncode != 0:
            raise PluginError(f"{cmd[0]} exited with {proc.returncode}: {err.read()[-2000:].decode(errors='replace')}")
        return out.read()
