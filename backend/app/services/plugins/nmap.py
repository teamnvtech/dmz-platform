"""Nmap discovery plugin: executes scoped, rate-limited, non-intrusive scans
and parses Nmap XML (also usable to import existing Nmap XML files)."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from typing import Any

from defusedxml import ElementTree as SafeET

from app.core.config import get_settings
from app.services.plugins.base import (
    Cancelled,
    NormalizedHost,
    NormalizedService,
    PluginError,
    ScannerPlugin,
    ScanResult,
    int_option,
    job_timeout,
    run_bounded,
)
from app.services.scope import ScopeDefinition, validate_targets

PROFILES: dict[str, list[str]] = {
    # Host discovery only (ICMP/TCP ping), no port scan.
    "discovery": ["-sn"],
    # TCP connect scan of the 100 most common ports, no version detection. For very large ranges.
    "quick": ["-sT", "--top-ports", "100"],
    # TCP connect scan of the top 1000 ports with light version detection.
    "standard": ["-sT", "-sV", "--version-light", "--top-ports", "1000"],
    # All TCP ports with version detection. Still connect-scan only (no raw packets, no scripts).
    "thorough": ["-sT", "-sV", "-p-"],
}


class NmapPlugin(ScannerPlugin):
    name = "nmap"
    version = "1.0"
    executes_network_traffic = True
    accepted_formats = ("nmap-xml",)

    def validate_configuration(self, config: dict[str, Any]) -> list[str]:
        errors = []
        if config.get("profile", "standard") not in PROFILES:
            errors.append(f"profile must be one of {sorted(PROFILES)}")
        rate = config.get("max_rate", 100)
        if isinstance(rate, bool) or not isinstance(rate, int) or not 1 <= rate <= 10000:
            errors.append("max_rate must be an integer between 1 and 10000")
        int_option(config, "timeout_seconds", 60, get_settings().scan_job_timeout_seconds, errors)
        int_option(config, "host_timeout_minutes", 1, 120, errors)
        if not isinstance(config.get("skip_ping", False), bool):
            errors.append("skip_ping must be true or false")
        return errors

    def build_command(self, scope: ScopeDefinition, targets: list[str], options: dict[str, Any]) -> list[str]:
        errors = self.validate_configuration(options)
        if errors:
            raise PluginError("; ".join(errors))
        validated = validate_targets(scope, targets)
        args = [a for v in validated for a in v.nmap_args]
        exclusions = ",".join(scope.excluded_cidrs)
        cmd = [
            get_settings().nmap_path,
            *PROFILES[options.get("profile", "standard")],
            "--max-rate",
            str(options.get("max_rate", 100)),
            "--host-timeout",
            f"{options.get('host_timeout_minutes', 15)}m",
            "--max-retries",
            "2",
            "-oX",
            "-",
            "--noninteractive",
        ]
        if options.get("skip_ping"):
            cmd.append("-Pn")
        if exclusions:
            cmd += ["--exclude", exclusions]
        return cmd + ["--", *args]

    def execute_assessment(
        self, scope: ScopeDefinition, targets: list[str], options: dict[str, Any], should_cancel: Callable[[], bool] = lambda: False
    ) -> ScanResult:
        cmd = self.build_command(scope, targets, options)
        if should_cancel():  # cancelled while queued: never start nmap
            raise Cancelled("assessment cancelled by user")
        xml = run_bounded(cmd, job_timeout(options), should_cancel)
        return self.normalize_results(xml).restrict_to_scope(scope)

    def normalize_results(self, results: bytes) -> ScanResult:
        try:
            root = SafeET.fromstring(results)
        except Exception as exc:
            raise PluginError(f"invalid Nmap XML: {exc}") from exc
        if root.tag != "nmaprun":
            raise PluginError("not an Nmap XML report")
        out = ScanResult(raw_summary={"args": root.get("args", ""), "version": root.get("version", "")})
        for h in root.findall("host"):
            if (h.find("status") is not None) and h.find("status").get("state") != "up":
                continue
            ip = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in {"ipv4", "ipv6"}), None)
            if not ip:
                continue
            mac = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") == "mac"), None)
            hn = h.find("hostnames/hostname")
            osm = h.find("os/osmatch")
            host = NormalizedHost(
                ip=ip,
                hostname=hn.get("name", "") if hn is not None else "",
                mac=mac,
                os=osm.get("name", "") if osm is not None and int(osm.get("accuracy", "0")) >= 90 else "",
            )
            for p in h.findall("ports/port"):
                st = p.find("state")
                if st is None or st.get("state") != "open":
                    continue
                svc = p.find("service")
                cpe = svc.findtext("cpe") if svc is not None else ""
                host.services.append(
                    NormalizedService(
                        port=int(p.get("portid", "0")),
                        protocol=p.get("protocol", "tcp"),
                        name=svc.get("name", "") if svc is not None else "",
                        product=svc.get("product", "") if svc is not None else "",
                        version=svc.get("version", "") if svc is not None else "",
                        cpe=cpe or "",
                    )
                )
            out.hosts.append(host)
        return out

    def health_check(self) -> dict[str, Any]:
        path = shutil.which(get_settings().nmap_path)
        return {"plugin": self.name, "version": self.version, "status": "ok" if path else "missing", "binary": path}
