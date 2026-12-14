"""Import-only scanner integrations: Nuclei (also executable), Trivy,
Greenbone/OpenVAS and OWASP ZAP. Each normalizes to ScanResult."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import tempfile
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from defusedxml import ElementTree as SafeET

from app.core.config import get_settings
from app.services.plugins.base import NormalizedVuln, PluginError, ScannerPlugin, ScanResult, int_option, job_timeout, run_bounded
from app.services.scope import Resolver, ScopeDefinition, default_resolver, validate_target

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def _sev(s: str | None) -> str:
    s = (s or "").lower()
    return {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
        "unknown": "info",
        "log": "info",
    }.get(s, "info")


def _sev_from_score(score: float | None) -> str:
    if score is None:
        return "info"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def _ip_or_none(v: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address(v)) if v else None
    except ValueError:
        return None


class NucleiPlugin(ScannerPlugin):
    name = "nuclei"
    executes_network_traffic = True
    accepted_formats = ("nuclei-jsonl",)
    EXCLUDED_TAGS = "dos,intrusive,fuzz,bruteforce,brute-force"
    SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}

    def validate_configuration(self, config: dict[str, Any]) -> list[str]:
        errors: list[str] = []
        int_option(config, "rate_limit", 1, 10000, errors)
        int_option(config, "max_rate", 1, 10000, errors)
        int_option(config, "timeout_seconds", 60, get_settings().scan_job_timeout_seconds, errors)
        sev = config.get("severity", "medium,high,critical")
        if not isinstance(sev, str) or not sev or not set(sev.split(",")) <= self.SEVERITIES:
            errors.append(f"severity must be a comma-separated list of {sorted(self.SEVERITIES)}")
        unknown = set(config) - {"rate_limit", "max_rate", "timeout_seconds", "severity"}
        if unknown:
            errors.append(f"unknown options: {sorted(unknown)}")
        return errors

    @staticmethod
    def _rate(options: dict[str, Any]) -> int:
        """Requests per second: rate_limit, never above the scope's max_rate."""
        cap = int(options.get("max_rate", 10000))
        return max(1, min(int(options.get("rate_limit", min(50, cap))), cap))

    def _validated_targets(
        self, scope: ScopeDefinition, targets: list[str], resolver: Resolver = default_resolver
    ) -> dict[str | None, list[str]]:
        """Scope-check targets and pin them to the checked addresses. URLs with a
        hostname are rewritten to each validated IP and grouped by hostname, so
        Nuclei never resolves a name itself (no DNS rebinding past the scope
        check); the name is sent as the Host header and TLS SNI instead."""
        groups: dict[str | None, list[str]] = {}
        for t in targets:
            parts = urlsplit(t) if "://" in t else None
            host = parts.hostname if parts else t
            if not host:
                raise PluginError(f"malformed target {t!r}")
            v = validate_target(scope, host, resolver)
            if parts is None:
                groups.setdefault(None, []).extend(str(n.network_address) if n.num_addresses == 1 else str(n) for n in v.networks)
                continue
            try:
                ipaddress.ip_address(host)
                groups.setdefault(None, []).append(t)
                continue
            except ValueError:
                pass
            for n in v.networks:
                ip = str(n.network_address)
                netloc = f"[{ip}]" if n.version == 6 else ip
                if parts.port:
                    netloc += f":{parts.port}"
                groups.setdefault(host, []).append(parts._replace(netloc=netloc).geturl())
        return groups

    def build_commands(
        self, scope: ScopeDefinition, targets: list[str], options: dict[str, Any], resolver: Resolver = default_resolver
    ) -> list[tuple[list[str], str]]:
        """One Nuclei command per Host header. Every run disables out-of-band
        interaction (no callbacks to public interactsh servers) and redirects
        (no hops to unvalidated hosts)."""
        cmds = []
        for host, urls in self._validated_targets(scope, targets, resolver).items():
            cmd = [
                get_settings().nuclei_path,
                "-l",
                "{targets}",
                "-jsonl",
                "-silent",
                "-disable-update-check",
                "-no-interactsh",
                "-disable-redirects",
                "-rl",
                str(self._rate(options)),
                "-etags",
                self.EXCLUDED_TAGS,
                "-severity",
                str(options.get("severity", "medium,high,critical")),
            ]
            if host:
                cmd += ["-H", f"Host: {host}", "-sni", host]
            cmds.append((cmd, "\n".join(urls)))
        return cmds

    def execute_assessment(
        self, scope: ScopeDefinition, targets: list[str], options: dict[str, Any], should_cancel: Callable[[], bool] = lambda: False
    ) -> ScanResult:
        errors = self.validate_configuration(options)
        if errors:
            raise PluginError("; ".join(errors))
        deadline = time.monotonic() + job_timeout(options)
        raw = b""
        for cmd, target_list in self.build_commands(scope, targets, options):
            with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
                f.write(target_list)
                f.flush()
                remaining = int(deadline - time.monotonic())
                if remaining <= 0:
                    raise PluginError("nuclei exceeded the assessment timeout")
                raw += run_bounded([f.name if c == "{targets}" else c for c in cmd], remaining, should_cancel) + b"\n"
        return self.normalize_results(raw).restrict_to_scope(scope)

    def normalize_results(self, results: bytes) -> ScanResult:
        out = ScanResult()
        for n, line in enumerate(results.decode(errors="replace").splitlines(), 1):
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                out.warnings.append(f"line {n}: not JSON")
                continue
            info = r.get("info", {})
            cls = info.get("classification") or {}
            cves = [c.upper() for c in (cls.get("cve-id") or []) if c]
            matched = r.get("matched-at") or r.get("host", "")
            port = r.get("port")
            try:
                port = int(port) if port else (urlsplit(matched).port if "://" in matched else None)
            except ValueError:
                port = None
            ip = _ip_or_none(r.get("ip")) or _ip_or_none(urlsplit(matched).hostname if "://" in matched else matched.split(":")[0])
            out.vulns.append(
                NormalizedVuln(
                    target_ip=ip,
                    target_hostname=urlsplit(r.get("host", "")).hostname or "",
                    port=port,
                    title=info.get("name", r.get("template-id", "")),
                    severity=_sev(info.get("severity")),
                    source="nuclei",
                    cve_ids=cves,
                    external_id=f"nuclei:{r.get('template-id')}",
                    description=info.get("description", ""),
                    cvss=cls.get("cvss-score"),
                    cwe_ids=[c.upper() for c in (cls.get("cwe-id") or [])],
                    references=[x for x in (info.get("reference") or []) if isinstance(x, str)][:10],
                    component=matched,
                    remediation=info.get("remediation", ""),
                    finding_type="vulnerability" if cves else "web",
                )
            )
        return out

    def health_check(self) -> dict[str, Any]:
        path = shutil.which(get_settings().nuclei_path)
        return {"plugin": self.name, "version": self.version, "status": "ok" if path else "missing", "binary": path}


class TrivyPlugin(ScannerPlugin):
    """Imports `trivy image|fs|rootfs --format json` reports. Trivy findings
    describe software on an asset, so the import must name the asset."""

    name = "trivy"
    accepted_formats = ("trivy-json",)

    def normalize_results(self, results: bytes) -> ScanResult:
        try:
            data = json.loads(results)
        except json.JSONDecodeError as exc:
            raise PluginError(f"invalid Trivy JSON: {exc}") from exc
        out = ScanResult(raw_summary={"artifact": data.get("ArtifactName", "")})
        for res in data.get("Results", []) or []:
            for v in res.get("Vulnerabilities", []) or []:
                cvss = None
                for src in ("nvd", "redhat", "ghsa"):
                    c = (v.get("CVSS") or {}).get(src) or {}
                    if c.get("V3Score"):
                        cvss = c["V3Score"]
                        break
                vid = v.get("VulnerabilityID", "")
                fixed = v.get("FixedVersion")
                out.vulns.append(
                    NormalizedVuln(
                        target_ip=None,
                        title=v.get("Title") or vid,
                        severity=_sev(v.get("Severity")),
                        source="trivy",
                        cve_ids=[vid] if vid.startswith("CVE-") else [],
                        external_id="" if vid.startswith("CVE-") else f"trivy:{vid}",
                        description=v.get("Description", ""),
                        cvss=cvss,
                        cwe_ids=v.get("CweIDs") or [],
                        references=(v.get("References") or [])[:10],
                        component=f"{v.get('PkgName')} {v.get('InstalledVersion')} ({res.get('Target')})",
                        remediation=f"Upgrade {v.get('PkgName')} to {fixed}." if fixed else "No fixed version available yet.",
                    )
                )
        return out


class OpenVasPlugin(ScannerPlugin):
    name = "openvas"
    accepted_formats = ("greenbone-xml",)

    def normalize_results(self, results: bytes) -> ScanResult:
        try:
            root = SafeET.fromstring(results)
        except Exception as exc:
            raise PluginError(f"invalid Greenbone XML: {exc}") from exc
        out = ScanResult()
        for r in root.iter("result"):
            if r.find("nvt") is None:
                continue
            nvt = r.find("nvt")
            host_el = r.find("host")
            ip = _ip_or_none((host_el.text or "").strip()) if host_el is not None else None
            port_s = r.findtext("port") or ""
            m = re.match(r"(\d+)/(\w+)", port_s)
            score = None
            try:
                score = float(r.findtext("severity") or nvt.findtext("cvss_base") or "")
            except ValueError:
                pass
            cves = [ref.get("id", "") for ref in nvt.findall("refs/ref") if ref.get("type") == "cve"]
            if not cves:
                cves = sorted(set(CVE_RE.findall(nvt.findtext("cve") or "")))
            sev = _sev(r.findtext("threat")) if r.findtext("threat") else _sev_from_score(score)
            out.vulns.append(
                NormalizedVuln(
                    target_ip=ip,
                    target_hostname=(host_el.findtext("hostname") or "") if host_el is not None else "",
                    port=int(m.group(1)) if m else None,
                    protocol=m.group(2) if m else "tcp",
                    title=(nvt.findtext("name") or r.findtext("name") or "").strip(),
                    severity=sev,
                    source="openvas",
                    cve_ids=cves,
                    external_id="" if cves else f"openvas:{nvt.get('oid')}",
                    description=(r.findtext("description") or "").strip()[:4000],
                    cvss=score,
                    references=[ref.get("id", "") for ref in nvt.findall("refs/ref") if ref.get("type") == "url"][:10],
                    remediation=(nvt.findtext("solution") or "").strip(),
                )
            )
        return out


class ZapPlugin(ScannerPlugin):
    name = "zap"
    accepted_formats = ("zap-json",)
    RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}

    def normalize_results(self, results: bytes) -> ScanResult:
        try:
            data = json.loads(results)
        except json.JSONDecodeError as exc:
            raise PluginError(f"invalid ZAP JSON: {exc}") from exc
        out = ScanResult()
        for site in data.get("site", []):
            host = site.get("@host", "")
            port = int(site.get("@port", 0) or 0) or None
            for a in site.get("alerts", []):
                refs = re.findall(r"https?://[^\s<]+", a.get("reference", ""))
                cwe = a.get("cweid")
                strip = re.compile(r"<[^>]+>")
                out.vulns.append(
                    NormalizedVuln(
                        target_ip=_ip_or_none(host),
                        target_hostname=host,
                        port=port,
                        title=a.get("name") or a.get("alert", ""),
                        severity=self.RISK.get(str(a.get("riskcode")), "info"),
                        source="zap",
                        external_id=f"zap:{a.get('pluginid')}",
                        description=strip.sub("", a.get("desc", "")),
                        cwe_ids=[f"CWE-{cwe}"] if cwe and cwe != "-1" else [],
                        references=refs[:10],
                        component=", ".join(i.get("uri", "") for i in a.get("instances", [])[:5]),
                        remediation=strip.sub("", a.get("solution", "")),
                        finding_type="web",
                        confidence={"3": "high", "2": "medium", "1": "low"}.get(str(a.get("confidence")), "medium"),
                    )
                )
        return out
