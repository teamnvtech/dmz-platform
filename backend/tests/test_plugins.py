from pathlib import Path

import pytest

from app.core.errors import ScopeViolation
from app.services.plugins.base import PluginError, run_bounded
from app.services.plugins.registry import get_plugin
from app.services.scope import ScopeDefinition

SC = Path(__file__).resolve().parents[2] / "samples" / "scanners"
SCOPE = ScopeDefinition(["172.20.0.0/16", "10.20.0.0/24"])


def test_nmap_parse_and_scope_restriction():
    res = get_plugin("nmap").normalize_results((SC / "nmap-dmz.xml").read_bytes())
    assert {h.ip for h in res.hosts} == {"172.20.10.10", "172.20.10.20", "172.20.20.10", "10.20.0.5", "198.51.100.7"}
    web = next(h for h in res.hosts if h.ip == "172.20.10.10")
    assert web.hostname == "dmz-web-01" and web.os == "Linux 5.4"
    assert {s.port for s in web.services} == {22, 80, 443}
    assert next(s for s in web.services if s.port == 443).cpe == "cpe:/a:apache:http_server:2.4.49"
    restricted = res.restrict_to_scope(SCOPE)
    assert "198.51.100.7" not in {h.ip for h in restricted.hosts}
    assert restricted.warnings


def test_nmap_command_is_scoped_and_shell_free():
    cmd = get_plugin("nmap").build_command(SCOPE, ["172.20.10.0/24"], {"profile": "standard", "max_rate": 50})
    assert cmd[-2:] == ["--", "172.20.10.0/24"] and "--max-rate" in cmd and "-sT" in cmd
    assert not any(a in cmd for a in ("-sS", "--script", "-O"))
    with pytest.raises(ScopeViolation):
        get_plugin("nmap").build_command(SCOPE, ["8.8.8.8"], {})
    with pytest.raises(PluginError):
        get_plugin("nmap").build_command(SCOPE, ["172.20.10.10"], {"profile": "aggressive"})


def test_nuclei_trivy_openvas_zap():
    n = get_plugin("nuclei").normalize_results((SC / "nuclei-dmz.jsonl").read_bytes())
    assert n.vulns[0].cve_ids == ["CVE-2021-41773"] and n.vulns[0].port == 443 and n.vulns[0].cvss == 9.8
    assert n.vulns[1].finding_type == "web" and n.vulns[1].target_ip == "172.20.20.10"
    t = get_plugin("trivy").normalize_results((SC / "trivy-web.json").read_bytes())
    assert t.vulns[0].cve_ids == ["CVE-2023-38545"] and t.vulns[0].cvss == 9.8 and "curl" in t.vulns[0].component
    assert t.vulns[1].external_id == "trivy:DLA-3398-1"
    o = get_plugin("openvas").normalize_results((SC / "openvas-report.xml").read_bytes())
    assert o.vulns[0].cve_ids == ["CVE-2021-41773"] and o.vulns[0].severity == "high" and o.vulns[1].severity == "medium"
    z = get_plugin("zap").normalize_results((SC / "zap-report.json").read_bytes())
    assert z.vulns[0].severity == "medium" and z.vulns[0].cwe_ids == ["CWE-693"] and "<p>" not in z.vulns[0].remediation


def test_invalid_reports_rejected():
    for name, data in [("nmap", b"<x/>"), ("trivy", b"nope"), ("zap", b"{"), ("openvas", b"<<")]:
        with pytest.raises(PluginError):
            get_plugin(name).normalize_results(data)


def test_run_bounded_timeout_and_cancel():
    with pytest.raises(PluginError, match="timeout"):
        run_bounded(["sleep", "5"], 1, lambda: False)
    with pytest.raises(PluginError, match="cancelled"):
        run_bounded(["sleep", "5"], 10, lambda: True)
    assert run_bounded(["echo", "hi"], 5, lambda: False).strip() == b"hi"


def test_nuclei_runs_without_oast_or_redirects_and_pins_hostnames():
    from app.services.scope import ScopeDefinition

    scope = ScopeDefinition(["172.20.10.0/24"], ["web.lab"])
    cmds = get_plugin("nuclei").build_commands(
        scope, ["https://web.lab:8443/login", "172.20.10.5"], {}, resolver=lambda h: ["172.20.10.10"]
    )
    by_host = {("-H" in c and c[c.index("-H") + 1]) or None: (c, t) for c, t in cmds}
    for cmd, _ in cmds:
        assert "-no-interactsh" in cmd and "-disable-redirects" in cmd
    cmd, targets = by_host["Host: web.lab"]
    assert targets == "https://172.20.10.10:8443/login"  # Nuclei never resolves the name itself
    assert cmd[cmd.index("-sni") + 1] == "web.lab"
    assert by_host[None][1] == "172.20.10.5"


def test_cancel_kills_scanner_that_ignores_sigterm():
    import subprocess
    import time

    from app.services.plugins.base import _stop_group

    # sh and its sleep child both ignore SIGTERM; the group must still die.
    proc = subprocess.Popen(["sh", "-c", "trap '' TERM; sleep 30 & wait"], start_new_session=True)
    time.sleep(0.3)
    start = time.monotonic()
    _stop_group(proc, grace=1)
    assert proc.poll() is not None and time.monotonic() - start < 5


def test_nmap_cancelled_while_queued_never_starts(tmp_path):
    from app.core.config import get_settings
    from app.services.plugins.base import Cancelled

    marker = tmp_path / "ran"
    fake = tmp_path / "nmap"
    fake.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    fake.chmod(0o755)
    old, get_settings().nmap_path = get_settings().nmap_path, str(fake)
    try:
        with pytest.raises(Cancelled):
            get_plugin("nmap").execute_assessment(SCOPE, ["172.20.10.0/24"], {"profile": "quick"}, lambda: True)
    finally:
        get_settings().nmap_path = old
    assert not marker.exists()
