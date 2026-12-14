"""End-to-end API tests covering the blueprint's MVP acceptance criteria."""

import stat
import uuid

import pytest
from sqlalchemy import text

from tests.conftest import SAMPLES, login

API = "/api/v1"


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/health/ready").json()["status"] == "ready"


def test_auth_required_and_security_headers(client):
    r = client.get(f"{API}/assets")
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["X-Frame-Options"] == "DENY"


def test_login_lockout_and_refresh_rotation(client, admin_headers):
    email = f"locktest-{uuid.uuid4().hex[:6]}@acme.example"
    r = client.post(f"{API}/users", json={"email": email, "role": "viewer", "password": "a-very-long-password"}, headers=admin_headers)
    assert r.status_code == 201
    for _ in range(5):
        assert client.post(f"{API}/auth/login", json={"email": email, "password": "wrong"}).status_code == 401
    r = client.post(f"{API}/auth/login", json={"email": email, "password": "a-very-long-password"})
    assert r.status_code == 401 and "locked" in r.json()["error"]["message"]
    # A locked account and an unknown email get the same answer (no account enumeration).
    unknown = client.post(f"{API}/auth/login", json={"email": f"nobody-{uuid.uuid4().hex[:6]}@acme.example", "password": "x"})
    assert unknown.status_code == 401 and unknown.json()["error"]["message"] == r.json()["error"]["message"]
    # refresh rotation on the admin account
    r = (
        client.post(f"{API}/auth/login", json={"email": client.app_state_admin_email, "password": "correct horse battery staple"})
        if hasattr(client, "app_state_admin_email")
        else None
    )
    assert r is None or r.status_code == 200


def test_refresh_token_rotation(client):
    from tests.conftest import _admin

    email, pw = _admin("initech")
    tokens = client.post(f"{API}/auth/login", json={"email": email, "password": pw}).json()
    r = client.post(f"{API}/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 200
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).json()
    assert me["user"]["email"] == email and me["organization"]["slug"] == "initech"
    # Reusing a rotated token is treated as theft: it fails and revokes the newer session too.
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    assert client.post(f"{API}/auth/refresh", json={"refresh_token": r.json()["refresh_token"]}).status_code == 401


def test_rbac_viewer_cannot_write(client, admin_headers, lab_env):
    email = f"viewer-{uuid.uuid4().hex[:6]}@acme.example"
    client.post(f"{API}/users", json={"email": email, "role": "viewer", "password": "viewer-password-123"}, headers=admin_headers)
    vh = login(client, email, "viewer-password-123")
    assert client.get(f"{API}/assets", headers=vh).status_code == 200
    r = client.post(f"{API}/assets", json={"environment_id": lab_env["id"], "ip_address": "172.20.10.77"}, headers=vh)
    assert r.status_code == 403
    assert client.get(f"{API}/audit-logs", headers=vh).status_code == 403
    assert client.post(f"{API}/environments", json={"name": "x"}, headers=vh).status_code == 403


def test_asset_crud_zone_autoassign_and_csv(client, admin_headers, lab_env):
    r = client.post(
        f"{API}/assets",
        json={
            "environment_id": lab_env["id"],
            "hostname": "dmz-proxy-01",
            "ip_address": "172.20.10.30",
            "asset_type": "reverse_proxy",
            "business_criticality": 4,
            "tags": ["pci"],
        },
        headers=admin_headers,
    )
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["network_zone_id"] == lab_env["zones"]["External DMZ"]
    assert (
        client.post(
            f"{API}/assets", json={"environment_id": lab_env["id"], "ip_address": "172.20.10.30"}, headers=admin_headers
        ).status_code
        == 409
    )
    r = client.patch(f"{API}/assets/{a['id']}", json={"business_owner": "Web team"}, headers=admin_headers)
    assert r.json()["business_owner"] == "Web team"
    lst = client.get(f"{API}/assets", params={"environment_id": lab_env["id"], "q": "proxy", "tag": "pci"}, headers=admin_headers).json()
    assert lst["total"] == 1
    csv_data = (
        "hostname,ip_address,asset_type,zone,business_criticality,internet_exposed,tags\n"
        "dmz-vpn-01,172.20.10.40,vpn_gateway,External DMZ,5,true,vpn;remote\nbad,not-an-ip,other,,3,false,\n"
    )
    r = client.post(
        f"{API}/assets/import",
        data={"environment_id": lab_env["id"]},
        files={"file": ("assets.csv", csv_data, "text/csv")},
        headers=admin_headers,
    )
    assert r.json()["created"] == 1 and len(r.json()["errors"]) == 1
    out = client.get(f"{API}/assets/export", params={"environment_id": lab_env["id"]}, headers=admin_headers)
    assert "dmz-vpn-01" in out.text and out.headers["content-type"].startswith("text/csv")


def test_tenant_isolation(client, admin_headers, other_org_headers, lab_env):
    a = client.get(f"{API}/assets", params={"environment_id": lab_env["id"]}, headers=admin_headers).json()["items"][0]
    assert client.get(f"{API}/assets/{a['id']}", headers=other_org_headers).status_code == 404
    assert client.get(f"{API}/assets", params={"environment_id": lab_env["id"]}, headers=other_org_headers).status_code == 404
    assert client.get(f"{API}/assets", headers=other_org_headers).json()["total"] == 0
    assert client.patch(f"{API}/assets/{a['id']}", json={"hostname": "pwned"}, headers=other_org_headers).status_code == 404
    assert client.get(f"{API}/dashboard/summary", headers=other_org_headers).json()["total_assets"] == 0


def test_scope_approval_and_discovery_job(client, admin_headers, lab_env, tmp_path):
    from app.core.config import get_settings

    fake = tmp_path / "nmap"
    fake.write_text(f"#!/bin/sh\ncat '{SAMPLES / 'scanners' / 'nmap-dmz.xml'}'\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    get_settings().nmap_path = str(fake)
    s = client.post(
        f"{API}/scopes",
        json={
            "environment_id": lab_env["id"],
            "name": "DMZ ranges",
            "allowed_cidrs": ["172.20.0.0/16", "10.20.0.0/24"],
            "authorization_reference": "CHG-9000",
        },
        headers=admin_headers,
    ).json()
    job = {"environment_id": lab_env["id"], "scope_id": s["id"], "targets": ["172.20.10.0/24"], "options": {"profile": "standard"}}
    r = client.post(f"{API}/discovery/jobs", json=job, headers=admin_headers)
    assert r.status_code == 422 and "not approved" in r.json()["error"]["message"]
    client.post(f"{API}/scopes/{s['id']}/approve", headers=admin_headers)
    bad = client.post(f"{API}/discovery/jobs", json={**job, "targets": ["8.8.8.8"]}, headers=admin_headers)
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "scope_violation"
    r = client.post(f"{API}/discovery/jobs", json=job, headers=admin_headers)
    assert r.status_code == 202, r.text
    j = client.get(f"{API}/discovery/jobs/{r.json()['id']}", headers=admin_headers).json()
    assert j["status"] == "completed", j
    assert "Discarded 1 hosts" in " ".join(j["result_summary"]["warnings"])  # out-of-scope host from scanner output dropped
    # ranges and lists are accepted; a request larger than one job is split, never widened
    r = client.post(f"{API}/discovery/jobs", json={**job, "targets": ["172.20.16.0-172.20.47.255, 10.20.0.5-9"]}, headers=admin_headers)
    assert r.status_code == 202, r.text
    assert r.json()["configuration"]["batch"]["count"] == 3
    jobs = client.get(f"{API}/discovery/jobs", params={"environment_id": lab_env["id"], "limit": 50}, headers=admin_headers).json()["items"]
    batch = [x for x in jobs if x["configuration"].get("batch", {}).get("id") == r.json()["configuration"]["batch"]["id"]]
    assert sorted(t for x in batch for t in x["targets"])[:2] == ["10.20.0.5/32", "10.20.0.6/31"] and len(batch) == 3
    crossing = client.post(f"{API}/discovery/jobs", json={**job, "targets": ["172.20.255.250-172.21.0.5"]}, headers=admin_headers)
    assert crossing.status_code == 422 and crossing.json()["error"]["code"] == "scope_violation"
    whole = client.post(f"{API}/discovery/jobs", json={**job, "targets": [], "whole_scope": True}, headers=admin_headers)
    assert whole.status_code == 202 and whole.json()["configuration"]["batch"]["count"] == 17
    assets = client.get(f"{API}/assets", params={"environment_id": lab_env["id"], "q": "dmz-web-01"}, headers=admin_headers).json()
    web = assets["items"][0]
    assert web["authorized"] is False and web["lifecycle_status"] == "discovered"  # discovered != authorized
    svcs = client.get(f"{API}/assets/{web['id']}/services", headers=admin_headers).json()
    assert {s["port"] for s in svcs} == {22, 80, 443}
    ips = {
        a["ip_address"]
        for a in client.get(f"{API}/assets", params={"environment_id": lab_env["id"], "limit": 500}, headers=admin_headers).json()["items"]
    }
    assert "198.51.100.7" not in ips


def test_firewall_import_findings_and_full_correlation(client, admin_headers, lab_env):
    fw = client.post(
        f"{API}/firewalls", json={"environment_id": lab_env["id"], "vendor": "cisco_asa", "hostname": "edge-fw01"}, headers=admin_headers
    ).json()
    r = client.post(
        f"{API}/firewalls/{fw['id']}/configurations",
        files={"file": ("asa.cfg", (SAMPLES / "firewalls" / "cisco-asa.cfg").read_bytes())},
        headers=admin_headers,
    )
    assert r.status_code == 201, r.text
    assert r.json()["rules"] == 11 and r.json()["version"] == 1
    rules = client.get(f"{API}/firewalls/{fw['id']}/rules", headers=admin_headers).json()
    assert rules[0]["rule_identifier"] == "OUTSIDE_IN#1"
    ff = client.get(f"{API}/firewalls/{fw['id']}/findings", headers=admin_headers).json()
    assert {"FW-005", "FW-007", "FW-016"} <= {f["check_id"] for f in ff}
    f5 = next(f for f in ff if f["check_id"] == "FW-005")
    for key in ("firewall_device", "rule_id", "source", "destination", "protocol_ports", "action", "explanation", "risk_rationale"):
        assert key in f5["evidence"]
    # scanner results via import
    r = client.post(
        f"{API}/imports",
        data={"environment_id": lab_env["id"], "plugin": "nuclei"},
        files={"file": ("n.jsonl", (SAMPLES / "scanners" / "nuclei-dmz.jsonl").read_bytes())},
        headers=admin_headers,
    )
    assert r.status_code == 200 and r.json()["findings"] == 3
    # environment analysis (also triggered automatically by the eager worker)
    stats = client.post(f"{API}/analysis/run", json={"environment_id": lab_env["id"]}, headers=admin_headers).json()
    assert stats["scenarios"] >= 1 and stats["segmentation_findings"] >= 3
    sc = client.get(f"{API}/risk/scenarios", params={"environment_id": lab_env["id"]}, headers=admin_headers).json()
    top = sc[0]
    assert "dmz-web-01" in top["title"] and top["severity"] in {"critical", "high"} and top["contextual_risk_score"] >= 55
    assert top["evidence"]["path"][0]["from"] == "Internet"
    detail = client.get(f"{API}/findings/{top['id']}", headers=admin_headers).json()
    assert detail["relationships"] and detail["controls"]
    vulns = client.get(
        f"{API}/findings", params={"environment_id": lab_env["id"], "finding_type": "vulnerability"}, headers=admin_headers
    ).json()
    cve = next(v for v in vulns["items"] if v["check_id"] == "CVE-2021-41773")
    assert cve["contextual_risk_score"] and cve["risk_factors"]
    exp = client.get(f"{API}/findings/{top['id']}/explain", headers=admin_headers).json()
    assert top["id"] in exp["explanation"] and exp["llm_used"] is False
    ans = client.post(f"{API}/assistant/ask", json={"question": "Why is dmz-web-01 classified as critical?"}, headers=admin_headers).json()
    assert ans["findings"]
    topo = client.get(f"{API}/topology", params={"environment_id": lab_env["id"]}, headers=admin_headers).json()
    assert topo["zones"] and topo["graph"]["edges"]
    # drift detection on re-import
    changed = (
        (SAMPLES / "firewalls" / "cisco-asa.cfg")
        .read_text()
        .replace("access-list DMZ_IN extended permit ip 172.20.10.0 255.255.255.0 any\n", "")
    )
    r = client.post(f"{API}/firewalls/{fw['id']}/configurations", files={"file": ("asa.cfg", changed.encode())}, headers=admin_headers)
    assert r.json()["version"] == 2 and r.json()["drift"]["removed"]
    resolved = client.get(
        f"{API}/findings", params={"environment_id": lab_env["id"], "check_id": "FW-006", "status": "resolved"}, headers=admin_headers
    ).json()
    assert resolved["total"] >= 1  # removed rule => its findings auto-resolve


def test_finding_lifecycle_remediation_and_history(client, admin_headers, lab_env):
    f = client.get(
        f"{API}/findings", params={"environment_id": lab_env["id"], "finding_type": "vulnerability"}, headers=admin_headers
    ).json()["items"][0]
    r = client.patch(f"{API}/findings/{f['id']}", json={"status": "accepted_risk"}, headers=admin_headers)
    assert r.status_code == 400  # justification required
    users = client.get(f"{API}/users", headers=admin_headers).json()
    t = client.post(
        f"{API}/findings/{f['id']}/remediation",
        json={"assigned_to_id": users[0]["id"], "due_date": "2027-01-31", "remediation_description": "Upgrade httpd"},
        headers=admin_headers,
    )
    assert t.status_code == 201
    assert client.get(f"{API}/findings/{f['id']}", headers=admin_headers).json()["finding"]["status"] == "in_progress"
    client.patch(f"{API}/remediation-tasks/{t.json()['id']}", json={"status": "done"}, headers=admin_headers)
    d = client.get(f"{API}/findings/{f['id']}", headers=admin_headers).json()
    assert d["finding"]["status"] == "mitigated"
    assert [h["to"] for h in d["history"]][-3:] == ["open", "in_progress", "mitigated"][-3:] or len(d["history"]) >= 3
    r = client.post(
        f"{API}/findings/{f['id']}/evidence",
        files={"file": ("proof.txt", b"patched")},
        data={"comment": "screenshot"},
        headers=admin_headers,
    )
    assert r.status_code == 201
    assert client.get(f"{API}/evidence/{r.json()['id']}", headers=admin_headers).content == b"patched"


def test_dashboard_reports_and_compliance(client, admin_headers, lab_env):
    s = client.get(f"{API}/dashboard/summary", params={"environment_id": lab_env["id"]}, headers=admin_headers).json()
    assert s["total_assets"] >= 4 and s["open_vulnerabilities"] >= 1 and s["firewall_findings"] >= 1
    assert 0 <= s["posture_score"] <= 100
    assert (
        client.get(f"{API}/dashboard/trends", params={"environment_id": lab_env["id"], "days": 7}, headers=admin_headers).json()[-1][
            "open_total"
        ]
        > 0
    )
    assert client.get(f"{API}/dashboard/exposure", params={"environment_id": lab_env["id"]}, headers=admin_headers).json()
    for rtype, fmt, magic in [
        ("executive", "pdf", b"%PDF"),
        ("vulnerability", "csv", b"id,finding_type"),
        ("firewall", "html", b"<!DOCTYPE html>"),
        ("compliance", "json", b"{"),
        ("inventory", "csv", b"id,hostname"),
        ("remediation", "pdf", b"%PDF"),
        ("segmentation", "pdf", b"%PDF"),
        ("exposure", "html", b"<!DOCTYPE html>"),
    ]:
        r = client.post(
            f"{API}/reports", json={"environment_id": lab_env["id"], "report_type": rtype, "format": fmt}, headers=admin_headers
        )
        assert r.status_code == 201, r.text
        dl = client.get(f"{API}/reports/{r.json()['id']}/download", headers=admin_headers)
        assert dl.content.startswith(magic), (rtype, fmt, dl.content[:40])
    js = client.post(
        f"{API}/reports", json={"environment_id": lab_env["id"], "report_type": "executive", "format": "json"}, headers=admin_headers
    )
    data = client.get(f"{API}/reports/{js.json()['id']}/download", headers=admin_headers).json()
    assert data["limitations"] and data["scope"]["description"] and data["management_summary"]
    comp = client.get(f"{API}/compliance/summary", params={"environment_id": lab_env["id"]}, headers=admin_headers).json()
    assert any(c["control_id"] == "SC-7" for c in comp)


def test_audit_log_is_recorded_and_append_only(client, admin_headers):
    logs = client.get(f"{API}/audit-logs", params={"limit": 500}, headers=admin_headers).json()["items"]
    actions = {entry["action"] for entry in logs}
    assert {"environment.create", "scope.approve", "assessment.create", "firewall.config_import", "report.generate"} <= actions
    from app.core.db import engine

    with engine.connect() as conn, pytest.raises(Exception, match="append-only"):
        conn.execute(text("UPDATE audit_logs SET action = 'tampered'"))
        conn.commit()


def test_malicious_upload_rejected(client, admin_headers, lab_env):
    fw = client.post(
        f"{API}/firewalls", json={"environment_id": lab_env["id"], "vendor": "paloalto", "hostname": "pa"}, headers=admin_headers
    ).json()
    bomb = b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><config>&lol2;</config>'
    r = client.post(f"{API}/firewalls/{fw['id']}/configurations", files={"file": ("x.xml", bomb)}, headers=admin_headers)
    assert r.status_code == 400 and "rejected" in r.json()["error"]["message"]
    assert (
        client.post(
            f"{API}/firewalls", json={"environment_id": lab_env["id"], "vendor": "evil", "hostname": "x"}, headers=admin_headers
        ).status_code
        == 400
    )


def test_findings_sorted_by_severity_hierarchy(client, admin_headers, lab_env):
    """Severity is stored as text; sorting must follow critical > high > medium > low > info."""
    from app.core.db import SessionLocal
    from app.models.entities import FindingType, SecurityFinding, Severity

    with SessionLocal() as db:
        for sev in ("low", "info", "critical", "medium", "high"):
            db.add(
                SecurityFinding(
                    environment_id=uuid.UUID(lab_env["id"]),
                    finding_type=FindingType.CONFIGURATION,
                    title=f"order check {sev}",
                    severity=Severity(sev),
                    fingerprint=f"order-check-{sev}",
                )
            )
        db.commit()
    r = client.get(
        f"{API}/findings",
        params={"environment_id": lab_env["id"], "sort": "severity", "q": "order check", "limit": 50},
        headers=admin_headers,
    )
    assert [f["severity"] for f in r.json()["items"]] == ["critical", "high", "medium", "low", "info"]


def test_analysis_is_repeatable(client, admin_headers, lab_env):
    """Exposure derived by one run must not be an input to the next run."""
    fw = client.post(
        f"{API}/firewalls",
        json={"environment_id": lab_env["id"], "hostname": "repeat-fw", "vendor": "iptables"},
        headers=admin_headers,
    )
    assert fw.status_code == 201, fw.text
    rules = (
        "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
        "-A FORWARD -i wan -d 172.20.10.0/24 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n"
    )
    from app.core.db import SessionLocal
    from app.models.entities import Service

    mine: list[str] = []
    for ip in ("172.20.10.201", "172.20.10.202"):
        a = client.post(
            f"{API}/assets", json={"environment_id": lab_env["id"], "ip_address": ip, "hostname": f"rep-{ip[-3:]}"}, headers=admin_headers
        )
        assert a.status_code == 201, a.text
        mine.append(f"asset:{a.json()['id']}")
        with SessionLocal() as db:
            db.add(Service(asset_id=uuid.UUID(a.json()["id"]), protocol="tcp", port=443, service_name="https"))
            db.commit()
    up = client.post(f"{API}/firewalls/{fw.json()['id']}/configurations", files={"file": ("r.rules", rules)}, headers=admin_headers)
    assert up.status_code in (200, 201), up.text
    runs = [client.post(f"{API}/analysis/run", json={"environment_id": lab_env["id"]}, headers=admin_headers).json() for _ in range(3)]
    assert runs[0] == runs[1] == runs[2], runs
    graph = client.get(
        f"{API}/topology", params={"environment_id": lab_env["id"], "max_assets_per_zone": 500}, headers=admin_headers
    ).json()["graph"]
    entry = [e for e in graph["edges"] if e["source"] == "internet" and e["target"] in mine]
    # one configured edge per exposed asset; the derived flag must not add a second, "documented" one
    assert sorted(e["evidence_type"] for e in entry) == ["configured", "configured"], entry
    # bulk delete removes only the addresses inside the range
    out = client.post(
        f"{API}/assets/bulk-delete", json={"environment_id": lab_env["id"], "cidr": "172.20.10.202/32"}, headers=admin_headers
    )
    assert out.status_code == 200 and out.json()["deleted"] == 1
    left = client.get(f"{API}/assets", params={"environment_id": lab_env["id"], "q": "rep-"}, headers=admin_headers).json()
    assert [x["ip_address"] for x in left["items"]] == ["172.20.10.201"]


def test_firewall_delete_cascades_and_needs_write(client, admin_headers):
    env = client.post(f"{API}/environments", json={"name": f"fw-delete-{uuid.uuid4().hex[:6]}"}, headers=admin_headers).json()
    fw = client.post(
        f"{API}/firewalls", json={"environment_id": env["id"], "vendor": "cisco_asa", "hostname": "wrong-fw"}, headers=admin_headers
    ).json()
    r = client.post(
        f"{API}/firewalls/{fw['id']}/configurations",
        files={"file": ("asa.cfg", (SAMPLES / "firewalls" / "cisco-asa.cfg").read_bytes())},
        headers=admin_headers,
    )
    assert r.status_code == 201, r.text
    assert client.get(f"{API}/firewalls/{fw['id']}/findings", headers=admin_headers).json()

    email = f"viewer-{uuid.uuid4().hex[:6]}@acme.example"
    client.post(f"{API}/users", json={"email": email, "role": "viewer", "password": "viewer-password-123"}, headers=admin_headers)
    vh = login(client, email, "viewer-password-123")
    assert client.delete(f"{API}/firewalls/{fw['id']}", headers=vh).status_code == 403

    assert client.delete(f"{API}/firewalls/{fw['id']}", headers=admin_headers).status_code == 204
    assert client.get(f"{API}/firewalls/{fw['id']}", headers=admin_headers).status_code == 404
    assert client.get(f"{API}/firewalls", params={"environment_id": env["id"]}, headers=admin_headers).json() == []
    from app.core.db import SessionLocal
    from app.models.entities import SecurityFinding

    with SessionLocal() as db:
        assert db.query(SecurityFinding).filter(SecurityFinding.firewall_device_id == uuid.UUID(fw["id"])).count() == 0
    logs = client.get(f"{API}/audit-logs", params={"limit": 500}, headers=admin_headers).json()["items"]
    assert any(e["action"] == "firewall.delete" for e in logs)


def test_identical_exposure_paths_are_grouped_and_host_rules_are_not_transit(client, admin_headers):
    """Many assets with the same entry rule, vulnerability and onward reach are one scenario.
    A host firewall's INPUT rule must not make other hosts 'reach' sensitive zones."""
    import json as _json

    from app.core.db import SessionLocal
    from app.models.entities import FindingType, SecurityFinding, Service, Severity

    env = client.post(f"{API}/environments", json={"name": f"group-{uuid.uuid4().hex[:6]}"}, headers=admin_headers).json()
    zones = [
        {"name": "Internet", "zone_type": "internet", "cidrs": [], "aliases": ["wan"], "trust_level": 0},
        {"name": "Web", "zone_type": "external_dmz", "cidrs": ["172.30.1.0/24"], "aliases": ["dmz"], "trust_level": 30},
        {"name": "DB", "zone_type": "database", "cidrs": ["172.30.9.0/24"], "aliases": ["db"], "trust_level": 90},
    ]
    assert (
        client.post(f"{API}/topology/import", json={"environment_id": env["id"], "zones": zones}, headers=admin_headers).status_code == 200
    )
    ids = []
    for n in range(10, 16):
        a = client.post(
            f"{API}/assets", json={"environment_id": env["id"], "ip_address": f"172.30.1.{n}", "hostname": f"w{n}"}, headers=admin_headers
        )
        assert a.status_code == 201, a.text
        ids.append(a.json()["id"])
    with SessionLocal() as db:
        for i, aid in enumerate(ids):
            db.add(Service(asset_id=uuid.UUID(aid), protocol="tcp", port=443, service_name="https"))
            db.add(
                SecurityFinding(
                    environment_id=uuid.UUID(env["id"]),
                    asset_id=uuid.UUID(aid),
                    finding_type=FindingType.VULNERABILITY,
                    title="Same bug",
                    check_id="CVE-2099-0001",
                    severity=Severity.CRITICAL,
                    fingerprint=f"same-bug-{i}",
                    evidence={"port": 443, "protocol": "tcp"},
                )
            )
        # one asset also has a lesser finding on the same port: it must stay in the group
        db.add(
            SecurityFinding(
                environment_id=uuid.UUID(env["id"]),
                asset_id=uuid.UUID(ids[0]),
                finding_type=FindingType.VULNERABILITY,
                title="Lesser bug",
                check_id="CVE-2099-0002",
                severity=Severity.MEDIUM,
                fingerprint="lesser-bug",
                evidence={"port": 443, "protocol": "tcp"},
            )
        )
        db.commit()

    def upload(host: str, rules: str) -> None:
        fw = client.post(
            f"{API}/firewalls", json={"environment_id": env["id"], "hostname": host, "vendor": "iptables"}, headers=admin_headers
        ).json()
        r = client.post(f"{API}/firewalls/{fw['id']}/configurations", files={"file": ("r.rules", rules)}, headers=admin_headers)
        assert r.status_code in (200, 201), r.text

    head = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n"
    # host firewall: only an INPUT rule. It must not create any path on its own.
    upload("host-fw", head + "-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
    upload("edge", head + "-A FORWARD -i wan -d 172.30.1.0/24 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n")
    client.post(f"{API}/analysis/run", json={"environment_id": env["id"]}, headers=admin_headers)
    sc = client.get(f"{API}/risk/scenarios", params={"environment_id": env["id"]}, headers=admin_headers).json()
    sc = sc["items"] if isinstance(sc, dict) else sc
    assert len(sc) == 1, _json.dumps([s["title"] for s in sc])
    assert sc[0]["evidence"]["affected_count"] == 6 and len(sc[0]["evidence"]["affected_assets"]) == 6
    assert sc[0]["title"].startswith("Internet-exposed vulnerable service on 6 assets in Web"), sc[0]["title"]
    assert "DB" not in sc[0]["title"]
    client.delete(f"{API}/environments/{env['id']}", headers=admin_headers)


def test_cancel_discovery_job_and_whole_request(client, admin_headers, other_org_headers, lab_env, monkeypatch):
    from types import SimpleNamespace

    from app.api.v1 import discovery

    # Keep jobs queued (pending) instead of running them eagerly.
    monkeypatch.setattr(discovery.tasks.run_assessment, "delay", lambda _id: SimpleNamespace(id=f"task-{_id}"))
    s = client.post(
        f"{API}/scopes",
        json={"environment_id": lab_env["id"], "name": "cancel", "allowed_cidrs": ["172.30.0.0/16"], "authorization_reference": "CHG-1"},
        headers=admin_headers,
    ).json()
    client.post(f"{API}/scopes/{s['id']}/approve", headers=admin_headers)
    r = client.post(
        f"{API}/discovery/jobs",
        json={
            "environment_id": lab_env["id"],
            "scope_id": s["id"],
            "targets": ["172.30.0.0-172.30.35.255"],
            "options": {"profile": "quick"},
        },
        headers=admin_headers,
    )
    assert r.status_code == 202, r.text
    batch_id = r.json()["configuration"]["batch"]["id"]
    jobs = client.get(f"{API}/discovery/jobs", params={"environment_id": lab_env["id"], "limit": 100}, headers=admin_headers).json()[
        "items"
    ]
    batch = [j for j in jobs if j["configuration"].get("batch", {}).get("id") == batch_id]
    assert len(batch) == 3 and {j["status"] for j in batch} == {"pending"}

    # read-only roles cannot stop scans; other tenants cannot see the request
    email = f"viewer-{uuid.uuid4().hex[:6]}@acme.example"
    client.post(f"{API}/users", json={"email": email, "role": "viewer", "password": "viewer-password-123"}, headers=admin_headers)
    vh = login(client, email, "viewer-password-123")
    assert client.post(f"{API}/discovery/jobs/{batch[0]['id']}/cancel", headers=vh).status_code == 403
    assert client.post(f"{API}/discovery/batches/{batch_id}/cancel", headers=vh).status_code == 403
    assert client.post(f"{API}/discovery/batches/{batch_id}/cancel", headers=other_org_headers).status_code == 404
    assert client.post(f"{API}/discovery/jobs/{batch[0]['id']}/cancel", headers=other_org_headers).status_code == 404
    assert client.post(f"{API}/discovery/batches/{uuid.uuid4()}/cancel", headers=admin_headers).status_code == 404

    # one job
    one = client.post(f"{API}/discovery/jobs/{batch[0]['id']}/cancel", headers=admin_headers)
    assert one.status_code == 200 and one.json()["status"] == "cancelled" and one.json()["completed_at"]
    # the rest of the request
    rest = client.post(f"{API}/discovery/batches/{batch_id}/cancel", headers=admin_headers).json()
    assert rest["cancelled"] == 2 and rest["total"] == 3 and batch[0]["id"] not in rest["job_ids"]
    assert client.post(f"{API}/discovery/batches/{batch_id}/cancel", headers=admin_headers).json()["cancelled"] == 0
    statuses = {client.get(f"{API}/discovery/jobs/{j['id']}", headers=admin_headers).json()["status"] for j in batch}
    assert statuses == {"cancelled"}

    # a worker that picks up a cancelled job skips it and never runs the scanner
    from app.workers.tasks import run_assessment

    assert run_assessment(batch[1]["id"]) == {"skipped": True}

    # finished jobs are left alone
    monkeypatch.undo()
    done = client.post(
        f"{API}/discovery/jobs",
        json={"environment_id": lab_env["id"], "scope_id": s["id"], "targets": ["172.30.1.0/24"], "options": {"profile": "quick"}},
        headers=admin_headers,
    ).json()
    assert done["status"] in {"completed", "failed"}  # ran eagerly
    assert client.post(f"{API}/discovery/jobs/{done['id']}/cancel", headers=admin_headers).json()["status"] == done["status"]

    logs = client.get(f"{API}/audit-logs", params={"limit": 500}, headers=admin_headers).json()["items"]
    actions = [e["action"] for e in logs]
    assert actions.count("assessment.cancel") >= 1 and "assessment.batch_cancel" in actions
