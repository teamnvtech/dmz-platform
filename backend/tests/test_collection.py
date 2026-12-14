"""Live configuration collection, exercised against the lab device simulator
(lab/fwsim/device.py) over real HTTP on localhost."""

import importlib.util
import threading
import uuid

import pytest

from app.services.firewall.collectors import CollectionError, ConnectionSettings, collect, validate_url
from app.services.firewall.parsers.registry import get_parser
from tests.conftest import ROOT, SAMPLES

API = "/api/v1"
FW = SAMPLES / "firewalls"
CASES = {  # platform vendor -> (simulator vendor, sample, method, username)
    "paloalto": ("paloalto", "paloalto.xml", "auto", "admin"),
    "fortigate": ("fortigate", "fortigate.conf", "auto", ""),
    "checkpoint": ("checkpoint", "checkpoint.json", "auto", "admin"),
    "cisco_asa": ("cisco_asa", "cisco-asa.cfg", "auto", "admin"),
    "opnsense": ("opnsense", "pfsense.xml", "auto", "admin"),
    "iptables": ("http", "iptables.rules", "http", "admin"),
    "nftables": ("http", "nftables.conf", "http", "admin"),
}


def _sim_module():
    spec = importlib.util.spec_from_file_location("fwsim_device", ROOT / "lab" / "fwsim" / "device.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def sims():
    mod = _sim_module()
    servers, urls = [], {}
    for vendor, (sim_vendor, sample, _, _) in CASES.items():
        srv = mod.make_server(sim_vendor, FW / sample, "admin", "s3cret-lab", 0, host="127.0.0.1")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        path = "/config" if sim_vendor == "http" else ""
        urls[vendor] = f"http://127.0.0.1:{srv.server_address[1]}{path}"
    yield urls
    for s in servers:
        s.shutdown()


@pytest.mark.parametrize("vendor", list(CASES))
def test_collect_and_parse_each_vendor(sims, vendor):
    _, sample, method, user = CASES[vendor]
    name, data = collect(vendor, ConnectionSettings(url=sims[vendor], username=user, secret="s3cret-lab", method=method))
    live = get_parser(vendor).parse_bytes(data)
    ref = get_parser(vendor).parse_bytes((FW / sample).read_bytes())
    assert name and len(live.rules) == len(ref.rules) > 0
    assert [r.rule_id for r in live.rules] == [r.rule_id for r in ref.rules]


@pytest.mark.parametrize("vendor", list(CASES))
def test_collect_rejects_bad_credentials(sims, vendor):
    _, _, method, user = CASES[vendor]
    with pytest.raises(CollectionError):
        collect(vendor, ConnectionSettings(url=sims[vendor], username=user, secret="wrong", method=method))


def test_url_validation_and_unreachable():
    for bad in ("ftp://10.0.0.1/x", "http://user:pw@10.0.0.1/", "not a url"):
        with pytest.raises(CollectionError):
            validate_url(bad)
    with pytest.raises(CollectionError, match="failed"):
        collect("fortigate", ConnectionSettings(url="http://127.0.0.1:9", secret="x", timeout=2))


def _scope(client, headers, env_id, cidrs):
    r = client.post(
        f"{API}/scopes", json={"environment_id": env_id, "name": f"mgmt-{uuid.uuid4().hex[:6]}", "allowed_cidrs": cidrs}, headers=headers
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_api_connection_collect_and_drift(client, admin_headers, lab_env, sims, tmp_path):
    mod = _sim_module()
    cfg = tmp_path / "fgt.conf"
    cfg.write_bytes((FW / "fortigate.conf").read_bytes())
    srv = mod.make_server("fortigate", cfg, "admin", "tok-123456", 0, host="127.0.0.1")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        fw = client.post(
            f"{API}/firewalls", json={"environment_id": lab_env["id"], "vendor": "fortigate", "hostname": "live-fgt"}, headers=admin_headers
        ).json()
        scope = _scope(client, admin_headers, lab_env["id"], ["127.0.0.0/8"])
        conn = {"url": url, "secret": "tok-123456", "scope_id": scope["id"]}

        # no connection yet / unapproved scope
        assert client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers).status_code == 400
        r = client.put(f"{API}/firewalls/{fw['id']}/connection", json=conn, headers=admin_headers)
        assert r.status_code == 200 and r.json()["has_secret"] is True and "secret" not in r.json()
        r = client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers)
        assert "not approved" in r.json()["result"]["error"]

        client.post(f"{API}/scopes/{scope['id']}/approve", headers=admin_headers)
        r = client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers)
        assert r.status_code == 202 and r.json()["result"]["version"] == 1, r.text
        d = client.get(f"{API}/firewalls/{fw['id']}", headers=admin_headers).json()
        assert d["last_collected_at"] and d["last_collection_error"] == ""
        assert len(client.get(f"{API}/firewalls/{fw['id']}/rules", headers=admin_headers).json()) == 5

        # pulling an unchanged configuration does not create a new version
        r = client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers).json()["result"]
        assert r["unchanged"] is True and r["version"] == 1

        # the device's configuration changes -> next pull records drift
        text = cfg.read_text()
        assert "set status disable" in text
        cfg.write_text(text.replace("set status disable", "set status enable"))
        r = client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers).json()["result"]
        assert r["version"] == 2 and r["drift"]

        # secret is kept when omitted, and wrong secrets are reported without leaking them
        r = client.put(f"{API}/firewalls/{fw['id']}/connection", json={**conn, "secret": "wrong-token"}, headers=admin_headers)
        err = client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers).json()["result"]["error"]
        assert "authentication failed" in err and "wrong-token" not in err
        assert "authentication failed" in client.get(f"{API}/firewalls/{fw['id']}", headers=admin_headers).json()["last_collection_error"]

        # management address outside the scope is refused before any connection is made
        narrow = _scope(client, admin_headers, lab_env["id"], ["10.99.0.0/24"])
        client.post(f"{API}/scopes/{narrow['id']}/approve", headers=admin_headers)
        client.put(f"{API}/firewalls/{fw['id']}/connection", json={**conn, "scope_id": narrow["id"]}, headers=admin_headers)
        err = client.post(f"{API}/firewalls/{fw['id']}/collect", headers=admin_headers).json()["result"]["error"]
        assert "outside the approved scope" in err

        logs = client.get(f"{API}/audit-logs?limit=200", headers=admin_headers).json()["items"]
        assert {"firewall.connection_set", "firewall.collect", "firewall.collect_failed"} <= {x["action"] for x in logs}
        assert "tok-123456" not in str(logs)
    finally:
        srv.shutdown()


def test_connection_requires_admin_and_is_tenant_scoped(client, admin_headers, other_org_headers, lab_env):
    fw = client.post(
        f"{API}/firewalls", json={"environment_id": lab_env["id"], "vendor": "iptables", "hostname": "x-fw"}, headers=admin_headers
    ).json()
    scope = _scope(client, admin_headers, lab_env["id"], ["10.99.0.0/24"])
    body = {"url": "http://10.99.0.16:8443/config", "scope_id": scope["id"], "method": "http"}
    assert client.put(f"{API}/firewalls/{fw['id']}/connection", json=body, headers=other_org_headers).status_code == 404
    assert client.put(f"{API}/firewalls/{fw['id']}/connection", json={**body, "method": "auto"}, headers=admin_headers).status_code == 400
    assert (
        client.put(
            f"{API}/firewalls/{fw['id']}/connection", json={**body, "url": "http://u:p@10.99.0.16/"}, headers=admin_headers
        ).status_code
        == 400
    )
    assert client.put(f"{API}/firewalls/{fw['id']}/connection", json=body, headers=admin_headers).status_code == 200
    assert client.delete(f"{API}/firewalls/{fw['id']}/connection", headers=admin_headers).status_code == 204
    assert client.get(f"{API}/firewalls/{fw['id']}/connection", headers=admin_headers).json()["has_secret"] is False


def test_collector_connects_to_pinned_address_and_limits_size(monkeypatch):
    import httpx

    from app.core.config import get_settings

    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers["host"], request.extensions.get("sni_hostname")))
        return httpx.Response(200, content=b"*filter\n-A INPUT -j ACCEPT\nCOMMIT\n")

    s = ConnectionSettings(url="https://fw.lab:8443/config")
    collect("iptables", s, transport=httpx.MockTransport(handler), pinned_ip="10.99.0.5")
    assert seen == [("10.99.0.5", "fw.lab:8443", "fw.lab")]  # no second DNS lookup; name kept for TLS

    monkeypatch.setattr(get_settings(), "max_upload_bytes", 1000)
    big = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 5000))
    with pytest.raises(CollectionError, match="size limit"):
        collect("iptables", s, transport=big, pinned_ip="10.99.0.5")
