#!/usr/bin/env python3
"""Seed the DMZ demo lab through the public API (standard library only).

Creates a "DMZ Lab" environment, its zones, an approved scan scope for the lab
networks, imports every sample firewall configuration and scanner report, runs
the correlation analysis and optionally starts a real discovery scan.

    python3 lab/seed.py --url http://localhost:8080 --email admin@example.com --password '...'
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# (vendor, hostname, sample file, lab management IP, collection method, username)
FIREWALLS = [
    ("cisco_asa", "edge-asa-01", "cisco-asa.cfg", "10.99.0.11", "auto", "dmz-readonly"),
    ("fortigate", "dmz-fgt-01", "fortigate.conf", "10.99.0.12", "auto", ""),
    ("paloalto", "core-pa-01", "paloalto.xml", "10.99.0.13", "auto", "dmz-readonly"),
    ("opnsense", "lab-opnsense-01", "pfsense.xml", "10.99.0.14", "auto", "dmz-readonly"),
    ("checkpoint", "cp-gw-01", "checkpoint.json", "10.99.0.15", "auto", "dmz-readonly"),
    ("iptables", "web-01-host-fw", "iptables.rules", "10.99.0.16", "http", "dmz-readonly"),
    ("nftables", "app-01-host-fw", "nftables.conf", "10.99.0.17", "http", "dmz-readonly"),
]
SCANS = [("nmap", "nmap-dmz.xml", None), ("nuclei", "nuclei-dmz.jsonl", None), ("trivy", "trivy-web.json", "172.20.10.10"),
         ("openvas", "openvas-report.xml", None), ("zap", "zap-report.json", None)]


class Api:
    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/") + "/api/v1"
        self.token: str | None = None

    def _send(self, method: str, path: str, data: bytes | None, ctype: str | None) -> object:
        req = urllib.request.Request(self.base + path, data=data, method=method)  # noqa: S310 - operator-supplied URL
        if ctype:
            req.add_header("Content-Type", ctype)
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310
                body = r.read()
        except urllib.error.HTTPError as e:
            raise SystemExit(f"{method} {path} -> {e.code}: {e.read().decode(errors='replace')}") from None
        return json.loads(body) if body else None

    def json(self, method: str, path: str, body: object | None = None) -> object:
        return self._send(method, path, json.dumps(body).encode() if body is not None else None, "application/json")

    def upload(self, path: str, fields: dict[str, str], filename: str, content: bytes) -> object:
        boundary = uuid.uuid4().hex
        parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items()]
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                     "Content-Type: application/octet-stream\r\n\r\n".encode() + content + b"\r\n")
        parts.append(f"--{boundary}--\r\n".encode())
        return self._send("POST", path, b"".join(parts), f"multipart/form-data; boundary={boundary}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://localhost:8080")
    ap.add_argument("--email", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--live", action="store_true", help="pull firewall configs live from the lab's seven firewall devices instead of uploading files")
    ap.add_argument("--fw-secret", default="lab-only-not-a-secret", help="secret of the lab firewall devices (LAB_FW_SECRET)")
    ap.add_argument("--scan", action="store_true", help="also start a real discovery scan of the lab networks (needs the lab compose file)")
    a = ap.parse_args()

    api = Api(a.url)
    api.token = api.json("POST", "/auth/login", {"email": a.email, "password": a.password})["access_token"]  # type: ignore[index]

    envs = api.json("GET", "/environments")
    env = next((e for e in envs if e["name"] == "DMZ Lab"), None)  # type: ignore[union-attr]
    if env is None:
        env = api.json("POST", "/environments", {"name": "DMZ Lab", "environment_type": "lab", "description": "Reproducible demo lab"})
    env_id = env["id"]  # type: ignore[index]
    print(f"environment  DMZ Lab {env_id}")

    zones = json.loads((ROOT / "samples/firewalls/zones.json").read_text())
    res = api.json("POST", "/topology/import", {"environment_id": env_id, **zones})
    print(f"topology     {res}")

    scopes = {s["name"]: s for s in api.json("GET", f"/scopes?environment_id={env_id}") if s["is_active"]}  # type: ignore[union-attr]
    scope = scopes.get("Lab DMZ networks") or api.json("POST", "/scopes", {
        "environment_id": env_id, "name": "Lab DMZ networks", "allowed_cidrs": ["172.20.10.0/24", "172.20.20.0/24"],
        "excluded_cidrs": ["172.20.10.1/32", "172.20.20.1/32"], "max_rate": 50,
        "authorization_reference": "Demo lab: owned by the operator",
    })
    api.json("POST", f"/scopes/{scope['id']}/approve")  # type: ignore[index]
    print("scope        approved for 172.20.10.0/24, 172.20.20.0/24 (gateways excluded)")

    existing = {f["hostname"]: f for f in api.json("GET", f"/firewalls?environment_id={env_id}")}  # type: ignore[union-attr]
    mgmt = None
    if a.live:
        if "lab-pfsense-01" in existing:  # renamed to lab-opnsense-01 when the lab gained live devices
            api.json("DELETE", f"/firewalls/{existing.pop('lab-pfsense-01')['id']}")
        mgmt = scopes.get("Lab firewall management") or api.json("POST", "/scopes", {
            "environment_id": env_id, "name": "Lab firewall management", "allowed_cidrs": ["10.99.0.0/24"],
            "excluded_cidrs": ["10.99.0.1/32"], "authorization_reference": "Demo lab: simulated devices owned by the operator",
        })
        api.json("POST", f"/scopes/{mgmt['id']}/approve")  # type: ignore[index]
        print("scope        approved for firewall management network 10.99.0.0/24")
    for vendor, host, fname, ip, method, user in FIREWALLS:
        fw = existing.get(host) or api.json("POST", "/firewalls", {"environment_id": env_id, "vendor": vendor, "hostname": host, "management_ip": ip})
        if a.live:
            url = f"http://{ip}:8443" + ("/config" if method == "http" else "")
            api.json("PUT", f"/firewalls/{fw['id']}/connection", {  # type: ignore[index]
                "url": url, "username": user, "secret": a.fw_secret, "method": method, "scope_id": mgmt["id"]})  # type: ignore[index]
            r = api.json("POST", f"/firewalls/{fw['id']}/collect")  # type: ignore[index]
            res = None
            for _ in range(30):  # the pull runs on the scanner worker
                d = api.json("GET", f"/firewalls/{fw['id']}")  # type: ignore[index]
                if d["last_collected_at"] or d["last_collection_error"]:  # type: ignore[index]
                    res = d["last_collection_error"] or f"pulled live from {url}, version {d['configuration_version']}"  # type: ignore[index]
                    break
                time.sleep(2)
            print(f"firewall     {host:<16} {vendor:<10} {res or r}")
        else:
            r = api.upload(f"/firewalls/{fw['id']}/configurations", {}, fname, (ROOT / "samples/firewalls" / fname).read_bytes())  # type: ignore[index]
            print(f"firewall     {host:<16} {vendor:<10} {r}")

    for plugin, fname, ip in SCANS:
        fields = {"environment_id": env_id, "plugin": plugin}
        if ip:
            fields["asset_ip"] = ip
        r = api.upload("/imports", fields, fname, (ROOT / "samples/scanners" / fname).read_bytes())
        print(f"import       {plugin:<8} {r}")

    print(f"analysis     {api.json('POST', '/analysis/run', {'environment_id': env_id})}")

    if a.scan:
        job = api.json("POST", "/discovery/jobs", {"environment_id": env_id, "scope_id": scope["id"],  # type: ignore[index]
                                                   "plugin": "nmap", "targets": ["172.20.10.0/24", "172.20.20.0/24"],
                                                   "options": {"profile": "discovery"}})
        print(f"scan         queued {job['id']}")  # type: ignore[index]
        for _ in range(60):
            time.sleep(5)
            j = api.json("GET", f"/discovery/jobs/{job['id']}")  # type: ignore[index]
            if j["status"] in {"completed", "failed", "cancelled"}:  # type: ignore[index]
                print(f"scan         {j['status']} {j['result_summary']} {j['error']}")  # type: ignore[index]
                break
    print(f"\nOpen {a.url} and choose the 'DMZ Lab' environment.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
