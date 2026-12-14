#!/usr/bin/env python3
"""Discovery load test: generate a large randomized asset population and push it
through the platform's real discovery ingest path (standard library only).

Nothing is scanned. The generator writes what a discovery scan of the range
*would* produce (Nmap XML, split per /19 like separate scan jobs, plus a few
scanner findings), and `run` imports it through the same API, parser, scope
filter and ingest code that a live scan uses, then times analysis and the
main read endpoints at that scale.

    python3 lab/loadtest.py generate --out /tmp/loadtest            # 65,535 assets in 10.50.0.0/16
    python3 lab/loadtest.py run --dir /tmp/loadtest --email admin@example.com --password '...'
    python3 lab/loadtest.py cleanup --email ... --password ...       # delete the Load Test environment
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import random
import sys
import time
from pathlib import Path
from xml.sax.saxutils import quoteattr

sys.path.insert(0, str(Path(__file__).resolve().parent))
from seed import Api  # noqa: E402

ENV_NAME = "Load Test"
# zone name, type, share of the range (in /19 blocks of a /16), trust
ZONES = [
    ("LT External DMZ", "external_dmz", (0, 2), 30),
    ("LT Application DMZ", "application_dmz", (2, 4), 40),
    ("LT Corporate LAN", "corporate_lan", (4, 7), 70),
    ("LT Database", "database", (7, 8), 90),
]
ROLES = {  # role -> (asset_type, hostname prefix, [(port, name, product, [versions])], OS choices)
    "web": ("server", "web", [(80, "http", "nginx", ["1.24.0", "1.26.2", "1.29.1"]), (443, "https", "nginx", ["1.24.0", "1.26.2", "1.29.1"]),
                              (8080, "http-proxy", "Apache httpd", ["2.4.49", "2.4.58", "2.4.62"])], ["Ubuntu 24.04", "Debian 12", "RHEL 9"]),
    "app": ("server", "app", [(8443, "https-alt", "Apache Tomcat", ["9.0.80", "10.1.30"]), (8080, "http-proxy", "Jetty", ["11.0.20", "12.0.9"]),
                              (22, "ssh", "OpenSSH", ["8.9p1", "9.6p1", "9.9p1"])], ["Ubuntu 22.04", "RHEL 8", "RHEL 9"]),
    "db": ("database", "db", [(5432, "postgresql", "PostgreSQL", ["13.14", "15.6", "17.2"]), (3306, "mysql", "MySQL", ["8.0.36", "8.4.2"]),
                              (1433, "ms-sql-s", "Microsoft SQL Server", ["2019", "2022"])], ["RHEL 9", "Windows Server 2022"]),
    "mail": ("server", "mx", [(25, "smtp", "Postfix smtpd", ["3.8.4"]), (587, "submission", "Postfix smtpd", ["3.8.4"]), (993, "imaps", "Dovecot", ["2.3.21"])], ["Debian 12"]),
    "win": ("workstation", "ws", [(135, "msrpc", "Microsoft Windows RPC", [""]), (445, "microsoft-ds", "", [""]), (3389, "ms-wbt-server", "Microsoft Terminal Services", [""])],
            ["Windows 11", "Windows 10", "Windows Server 2019"]),
    "net": ("network_device", "sw", [(22, "ssh", "Cisco SSH", ["2.0"]), (161, "snmp", "", [""]), (443, "https", "", [""])], ["Cisco IOS XE 17.9", "JunOS 23.2"]),
    "iot": ("iot", "cam", [(80, "http", "GoAhead WebServer", ["2.5.0"]), (554, "rtsp", "", [""]), (23, "telnet", "BusyBox telnetd", ["1.31"])], ["Linux 4.9 (embedded)"]),
}
ZONE_ROLES = {
    "external_dmz": ["web"] * 6 + ["mail", "app", "net"],
    "application_dmz": ["app"] * 6 + ["web", "db", "net"],
    "corporate_lan": ["win"] * 7 + ["net", "iot", "app"],
    "database": ["db"] * 8 + ["app", "net"],
}
VULNS = [  # (template id, title, severity, port, cve)
    ("CVE-2021-41773", "Apache 2.4.49 - Path Traversal and Remote Code Execution", "critical", 8080, "CVE-2021-41773"),
    ("tomcat-manager-default-login", "Apache Tomcat Manager - Default Login", "high", 8443, None),
    ("pg-weak-auth", "PostgreSQL weak authentication", "high", 5432, None),
    ("telnet-detect", "Telnet service exposed", "medium", 23, None),
    ("smb-signing-not-required", "SMB signing not required", "medium", 445, None),
]


def zone_of(net: ipaddress.IPv4Network, ip: ipaddress.IPv4Address) -> tuple[str, str]:
    block = (int(ip) - int(net.network_address)) * 8 // net.num_addresses
    for name, ztype, (lo, hi), _ in ZONES:
        if lo <= block < hi:
            return name, ztype
    raise AssertionError


def zone_cidrs(net: ipaddress.IPv4Network) -> dict[str, list[str]]:
    blocks = list(net.subnets(new_prefix=net.prefixlen + 3))
    return {name: [str(c) for c in ipaddress.collapse_addresses(blocks[lo:hi])] for name, _, (lo, hi), _ in ZONES}


def generate(a: argparse.Namespace) -> int:
    net = ipaddress.ip_network(a.cidr)
    rnd = random.Random(a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for old in list(out.glob("nmap-*.xml")) + list(out.glob("nuclei-*.jsonl")):
        old.unlink()
    hosts = list(net.hosts())  # every usable address: 65,534 in a /16 ...
    hosts.insert(0, net.network_address) if a.include_network_address else None
    if a.count and a.count < len(hosts):
        hosts = sorted(rnd.sample(hosts, a.count))
    chunks = {c: [] for c in net.subnets(new_prefix=min(32, net.prefixlen + 3))}
    n_services = n_vulns = 0
    with (out / "assets.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ip_address", "hostname", "asset_type", "operating_system", "zone", "mac_address", "business_criticality", "open_ports", "services"])
        for ip in hosts:
            zname, ztype = zone_of(net, ip)
            role = rnd.choice(ZONE_ROLES[ztype])
            atype, prefix, pool, oses = ROLES[role]
            svcs = sorted(rnd.sample(pool, rnd.randint(1, len(pool))))
            svcs = [(p, n, prod, rnd.choice(vers)) for p, n, prod, vers in svcs]
            o3, o4 = ip.packed[2], ip.packed[3]
            host = f"{prefix}-{o3:03d}-{o4:03d}.{ztype.replace('_', '-')}.loadtest.example"
            mac = "02:%02x:%02x:%02x:%02x:%02x" % (rnd.randrange(256), rnd.randrange(256), rnd.randrange(256), o3, o4)
            os_ = rnd.choice(oses)
            crit = {"database": 5, "application_dmz": 4, "external_dmz": 3, "corporate_lan": 2}[ztype]
            w.writerow([str(ip), host, atype, os_, zname, mac, crit, " ".join(f"{p}/tcp" for p, *_ in svcs),
                        "; ".join(f"{p}/tcp {n} {prod} {v}".strip() for p, n, prod, v in svcs)])
            vulns = [v for v in VULNS if any(p == v[3] for p, *_ in svcs) and rnd.random() < a.vuln_rate
                     and (v[0] != "CVE-2021-41773" or any(prod == "Apache httpd" and ver == "2.4.49" for _, _, prod, ver in svcs))]
            n_services += len(svcs)
            n_vulns += len(vulns)
            chunk = next(c for c in chunks if ip in c)
            chunks[chunk].append((str(ip), host, mac, os_, svcs, vulns))
    files = []
    for i, (cidr, rows) in enumerate(chunks.items()):
        if not rows:
            continue
        x = out / f"nmap-{i:02d}.xml"
        with x.open("w") as fh:
            fh.write(f'<?xml version="1.0"?>\n<nmaprun scanner="nmap" args="nmap -sT -sV {cidr} (synthetic load test)" version="7.95">\n')
            for ip, host, mac, os_, svcs, _ in rows:
                fh.write(f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><address addr="{mac}" addrtype="mac"/>'
                         f'<hostnames><hostname name={quoteattr(host)} type="PTR"/></hostnames><ports>')
                for p, n, prod, v in svcs:
                    fh.write(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name={quoteattr(n)} product={quoteattr(prod)} version={quoteattr(v)}/></port>')
                fh.write(f'</ports><os><osmatch name={quoteattr(os_)} accuracy="95"/></os></host>\n')
            fh.write("</nmaprun>\n")
        j = out / f"nuclei-{i:02d}.jsonl"
        with j.open("w") as fh:
            for ip, _host, _, _, _, vulns in rows:
                for tid, title, sev, port, cve in vulns:
                    info = {"name": title, "severity": sev, "classification": {"cve-id": [cve] if cve else []}}
                    fh.write(json.dumps({"template-id": tid, "info": info, "type": "http", "host": f"{ip}:{port}", "ip": ip, "port": str(port),
                                         "matched-at": f"{ip}:{port}"}) + "\n")
        files.append({"cidr": str(cidr), "hosts": len(rows), "nmap": x.name, "nuclei": j.name})
    manifest = {"cidr": str(net), "seed": a.seed, "assets": len(hosts), "services": n_services, "vulnerabilities": n_vulns,
                "zones": zone_cidrs(net), "files": files}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    size = sum(f.stat().st_size for f in out.iterdir()) / 1e6
    print(f"generated {len(hosts):,} assets, {n_services:,} services, {n_vulns:,} findings in {net} -> {out} ({size:.0f} MB, {len(files)} scan files)")
    print(f"asset list: {out / 'assets.csv'}")
    return 0


def timed(label: str, fn, results: list) -> object:
    t = time.perf_counter()
    try:
        out = fn()
        ok, err = True, ""
    except SystemExit as e:  # Api raises SystemExit on HTTP errors
        out, ok, err = None, False, str(e)[:300]
    dt = time.perf_counter() - t
    results.append({"step": label, "seconds": round(dt, 2), "ok": ok, "error": err})
    print(f"  {label:<46} {dt:8.2f}s  {'ok' if ok else 'FAILED ' + err}", flush=True)
    return out


def login(a: argparse.Namespace) -> Api:
    api = Api(a.url)
    api.token = api.json("POST", "/auth/login", {"email": a.email, "password": a.password})["access_token"]  # type: ignore[index]
    return api


def find_env(api: Api, name: str = ENV_NAME) -> dict | None:
    return next((e for e in api.json("GET", "/environments") if e["name"] == name), None)  # type: ignore[union-attr]


def run(a: argparse.Namespace) -> int:
    d = Path(a.dir)
    man = json.loads((d / "manifest.json").read_text())
    api = login(a)
    creds = {"email": a.email, "password": a.password}
    env = find_env(api, a.environment)
    if env is None:
        if a.environment != ENV_NAME:
            sys.exit(f'Environment "{a.environment}" does not exist; create it first (lab/seed.py creates "DMZ Lab")')
        env = api.json("POST", "/environments", {"name": ENV_NAME, "environment_type": "lab", "description": f"Synthetic load test, {man['assets']:,} assets"})
    env_id = env["id"]  # type: ignore[index]
    # Reuse the environment's Internet zone when it has one (e.g. the DMZ Lab), otherwise add one.
    internet = next((z for z in api.json("GET", f"/zones?environment_id={env_id}") if z["zone_type"] == "internet"), None)  # type: ignore[union-attr]
    wan = "wan"
    zones = [{"name": n, "zone_type": t, "cidrs": man["zones"][n], "aliases": [f"lt-{n.split()[1].lower()}"], "trust_level": tr} for n, t, _, tr in ZONES]
    if internet is None:
        zones.insert(0, {"name": "LT Internet", "zone_type": "internet", "cidrs": [], "aliases": [wan], "trust_level": 0})
    elif internet.get("firewall_aliases"):
        wan = internet["firewall_aliases"][0]
    api.json("POST", "/topology/import", {"environment_id": env_id, "zones": zones})
    net = ipaddress.ip_network(man["cidr"])
    ext, app, corp, dbz = (man["zones"][n][0] for n, *_ in ZONES)
    rules = f"""*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -i {wan} -d {ext} -p tcp -m multiport --dports 80,443,8080 -m comment --comment "public web" -j ACCEPT
-A FORWARD -s {ext} -d {app} -p tcp -m multiport --dports 8443,8080 -m comment --comment "web to app" -j ACCEPT
-A FORWARD -s {app} -d {dbz} -p tcp -m multiport --dports 5432,3306,1433 -m comment --comment "app to db" -j ACCEPT
-A FORWARD -s {corp} -d {net} -j ACCEPT
COMMIT
"""
    results: list = []
    print(f"Load test: {man['assets']:,} assets, {man['services']:,} services, {man['vulnerabilities']:,} findings in {man['cidr']}")
    t0 = time.perf_counter()
    for f in man["files"]:
        def up(plugin: str, name: str) -> object:
            api.token = Api.json(api, "POST", "/auth/login", creds)["access_token"]  # type: ignore[index]  # tokens are short-lived
            return api.upload("/imports", {"environment_id": env_id, "plugin": plugin, "analyze": "false"}, name, (d / name).read_bytes())
        timed(f"discovery import {f['cidr']} ({f['hosts']:,} hosts)", lambda f=f: up("nmap", f["nmap"]), results)
    ingest_s = time.perf_counter() - t0
    for f in man["files"]:
        if (d / f["nuclei"]).stat().st_size:
            timed(f"findings import {f['cidr']}", lambda f=f: api.upload("/imports", {"environment_id": env_id, "plugin": "nuclei", "analyze": "false"}, f["nuclei"], (d / f["nuclei"]).read_bytes()), results)
    api.token = api.json("POST", "/auth/login", creds)["access_token"]  # type: ignore[index]
    fws = {f["hostname"]: f for f in api.json("GET", f"/firewalls?environment_id={env_id}")}  # type: ignore[union-attr]
    fw = fws.get("lt-core-fw") or api.json("POST", "/firewalls", {"environment_id": env_id, "vendor": "iptables", "hostname": "lt-core-fw"})
    timed("firewall import + rule analysis", lambda: api.upload(f"/firewalls/{fw['id']}/configurations", {}, "lt.rules", rules.encode()), results)  # type: ignore[index]
    timed("correlation analysis (attack paths, scoring)", lambda: api.json("POST", "/analysis/run", {"environment_id": env_id}), results)
    q = f"environment_id={env_id}"
    total = timed("assets: first page (50)", lambda: api.json("GET", f"/assets?{q}&limit=50"), results)
    timed("assets: deep page (offset 60,000)", lambda: api.json("GET", f"/assets?{q}&limit=50&offset=60000"), results)
    timed("assets: search by hostname", lambda: api.json("GET", f"/assets?{q}&q=db-250&limit=50"), results)
    timed("dashboard summary", lambda: api.json("GET", f"/dashboard/summary?{q}"), results)
    timed("dashboard exposure by zone", lambda: api.json("GET", f"/dashboard/exposure?{q}"), results)
    timed("findings: first page", lambda: api.json("GET", f"/findings?{q}&limit=50"), results)
    timed("topology", lambda: api.json("GET", f"/topology?{q}"), results)
    timed("risk scenarios", lambda: api.json("GET", f"/risk/scenarios?{q}"), results)
    rep = timed("inventory report (CSV)", lambda: api.json("POST", "/reports", {"environment_id": env_id, "report_type": "inventory", "format": "csv"}), results)
    stored = (total or {}).get("total")  # type: ignore[union-attr]
    summary = {"assets_generated": man["assets"], "assets_stored": stored, "ingest_seconds": round(ingest_s, 1),
               "assets_per_second": round(man["assets"] / ingest_s) if ingest_s else None, "failed_steps": [r["step"] for r in results if not r["ok"]],
               "steps": results, "report_id": (rep or {}).get("id")}  # type: ignore[union-attr]
    (d / "results.json").write_text(json.dumps(summary, indent=2))
    shared = a.environment != ENV_NAME
    print(f"\n{'environment now holds' if shared else 'stored'} {stored:,} {'assets, load test generated' if shared else 'of'} {man['assets']:,}{'' if shared else ' assets'}; ingest {ingest_s:.0f}s ({summary['assets_per_second']} assets/s); "
          f"{len(summary['failed_steps'])} failed steps. Results: {d / 'results.json'}")
    return 1 if summary["failed_steps"] or (stored < man["assets"] if shared else stored != man["assets"]) else 0


def cleanup(a: argparse.Namespace) -> int:
    api = login(a)
    env = find_env(api, a.environment)
    if env is None:
        print(f'No "{a.environment}" environment; nothing to remove')
        return 0
    if a.environment == ENV_NAME:
        api.json("DELETE", f"/environments/{env['id']}")
        print("deleted the Load Test environment and everything in it")
        return 0
    # Shared environment: remove only what the load test added.
    env_id = env["id"]
    out = api.json("POST", "/assets/bulk-delete", {"environment_id": env_id, "cidr": a.cidr})
    for fw in api.json("GET", f"/firewalls?environment_id={env_id}"):  # type: ignore[union-attr]
        if fw["hostname"] == "lt-core-fw":
            api.json("DELETE", f"/firewalls/{fw['id']}")
    names = {n for n, *_ in ZONES} | {"LT Internet"}
    for z in api.json("GET", f"/zones?environment_id={env_id}"):  # type: ignore[union-attr]
        if z["name"] in names:
            api.json("DELETE", f"/zones/{z['id']}")
    api.json("POST", "/analysis/run", {"environment_id": env_id})
    print(f'removed {out["deleted"]:,} load-test assets in {a.cidr}, the lt-core-fw firewall and the LT zones from "{a.environment}"')  # type: ignore[index]
    return 0


def scope(a: argparse.Namespace) -> int:
    """Create and approve a scan scope for the load-test range. Only do this when the
    range is the local simulation (lab/docker-compose.loadtest.yml): approving a range
    that is not attached locally lets scans leave this machine."""
    api = login(a)
    env = find_env(api, a.environment)
    if env is None:
        sys.exit(f'Environment "{a.environment}" does not exist')
    name = "Load test range (local simulation)"
    scopes = api.json("GET", f"/scopes?environment_id={env['id']}")
    row = next((s for s in scopes if s["name"] == name), None)  # type: ignore[union-attr]
    if row is None:
        row = api.json("POST", "/scopes", {"environment_id": env["id"], "name": name, "allowed_cidrs": [a.cidr], "max_rate": a.max_rate,
                                           "authorization_reference": "LOADTEST-LOCAL-SIM"})
    if not row.get("approved_at"):  # type: ignore[union-attr]
        api.json("POST", f"/scopes/{row['id']}/approve")  # type: ignore[index]
    print(f'scope "{name}" for {a.cidr} is approved in "{a.environment}" (max {a.max_rate} packets/s)')
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--cidr", default="10.50.0.0/16", help="private range to populate (not scanned)")
    g.add_argument("--count", type=int, default=0, help="random subset size; default: every address in the range")
    g.add_argument("--seed", type=int, default=20261214)
    g.add_argument("--vuln-rate", type=float, default=0.02, help="chance that a matching service has a finding")
    g.add_argument("--include-network-address", action="store_true", default=True, help="also use the .0.0 address (65,535 assets in a /16)")
    g.add_argument("--out", default="loadtest-data")
    for name in ("run", "cleanup", "scope"):
        r = sub.add_parser(name)
        r.add_argument("--url", default="http://localhost:8080")
        r.add_argument("--email", required=True)
        r.add_argument("--password", required=True)
        r.add_argument("--environment", default=ENV_NAME, help='environment to load into; default is a separate "Load Test" environment')
        if name in ("cleanup", "scope"):
            r.add_argument("--cidr", default="10.50.0.0/16", help="the load-test range")
        if name == "scope":
            r.add_argument("--max-rate", type=int, default=10000, help="packets per second allowed for scans of the range")
        if name == "run":
            r.add_argument("--dir", default="loadtest-data")
    a = ap.parse_args()
    return {"generate": generate, "run": run, "cleanup": cleanup, "scope": scope}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
