#!/usr/bin/env python3
"""Range simulator: one small container that answers for a whole private range.

It makes real discovery scans of the load-test range possible without tens of
thousands of containers and without a single probe leaving the machine:

* the range is an *internal* Docker network (no route out);
* inside this container every address of the range is made local ("AnyIP":
  `ip route add local <cidr> dev lo`), so the kernel answers ARP and accepts
  connections for all of them;
* an nftables set holds the open (address, port) pairs of the same synthetic
  estate that `lab/loadtest.py generate` produces; everything else is refused
  with a TCP reset, exactly like a closed port on a real host;
* a tiny asyncio server gives each open port a plausible banner.

Standard library only. Needs NET_ADMIN and NET_BIND_SERVICE in its own network
namespace; it has no access to any other network.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import loadtest  # noqa: E402  (the generator is the single source of truth)

BANNERS = {
    "ssh": lambda prod, ver: f"SSH-2.0-{(prod or 'OpenSSH').replace(' ', '_')}_{ver or '9.6'}\r\n".encode(),
    "smtp": lambda prod, ver: b"220 mx.loadtest.example ESMTP Postfix\r\n",
    "submission": lambda prod, ver: b"220 mx.loadtest.example ESMTP Postfix\r\n",
    "telnet": lambda prod, ver: b"\xff\xfd\x18\r\nlogin: ",
    "mysql": lambda prod, ver: b"\x4a\x00\x00\x00\x0a" + (ver or "8.0.36").encode() + b"\x00",
}
HTTP_LIKE = {"http", "https", "http-proxy", "https-alt"}


def estate(cidr: str, seed: int) -> dict[tuple[str, int], tuple[str, str, str]]:
    """(ip, port) -> (service name, product, version) for the synthetic estate."""
    tmp = Path(tempfile.mkdtemp(prefix="rangesim-"))
    try:
        args = argparse.Namespace(cidr=cidr, seed=seed, count=0, vuln_rate=0.02, include_network_address=True, out=str(tmp))
        devnull = open(os.devnull, "w")  # noqa: SIM115
        stdout, sys.stdout = sys.stdout, devnull
        try:
            loadtest.generate(args)
        finally:
            sys.stdout = stdout
            devnull.close()
        out: dict[tuple[str, int], tuple[str, str, str]] = {}
        with (tmp / "assets.csv").open() as fh:
            for row in csv.DictReader(fh):
                for svc in filter(None, (s.strip() for s in row["services"].split(";"))):
                    port_proto, name, *rest = svc.split(" ")
                    version = rest[-1] if len(rest) > 1 else ""
                    product = " ".join(rest[:-1]) if len(rest) > 1 else " ".join(rest)
                    out[(row["ip_address"], int(port_proto.split("/")[0]))] = (name, product, version)
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def simulated_networks(cidr: str, reserved: str) -> list[ipaddress.IPv4Network]:
    net, res = ipaddress.ip_network(cidr), ipaddress.ip_network(reserved)
    if not res.subnet_of(net):
        return [net]
    return sorted(net.address_exclude(res))


def nft_ruleset(services: dict, nets: list[ipaddress.IPv4Network]) -> str:
    lines = ["table inet rangesim", "delete table inet rangesim", "table inet rangesim {", "  set sim { type ipv4_addr; flags interval;"]
    lines.append("    elements = { " + ", ".join(str(n) for n in nets) + " } }")
    lines.append("  set open { type ipv4_addr . inet_service;")
    items = [f"{ip} . {port}" for ip, port in services]
    lines.append("    elements = {")
    for i in range(0, len(items), 500):
        lines.append("      " + ", ".join(items[i : i + 500]) + ",")
    lines += ["    } }", "  chain input { type filter hook input priority 0; policy accept;"]
    # Stateless: only connection attempts (SYN without ACK) to a pair that is not open are refused.
    lines.append("    ip daddr @sim tcp flags & (fin|syn|rst|ack) == syn ip daddr . tcp dport != @open reject with tcp reset")
    lines.append("    ip daddr @sim meta l4proto udp reject")
    lines += ["  }", "}"]
    return "\n".join(lines) + "\n"


def run(cmd: list[str], **kw) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True, **kw)  # noqa: S603
    if res.returncode:
        sys.exit(f"{' '.join(cmd[:6])} failed: {res.stderr.strip()[:500]}")


async def serve(services: dict, ports: list[int]) -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ip, port = writer.get_extra_info("sockname")[:2]
            name, product, version = services.get((ip, port), ("", "", ""))
            if name in BANNERS:
                writer.write(BANNERS[name](product, version))
                await writer.drain()
            elif name in HTTP_LIKE and not name.startswith("https"):
                try:
                    await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
                except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                    pass
                server = f"{product.replace(' httpd', '').replace(' ', '-')}/{version}" if product else "httpd"
                body = b"load-test simulated host\n"
                head = f"HTTP/1.1 200 OK\r\nServer: {server}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                writer.write(head.encode() + body)
                await writer.drain()
            else:
                try:
                    await asyncio.wait_for(reader.read(64), 2)
                except TimeoutError:
                    pass
        except OSError:
            pass
        finally:
            writer.close()

    servers = [await asyncio.start_server(handle, "0.0.0.0", p, backlog=1024, reuse_address=True) for p in ports]  # noqa: S104
    print(f"rangesim ready: listening on {len(ports)} ports", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


def main() -> int:
    cidr = os.environ.get("SIM_CIDR", "10.50.0.0/16")
    reserved = os.environ.get("SIM_RESERVED", "10.50.255.240/28")  # real containers and the bridge live here
    seed = int(os.environ.get("SIM_SEED", "20261214"))
    services = estate(cidr, seed)
    nets = simulated_networks(cidr, reserved)
    services = {k: v for k, v in services.items() if any(ipaddress.ip_address(k[0]) in n for n in nets)}
    hosts = len({ip for ip, _ in services})
    print(f"rangesim: {hosts:,} simulated hosts, {len(services):,} open ports in {cidr} (not simulated: {reserved})", flush=True)
    if os.environ.get("SIM_DRY_RUN"):
        sys.stdout.write(nft_ruleset(dict(list(services.items())[:3]), nets))
        return 0
    for n in nets:
        run(["ip", "route", "replace", "local", str(n), "dev", "lo"])
    if os.environ.get("SIM_NO_FILTER"):  # every listening port then looks open on every address
        print("rangesim: SIM_NO_FILTER set, per-host port filtering is off", flush=True)
    else:
        rules = Path("/run/rangesim.nft")
        rules.write_text(nft_ruleset(services, nets))
        run(["nft", "-f", str(rules)])
    asyncio.run(serve(services, sorted({p for _, p in services})))
    return 0


if __name__ == "__main__":
    sys.exit(main())
