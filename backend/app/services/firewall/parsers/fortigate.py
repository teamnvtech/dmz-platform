"""Fortinet FortiGate (FortiOS) full-configuration backup parser."""

from __future__ import annotations

import ipaddress
import shlex
from typing import Any

from app.services.firewall.model import (
    MAX_GROUP_DEPTH,
    AddressSet,
    InterfaceInfo,
    ManagementAccess,
    NatRule,
    NormalizedRule,
    ParsedConfig,
    ServiceSpec,
    parse_port_token,
    unique_specs,
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser

PREDEFINED: dict[str, list[ServiceSpec]] = {
    "ALL": [ServiceSpec("any")],
    "ALL_TCP": [ServiceSpec("tcp")],
    "ALL_UDP": [ServiceSpec("udp")],
    "ALL_ICMP": [ServiceSpec("icmp")],
    "PING": [ServiceSpec("icmp")],
    "HTTP": [ServiceSpec("tcp", [(80, 80)])],
    "HTTPS": [ServiceSpec("tcp", [(443, 443)])],
    "SSH": [ServiceSpec("tcp", [(22, 22)])],
    "TELNET": [ServiceSpec("tcp", [(23, 23)])],
    "FTP": [ServiceSpec("tcp", [(21, 21)])],
    "SMTP": [ServiceSpec("tcp", [(25, 25)])],
    "SMTPS": [ServiceSpec("tcp", [(465, 465)])],
    "DNS": [ServiceSpec("udp", [(53, 53)]), ServiceSpec("tcp", [(53, 53)])],
    "NTP": [ServiceSpec("udp", [(123, 123)])],
    "RDP": [ServiceSpec("tcp", [(3389, 3389)])],
    "SAMBA": [ServiceSpec("tcp", [(139, 139)])],
    "SMB": [ServiceSpec("tcp", [(445, 445)])],
    "MYSQL": [ServiceSpec("tcp", [(3306, 3306)])],
    "MS-SQL": [ServiceSpec("tcp", [(1433, 1434)])],
    "SNMP": [ServiceSpec("udp", [(161, 162)])],
    "LDAP": [ServiceSpec("tcp", [(389, 389)])],
    "IMAP": [ServiceSpec("tcp", [(143, 143)])],
    "IMAPS": [ServiceSpec("tcp", [(993, 993)])],
    "POP3": [ServiceSpec("tcp", [(110, 110)])],
    "VNC": [ServiceSpec("tcp", [(5900, 5900)])],
}


def parse_tree(text: str) -> dict[str, Any]:
    """Parse FortiOS 'config/edit/set/next/end' blocks into nested dicts."""
    root: dict[str, Any] = {}
    stack: list[dict[str, Any]] = [root]
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = line.split()
        head = toks[0]
        if head == "config":
            node: dict[str, Any] = {}
            stack[-1].setdefault(" ".join(toks[1:]), node)
            stack.append(stack[-1][" ".join(toks[1:])])
        elif head == "edit":
            node = {}
            stack[-1][toks[1] if len(toks) > 1 else ""] = node
            stack.append(node)
        elif head in {"next", "end"}:
            if len(stack) > 1:
                stack.pop()
        elif head == "set" and len(toks) >= 2:
            stack[-1][toks[1]] = toks[2:]
        elif head == "unset" and len(toks) >= 2:
            stack[-1].pop(toks[1], None)
    return root


def _first(d: dict[str, Any], key: str, default: str = "") -> str:
    v = d.get(key)
    return v[0] if isinstance(v, list) and v else default


def _ports(spec: str) -> tuple[int, int]:
    dst = spec.split(":", 1)[0]
    return parse_port_token(dst)


class FortiGateParser(FirewallParser):
    vendor = "fortigate"
    display_name = "Fortinet FortiGate (FortiOS backup)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return "config firewall policy" in text

    def parse(self, text: str) -> ParsedConfig:
        if not self.sniff(text):
            raise ConfigParseError("not a FortiGate configuration (no 'config firewall policy')")
        tree = parse_tree(text)
        cfg = ParsedConfig(vendor=self.vendor)
        cfg.hostname = _first(tree.get("system global", {}), "hostname")
        addrs: dict[str, AddressSet] = {}
        for name, o in tree.get("firewall address", {}).items():
            a = AddressSet(labels=[name])
            if name == "all" or o.get("subnet") in (["0.0.0.0", "0.0.0.0"], ["0.0.0.0/0"]):
                addrs[name] = AddressSet.anything()
                continue
            typ = _first(o, "type", "ipmask")
            try:
                if typ == "ipmask" and "subnet" in o:
                    s = o["subnet"]
                    a.add_cidr(f"{s[0]}/{s[1]}" if len(s) > 1 else s[0])
                elif typ == "iprange":
                    for n in ipaddress.summarize_address_range(
                        ipaddress.ip_address(_first(o, "start-ip")), ipaddress.ip_address(_first(o, "end-ip"))
                    ):
                        a.add_cidr(str(n))
                else:
                    a.unresolved.append(f"{typ} address {name}")
            except ValueError:
                a.unresolved.append(name)
            addrs[name] = a
        addrs.setdefault("all", AddressSet.anything())
        groups = {n: o.get("member", []) for n, o in tree.get("firewall addrgrp", {}).items()}
        vips: dict[str, dict[str, Any]] = tree.get("firewall vip", {})
        for name, v in vips.items():
            mapped = AddressSet(labels=[name])
            for m in v.get("mappedip", []):
                try:
                    if "-" in m:
                        lo, hi = m.split("-")
                        for n in ipaddress.summarize_address_range(ipaddress.ip_address(lo), ipaddress.ip_address(hi)):
                            mapped.add_cidr(str(n))
                    else:
                        mapped.add_cidr(m)
                except ValueError:
                    mapped.unresolved.append(m)
            addrs[name] = mapped
            ext = AddressSet()
            try:
                ext.add_cidr(_first(v, "extip"))
            except ValueError:
                ext.unresolved.append(_first(v, "extip") or "extip")
            svcs: list[ServiceSpec] = []
            if _first(v, "portforward") == "enable":
                proto = _first(v, "protocol", "tcp")
                try:
                    svcs = [ServiceSpec(proto, [_ports(_first(v, "extport"))])]
                except ValueError:
                    svcs = [ServiceSpec(proto)]
            cfg.nat_rules.append(
                NatRule(f"vip {name}", "static", ext, mapped, svcs, interfaces=v.get("extintf", []), description=_first(v, "comment"))
            )

        addr_cache: dict[str, AddressSet] = {}
        stack: set[str] = set()

        def resolve(name: str, depth: int = 0) -> AddressSet:
            if name in addrs:
                return addrs[name]
            if name in addr_cache:
                return addr_cache[name].copy()
            if name in groups:
                out = AddressSet(labels=[name])
                if name in stack or depth > MAX_GROUP_DEPTH:
                    out.unresolved.append(f"{name} (circular or too deeply nested group)")
                    return out
                stack.add(name)
                for m in dict.fromkeys(groups[name]):
                    out.merge(resolve(m, depth + 1))
                stack.discard(name)
                addr_cache[name] = out
                return out.copy()
            return AddressSet(unresolved=[name], labels=[name])

        services: dict[str, list[ServiceSpec]] = dict(PREDEFINED)
        for name, o in tree.get("firewall service custom", {}).items():
            specs: list[ServiceSpec] = []
            for proto in ("tcp", "udp", "sctp"):
                rng = o.get(f"{proto}-portrange")
                if rng:
                    try:
                        specs.append(ServiceSpec(proto, [_ports(r) for r in rng]))
                    except ValueError:
                        specs.append(ServiceSpec(proto))
            if not specs:
                p = _first(o, "protocol", "TCP/UDP/SCTP").upper()
                specs = [ServiceSpec("icmp")] if p.startswith("ICMP") else [ServiceSpec("any")]
            services[name] = specs
        svc_groups = {n: o.get("member", []) for n, o in tree.get("firewall service group", {}).items()}

        svc_cache: dict[str, list[ServiceSpec]] = {}
        svc_stack: set[str] = set()

        def svc(name: str, unc: list[str], depth: int = 0) -> list[ServiceSpec]:
            if name in services:
                return services[name]
            if name in svc_cache:
                return svc_cache[name]
            if name in svc_groups:
                if name in svc_stack or depth > MAX_GROUP_DEPTH:
                    unc.append(f"service group {name} is circular or too deeply nested")
                    return []
                svc_stack.add(name)
                out = unique_specs([s for m in dict.fromkeys(svc_groups[name]) for s in svc(m, unc, depth + 1)])
                svc_stack.discard(name)
                svc_cache[name] = out
                return out
            unc.append(f"service {name} not defined in export")
            return []

        for ifname, o in tree.get("system interface", {}).items():
            info = InterfaceInfo(name=ifname, zone=_first(o, "role"))
            ip = o.get("ip", [])
            if len(ip) >= 2:
                try:
                    info.networks.append(ipaddress.ip_network(f"{ip[0]}/{ip[1]}", strict=False))
                except ValueError:
                    pass
            cfg.interfaces[ifname] = info
            access = set(o.get("allowaccess", []))
            trust = AddressSet()
            for adm in tree.get("system admin", {}).values():
                for k, val in adm.items():
                    if k.startswith("trusthost") and len(val) >= 2 and val[0] != "0.0.0.0":
                        trust.add_cidr(f"{val[0]}/{val[1]}")
            src = trust if trust.networks else AddressSet.anything()
            for proto in ("ssh", "telnet", "http", "https", "snmp"):
                if proto in access:
                    cfg.management.append(ManagementAccess(proto, src, ifname, f"allowaccess {' '.join(sorted(access))}"))

        zones = tree.get("system zone", {})

        def expand_if(names: list[str]) -> list[str]:
            out: list[str] = []
            for n in names:
                out.append(n)
                out += zones.get(n, {}).get("interface", [])
            return out

        for seq, (pid, p) in enumerate(tree.get("firewall policy", {}).items(), 1):
            unc: list[str] = []
            src = AddressSet(labels=[])
            for n in p.get("srcaddr", ["all"]):
                s = resolve(n)
                src.any |= s.any
                src.networks += s.networks
                src.unresolved += s.unresolved
                src.labels.append(n)
            dst = AddressSet(labels=[])
            for n in p.get("dstaddr", ["all"]):
                s = resolve(n)
                dst.any |= s.any
                dst.networks += s.networks
                dst.unresolved += s.unresolved
                dst.labels.append(n)
            specs = [s for n in p.get("service", ["ALL"]) for s in svc(n, unc)]
            if _first(p, "schedule", "always") != "always":
                unc.append(f"schedule '{_first(p, 'schedule')}' not evaluated")
            if p.get("internet-service") and _first(p, "internet-service") == "enable":
                unc.append("internet-service objects not evaluated")
            action = "allow" if _first(p, "action", "deny") == "accept" else "deny"
            cfg.rules.append(
                NormalizedRule(
                    rule_id=f"policy {pid}" + (f" ({_first(p, 'name')})" if p.get("name") else ""),
                    sequence=seq,
                    rule_set="firewall policy",
                    action=action,
                    source=src,
                    destination=dst,
                    services=[] if any(s.is_any for s in specs) else specs,
                    source_zones=expand_if(p.get("srcintf", [])),
                    destination_zones=expand_if(p.get("dstintf", [])),
                    enabled=_first(p, "status", "enable") != "disable",
                    logging=_first(p, "logtraffic", "utm") in {"all", "utm"},
                    description=_first(p, "comments"),
                    uncertainties=unc,
                    raw=f"edit {pid} " + " ".join(f"{k}={' '.join(v) if isinstance(v, list) else ''}" for k, v in p.items()),
                )
            )
        cfg.default_actions["firewall policy"] = "deny"
        return cfg
