"""Cisco ASA / Firepower (ASA-syntax) running-config parser."""

from __future__ import annotations

import ipaddress
import re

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
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser

PORT_OPS = {"eq", "range", "lt", "gt", "neq"}


def _mask_to_cidr(ip: str, mask: str) -> str:
    return str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))


class _Ctx:
    def __init__(self) -> None:
        self.net_objects: dict[str, AddressSet] = {}
        self.net_groups: dict[str, list[tuple[str, str]]] = {}
        self.svc_groups: dict[str, tuple[str | None, list[ServiceSpec]]] = {}
        self.svc_objects: dict[str, ServiceSpec] = {}
        self.iface_nets: dict[str, AddressSet] = {}
        self._group_cache: dict[str, AddressSet] = {}
        self._group_stack: set[str] = set()

    def resolve_group(self, name: str, depth: int = 0) -> AddressSet:
        """Expand a network object-group. Results are memoized and circular or
        excessively deep references become uncertainty, so a crafted config
        cannot make expansion exponential."""
        if name in self._group_cache:
            return self._group_cache[name].copy()
        out = AddressSet(labels=[name])
        if name not in self.net_groups:
            out.unresolved.append(f"object-group {name}")
            return out
        if name in self._group_stack or depth > MAX_GROUP_DEPTH:
            out.unresolved.append(f"object-group {name} (circular or too deeply nested)")
            return out
        self._group_stack.add(name)
        for kind, val in dict.fromkeys(self.net_groups[name]):
            sub = (
                self.resolve_group(val, depth + 1)
                if kind == "group"
                else (self.net_objects.get(val) or AddressSet(unresolved=[f"object {val}"]))
                if kind == "object"
                else AddressSet.of(val)
            )
            out.merge(sub)
        self._group_stack.discard(name)
        self._group_cache[name] = out
        return out.copy()


def _take_addr(toks: list[str], i: int, ctx: _Ctx) -> tuple[AddressSet, int]:
    t = toks[i]
    if t in {"any", "any4", "any6"}:
        return AddressSet.anything(), i + 1
    if t == "host":
        return AddressSet.of(toks[i + 1]), i + 2
    if t == "object":
        obj = ctx.net_objects.get(toks[i + 1])
        if obj is None:
            return AddressSet(unresolved=[f"object {toks[i + 1]}"], labels=[toks[i + 1]]), i + 2
        return AddressSet(obj.any, list(obj.networks), list(obj.unresolved), [toks[i + 1]]), i + 2
    if t == "object-group":
        return ctx.resolve_group(toks[i + 1]), i + 2
    if t == "interface":
        a = ctx.iface_nets.get(toks[i + 1]) or AddressSet(unresolved=[f"interface {toks[i + 1]}"])
        return a, i + 2
    try:
        if "/" in t:
            return AddressSet.of(t), i + 1
        return AddressSet.of(_mask_to_cidr(t, toks[i + 1])), i + 2
    except (ValueError, IndexError):
        return AddressSet(unresolved=[t]), i + 1


def _take_ports(toks: list[str], i: int, proto: str, unc: list[str]) -> tuple[list[tuple[int, int]] | None, int]:
    if i >= len(toks) or toks[i] not in PORT_OPS:
        return None, i
    op = toks[i]
    try:
        if op == "eq":
            return [parse_port_token(toks[i + 1])], i + 2
        if op == "range":
            return [(parse_port_token(toks[i + 1])[0], parse_port_token(toks[i + 2])[0])], i + 3
        if op == "lt":
            return [(1, parse_port_token(toks[i + 1])[0] - 1)], i + 2
        if op == "gt":
            return [(parse_port_token(toks[i + 1])[0] + 1, 65535)], i + 2
    except ValueError:
        unc.append(f"unknown port name {toks[i + 1]!r}")
        return [], i + 2
    unc.append("'neq' port operator modelled as any port")
    return [], i + 2


class CiscoAsaParser(FirewallParser):
    vendor = "cisco_asa"
    display_name = "Cisco ASA / Firepower (ASA syntax)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return bool(re.search(r"^access-list \S+ (extended|line)", text, re.M)) or "ASA Version" in text

    def parse(self, text: str) -> ParsedConfig:
        if not self.sniff(text):
            raise ConfigParseError("not a Cisco ASA running-config")
        cfg = ParsedConfig(vendor=self.vendor)
        ctx = _Ctx()
        lines = text.splitlines()
        # pass 1: objects, interfaces
        cur: tuple[str, str] | None = None
        cur_iface: InterfaceInfo | None = None
        obj_nat: list[tuple[str, str]] = []
        for raw in lines:
            line = raw.rstrip()
            toks = line.split()
            if not toks:
                continue
            if not line.startswith(" "):
                cur, cur_iface = None, None
                if toks[0] == "hostname" and len(toks) > 1:
                    cfg.hostname = toks[1]
                elif toks[:2] == ["object", "network"]:
                    cur = ("netobj", toks[2])
                    ctx.net_objects[toks[2]] = AddressSet(labels=[toks[2]])
                elif toks[:2] == ["object-group", "network"]:
                    cur = ("netgrp", toks[2])
                    ctx.net_groups[toks[2]] = []
                elif toks[:2] == ["object-group", "service"]:
                    cur = ("svcgrp", toks[2])
                    ctx.svc_groups[toks[2]] = (toks[3] if len(toks) > 3 else None, [])
                elif toks[:2] == ["object", "service"]:
                    cur = ("svcobj", toks[2])
                elif toks[0] == "interface":
                    cur_iface = InterfaceInfo(name=toks[1])
                elif toks[0] == "logging" and len(toks) > 1 and toks[1] == "enable":
                    cfg.global_logging = True
                continue
            if cur_iface is not None:
                if toks[0] == "nameif":
                    cur_iface.name = toks[1]
                    cfg.interfaces[toks[1]] = cur_iface
                elif toks[0] == "security-level":
                    cur_iface.security_level = int(toks[1])
                elif toks[:2] == ["ip", "address"] and len(toks) >= 4:
                    try:
                        cur_iface.networks.append(ipaddress.ip_network(_mask_to_cidr(toks[2], toks[3])))
                    except ValueError:
                        pass
                continue
            if cur is None:
                continue
            kind, name = cur
            if kind == "netobj":
                o = ctx.net_objects[name]
                try:
                    if toks[0] == "host":
                        o.add_cidr(toks[1])
                    elif toks[0] == "subnet":
                        o.add_cidr(_mask_to_cidr(toks[1], toks[2]) if "/" not in toks[1] else toks[1])
                    elif toks[0] == "range":
                        for n in ipaddress.summarize_address_range(ipaddress.ip_address(toks[1]), ipaddress.ip_address(toks[2])):
                            o.add_cidr(str(n))
                    elif toks[0] == "fqdn":
                        o.unresolved.append(f"fqdn {toks[-1]}")
                    elif toks[0] == "nat":
                        obj_nat.append((name, line.strip()))
                except (ValueError, IndexError):
                    o.unresolved.append(line.strip())
            elif kind == "netgrp":
                g = ctx.net_groups[name]
                if toks[0] == "network-object":
                    if toks[1] == "host":
                        g.append(("cidr", toks[2]))
                    elif toks[1] == "object":
                        g.append(("object", toks[2]))
                    else:
                        try:
                            g.append(("cidr", _mask_to_cidr(toks[1], toks[2]) if len(toks) > 2 else toks[1]))
                        except ValueError:
                            g.append(("object", toks[1]))
                elif toks[0] == "group-object":
                    g.append(("group", toks[1]))
            elif kind == "svcgrp":
                proto, specs = ctx.svc_groups[name]
                unc: list[str] = []
                if toks[0] == "port-object":
                    ports, _ = _take_ports(toks, 1, proto or "tcp", unc)
                    for p in proto.split("-") if proto else ["tcp"]:
                        specs.append(ServiceSpec(p, ports or []))
                elif toks[0] == "service-object":
                    p = toks[1]
                    if p == "object":
                        so = ctx.svc_objects.get(toks[2])
                        specs.append(so or ServiceSpec("any"))
                        continue
                    j = 2
                    if j < len(toks) and toks[j] == "destination":
                        j += 1
                    ports, _ = _take_ports(toks, j, p, unc)
                    specs.append(ServiceSpec("any" if p == "ip" else p, ports or []))
            elif kind == "svcobj" and toks[0] == "service":
                p = toks[1]
                j = toks.index("destination") + 1 if "destination" in toks else 2
                ports, _ = _take_ports(toks, j, p, [])
                ctx.svc_objects[name] = ServiceSpec("any" if p == "ip" else p, ports or [])
        for name, info in cfg.interfaces.items():
            ctx.iface_nets[name] = AddressSet(networks=list(info.networks), labels=[f"interface {name}"])
        if cfg.global_logging is None:
            cfg.global_logging = False

        # pass 2: access-groups, ACLs, mgmt, nat
        bindings: dict[str, list[str]] = {}
        for raw in lines:
            toks = raw.split()
            if toks[:1] == ["access-group"] and len(toks) >= 3:
                if toks[2] == "global":
                    bindings.setdefault(toks[1], [])
                elif len(toks) >= 5:
                    bindings.setdefault(toks[1], []).append(toks[4])
        seq = 0
        remark: list[str] = []
        counters: dict[str, int] = {}
        for lineno, raw in enumerate(lines, 1):
            toks = raw.split()
            if not toks:
                continue
            if toks[0] in {"ssh", "telnet", "http"} and len(toks) == 4 and not toks[1].isalpha():
                try:
                    srcs = AddressSet.of(_mask_to_cidr(toks[1], toks[2]))
                    if srcs.networks[0].prefixlen == 0:
                        srcs = AddressSet.anything()
                except ValueError:
                    continue
                proto = {"http": "https"}.get(toks[0], toks[0])
                cfg.management.append(ManagementAccess(proto, srcs, toks[3], raw.strip()))
                continue
            if toks[0] == "nat" and "source" in toks:
                cfg.warnings.append(f"line {lineno}: twice-NAT not evaluated: {raw.strip()}")
                continue
            if toks[0] != "access-list" or len(toks) < 4:
                continue
            acl = toks[1]
            i = 2
            if toks[i] == "line":
                i += 2
            if toks[i] == "remark":
                remark.append(" ".join(toks[i + 1 :]))
                continue
            if toks[i] == "standard":
                cfg.warnings.append(f"line {lineno}: standard ACL ignored")
                continue
            if toks[i] != "extended":
                continue
            i += 1
            action = "allow" if toks[i] == "permit" else "deny"
            i += 1
            unc: list[str] = []
            services: list[ServiceSpec]
            proto_tok = toks[i]
            if proto_tok in {"object-group", "object"}:
                name = toks[i + 1]
                if proto_tok == "object-group":
                    services = list(ctx.svc_groups.get(name, (None, []))[1])
                    if name not in ctx.svc_groups:
                        unc.append(f"service group {name} not found")
                else:
                    so = ctx.svc_objects.get(name)
                    services = [so] if so else []
                    if not so:
                        unc.append(f"service object {name} not found")
                proto = "group"
                i += 2
            else:
                proto = proto_tok
                services = [] if proto == "ip" else [ServiceSpec(proto)]
                i += 1
            try:
                src, i = _take_addr(toks, i, ctx)
                sp, i = _take_ports(toks, i, proto, unc)
                if sp:
                    unc.append("source-port restriction ignored (treated as any source port)")
                dst, i = _take_addr(toks, i, ctx)
                dp, i = _take_ports(toks, i, proto, unc)
            except IndexError:
                cfg.warnings.append(f"line {lineno}: could not parse ACE: {raw.strip()}")
                remark = []
                continue
            if i < len(toks) and toks[i] == "object-group" and proto in {"tcp", "udp", "tcp-udp"}:
                grp = ctx.svc_groups.get(toks[i + 1])
                dp = [pr for s in (grp[1] if grp else []) for pr in s.ports]
                if not grp:
                    unc.append(f"port group {toks[i + 1]} not found")
                i += 2
            if dp and services and proto != "group":
                services = [ServiceSpec(p, dp) for p in (["tcp", "udp"] if proto == "tcp-udp" else [proto])]
            rest = toks[i:]
            enabled = "inactive" not in rest
            if "time-range" in rest:
                unc.append("time-range restricted rule; schedule not evaluated")
            seq += 1
            counters[acl] = counters.get(acl, 0) + 1
            cfg.rules.append(
                NormalizedRule(
                    rule_id=f"{acl}#{counters[acl]}",
                    sequence=seq,
                    rule_set=acl,
                    action=action,
                    source=src,
                    destination=dst,
                    services=services,
                    source_zones=bindings.get(acl, []),
                    enabled=enabled,
                    logging="log" in rest,
                    description=" ".join(remark),
                    uncertainties=unc,
                    raw=raw.strip(),
                )
            )
            remark = []
        for acl in bindings:
            cfg.default_actions.setdefault(acl, "deny")
        for name, line in obj_nat:
            m = re.match(r"nat \((\S+),(\S+)\) (static|dynamic) (\S+)(?: service (tcp|udp) (\S+) (\S+))?", line)
            if not m:
                cfg.warnings.append(f"object {name}: NAT statement not understood: {line}")
                continue
            real = ctx.net_objects.get(name, AddressSet(unresolved=[name]))
            mapped_tok = m.group(4)
            mapped = AddressSet()
            try:
                mapped.add_cidr(mapped_tok)
            except ValueError:
                mapped = (
                    ctx.net_objects.get(mapped_tok)
                    or (ctx.iface_nets.get(m.group(2)) if mapped_tok == "interface" else None)
                    or AddressSet(unresolved=[mapped_tok])
                )
            svcs = []
            if m.group(5):
                try:
                    svcs = [ServiceSpec(m.group(5), [parse_port_token(m.group(7))])]
                except ValueError:
                    svcs = [ServiceSpec(m.group(5))]
            if m.group(3) == "static":
                cfg.nat_rules.append(NatRule(f"object {name}", "static", mapped, real, svcs, interfaces=[m.group(1), m.group(2)], raw=line))
        return cfg
