"""Check Point access policy parser for the documented Management API JSON
output of ``show access-rulebase ... details-level full use-object-dictionary true``."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from app.services.firewall.model import (
    MAX_GROUP_DEPTH,
    AddressSet,
    NormalizedRule,
    ParsedConfig,
    ServiceSpec,
    parse_port_token,
    unique_specs,
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser


class CheckPointParser(FirewallParser):
    vendor = "checkpoint"
    display_name = "Check Point (Management API access-rulebase JSON)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return text.lstrip().startswith("{") and '"objects-dictionary"' in text and '"rulebase"' in text

    def parse(self, text: str) -> ParsedConfig:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigParseError(f"invalid JSON: {exc}") from exc
        if "rulebase" not in data or "objects-dictionary" not in data:
            raise ConfigParseError("expected 'rulebase' and 'objects-dictionary' keys")
        objs: dict[str, dict[str, Any]] = {o["uid"]: o for o in data["objects-dictionary"] if "uid" in o}
        cfg = ParsedConfig(vendor=self.vendor, hostname=data.get("name", ""))
        layer = data.get("name", "Network")

        def obj(ref: Any) -> dict[str, Any]:
            return ref if isinstance(ref, dict) else objs.get(ref, {"name": str(ref), "type": "unknown"})

        addr_cache: dict[str, AddressSet] = {}
        addr_stack: set[str] = set()

        def addrs(refs: list[Any], depth: int = 0) -> AddressSet:
            out = AddressSet()
            for r in refs:
                o = obj(r)
                t, name = o.get("type", ""), o.get("name", "?")
                out.labels.append(name)
                try:
                    if t == "CpmiAnyObject":
                        out.any = True
                    elif t == "host":
                        out.add_cidr(o["ipv4-address"], name)
                    elif t == "network":
                        out.add_cidr(f"{o['subnet4']}/{o['mask-length4']}", name)
                    elif t == "address-range":
                        for n in ipaddress.summarize_address_range(
                            ipaddress.ip_address(o["ipv4-address-first"]), ipaddress.ip_address(o["ipv4-address-last"])
                        ):
                            out.add_cidr(str(n), name)
                    elif t == "group":
                        key = str(o.get("uid") or name)
                        if key in addr_stack or depth > MAX_GROUP_DEPTH:
                            out.unresolved.append(f"group {name} (circular or too deeply nested)")
                        else:
                            if key not in addr_cache:
                                addr_stack.add(key)
                                addr_cache[key] = addrs(o.get("members", []), depth + 1)
                                addr_stack.discard(key)
                            out.merge(addr_cache[key])
                    else:
                        out.unresolved.append(f"{t} {name}")
                except (KeyError, ValueError):
                    out.unresolved.append(name)
            return out

        svc_cache: dict[str, list[ServiceSpec]] = {}
        svc_stack: set[str] = set()

        def services(refs: list[Any], unc: list[str], depth: int = 0) -> list[ServiceSpec]:
            out: list[ServiceSpec] = []
            for r in refs:
                o = obj(r)
                t = o.get("type", "")
                if t == "CpmiAnyObject":
                    return [ServiceSpec("any")]
                if t in {"service-tcp", "service-udp"}:
                    port = str(o.get("port", ""))
                    proto = t.split("-")[1]
                    try:
                        if port.startswith(">"):
                            rng = (int(port[1:]) + 1, 65535)
                        elif port.startswith("<"):
                            rng = (1, int(port[1:]) - 1)
                        else:
                            rng = parse_port_token(port)
                        out.append(ServiceSpec(proto, [rng], o.get("name", "")))
                    except ValueError:
                        out.append(ServiceSpec(proto))
                        unc.append(f"port expression {port!r} not understood")
                elif t == "service-icmp":
                    out.append(ServiceSpec("icmp"))
                elif t == "service-group":
                    key = str(o.get("uid") or o.get("name"))
                    if key in svc_stack or depth > MAX_GROUP_DEPTH:
                        unc.append(f"service group {o.get('name')} is circular or too deeply nested")
                        continue
                    if key not in svc_cache:
                        svc_stack.add(key)
                        svc_cache[key] = unique_specs(services(o.get("members", []), unc, depth + 1))
                        svc_stack.discard(key)
                    out += svc_cache[key]
                else:
                    unc.append(f"service type {t} ({o.get('name')}) not modelled")
            return out

        seq = 0

        def walk(items: list[dict[str, Any]], section: str) -> None:
            nonlocal seq
            for it in items:
                if it.get("type") == "access-section":
                    walk(it.get("rulebase", []), it.get("name", section))
                    continue
                if it.get("type") != "access-rule":
                    continue
                seq += 1
                unc: list[str] = []
                if it.get("source-negate") or it.get("destination-negate") or it.get("service-negate"):
                    unc.append("negated cell not modelled")
                if it.get("inline-layer"):
                    unc.append("inline layer not evaluated")
                action = obj(it.get("action")).get("name", "Drop")
                track = obj((it.get("track") or {}).get("type")).get("name", "None")
                specs = services(it.get("service", []), unc)
                hits = (it.get("hits") or {}).get("value")
                cfg.rules.append(
                    NormalizedRule(
                        rule_id=f"{it.get('rule-number', seq)}" + (f" ({it['name']})" if it.get("name") else ""),
                        sequence=seq,
                        rule_set=layer,
                        action="allow" if action == "Accept" else "deny",
                        source=addrs(it.get("source", [])),
                        destination=addrs(it.get("destination", [])),
                        services=[] if any(s.is_any for s in specs) else specs,
                        enabled=it.get("enabled", True),
                        logging=track not in {"None", ""},
                        description=it.get("comments", "") or "",
                        hit_count=hits,
                        uncertainties=unc,
                        raw=json.dumps(it)[:2000],
                    )
                )

        walk(data["rulebase"], layer)
        cfg.default_actions[layer] = "deny"  # Check Point cleanup rule semantics: implicit drop
        cfg.warnings.append("NAT policy and gateway topology are not part of the access-rulebase export")
        return cfg
