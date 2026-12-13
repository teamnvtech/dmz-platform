"""Linux nftables parser for ``nft list ruleset`` text output (inet/ip
families, filter chains with hook policies, common match expressions and
dnat). Unsupported expressions become per-rule uncertainties."""

from __future__ import annotations

import re

from app.services.firewall.model import (
    AddressSet,
    NatRule,
    NormalizedRule,
    ParsedConfig,
    ServiceSpec,
    parse_port_token,
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser

_SET = re.compile(r"\{([^}]*)\}")
_KNOWN = re.compile(
    r"^(ip6? (saddr|daddr)|iifname|oifname|iif|oif|tcp dport|udp dport|meta l4proto|ip protocol|ct state|"
    r"counter|log|accept|drop|reject|comment|dnat|jump|goto|return|limit|th dport)"
)


def _values(expr: str) -> list[str]:
    m = _SET.match(expr.strip())
    if m:
        return [v.strip().strip('"') for v in m.group(1).split(",") if v.strip()]
    return [v.strip('"') for v in expr.strip().split()[0].split(",")]


def _take(rule: str, key: str) -> tuple[list[str] | None, bool]:
    pat = re.compile(re.escape(key) + r"\s+(!=\s*)?(\{[^}]*\}|\S+)")
    m = pat.search(rule)
    if not m:
        return None, False
    return _values(m.group(2)), bool(m.group(1))


class NftablesParser(FirewallParser):
    vendor = "nftables"
    display_name = "Linux nftables (nft list ruleset)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return bool(re.search(r"^\s*table (inet|ip|ip6) \S+ \{", text, re.M))

    def parse(self, text: str) -> ParsedConfig:
        if not self.sniff(text):
            raise ConfigParseError("not an nftables ruleset (no 'table <family> <name> {')")
        cfg = ParsedConfig(vendor=self.vendor)
        chain = None
        hook = None
        seq = 0
        counters: dict[str, int] = {}
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"chain (\S+) \{", line)
            if m:
                chain, hook = m.group(1), None
                continue
            m = re.match(r"type (filter|nat) hook (\w+) priority \S+;(?: policy (\w+);)?", line)
            if m and chain:
                hook = (m.group(1), m.group(2))
                if m.group(1) == "filter":
                    cfg.default_actions[chain] = "allow" if (m.group(3) or "accept") == "accept" else "deny"
                continue
            if line in {"}"} or line.startswith(("table ", "set ", "elements", "type ", "flags ")):
                continue
            if chain is None:
                continue
            verdict = next((v for v in ("accept", "drop", "reject") if re.search(rf"\b{v}\b", line)), None)
            uncertain: list[str] = []
            src = AddressSet.anything()
            dst = AddressSet.anything()
            for key, target in (("saddr", "src"), ("daddr", "dst")):
                vals, negated = _take(line, f"ip {key}") if f"ip {key}" in line else _take(line, f"ip6 {key}")
                if vals is None:
                    continue
                a = AddressSet()
                for v in vals:
                    if v.startswith("@"):
                        a.unresolved.append(f"named set {v}")
                        continue
                    try:
                        a.add_cidr(v)
                    except ValueError:
                        a.unresolved.append(v)
                if negated:
                    uncertain.append(f"negated {key} match not modelled")
                if target == "src":
                    src = a
                else:
                    dst = a
            services: list[ServiceSpec] = []
            for proto in ("tcp", "udp"):
                vals, negated = _take(line, f"{proto} dport")
                if vals is not None:
                    try:
                        services.append(ServiceSpec(proto, [parse_port_token(v) for v in vals]))
                    except ValueError:
                        uncertain.append(f"unsupported port expression in: {line}")
                    if negated:
                        uncertain.append("negated port match not modelled")
            l4, _ = _take(line, "meta l4proto")
            if l4 and not services:
                services = [ServiceSpec(p) for p in l4]
            iif, _ = _take(line, "iifname")
            oif, _ = _take(line, "oifname")
            if (iif and "lo" in iif) or (oif and "lo" in oif):
                continue
            if hook and hook[1] == "input" and not oif:
                oif = ["self"]
            state, _ = _take(line, "ct state")
            if state and "established" in state and "new" not in state:
                continue
            if hook and hook[0] == "nat" and " dnat " in f" {line} ":
                m = re.search(r"dnat (?:ip )?to (\S+)", line)
                tdst = AddressSet()
                target = (m.group(1) if m else "").rsplit(":", 1)[0]
                try:
                    tdst.add_cidr(target)
                except ValueError:
                    tdst.unresolved.append(target or line)
                cfg.nat_rules.append(NatRule(f"{chain}:{lineno}", "dnat", dst, tdst, services, src, [*(iif or [])], raw=line))
                continue
            if verdict is None or (hook and hook[0] != "filter"):
                if re.search(r"\b(jump|goto)\b", line):
                    cfg.warnings.append(f"line {lineno}: jump/goto not followed: {line}")
                continue
            tokens = re.split(r"\s+(?=(?:ip6? |iifname|oifname|tcp |udp |meta |ct |counter|log|accept|drop|reject|comment|limit))", line)
            for tok in tokens:
                if tok and not _KNOWN.match(tok.strip()):
                    uncertain.append(f"unsupported expression '{tok.strip()}'")
            cm = re.search(r'comment "([^"]*)"', line)
            seq += 1
            counters[chain] = counters.get(chain, 0) + 1
            cfg.rules.append(
                NormalizedRule(
                    rule_id=f"{chain}#{counters[chain]}",
                    sequence=seq,
                    rule_set=chain,
                    action="allow" if verdict == "accept" else "deny",
                    source=src,
                    destination=dst,
                    services=services,
                    source_zones=iif or [],
                    destination_zones=oif or [],
                    logging=bool(re.search(r"\blog\b", line)),
                    description=cm.group(1) if cm else "",
                    uncertainties=uncertain,
                    raw=line,
                )
            )
        return cfg
