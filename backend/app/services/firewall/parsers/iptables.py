"""Linux iptables-save / ip6tables-save parser (filter + nat tables)."""

from __future__ import annotations

import shlex

from app.services.firewall.model import (
    AddressSet,
    NatRule,
    NormalizedRule,
    ParsedConfig,
    ServiceSpec,
    parse_port_token,
)
from app.services.firewall.parsers.base import ConfigParseError, FirewallParser

TERMINAL = {"ACCEPT": "allow", "DROP": "deny", "REJECT": "deny"}
FILTER_CHAINS = {"INPUT", "FORWARD", "OUTPUT"}


def _addr(val: str | None, negated: bool) -> tuple[AddressSet, list[str]]:
    if val is None:
        return AddressSet.anything(), []
    a = AddressSet()
    for part in val.split(","):
        try:
            a.add_cidr(part)
        except ValueError:
            a.unresolved.append(part)
    return a, ([f"negated address match '! {val}' not modelled"] if negated else [])


class IptablesParser(FirewallParser):
    vendor = "iptables"
    display_name = "Linux iptables (iptables-save)"

    @classmethod
    def sniff(cls, text: str) -> bool:
        return "*filter" in text and ":INPUT" in text

    def parse(self, text: str) -> ParsedConfig:
        cfg = ParsedConfig(vendor=self.vendor)
        table = None
        seq = 0
        counters: dict[str, int] = {}
        pending_log: dict[str, tuple] = {}
        if "*filter" not in text and "*nat" not in text:
            raise ConfigParseError("not an iptables-save export (no *filter or *nat table)")
        for lineno, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#") or line == "COMMIT":
                continue
            if line.startswith("*"):
                table = line[1:]
                continue
            if line.startswith(":"):
                name, policy = line[1:].split()[:2]
                if table == "filter" and name in FILTER_CHAINS:
                    cfg.default_actions[name] = TERMINAL.get(policy, "deny") if policy != "-" else "deny"
                continue
            if not line.startswith("-A "):
                continue
            try:
                toks = shlex.split(line)
            except ValueError:
                cfg.warnings.append(f"line {lineno}: could not tokenize")
                continue
            chain = toks[1]
            opts: dict[str, str] = {}
            neg: set[str] = set()
            i = 2
            unsupported: list[str] = []
            while i < len(toks):
                t = toks[i]
                if t == "!":
                    neg.add(toks[i + 1])
                    i += 1
                    continue
                if t.startswith("-") and i + 1 < len(toks) and not toks[i + 1].startswith("-"):
                    opts[t] = toks[i + 1]
                    i += 2
                    continue
                opts[t] = ""
                i += 1
            target = opts.get("-j", "")
            src, u1 = _addr(opts.get("-s") or opts.get("--source"), "-s" in neg)
            dst, u2 = _addr(opts.get("-d") or opts.get("--destination"), "-d" in neg)
            proto = (opts.get("-p") or opts.get("--protocol") or "any").lower()
            if proto == "all":
                proto = "any"
            ports_raw = opts.get("--dport") or opts.get("--dports") or opts.get("--destination-port")
            services: list[ServiceSpec] = []
            if proto != "any":
                spec = ServiceSpec(protocol=proto)
                if ports_raw:
                    try:
                        spec.ports = [parse_port_token(p) for p in ports_raw.split(",")]
                    except ValueError:
                        unsupported.append(f"unknown port spec {ports_raw}")
                services = [spec]
            if "--dport" in neg or "--dports" in neg:
                unsupported.append("negated port match not modelled")
            state = opts.get("--state") or opts.get("--ctstate") or ""
            if state:
                if "ESTABLISHED" in state and "NEW" not in state:
                    continue  # return traffic only; permits no new connections
            iface_in = opts.get("-i", "")
            iface_out = opts.get("-o", "")
            if iface_in == "lo" or iface_out == "lo":
                continue  # loopback traffic never crosses a network boundary
            if chain == "INPUT" and not iface_out:
                iface_out = "self"  # traffic to the firewall itself
            if table == "nat" and target == "DNAT":
                to = opts.get("--to-destination", "")
                host = to.rsplit(":", 1)[0] if to.count(":") == 1 else to
                tdst = AddressSet()
                try:
                    tdst.add_cidr(host)
                except ValueError:
                    tdst.unresolved.append(to)
                cfg.nat_rules.append(
                    NatRule(
                        rule_id=f"{chain}:{lineno}",
                        kind="dnat",
                        original_destination=dst,
                        translated_destination=tdst,
                        services=services,
                        source=src,
                        interfaces=[iface_in] if iface_in else [],
                        raw=line,
                    )
                )
                continue
            if table != "filter":
                continue
            comment = opts.get("--comment", "")
            key = (chain, tuple(sorted((k, v) for k, v in opts.items() if k not in {"-j", "--log-prefix", "--log-level"})))
            if target == "LOG":
                pending_log[chain] = key
                continue
            if target not in TERMINAL:
                if target:
                    cfg.warnings.append(f"line {lineno}: jump to custom chain/target '{target}' not followed")
                continue
            seq += 1
            counters[chain] = counters.get(chain, 0) + 1
            logged = pending_log.pop(chain, None) == key
            cfg.rules.append(
                NormalizedRule(
                    rule_id=f"{chain}#{counters[chain]}",
                    sequence=seq,
                    rule_set=chain,
                    action=TERMINAL[target],
                    source=src,
                    destination=dst,
                    services=services,
                    source_zones=[iface_in] if iface_in else [],
                    destination_zones=[iface_out] if iface_out else [],
                    logging=logged,
                    description=comment,
                    uncertainties=u1 + u2 + unsupported,
                    raw=line,
                )
            )
        return cfg
