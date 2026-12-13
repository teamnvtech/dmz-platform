"""Deterministic firewall rule analysis engine (blueprint 3.3).

Design rules:
* Rule order matters: allow rules that are completely covered by an earlier
  deny are never reported as exposures.
* Broad is not the same as exploitable: severity depends on which zones and
  services the rule actually connects.
* Rules with unresolved objects produce an explicit uncertainty finding
  instead of a guessed conclusion.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from app.services.firewall.model import (
    AddressSet,
    NatRule,
    NormalizedRule,
    ParsedConfig,
    ServiceSpec,
)
from app.services.firewall.zones import (
    ANY_ZONE,
    DMZ_TYPES,
    INTERNET,
    SENSITIVE_TYPES,
    ZoneContext,
    ZoneRef,
    includes_type,
)

RISKY_INBOUND: dict[tuple[str, int], str] = {
    ("tcp", 21): "FTP",
    ("tcp", 23): "Telnet",
    ("tcp", 135): "MS-RPC",
    ("tcp", 139): "NetBIOS",
    ("tcp", 445): "SMB",
    ("tcp", 1433): "MS SQL",
    ("tcp", 1521): "Oracle",
    ("tcp", 3306): "MySQL",
    ("tcp", 3389): "RDP",
    ("tcp", 5432): "PostgreSQL",
    ("tcp", 5900): "VNC",
    ("tcp", 5985): "WinRM",
    ("tcp", 5986): "WinRM",
    ("tcp", 6379): "Redis",
    ("tcp", 9200): "Elasticsearch",
    ("tcp", 27017): "MongoDB",
    ("udp", 161): "SNMP",
    ("udp", 69): "TFTP",
    ("tcp", 389): "LDAP",
    ("tcp", 2375): "Docker API",
    ("tcp", 11211): "Memcached",
}
ADMIN_PORTS: dict[tuple[str, int], str] = {
    ("tcp", 22): "SSH",
    ("tcp", 23): "Telnet",
    ("tcp", 3389): "RDP",
    ("tcp", 5985): "WinRM",
    ("tcp", 5986): "WinRM",
    ("udp", 161): "SNMP",
    ("tcp", 5900): "VNC",
}
CLEARTEXT: dict[tuple[str, int], str] = {
    ("tcp", 21): "FTP",
    ("tcp", 23): "Telnet",
    ("tcp", 110): "POP3",
    ("tcp", 143): "IMAP",
    ("tcp", 389): "LDAP",
    ("udp", 161): "SNMP v1/v2c",
    ("udp", 69): "TFTP",
}
STALE_HINT = re.compile(r"\b(temp|temporary|test|tmp|remove|delete|old|expire[sd]?)\b", re.I)


@dataclass
class AnalysisOptions:
    broad_prefix_v4: int = 16  # networks larger than this are "excessively broad"
    broad_admin_hosts: int = 256  # admin access from more hosts than this is "broad"
    report_missing_descriptions: bool = True


@dataclass
class RuleFinding:
    check_id: str
    title: str
    severity: str
    explanation: str
    risk_rationale: str
    remediation: str
    rule: NormalizedRule | None = None
    nat_rule: NatRule | None = None
    confidence: str = "high"
    related_rules: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint_key(self) -> str:
        ref = (
            self.rule.rule_set + ":" + self.rule.rule_id
            if self.rule
            else (self.nat_rule.rule_id if self.nat_rule else self.extra.get("key", ""))
        )
        return f"{self.check_id}:{ref}"

    def evidence(self, device: str = "") -> dict[str, Any]:
        ev: dict[str, Any] = {
            "firewall_device": device,
            "explanation": self.explanation,
            "risk_rationale": self.risk_rationale,
            "related_rules": self.related_rules,
        }
        if self.rule:
            r = self.rule
            ev.update(
                {
                    "rule_id": r.rule_id,
                    "rule_set": r.rule_set,
                    "sequence": r.sequence,
                    "source": r.source.describe(),
                    "destination": r.destination.describe(),
                    "protocol_ports": r.service_strings(),
                    "action": r.action,
                    "source_zones": r.source_zones,
                    "destination_zones": r.destination_zones,
                    "raw": r.raw[:1000],
                }
            )
        if self.nat_rule:
            ev["nat_rule"] = self.nat_rule.to_dict()
        ev.update(self.extra)
        return ev


@dataclass
class EffectiveFlow:
    """A permitted flow after accounting for rule order."""

    rule: NormalizedRule
    source_zones: list[ZoneRef] | None
    destination_zones: list[ZoneRef] | None
    partially_shadowed: bool = False


@dataclass
class AnalysisResult:
    findings: list[RuleFinding]
    flows: list[EffectiveFlow]
    stats: dict[str, Any]


# ---------------------------------------------------------------- set helpers
def _addr_covers(a: AddressSet, b: AddressSet) -> bool:
    if a.any:
        return True
    if b.any or not a.resolved or not b.resolved:
        return False
    for bn in b.networks:
        remaining = [bn]
        for an in a.networks:
            nxt = []
            for r in remaining:
                if r.version != an.version or not r.overlaps(an):  # type: ignore[arg-type]
                    nxt.append(r)
                elif r.subnet_of(an):  # type: ignore[arg-type]
                    continue
                else:
                    nxt.extend(r.address_exclude(an))  # type: ignore[arg-type]
            remaining = nxt
            if not remaining:
                break
        if remaining:
            return False
    return True


def _svc_covers(a: NormalizedRule, b: NormalizedRule) -> bool:
    if a.any_service:
        return True
    if b.any_service:
        return False
    for bs in b.services:
        if not any(_spec_covers(as_, bs) for as_ in a.services):
            return False
    return True


def _spec_covers(a: ServiceSpec, b: ServiceSpec) -> bool:
    if a.is_any:
        return True
    if a.protocol != b.protocol:
        return False
    if not a.ports:
        return True
    if not b.ports:
        return False
    return all(any(alo <= blo and bhi <= ahi for alo, ahi in a.ports) for blo, bhi in b.ports)


def _zones_cover(a: list[str], b: list[str]) -> bool:
    if not a or "any" in [x.lower() for x in a]:
        return True
    if not b:
        return False
    return {x.lower() for x in b} <= {x.lower() for x in a}


def rule_covers(a: NormalizedRule, b: NormalizedRule) -> bool:
    return (
        _zones_cover(a.source_zones, b.source_zones)
        and _zones_cover(a.destination_zones, b.destination_zones)
        and _addr_covers(a.source, b.source)
        and _addr_covers(a.destination, b.destination)
        and _svc_covers(a, b)
        and (not a.applications or set(b.applications) <= set(a.applications))
    )


def _same_match(a: NormalizedRule, b: NormalizedRule) -> bool:
    return rule_covers(a, b) and rule_covers(b, a)


def _matched_ports(rule: NormalizedRule, table: dict[tuple[str, int], str]) -> list[str]:
    if rule.any_service:
        return ["all services"]
    return sorted({f"{name} ({proto}/{port})" for (proto, port), name in table.items() if rule.includes_port(proto, port)})


def _is_broad(addrs: AddressSet, prefix_v4: int) -> bool:
    return any(n.version == 4 and n.prefixlen < prefix_v4 for n in addrs.networks)


def _source_is_internetish(rule: NormalizedRule, ctx: ZoneContext) -> bool:
    types = ZoneContext.types(ctx.rule_zones(rule, "src"))
    if includes_type(types, INTERNET):
        return True
    return any(n.is_global for n in rule.source.networks)


def _names(zones: list[ZoneRef] | None) -> str:
    return "any zone" if zones is None else ", ".join(sorted(z.name for z in zones)) or "unmapped addresses"


# --------------------------------------------------------------------- engine
def analyze(cfg: ParsedConfig, ctx: ZoneContext, opts: AnalysisOptions | None = None) -> AnalysisResult:
    opts = opts or AnalysisOptions()
    findings: list[RuleFinding] = []
    flows: list[EffectiveFlow] = []
    by_set: dict[str, list[NormalizedRule]] = {}
    for r in sorted(cfg.rules, key=lambda r: r.sequence):
        by_set.setdefault(r.rule_set, []).append(r)

    # 0. permissive defaults
    for rule_set, action in cfg.default_actions.items():
        if action == "allow":
            findings.append(
                RuleFinding(
                    "FW-017",
                    f"Default policy of '{rule_set}' permits traffic",
                    "high",
                    f"Traffic not matched by any rule in '{rule_set}' is accepted.",
                    "Default-allow policies mean every unlisted flow is permitted, defeating segmentation.",
                    "Set the default policy to deny and add explicit allow rules for required flows.",
                    extra={"key": f"default:{rule_set}", "rule_set": rule_set},
                )
            )

    for rules in by_set.values():
        enabled = [r for r in rules if r.enabled]
        for rule in rules:
            if not rule.fully_resolved:
                findings.append(
                    RuleFinding(
                        "FW-000",
                        f"Rule {rule.rule_id} could not be fully evaluated",
                        "info",
                        "Unresolved objects or unsupported syntax: "
                        + "; ".join(rule.source.unresolved + rule.destination.unresolved + rule.uncertainties),
                        "The engine reports uncertainty rather than guessing this rule's effective behaviour.",
                        "Export the configuration with all referenced objects, or review this rule manually.",
                        rule=rule,
                        confidence="uncertain",
                    )
                )
            # 10. stale / disabled
            if not rule.enabled:
                findings.append(
                    RuleFinding(
                        "FW-010",
                        f"Disabled rule {rule.rule_id} remains in the policy",
                        "low",
                        "The rule is disabled and has no effect.",
                        "Disabled rules clutter the policy and can be re-enabled by mistake.",
                        "Remove the rule if it is no longer required.",
                        rule=rule,
                    )
                )
                continue
            stale_reasons = []
            if rule.hit_count == 0:
                stale_reasons.append("hit count is zero")
            if rule.description and STALE_HINT.search(rule.description):
                stale_reasons.append(f"description suggests a temporary rule: {rule.description!r}")
            if stale_reasons:
                findings.append(
                    RuleFinding(
                        "FW-010",
                        f"Rule {rule.rule_id} is potentially unused or stale",
                        "low",
                        "; ".join(stale_reasons).capitalize() + ".",
                        "Stale rules expand the attack surface without a business need.",
                        "Confirm with the rule owner and remove or tighten the rule.",
                        rule=rule,
                        confidence="medium",
                    )
                )

            earlier = [e for e in enabled if e.sequence < rule.sequence]
            covering = [e for e in earlier if rule.fully_resolved and e.fully_resolved and rule_covers(e, rule)]
            # 8 / 9. duplicates and shadowing
            if covering:
                first = covering[0]
                if first.action == rule.action and _same_match(first, rule):
                    findings.append(
                        RuleFinding(
                            "FW-008",
                            f"Rule {rule.rule_id} duplicates rule {first.rule_id}",
                            "low",
                            f"Rule {rule.rule_id} has the same match criteria and action as earlier rule {first.rule_id}.",
                            "Duplicate rules make the policy harder to review and maintain.",
                            f"Remove rule {rule.rule_id}.",
                            rule=rule,
                            related_rules=[first.rule_id],
                        )
                    )
                elif first.action == rule.action:
                    findings.append(
                        RuleFinding(
                            "FW-009",
                            f"Rule {rule.rule_id} is redundant (shadowed by {first.rule_id})",
                            "low",
                            f"Earlier rule {first.rule_id} already matches all traffic of rule {rule.rule_id} with the same action.",
                            "The rule never matches; it is dead configuration.",
                            f"Remove rule {rule.rule_id}, or tighten {first.rule_id} if it is broader than intended.",
                            rule=rule,
                            related_rules=[first.rule_id],
                        )
                    )
                else:
                    findings.append(
                        RuleFinding(
                            "FW-009",
                            f"Rule {rule.rule_id} is shadowed by {first.rule_id} with the opposite action",
                            "medium",
                            f"Earlier rule {first.rule_id} ({first.action}) matches all traffic of rule {rule.rule_id} ({rule.action}), "
                            f"so {rule.rule_id} never takes effect.",
                            "The policy does not behave as its author intended; a deny may silently be bypassed "
                            "or a required flow silently blocked.",
                            "Reorder or rewrite the rules so the intended action applies.",
                            rule=rule,
                            related_rules=[first.rule_id],
                        )
                    )
                if first.action == "deny" and rule.action == "allow":
                    continue  # never effective: do not report exposure for it

            if rule.action != "allow":
                continue

            partially = any(e.action == "deny" and e.fully_resolved and rule_covers(rule, e) for e in earlier)
            src_z = ctx.rule_zones(rule, "src")
            dst_z = ctx.rule_zones(rule, "dst")
            flows.append(EffectiveFlow(rule, src_z, dst_z, partially))
            src_t, dst_t = ZoneContext.types(src_z), ZoneContext.types(dst_z)
            dst_sensitive = includes_type(dst_t, SENSITIVE_TYPES)
            src_internet = _source_is_internetish(rule, ctx)
            note = " Earlier deny rules carve out part of this rule's traffic." if partially else ""

            # 1. any-source
            if rule.source.any:
                zone_bound = ANY_ZONE not in src_t and not includes_type(src_t, INTERNET) and bool(rule.source_zones)
                public_web = (
                    not rule.any_service
                    and dst_t
                    and not dst_sensitive
                    and includes_type(dst_t, DMZ_TYPES)
                    and ANY_ZONE not in dst_t
                    and all(
                        s.protocol == "tcp" and s.ports and all((lo, hi) in {(80, 80), (443, 443)} for lo, hi in s.ports)
                        for s in rule.services
                    )
                )
                if zone_bound:
                    sev = "low"
                    expl = f"Any source address within {_names(src_z)} may reach {_names(dst_z)} on {', '.join(rule.service_strings())}."
                    why = "The rule is bound to an internal zone, but any host there (including a compromised one) can use it."
                    fix = "Restrict the source to the specific hosts that need access."
                elif public_web:
                    sev, expl = "info", f"Any source may reach {_names(dst_z)} on {', '.join(rule.service_strings())}."
                    why = "Expected for intentionally public services (for example HTTPS to a DMZ web tier)."
                    fix = "No action if the destination is an intentionally public web service."
                else:
                    sev = "high" if (dst_sensitive or rule.any_service) else "medium"
                    expl = f"Source is unrestricted; destination zones: {_names(dst_z)}; services: {', '.join(rule.service_strings())}."
                    why = "Any-source access exposes the destination to every network, including the internet."
                    fix = "Restrict the source to the networks that need access."
                findings.append(RuleFinding("FW-001", f"Rule {rule.rule_id} permits any source", sev, expl + note, why, fix, rule=rule))
            # 2. any-destination
            if rule.destination.any and not rule.destination_zones:
                findings.append(
                    RuleFinding(
                        "FW-002",
                        f"Rule {rule.rule_id} permits any destination",
                        "high" if not rule.any_service else "critical",
                        f"Destination is unrestricted from {_names(src_z)}; services: {', '.join(rule.service_strings())}." + note,
                        "Any-destination rules allow a compromised source to reach every network segment.",
                        "Limit the destination to specific hosts or subnets.",
                        rule=rule,
                    )
                )
            # 3. any-service
            if rule.any_service:
                findings.append(
                    RuleFinding(
                        "FW-003",
                        f"Rule {rule.rule_id} permits any service",
                        "high" if (dst_sensitive or src_internet) else "medium",
                        f"All protocols and ports are allowed from {_names(src_z)} to {_names(dst_z)}." + note,
                        "Allowing every service violates least functionality and exposes unneeded listeners.",
                        "Replace 'any' with the specific protocols and ports the application needs.",
                        rule=rule,
                    )
                )
            # 4. broad ranges
            broad = [s for s, a in (("source", rule.source), ("destination", rule.destination)) if _is_broad(a, opts.broad_prefix_v4)]
            if broad:
                findings.append(
                    RuleFinding(
                        "FW-004",
                        f"Rule {rule.rule_id} uses excessively broad network ranges",
                        "medium",
                        f"{' and '.join(broad).capitalize()} include networks larger than /{opts.broad_prefix_v4}: "
                        f"{', '.join(str(n) for n in rule.source.networks + rule.destination.networks if n.prefixlen < opts.broad_prefix_v4)}.",
                        "Broad ranges grant access to far more hosts than a single application usually needs.",
                        "Replace broad ranges with the specific subnets or hosts required.",
                        rule=rule,
                    )
                )
            # 5. DMZ -> internal
            if includes_type(src_t, DMZ_TYPES) and ANY_ZONE not in src_t and dst_sensitive:
                broad_dst = rule.destination.any or _is_broad(rule.destination, 24) or ANY_ZONE in dst_t
                sev = "critical" if (rule.any_service and broad_dst) else ("high" if (rule.any_service or broad_dst) else "medium")
                findings.append(
                    RuleFinding(
                        "FW-005",
                        f"Rule {rule.rule_id} permits DMZ-to-internal traffic",
                        sev,
                        f"DMZ zones ({_names([z for z in src_z or [] if z.zone_type in DMZ_TYPES])}) may reach "
                        f"{_names(dst_z)} on {', '.join(rule.service_strings())}." + note,
                        "A compromised DMZ host is the most common pivot into internal networks; DMZ-to-internal "
                        "flows must be narrow and justified.",
                        "Restrict to the specific internal host and port the DMZ service needs and document the "
                        "business requirement, or broker the connection through an application proxy.",
                        rule=rule,
                        confidence="high" if rule.fully_resolved else "medium",
                    )
                )
            # 6. unrestricted outbound
            if (
                includes_type(src_t, DMZ_TYPES | SENSITIVE_TYPES)
                and ANY_ZONE not in src_t
                and includes_type(dst_t, INTERNET)
                and rule.any_service
            ):
                findings.append(
                    RuleFinding(
                        "FW-006",
                        f"Rule {rule.rule_id} permits unrestricted outbound access",
                        "high",
                        f"{_names(src_z)} may connect to the internet on any service." + note,
                        "Unrestricted egress enables command-and-control and data exfiltration after compromise.",
                        "Allow only required egress (for example update mirrors and DNS) through a proxy.",
                        rule=rule,
                    )
                )
            # 7 / 13. risky / cleartext inbound from internet
            if src_internet:
                risky = _matched_ports(rule, RISKY_INBOUND)
                if risky:
                    findings.append(
                        RuleFinding(
                            "FW-007",
                            f"Rule {rule.rule_id} exposes high-risk services to the internet",
                            "critical" if dst_sensitive else "high",
                            f"Internet sources may reach {', '.join(risky)} on {_names(dst_z)}." + note,
                            "These services are frequent targets of mass exploitation and credential attacks and "
                            "should not be reachable from the internet.",
                            "Remove internet access to these services; use a VPN or bastion for administration.",
                            rule=rule,
                        )
                    )
                clear = _matched_ports(rule, CLEARTEXT) if not rule.any_service else []
                if clear:
                    findings.append(
                        RuleFinding(
                            "FW-013",
                            f"Rule {rule.rule_id} exposes cleartext protocols",
                            "medium",
                            f"Cleartext services reachable from the internet: {', '.join(clear)}.",
                            "Credentials and data sent over cleartext protocols can be intercepted.",
                            "Replace with encrypted equivalents (SFTP, SSH, IMAPS, LDAPS, SNMPv3).",
                            rule=rule,
                        )
                    )
            # 12. broad administrative access
            admin = _matched_ports(rule, ADMIN_PORTS) if not rule.any_service else []
            if admin and (rule.source.any or rule.source.size() > opts.broad_admin_hosts or src_internet):
                findings.append(
                    RuleFinding(
                        "FW-012",
                        f"Rule {rule.rule_id} grants broad administrative access",
                        "high",
                        f"Administrative services ({', '.join(admin)}) are reachable from {rule.source.size() if not rule.source.any else 'any'} source addresses.",
                        "Administrative protocols should only be reachable from a management network or bastion.",
                        "Restrict the source to the management zone or jump hosts.",
                        rule=rule,
                    )
                )
            # 14. logging
            if rule.logging is False:
                findings.append(
                    RuleFinding(
                        "FW-014",
                        f"Allow rule {rule.rule_id} does not log",
                        "low",
                        "Traffic permitted by this rule is not logged.",
                        "Without logs, misuse of permitted flows cannot be detected or investigated.",
                        "Enable logging on allow rules (at least session end).",
                        rule=rule,
                    )
                )
            # 15. documentation
            if opts.report_missing_descriptions and not rule.description.strip():
                findings.append(
                    RuleFinding(
                        "FW-015",
                        f"Rule {rule.rule_id} has no description",
                        "info",
                        "The rule has no comment, description or ticket reference.",
                        "Undocumented rules cannot be reviewed against a business requirement.",
                        "Add the owner, purpose and change ticket to the rule description.",
                        rule=rule,
                    )
                )

    # 11. management plane
    for m in cfg.management:
        iz = ctx.zone_by_name(m.interface) if m.interface else None
        external = (iz is not None and iz.zone_type == INTERNET) or any(n.is_global for n in m.sources.networks)
        where = f" on interface {m.interface}" if m.interface else ""
        if m.protocol in {"telnet", "http"}:
            findings.append(
                RuleFinding(
                    "FW-011",
                    f"Firewall management over {m.protocol.upper()} is enabled{where}",
                    "high",
                    f"{m.protocol.upper()} management is enabled{where} from {', '.join(m.sources.describe())}.",
                    "Cleartext management exposes administrator credentials.",
                    "Disable cleartext management; use SSH/HTTPS from the management network only.",
                    extra={"key": f"mgmt:{m.protocol}:{m.interface}", "raw": m.raw},
                )
            )
        elif external or m.sources.any or m.sources.size() > opts.broad_admin_hosts:
            findings.append(
                RuleFinding(
                    "FW-011",
                    f"Firewall {m.protocol.upper()} management is reachable from broad sources{where}",
                    "high" if external or (m.sources.any and iz is None) else "medium",
                    f"{m.protocol.upper()} management{where} accepts {', '.join(m.sources.describe())}"
                    + (" on an internet-facing interface." if external else "."),
                    "Management interfaces reachable from broad or public networks are a direct takeover risk.",
                    "Restrict management access to the management network.",
                    extra={"key": f"mgmt:{m.protocol}:{m.interface}", "raw": m.raw},
                )
            )
    if cfg.global_logging is False:
        findings.append(
            RuleFinding(
                "FW-014",
                "Device-level traffic logging is disabled",
                "medium",
                "No logging destination or traffic logging is configured on the device.",
                "Without logging, attacks and policy violations cannot be investigated.",
                "Configure logging to a central log collector.",
                extra={"key": "global-logging"},
            )
        )

    # 16. NAT
    for nat in cfg.nat_rules:
        if nat.kind not in {"static", "dnat"}:
            continue
        tz = ctx.zones_for_addresses(nat.translated_destination)
        t_types = ZoneContext.types(tz)
        admin = [n for (p, port), n in ADMIN_PORTS.items() if not nat.services or any(s.includes_port(p, port) for s in nat.services)]
        if includes_type(t_types, SENSITIVE_TYPES) and ANY_ZONE not in t_types:
            findings.append(
                RuleFinding(
                    "FW-016",
                    f"NAT rule {nat.rule_id} publishes an internal address",
                    "high",
                    f"{', '.join(nat.original_destination.describe())} is translated to {', '.join(nat.translated_destination.describe())} in {_names(tz)}.",
                    "Inbound NAT directly to internal or sensitive zones bypasses the DMZ.",
                    "Publish services from the DMZ only, or front them with a reverse proxy in the DMZ.",
                    nat_rule=nat,
                )
            )
        elif not nat.services and nat.kind in {"static", "dnat"}:
            findings.append(
                RuleFinding(
                    "FW-016",
                    f"NAT rule {nat.rule_id} translates all ports",
                    "medium",
                    f"All ports of {', '.join(nat.original_destination.describe())} map to {', '.join(nat.translated_destination.describe())}.",
                    "One-to-one NAT exposes every listening service; exposure then depends entirely on the ACL.",
                    "Use port-specific NAT for the published services.",
                    nat_rule=nat,
                    confidence="medium",
                )
            )
        elif admin and nat.services:
            findings.append(
                RuleFinding(
                    "FW-016",
                    f"NAT rule {nat.rule_id} forwards administrative ports",
                    "high",
                    f"Administrative services ({', '.join(admin)}) are port-forwarded to {', '.join(nat.translated_destination.describe())}.",
                    "Port-forwarded admin services are exposed to whoever the ACL allows, often the internet.",
                    "Remove the forward; administer through a VPN or bastion.",
                    nat_rule=nat,
                )
            )

    stats = {
        "rules": len(cfg.rules),
        "enabled_rules": sum(r.enabled for r in cfg.rules),
        "nat_rules": len(cfg.nat_rules),
        "effective_allow_flows": len(flows),
        "unresolved_rules": sum(not r.fully_resolved for r in cfg.rules),
        "findings": len(findings),
    }
    return AnalysisResult(findings, flows, stats)


def diff_rules(old: list[dict[str, Any]], new: list[NormalizedRule]) -> dict[str, list[str]]:
    """Configuration drift between two imports, keyed by rule set + rule id."""

    def key(d: dict[str, Any]) -> str:
        return f"{d['rule_set']}:{d['rule_id']}"

    def sig(d: dict[str, Any]) -> tuple:
        return (d["action"], d["enabled"], tuple(d["source"]), tuple(d["destination"]), tuple(d["services"]))

    o = {key(d): d for d in old}
    n = {key(r.to_dict()): r.to_dict() for r in new}
    return {
        "added": sorted(set(n) - set(o)),
        "removed": sorted(set(o) - set(n)),
        "modified": sorted(k for k in set(o) & set(n) if sig(o[k]) != sig(n[k])),
    }


def ipnet(s: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(s, strict=False)
