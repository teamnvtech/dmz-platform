"""Segmentation intelligence (blueprint Part 4).

Compares *configured* (firewall-derived), *observed* (authorized connectivity
checks) and *documented/inferred* connectivity against the intended zone
policy. Each result keeps its evidence type so the UI and reports never
present a configured rule as proof of a working connection, or an
unreachable endpoint as proof of safety."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.services.firewall.analyzer import EffectiveFlow
from app.services.firewall.zones import DMZ_TYPES, SENSITIVE_TYPES, ZoneRef

INTERNET = "internet"


@dataclass
class ZonePolicyRule:
    source: str  # zone name
    destination: str
    allowed: bool
    allowed_ports: list[str] = field(default_factory=list)  # "tcp/443", "tcp/8000-8100"
    justification: str = ""


@dataclass
class ConnectivityEdge:
    source_zone: str
    destination_zone: str
    services: list[str]
    evidence_type: str  # configured / observed / inferred / documented
    status: str  # permitted / reachable / unreachable / unknown
    confidence: str
    reference: dict[str, Any] = field(default_factory=dict)


@dataclass
class SegmentationFinding:
    check_id: str
    title: str
    severity: str
    source_zone: str
    destination_zone: str
    evidence_type: str
    confidence: str
    explanation: str
    remediation: str
    evidence: dict[str, Any]

    @property
    def fingerprint_key(self) -> str:
        ref = self.evidence.get("rule_id") or self.evidence.get("relationship_id") or ""
        return f"{self.check_id}:{self.source_zone}->{self.destination_zone}:{self.evidence.get('device', '')}:{ref}"


def default_policy(src: ZoneRef, dst: ZoneRef) -> tuple[bool, str]:
    """Conservative reference architecture used when no explicit zone policy exists."""
    s, d = src.zone_type, dst.zone_type
    if s == d and src.name == dst.name:
        return True, "intra-zone"
    if s == "management":
        return True, "management zone may administer all zones"
    if d == "management":
        return False, "only the management zone may reach management interfaces"
    if s == INTERNET:
        return (d == "external_dmz"), "internet may reach only the external DMZ"
    if s in DMZ_TYPES and d in SENSITIVE_TYPES:
        return False, "DMZ to internal/sensitive zones requires a documented exception"
    if s in DMZ_TYPES and d in DMZ_TYPES:
        return (s == "external_dmz" and d == "application_dmz"), "only external-to-application DMZ tiering is expected"
    if s in DMZ_TYPES and d == INTERNET:
        return True, "egress permitted but should be service-restricted"
    if s == "corporate_lan" and d in {"database", "restricted"}:
        return False, "user networks should not reach database/restricted zones directly"
    return True, "no reference restriction"


def _port_allowed(service: str, allowed_ports: list[str]) -> bool:
    if not allowed_ports:
        return True
    if service == "any":
        return False
    proto, _, ports = service.partition("/")
    if ports in {"", "any"}:
        return False
    for allowed in allowed_ports:
        ap, _, apr = allowed.partition("/")
        if ap not in {proto, "any"}:
            continue
        lo_a, _, hi_a = apr.partition("-")
        lo_a_i, hi_a_i = int(lo_a), int(hi_a or lo_a)
        if all(lo_a_i <= int(p.split("-")[0]) and int(p.split("-")[-1]) <= hi_a_i for p in ports.split(",")):
            return True
    return False


def _severity(src: ZoneRef, dst: ZoneRef, any_service: bool) -> str:
    if dst.zone_type in {"management", "database", "restricted"}:
        return "critical" if src.zone_type == INTERNET or any_service else "high"
    if dst.zone_type == "corporate_lan":
        return "critical" if src.zone_type == INTERNET else "high"
    if src.zone_type in DMZ_TYPES and dst.zone_type in DMZ_TYPES:
        return "medium"
    return "medium"


class SegmentationEngine:
    def __init__(self, zones: list[ZoneRef], policies: list[ZonePolicyRule] | None = None) -> None:
        self.zones = zones
        self.by_name = {z.name: z for z in zones}
        self.policies = {(p.source, p.destination): p for p in (policies or [])}

    def policy_for(self, src: ZoneRef, dst: ZoneRef) -> tuple[bool, list[str], str, bool]:
        p = self.policies.get((src.name, dst.name))
        if p:
            return p.allowed, p.allowed_ports, p.justification or "explicit zone policy", True
        ok, why = default_policy(src, dst)
        return ok, [], why, False

    def edges_from_flows(self, device: str, flows: list[EffectiveFlow]) -> list[ConnectivityEdge]:
        edges = []
        for f in flows:
            srcs = f.source_zones if f.source_zones is not None else self.zones
            dsts = f.destination_zones if f.destination_zones is not None else self.zones
            for s in srcs:
                for d in dsts:
                    if s.name == d.name:
                        continue
                    edges.append(
                        ConnectivityEdge(
                            s.name,
                            d.name,
                            f.rule.service_strings(),
                            "configured",
                            "permitted",
                            "high"
                            if f.rule.fully_resolved and f.source_zones is not None and f.destination_zones is not None
                            else "medium",
                            {
                                "device": device,
                                "rule_id": f.rule.rule_id,
                                "rule_set": f.rule.rule_set,
                                "source": f.rule.source.describe(),
                                "destination": f.rule.destination.describe(),
                                "partially_shadowed": f.partially_shadowed,
                            },
                        )
                    )
        return edges

    def evaluate(self, edges: list[ConnectivityEdge]) -> list[SegmentationFinding]:
        findings: list[SegmentationFinding] = []
        for e in edges:
            if e.status == "unreachable":
                continue  # absence of reachability is recorded, never treated as proof of safety
            src, dst = self.by_name.get(e.source_zone), self.by_name.get(e.destination_zone)
            if not src or not dst:
                continue
            allowed, ports, why, explicit = self.policy_for(src, dst)
            any_service = "any" in e.services
            ev = {
                **e.reference,
                "evidence_type": e.evidence_type,
                "status": e.status,
                "services": e.services,
                "policy": "explicit" if explicit else "reference architecture",
                "policy_rationale": why,
            }
            kind = {
                "configured": "permitted by firewall configuration",
                "observed": "observed by an authorized connectivity check",
                "documented": "documented as an existing connection",
                "inferred": "inferred from other evidence",
            }[e.evidence_type]
            if not allowed:
                check = (
                    "SEG-001"
                    if src.zone_type in DMZ_TYPES and dst.zone_type in SENSITIVE_TYPES
                    else (
                        "SEG-002"
                        if dst.zone_type == "management"
                        else (
                            "SEG-003"
                            if src.zone_type in DMZ_TYPES and dst.zone_type in DMZ_TYPES
                            else ("SEG-004" if src.zone_type == INTERNET else "SEG-005")
                        )
                    )
                )
                findings.append(
                    SegmentationFinding(
                        check,
                        f"{src.name} to {dst.name} connectivity violates the intended segmentation",
                        _severity(src, dst, any_service),
                        src.name,
                        dst.name,
                        e.evidence_type,
                        e.confidence,
                        f"Connectivity from {src.name} ({src.zone_type}) to {dst.name} ({dst.zone_type}) on "
                        f"{', '.join(e.services)} is {kind}. Policy: {why}.",
                        "Remove the flow, or narrow it to a documented host/port pair and record the business "
                        "justification as an explicit zone policy.",
                        ev,
                    )
                )
            elif ports and not all(_port_allowed(s, ports) for s in e.services):
                findings.append(
                    SegmentationFinding(
                        "SEG-006",
                        f"{src.name} to {dst.name} permits more services than intended",
                        "medium",
                        src.name,
                        dst.name,
                        e.evidence_type,
                        e.confidence,
                        f"The flow ({', '.join(e.services)}) is {kind} but the zone policy only allows {', '.join(ports)}.",
                        "Restrict the rule to the services listed in the zone policy.",
                        {**ev, "allowed_ports": ports},
                    )
                )
            elif src.zone_type in DMZ_TYPES and dst.zone_type == INTERNET and any_service:
                findings.append(
                    SegmentationFinding(
                        "SEG-007",
                        f"{src.name} has unrestricted outbound access",
                        "high",
                        src.name,
                        dst.name,
                        e.evidence_type,
                        e.confidence,
                        f"{src.name} may reach the internet on any service ({kind}).",
                        "Restrict DMZ egress to required destinations and ports, ideally via a proxy.",
                        ev,
                    )
                )
        return findings
