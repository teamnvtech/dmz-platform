"""Deterministic risk correlation and attack-path engine (blueprint Part 5).

Builds a directed graph of Internet -> asset -> asset -> sensitive zone edges
from permitted flows (configured), connectivity checks (observed) and manual
relationships (documented), then searches for paths whose hops are
compromisable through a known vulnerability on the service the flow reaches.
No LLM is involved; every edge carries its evidence."""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from app.services.firewall.zones import SENSITIVE_TYPES
from app.services.risk.scoring import RiskInput, score

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class AssetCtx:
    id: str
    name: str
    ip: str
    zone: str | None
    zone_type: str | None
    criticality: int = 3
    internet_exposed: bool = False
    services: list[tuple[str, int]] = field(default_factory=list)  # (proto, port)
    compensating_controls: list[str] = field(default_factory=list)


@dataclass
class VulnCtx:
    finding_id: str
    asset_id: str
    title: str
    severity: str
    cve: str | None = None
    cvss: float | None = None
    kev: bool = False
    epss: float | None = None
    port: int | None = None
    protocol: str = "tcp"
    confidence: str = "medium"


@dataclass
class FlowCtx:
    """A permitted or observed flow at address level."""

    src_any: bool
    src_nets: list[str]
    dst_any: bool
    dst_nets: list[str]
    src_zones: list[str] | None  # None => any zone
    dst_zones: list[str] | None
    services: list[tuple[str, int, int]] | None  # None => any service
    evidence_type: str = "configured"
    confidence: str = "medium"
    reference: dict[str, Any] = field(default_factory=dict)
    firewall_finding_ids: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._src = [ipaddress.ip_network(n, strict=False) for n in self.src_nets]
        self._dst = [ipaddress.ip_network(n, strict=False) for n in self.dst_nets]

    def ports_for(self, asset: AssetCtx) -> list[tuple[str, int]]:
        if self.services is None:
            return list(asset.services) or [("any", 0)]
        return [
            (p, port) for (p, port) in asset.services if any((sp == p or sp == "any") and lo <= port <= hi for sp, lo, hi in self.services)
        ]

    def covers_port(self, proto: str, port: int) -> bool:
        return self.services is None or any((sp in (proto, "any")) and lo <= port <= hi for sp, lo, hi in self.services)


@dataclass
class NatCtx:
    original: list[str]
    translated: list[str]


@dataclass
class Scenario:
    key: str
    title: str
    severity: str
    score: float
    factors: list[dict[str, Any]]
    path: list[dict[str, Any]]
    asset_ids: list[str]
    vulnerability_finding_ids: list[str]
    firewall_finding_ids: list[str]
    zones: list[str]
    confidence: str
    remediation_sequence: list[str]
    description: str
    alternate_paths: list[str] = field(default_factory=list)


PRUNE_ABOVE_ASSETS = 2000
PRUNED_LATERAL_PER_ZONE = 15  # lateral-movement candidates kept per zone in large environments


class CorrelationEngine:
    def __init__(
        self,
        assets: list[AssetCtx],
        vulns: list[VulnCtx],
        flows: list[FlowCtx],
        zone_types: dict[str, str],
        nat: list[NatCtx] | None = None,
        max_depth: int = 4,
    ) -> None:
        self.assets = {a.id: a for a in assets}
        self.vulns: dict[str, list[VulnCtx]] = {}
        for v in vulns:
            self.vulns.setdefault(v.asset_id, []).append(v)
        self.flows = flows
        self.zone_types = zone_types
        self.internet_zones = {z for z, t in zone_types.items() if t == "internet"}
        self.nat = [(list(map(ipaddress.ip_network, n.original)), list(map(ipaddress.ip_network, n.translated))) for n in (nat or [])]
        self.max_depth = max_depth
        self.graph = nx.MultiDiGraph()
        self._ip = {a.id: ipaddress.ip_address(a.ip) for a in assets}
        # Large environments: an attacker can only move on from an asset with an
        # exploitable vulnerability, so asset-to-asset and asset-to-zone edges are
        # built for those assets only. Attack paths and scores are identical; the
        # graph just omits edges no path can use (65k assets would otherwise mean
        # billions of pairs). Small environments keep every edge for the topology view.
        self.pruned = len(assets) > PRUNE_ABOVE_ASSETS

    # ----------------------------------------------------------- matching
    def _src_matches(self, f: FlowCtx, a: AssetCtx) -> bool:
        if f.src_zones is not None and a.zone not in f.src_zones:
            return False
        if f.src_any:
            return True
        ip = self._ip[a.id]
        return any(ip in n for n in f._src)

    def _src_is_internet(self, f: FlowCtx) -> bool:
        if f.src_zones is not None:
            return bool(set(f.src_zones) & self.internet_zones)
        return f.src_any or any(n.is_global for n in f._src)

    def _dst_matches(self, f: FlowCtx, a: AssetCtx) -> bool:
        if f.dst_zones is not None and a.zone not in f.dst_zones:
            return False
        if f.dst_any:
            return True
        ip = self._ip[a.id]
        if any(ip in n for n in f._dst):
            return True
        for orig, trans in self.nat:  # pre-NAT destinations (for example PAN-OS public IPs)
            if any(ip in t for t in trans) and any(o.overlaps(d) for o in orig for d in f._dst):
                return True
        return False

    def _sensitive_dst_zones(self, f: FlowCtx) -> list[str]:
        zones = f.dst_zones if f.dst_zones is not None else list(self.zone_types)
        return [z for z in zones if self.zone_types.get(z) in SENSITIVE_TYPES]

    # --------------------------------------------------------------- graph
    def build(self) -> nx.MultiDiGraph:
        g = self.graph
        g.add_node("internet", kind="internet", label="Internet")
        for a in self.assets.values():
            g.add_node(f"asset:{a.id}", kind="asset", label=a.name or a.ip, zone=a.zone)
            if a.internet_exposed:
                g.add_edge(
                    "internet",
                    f"asset:{a.id}",
                    ports=[p for _, p in a.services],
                    evidence_type="documented",
                    confidence="medium",
                    reference={"source": "asset marked internet-exposed"},
                    fw=[],
                )
        for z, t in self.zone_types.items():
            if t in SENSITIVE_TYPES:
                g.add_node(f"zone:{z}", kind="zone", label=z, zone_type=t)
        everyone = list(self.assets.values())
        if self.pruned:
            # Lateral movement is modelled between the most severe exploitable assets of each
            # zone; all-pairs edges between every vulnerable asset grow quadratically.
            ranked: dict[str | None, list[tuple[tuple, AssetCtx]]] = {}
            for a in everyone:
                worst = max((SEV_RANK.get(v.severity, 0) for v in self.vulns.get(a.id, [])), default=0)
                if worst >= 2:
                    kev = any(v.kev for v in self.vulns[a.id])
                    ranked.setdefault(a.zone, []).append(((-worst, not kev, -a.criticality, a.ip), a))
            movers = [a for group in ranked.values() for _, a in sorted(group, key=lambda t: t[0])[:PRUNED_LATERAL_PER_ZONE]]
            hot = {a.id for a in movers}
            reachers = [a for group in ranked.values() for _, a in group]  # every exploitable asset can still reach a zone
        else:
            hot, movers, reachers = None, everyone, everyone
        for f in self.flows:
            entry = self._src_is_internet(f)
            srcs = [a for a in movers if self._src_matches(f, a)]
            for dst in everyone:
                if not self._dst_matches(f, dst):
                    continue
                ports = f.ports_for(dst)
                if not ports:
                    continue
                attrs = dict(
                    ports=[p for _, p in ports],
                    evidence_type=f.evidence_type,
                    confidence=f.confidence,
                    reference=f.reference,
                    fw=f.firewall_finding_ids,
                )
                if entry:
                    g.add_edge("internet", f"asset:{dst.id}", **attrs)
                if hot is not None and dst.id not in hot:
                    continue
                for src in srcs:
                    if src.id != dst.id and src.zone != dst.zone:
                        g.add_edge(f"asset:{src.id}", f"asset:{dst.id}", **attrs)
            zone_srcs = srcs if reachers is movers else [a for a in reachers if self._src_matches(f, a)]
            for z in self._sensitive_dst_zones(f):
                for src in zone_srcs:
                    if src.zone != z:
                        g.add_edge(
                            f"asset:{src.id}",
                            f"zone:{z}",
                            ports=[],
                            evidence_type=f.evidence_type,
                            confidence=f.confidence,
                            reference=f.reference,
                            fw=f.firewall_finding_ids,
                            services=f.services,
                        )
        return g

    def _exploitable(self, asset_id: str, ports: list[int]) -> list[VulnCtx]:
        vs = [v for v in self.vulns.get(asset_id, []) if SEV_RANK.get(v.severity, 0) >= 2]
        on_port = [v for v in vs if v.port is not None and (0 in ports or v.port in ports)]
        if on_port:
            return on_port
        return [v for v in vs if v.port is None]

    def _best_edge(self, u: str, v: str) -> dict[str, Any]:
        rank = {"observed": 3, "configured": 2, "documented": 1, "inferred": 0}
        edges = list(self.graph.get_edge_data(u, v).values())
        return max(edges, key=lambda e: rank.get(e["evidence_type"], 0))

    # ------------------------------------------------------------ analysis
    def attack_paths(self) -> list[list[str]]:
        g = self.graph if self.graph.number_of_nodes() else self.build()
        results: list[list[str]] = []

        def dfs(node: str, path: list[str]) -> None:
            if len(path) > self.max_depth + 1:
                return
            for nxt in {v for _, v in g.out_edges(node)}:
                if nxt in path:
                    continue
                if nxt.startswith("zone:"):
                    results.append(path + [nxt])
                    continue
                aid = nxt.split(":", 1)[1]
                ports = sorted({p for e in g.get_edge_data(node, nxt).values() for p in e["ports"]})
                a = self.assets[aid]
                if self._exploitable(aid, ports):
                    if a.zone_type in SENSITIVE_TYPES and len(path) > 1:
                        results.append(path + [nxt])
                    dfs(nxt, path + [nxt])

        dfs("internet", ["internet"])
        return results

    def scenarios(self) -> list[Scenario]:
        """One scenario per internet entry asset, built from its highest-risk
        path; other paths from the same entry point are listed as alternates."""
        g = self.graph if self.graph.number_of_nodes() else self.build()
        per_entry: dict[str, list[Scenario]] = {}
        for path in self.attack_paths():
            sc = self._scenario_from_path(path)
            if sc:
                per_entry.setdefault(sc.asset_ids[0], []).append(sc)
        for _, v in g.out_edges("internet"):
            aid = v.split(":", 1)[1]
            if aid in per_entry:
                continue
            ports = sorted({p for e in g.get_edge_data("internet", v).values() for p in e["ports"]})
            if any(SEV_RANK[x.severity] >= 3 for x in self._exploitable(aid, ports)):
                sc = self._scenario_from_path(["internet", v])
                if sc:
                    per_entry[aid] = [sc]
        out = []
        for aid, scs in per_entry.items():
            scs.sort(key=lambda s: -s.score)
            best = scs[0]
            for other in scs[1:]:
                best.alternate_paths.append(other.description)
                best.zones = sorted(set(best.zones) | set(other.zones))
                best.asset_ids += [a for a in other.asset_ids if a not in best.asset_ids]
                best.vulnerability_finding_ids = sorted(set(best.vulnerability_finding_ids) | set(other.vulnerability_finding_ids))
                best.firewall_finding_ids = sorted(set(best.firewall_finding_ids) | set(other.firewall_finding_ids))
            sensitive = sorted(z for z in best.zones if self.zone_types.get(z) in SENSITIVE_TYPES and z != self.assets[aid].zone)
            best.title = self._title(aid, best, sensitive)
            best.key = hashlib.sha256(f"entry:{aid}".encode()).hexdigest()[:32]
            out.append(best)
        return sorted(out, key=lambda s: -s.score)

    def _title(self, aid: str, sc: Scenario, sensitive: list[str]) -> str:
        a = self.assets[aid]
        name = a.name or a.ip
        vuln = next((s["vulnerabilities"][0] for s in sc.path if s.get("vulnerabilities")), None)
        vname = (vuln.get("cve") or vuln.get("title")) if vuln else "a known vulnerability"
        if a.zone_type in SENSITIVE_TYPES:
            return f"Internal asset {name} ({a.zone}) is reachable from the internet and exposed to {vname}"
        if sensitive:
            return f"Internet-facing {name} with exploitable {vname} can reach {', '.join(sensitive)}"
        return f"Internet-exposed vulnerable service on {name} ({vname})"

    def _scenario_from_path(self, path: list[str]) -> Scenario | None:
        steps: list[dict[str, Any]] = []
        vuln_ids: list[str] = []
        fw_ids: list[str] = []
        asset_ids: list[str] = []
        zones: list[str] = []
        evidence_types: list[str] = []
        entry_vulns: list[VulnCtx] = []
        for u, v in zip(path, path[1:], strict=False):
            e = self._best_edge(u, v)
            fw_ids += e["fw"]
            evidence_types.append(e["evidence_type"])
            step: dict[str, Any] = {
                "from": self.graph.nodes[u]["label"],
                "to": self.graph.nodes[v]["label"],
                "ports": e["ports"],
                "evidence_type": e["evidence_type"],
                "confidence": e["confidence"],
                "reference": e["reference"],
            }
            if v.startswith("asset:"):
                aid = v.split(":", 1)[1]
                a = self.assets[aid]
                asset_ids.append(aid)
                if a.zone:
                    zones.append(a.zone)
                vs = self._exploitable(aid, e["ports"] or [0])
                if u == "internet":
                    entry_vulns = vs
                step["vulnerabilities"] = [
                    {"finding_id": x.finding_id, "title": x.title, "cve": x.cve, "severity": x.severity, "port": x.port} for x in vs[:5]
                ]
                vuln_ids += [x.finding_id for x in vs]
            else:
                zones.append(self.graph.nodes[v]["label"])
            steps.append(step)
        if not asset_ids:
            return None
        entry = self.assets[asset_ids[0]]
        top = max(entry_vulns or [VulnCtx("", entry.id, "", "medium")], key=lambda x: (x.cvss or 0, SEV_RANK[x.severity]))
        sensitive = sorted({z for z in zones if self.zone_types.get(z) in SENSITIVE_TYPES})
        exposure_ev = evidence_types[0]
        weakest = (
            "low"
            if "inferred" in evidence_types
            else ("medium" if "documented" in evidence_types or any(s["confidence"] != "high" for s in steps) else "high")
        )
        rs = score(
            RiskInput(
                severity=top.severity,
                cvss=top.cvss,
                kev=any(x.kev for x in entry_vulns),
                epss=top.epss,
                internet_exposure=exposure_ev,
                exposed_service_affected=bool(entry_vulns and top.port is not None),
                sensitive_zones_reachable=sensitive,
                asset_criticality=max(self.assets[a].criticality for a in asset_ids),
                segmentation_weaknesses=len(set(fw_ids)),
                compensating_controls=entry.compensating_controls,
                confidence=weakest,
            )
        )
        names = [self.assets[a].name or self.assets[a].ip for a in asset_ids]
        if sensitive:
            title = (
                f"Internet-facing {names[0]} with exploitable {top.cve or top.title or 'vulnerability'} can reach {', '.join(sensitive)}"
            )
        else:
            title = f"Internet-exposed vulnerable service on {names[0]} ({top.cve or top.title})"
        remediation = [f"Patch or mitigate {top.cve or top.title} on {names[0]}" + (f" (port {top.port})" if top.port else "") + "."]
        remediation.append(f"Restrict inbound access to {names[0]} to required sources and services.")
        if len(asset_ids) > 1 or sensitive:
            remediation.append(
                "Narrow the lateral rules on this path to documented host/port pairs: "
                + ", ".join(sorted({str(s["reference"].get("rule_id", "n/a")) for s in steps[1:]}))
                + "."
            )
        remediation.append("Enable logging on every rule in the path and alert on unexpected connections.")
        key = hashlib.sha256("|".join(path).encode()).hexdigest()[:32]
        desc = " -> ".join([steps[0]["from"]] + [s["to"] for s in steps])
        return Scenario(
            key=key,
            title=title,
            severity=rs.band,
            score=rs.score,
            factors=rs.factors,
            path=steps,
            asset_ids=asset_ids,
            vulnerability_finding_ids=sorted(set(vuln_ids)),
            firewall_finding_ids=sorted(set(fw_ids)),
            zones=sorted(set(zones)),
            confidence=weakest,
            remediation_sequence=remediation,
            description=f"Attack path: {desc}.",
        )

    def contextual_scores(self) -> dict[str, tuple[float, list[dict[str, Any]]]]:
        """Contextual risk for every vulnerability finding, separate from technical severity."""
        g = self.graph if self.graph.number_of_nodes() else self.build()
        result = {}
        for aid, vulns in self.vulns.items():
            a = self.assets.get(aid)
            if not a:
                continue
            node = f"asset:{aid}"
            inbound = g.get_edge_data("internet", node) or {}
            exposed_ports = {p for e in inbound.values() for p in e["ports"]}
            exposure = None
            if inbound:
                rank = {"observed": 3, "configured": 2, "documented": 1, "inferred": 0}
                exposure = max((e["evidence_type"] for e in inbound.values()), key=lambda t: rank.get(t, 0))
            reach = sorted({self.graph.nodes[v]["label"] for _, v in g.out_edges(node) if v.startswith("zone:")})
            fw = {f for _, _, d in g.out_edges(node, data=True) for f in d["fw"]} | {f for e in inbound.values() for f in e["fw"]}
            for v in vulns:
                rs = score(
                    RiskInput(
                        severity=v.severity,
                        cvss=v.cvss,
                        kev=v.kev,
                        epss=v.epss,
                        internet_exposure=exposure,
                        exposed_service_affected=v.port is not None and (v.port in exposed_ports or 0 in exposed_ports),
                        sensitive_zones_reachable=reach,
                        asset_criticality=a.criticality,
                        segmentation_weaknesses=len(fw),
                        compensating_controls=a.compensating_controls,
                        confidence=v.confidence,
                    )
                )
                result[v.finding_id] = (rs.score, rs.factors)
        return result

    def graph_json(self) -> dict[str, Any]:
        g = self.graph if self.graph.number_of_nodes() else self.build()
        return {
            "nodes": [{"id": n, **{k: v for k, v in d.items()}} for n, d in g.nodes(data=True)],
            "edges": [
                {
                    "source": u,
                    "target": v,
                    "ports": d["ports"],
                    "evidence_type": d["evidence_type"],
                    "confidence": d["confidence"],
                    "reference": d["reference"],
                }
                for u, v, d in g.edges(data=True)
            ],
        }
