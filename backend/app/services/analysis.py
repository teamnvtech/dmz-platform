"""Environment-wide analysis: segmentation assessment, contextual risk scoring
and attack-path correlation across all modules."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from app.models.entities import (
    Asset,
    ConnectivityRelationship,
    EvidenceType,
    FindingRelationship,
    FindingStatus,
    FindingType,
    FirewallDevice,
    SecurityFinding,
    Service,
    Vulnerability,
)
from app.services.findings import CLOSED, fingerprint, resolve_missing, upsert_finding
from app.services.firewall.analyzer import analyze
from app.services.firewall_service import parse_device
from app.services.risk.correlation import SENSITIVE_TYPES, AssetCtx, CorrelationEngine, FlowCtx, NatCtx, VulnCtx
from app.services.segmentation.engine import ConnectivityEdge, SegmentationEngine
from app.services.zones_service import zone_context, zone_policies


def _flows_for_env(db: Session, environment_id: uuid.UUID) -> tuple[list[Any], list[FlowCtx], list[NatCtx], dict[str, list[str]]]:
    ctx, _ = zone_context(db, environment_id)
    fw_findings: dict[str, list[str]] = {}
    for f in db.scalars(
        select(SecurityFinding).where(
            SecurityFinding.environment_id == environment_id,
            SecurityFinding.finding_type == FindingType.FIREWALL,
            SecurityFinding.status.not_in(CLOSED),
        )
    ):
        rid = (f.evidence or {}).get("rule_id")
        if rid and f.severity.value in {"critical", "high", "medium"}:
            fw_findings.setdefault(f"{f.firewall_device_id}:{(f.evidence or {}).get('rule_set')}:{rid}", []).append(str(f.id))
    per_device, flows, nats = [], [], []
    for dev in db.scalars(select(FirewallDevice).where(FirewallDevice.environment_id == environment_id)):
        parsed = parse_device(db, dev)
        if parsed is None:
            continue
        res = analyze(parsed, ctx)
        # Rules for traffic addressed to the firewall host itself (iptables INPUT, nftables
        # input hook) say nothing about what may pass *through* it, so they are not flows
        # between zones. They are still analyzed as rules of that device.
        res.flows = [fl for fl in res.flows if fl.rule.destination_zones != ["self"]]
        per_device.append((dev, res))
        for n in parsed.nat_rules:
            if n.original_destination.networks and n.translated_destination.networks:
                nats.append(NatCtx([str(x) for x in n.original_destination.networks], [str(x) for x in n.translated_destination.networks]))
        for fl in res.flows:
            r = fl.rule
            flows.append(
                FlowCtx(
                    src_any=r.source.any,
                    src_nets=[str(n) for n in r.source.networks],
                    dst_any=r.destination.any,
                    dst_nets=[str(n) for n in r.destination.networks],
                    src_zones=[z.name for z in fl.source_zones] if fl.source_zones is not None else None,
                    dst_zones=[z.name for z in fl.destination_zones] if fl.destination_zones is not None else None,
                    services=None if r.any_service else [(s.protocol, lo, hi) for s in r.services for lo, hi in (s.ports or [(1, 65535)])],
                    evidence_type="configured",
                    confidence="high" if r.fully_resolved else "medium",
                    reference={"device": dev.hostname, "device_id": str(dev.id), "rule_id": r.rule_id, "rule_set": r.rule_set},
                    firewall_finding_ids=fw_findings.get(f"{dev.id}:{r.rule_set}:{r.rule_id}", []),
                )
            )
    return per_device, flows, nats, fw_findings


GROUP_ASSET_LIST_LIMIT = 500


def group_scenarios(engine: CorrelationEngine, scenarios: list) -> list:
    """Collapse scenarios that are the same exposure on many assets.

    Fifty web servers in one zone, reachable through the same firewall rule, with
    the same vulnerability and the same onward reach are one problem with one fix,
    not fifty. They become a single scenario that lists the affected assets; the
    highest-scoring member supplies the path and the score."""
    groups: dict[tuple, list] = {}
    for sc in scenarios:
        entry = engine.assets[sc.asset_ids[0]]
        first = sc.path[0] if sc.path else {}
        # The worst vulnerability on the entry asset (listed first) identifies the problem; other,
        # lesser findings on individual assets must not split the group.
        worst = (first.get("vulnerabilities") or [{}])[0]
        vulns = worst.get("cve") or worst.get("title", "")
        reached = tuple(sorted(z for z in sc.zones if engine.zone_types.get(z) in SENSITIVE_TYPES and z != entry.zone))
        # Same way in, same problem, same sensitive zones within reach. The exact next hops are
        # left out: which of several equivalent routes represents an asset is incidental.
        sig = (entry.zone, _ref_key(first.get("reference")), vulns, reached)
        groups.setdefault(sig, []).append(sc)
    out = []
    for sig, members in groups.items():
        if len(members) == 1:
            out.append(members[0])
            continue
        members.sort(key=lambda s: -s.score)
        rep = members[0]
        entry = engine.assets[rep.asset_ids[0]]
        entry_ids = [m.asset_ids[0] for m in members]
        name = entry.name or entry.ip
        rep.title = rep.title.replace(f"Internet-facing {name} ", f"{len(members)} internet-facing assets in {entry.zone} ", 1)
        rep.title = rep.title.replace(f"Internal asset {name} ({entry.zone}) is", f"{len(members)} internal assets in {entry.zone} are", 1)
        rep.title = rep.title.replace(f"service on {name} ", f"service on {len(members)} assets in {entry.zone} ", 1)
        rep.description = (
            f"{rep.description} The same path applies to {len(members)} assets in {entry.zone}; {name} is shown as the example."
        )
        rep.affected_assets = [
            {"id": aid, "name": engine.assets[aid].name or engine.assets[aid].ip, "ip": engine.assets[aid].ip}
            for aid in entry_ids[:GROUP_ASSET_LIST_LIMIT]
        ]
        rep.affected_count = len(members)
        rep.vulnerability_finding_ids = sorted({v for m in members for v in m.vulnerability_finding_ids})
        rep.firewall_finding_ids = sorted({v for m in members for v in m.firewall_finding_ids})
        rep.key = hashlib.sha256(("group:" + json.dumps(sig, default=str, sort_keys=True)).encode()).hexdigest()[:32]
        out.append(rep)
    return sorted(out, key=lambda s: -s.score)


def _ref_key(ref: Any) -> str:
    return json.dumps(ref, sort_keys=True, default=str) if ref else ""


def run_environment_analysis(db: Session, environment_id: uuid.UUID) -> dict[str, Any]:
    # One analysis per environment at a time: a second caller waits for the first
    # to commit, then recomputes on top of its results instead of colliding with it.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"), {"k": f"analysis:{environment_id}"})
        db.expire_all()
    ctx, zones = zone_context(db, environment_id)
    seg = SegmentationEngine(ctx.zones, zone_policies(db, environment_id, zones))
    per_device, flows, nats, _ = _flows_for_env(db, environment_id)
    assets = list(db.scalars(select(Asset).where(Asset.environment_id == environment_id, Asset.lifecycle_status != "retired")))
    asset_by_id = {a.id: a for a in assets}

    # ---- segmentation: configured + observed/documented/inferred relationships
    edges: list[ConnectivityEdge] = []
    for dev, res in per_device:
        edges += seg.edges_from_flows(dev.hostname, res.flows)
    rels = list(db.scalars(select(ConnectivityRelationship).where(ConnectivityRelationship.environment_id == environment_id)))
    for rel in rels:
        sz = zones.get(rel.source_zone_id) if rel.source_zone_id else None
        dz = zones.get(rel.destination_zone_id) if rel.destination_zone_id else None
        if sz is None and rel.source_asset_id in asset_by_id:
            sz = zones.get(asset_by_id[rel.source_asset_id].network_zone_id)
        if dz is None and rel.destination_asset_id in asset_by_id:
            dz = zones.get(asset_by_id[rel.destination_asset_id].network_zone_id)
        if sz and dz and sz.id != dz.id:
            edges.append(
                ConnectivityEdge(
                    sz.name,
                    dz.name,
                    [f"{rel.protocol}/{rel.port}"],
                    rel.evidence_type.value,
                    rel.status,
                    rel.confidence,
                    {"relationship_id": str(rel.id)},
                )
            )
    seen: set[str] = set()
    for f in seg.evaluate(edges):
        fp = fingerprint("segmentation", f.fingerprint_key)
        if fp in seen:
            continue
        seen.add(fp)
        upsert_finding(
            db,
            environment_id,
            fp,
            finding_type=FindingType.SEGMENTATION,
            title=f.title,
            severity=f.severity,
            source="segmentation",
            check_id=f.check_id,
            description=f.explanation,
            remediation=f.remediation,
            confidence=f.confidence,
            evidence={**f.evidence, "source_zone": f.source_zone, "destination_zone": f.destination_zone},
        )
    resolve_missing(db, environment_id, "segmentation", seen)

    # ---- correlation
    # Joined, not an IN list: PostgreSQL accepts at most 65,535 bind parameters per statement.
    svc_rows = db.scalars(select(Service).join(Asset, Service.asset_id == Asset.id).where(Asset.environment_id == environment_id))
    services: dict[uuid.UUID, list[tuple[str, int]]] = {}
    for s in svc_rows:
        if s.asset_id in asset_by_id:
            services.setdefault(s.asset_id, []).append((s.protocol, s.port))
    for rel in rels:  # observed internet reachability
        if (
            rel.destination_asset_id in asset_by_id
            and rel.status == "reachable"
            and rel.source_zone_id in zones
            and zones[rel.source_zone_id].zone_type.value == "internet"
            and rel.port.isdigit()
        ):
            flows.append(
                FlowCtx(
                    True,
                    [],
                    False,
                    [asset_by_id[rel.destination_asset_id].ip_address],
                    None,
                    None,
                    [(rel.protocol, int(rel.port), int(rel.port))],
                    rel.evidence_type.value,
                    rel.confidence,
                    {"relationship_id": str(rel.id)},
                )
            )
    actx = []
    for a in assets:
        z = zones.get(a.network_zone_id) if a.network_zone_id else None
        try:
            ipaddress.ip_address(a.ip_address)
        except ValueError:
            continue
        actx.append(
            AssetCtx(
                str(a.id),
                a.hostname or a.ip_address,
                a.ip_address,
                z.name if z else None,
                z.zone_type.value if z else None,
                a.business_criticality,
                a.internet_exposed and not a.exposure_derived,
                services.get(a.id, []),
                [t.split(":", 1)[1] for t in a.tags if t.startswith("compensating:")],
            )
        )
    vctx, vfindings = [], {}
    stmt = (
        select(SecurityFinding, Vulnerability)
        .outerjoin(Vulnerability, SecurityFinding.vulnerability_id == Vulnerability.id)
        .where(
            SecurityFinding.environment_id == environment_id,
            SecurityFinding.finding_type.in_([FindingType.VULNERABILITY, FindingType.WEB]),
            SecurityFinding.status.not_in(CLOSED | {FindingStatus.ACCEPTED_RISK}),
            SecurityFinding.asset_id.is_not(None),
        )
    )
    for f, v in db.execute(stmt):
        vfindings[str(f.id)] = f
        vctx.append(
            VulnCtx(
                str(f.id),
                str(f.asset_id),
                f.title,
                f.severity.value,
                v.cve_id if v else None,
                v.cvss_score if v else None,
                bool(v and v.kev_status),
                v.epss_score if v else None,
                (f.evidence or {}).get("port"),
                (f.evidence or {}).get("protocol", "tcp"),
                f.confidence,
            )
        )
    engine = CorrelationEngine(actx, vctx, flows, {z.name: z.zone_type.value for z in zones.values()}, nats, flow_hubs=True)
    engine.build()
    # Assets the firewall policy (or observed connectivity) exposes to the
    # Internet are flagged so inventory and dashboards reflect configured reality.
    if engine.graph.has_node("internet"):
        exposed = {n.split(":", 1)[1] for n in engine.graph.successors("internet") if str(n).startswith("asset:")}
        for a in assets:
            if str(a.id) in exposed and not a.internet_exposed:
                a.internet_exposed = a.exposure_derived = True
            elif a.exposure_derived and str(a.id) not in exposed:
                a.internet_exposed = a.exposure_derived = False
    for fid, (sc, factors) in engine.contextual_scores().items():
        vfindings[fid].contextual_risk_score = sc
        vfindings[fid].risk_factors = factors
    scen_seen: set[str] = set()
    scenarios = group_scenarios(engine, engine.scenarios())
    for s in scenarios:
        fp = fingerprint("scenario", s.key)
        scen_seen.add(fp)
        f = upsert_finding(
            db,
            environment_id,
            fp,
            finding_type=FindingType.EXPOSURE_SCENARIO,
            title=s.title[:500],
            severity=s.severity,
            source="correlation",
            check_id="RISK-001",
            description=s.description,
            confidence=s.confidence,
            contextual_risk_score=s.score,
            risk_factors=s.factors,
            asset_id=uuid.UUID(s.asset_ids[0]),
            remediation="\n".join(f"{i}. {r}" for i, r in enumerate(s.remediation_sequence, 1)),
            evidence={
                "path": s.path,
                "alternate_paths": s.alternate_paths,
                "zones": s.zones,
                "asset_ids": s.asset_ids,
                "vulnerability_finding_ids": s.vulnerability_finding_ids,
                "firewall_finding_ids": s.firewall_finding_ids,
                "affected_count": getattr(s, "affected_count", 1),
                "affected_assets": getattr(s, "affected_assets", []),
            },
        )
        db.flush()
        db.execute(delete(FindingRelationship).where(FindingRelationship.finding_id == f.id))
        for rid in s.vulnerability_finding_ids + s.firewall_finding_ids:
            db.add(FindingRelationship(finding_id=f.id, related_finding_id=uuid.UUID(rid), relationship_type="component_of"))
    resolve_missing(db, environment_id, "correlation", scen_seen)
    db.flush()
    return {
        "segmentation_findings": len(seen),
        "scenarios": len(scenarios),
        "scored_vulnerabilities": len(vctx),
        "flows": len(flows),
        "graph": {"nodes": engine.graph.number_of_nodes(), "edges": engine.graph.number_of_edges()},
    }


def risk_graph(db: Session, environment_id: uuid.UUID) -> dict[str, Any]:
    _, zones = zone_context(db, environment_id)
    _, flows, nats, _ = _flows_for_env(db, environment_id)
    assets = list(db.scalars(select(Asset).where(Asset.environment_id == environment_id)))
    svc: dict[uuid.UUID, list[tuple[str, int]]] = {}
    for s in db.scalars(select(Service).join(Asset, Service.asset_id == Asset.id).where(Asset.environment_id == environment_id)):
        svc.setdefault(s.asset_id, []).append((s.protocol, s.port))
    actx = [
        AssetCtx(
            str(a.id),
            a.hostname or a.ip_address,
            a.ip_address,
            zones[a.network_zone_id].name if a.network_zone_id in zones else None,
            zones[a.network_zone_id].zone_type.value if a.network_zone_id in zones else None,
            a.business_criticality,
            a.internet_exposed and not a.exposure_derived,
            svc.get(a.id, []),
        )
        for a in assets
    ]
    return CorrelationEngine(actx, [], flows, {z.name: z.zone_type.value for z in zones.values()}, nats).graph_json()


def record_observation(db: Session, environment_id: uuid.UUID, **kw: Any) -> ConnectivityRelationship:
    rel = ConnectivityRelationship(environment_id=environment_id, evidence_type=EvidenceType.OBSERVED, **kw)
    db.add(rel)
    return rel
