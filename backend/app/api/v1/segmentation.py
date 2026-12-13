"""Topology, connectivity relationships, segmentation findings and risk intelligence."""

import uuid
from typing import Any

from fastapi import APIRouter, Body, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped
from app.core.db import get_db
from app.core.deps import Principal, get_environment, require
from app.core.errors import DomainError
from app.core.rbac import READ, WRITE
from app.models.entities import (
    Asset,
    ConnectivityRelationship,
    EvidenceType,
    FindingType,
    FirewallDevice,
    NetworkZone,
    SecurityFinding,
    ZoneType,
)
from app.schemas.common import ConnectivityIn, ConnectivityOut, FindingOut
from app.services.analysis import risk_graph, run_environment_analysis

router = APIRouter(tags=["segmentation & risk"])


@router.get("/topology")
def topology(environment_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    get_environment(db, p, environment_id)
    zones = list(db.scalars(select(NetworkZone).where(NetworkZone.environment_id == environment_id)))
    assets = list(db.scalars(select(Asset).where(Asset.environment_id == environment_id)))
    fws = list(db.scalars(select(FirewallDevice).where(FirewallDevice.environment_id == environment_id)))
    rels = list(db.scalars(select(ConnectivityRelationship).where(ConnectivityRelationship.environment_id == environment_id)))
    graph = risk_graph(db, environment_id)
    zid = {z.name: str(z.id) for z in zones}
    zone_edges: dict[tuple[str, str], dict[str, Any]] = {}
    for rel in rels:
        s = str(rel.source_zone_id) if rel.source_zone_id else None
        t = str(rel.destination_zone_id) if rel.destination_zone_id else None
        if s and t:
            zone_edges.setdefault((s, t), {"source": s, "target": t, "services": [], "evidence": []})
            zone_edges[(s, t)]["services"].append(f"{rel.protocol}/{rel.port}")
            zone_edges[(s, t)]["evidence"].append({"type": rel.evidence_type.value, "status": rel.status, "relationship_id": str(rel.id)})
    return {
        "zones": [
            {"id": str(z.id), "name": z.name, "zone_type": z.zone_type.value, "cidrs": z.cidr_ranges, "trust_level": z.trust_level}
            for z in zones
        ],
        "assets": [
            {
                "id": str(a.id),
                "label": a.hostname or a.ip_address,
                "ip": a.ip_address,
                "type": a.asset_type,
                "zone_id": str(a.network_zone_id) if a.network_zone_id else None,
                "internet_exposed": a.internet_exposed,
            }
            for a in assets
        ],
        "firewalls": [{"id": str(f.id), "hostname": f.hostname, "vendor": f.vendor} for f in fws],
        "relationships": list(zone_edges.values()),
        "graph": graph,
        "zone_ids": zid,
    }


@router.post("/topology/import")
def import_topology(
    environment_id: uuid.UUID = Body(...),
    zones: list[dict] = Body(default=[]),
    relationships: list[dict] = Body(default=[]),
    p: Principal = Depends(require(WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    """Manual topology import: zones (name, zone_type, cidrs, aliases) and documented zone-to-zone relationships."""
    get_environment(db, p, environment_id)
    existing = {z.name: z for z in db.scalars(select(NetworkZone).where(NetworkZone.environment_id == environment_id))}
    created = 0
    for z in zones:
        try:
            zt = ZoneType(z["zone_type"])
        except (KeyError, ValueError) as exc:
            raise DomainError(f"Invalid zone definition: {z}") from exc
        if z["name"] in existing:
            existing[z["name"]].cidr_ranges = z.get("cidrs", existing[z["name"]].cidr_ranges)
            existing[z["name"]].firewall_aliases = z.get("aliases", existing[z["name"]].firewall_aliases)
            continue
        nz = NetworkZone(
            environment_id=environment_id,
            name=z["name"],
            zone_type=zt,
            cidr_ranges=z.get("cidrs", []),
            firewall_aliases=z.get("aliases", []),
            trust_level=int(z.get("trust_level", 50)),
        )
        db.add(nz)
        existing[nz.name] = nz
        created += 1
    db.flush()
    rels = 0
    for r in relationships:
        s, t = existing.get(r.get("source_zone", "")), existing.get(r.get("destination_zone", ""))
        if not s or not t:
            raise DomainError(f"Unknown zone in relationship {r}")
        db.add(
            ConnectivityRelationship(
                environment_id=environment_id,
                source_zone_id=s.id,
                destination_zone_id=t.id,
                protocol=r.get("protocol", "tcp"),
                port=str(r.get("port", "any")),
                evidence_type=EvidenceType.DOCUMENTED,
                status="permitted",
                business_justification=r.get("justification", ""),
            )
        )
        rels += 1
    log_action(db, p, "topology.import", "environment", environment_id, zones=created, relationships=rels)
    db.commit()
    return {"zones_created": created, "relationships_created": rels}


@router.get("/connectivity", response_model=list[ConnectivityOut])
def list_conn(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    return list(
        db.scalars(
            select(ConnectivityRelationship)
            .where(ConnectivityRelationship.environment_id.in_(env_filter(db, p, environment_id)))
            .order_by(ConnectivityRelationship.last_observed_at.desc())
        )
    )


@router.post("/connectivity", response_model=ConnectivityOut, status_code=201)
def add_conn(body: ConnectivityIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> ConnectivityRelationship:
    get_environment(db, p, body.environment_id)
    for field, model in (
        ("source_asset_id", Asset),
        ("destination_asset_id", Asset),
        ("source_zone_id", NetworkZone),
        ("destination_zone_id", NetworkZone),
    ):
        if getattr(body, field):
            scoped(db, p, model, getattr(body, field))
    if not (body.source_asset_id or body.source_zone_id) or not (body.destination_asset_id or body.destination_zone_id):
        raise DomainError("A relationship needs a source and a destination (asset or zone)")
    rel = ConnectivityRelationship(**{**body.model_dump(), "evidence_type": EvidenceType(body.evidence_type)})
    db.add(rel)
    db.flush()
    log_action(db, p, "connectivity.create", "connectivity_relationship", rel.id)
    db.commit()
    return rel


@router.delete("/connectivity/{rel_id}", status_code=204)
def del_conn(rel_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> None:
    rel = scoped(db, p, ConnectivityRelationship, rel_id, "Relationship")
    db.delete(rel)
    log_action(db, p, "connectivity.delete", "connectivity_relationship", rel_id)
    db.commit()


@router.get("/segmentation/findings", response_model=list[FindingOut])
def seg_findings(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    return list(
        db.scalars(
            select(SecurityFinding)
            .where(
                SecurityFinding.environment_id.in_(env_filter(db, p, environment_id)),
                SecurityFinding.finding_type == FindingType.SEGMENTATION,
            )
            .order_by(SecurityFinding.severity)
        )
    )


@router.post("/analysis/run")
def run(environment_id: uuid.UUID = Body(..., embed=True), p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> dict:
    get_environment(db, p, environment_id)
    stats = run_environment_analysis(db, environment_id)
    log_action(db, p, "analysis.run", "environment", environment_id, **{k: v for k, v in stats.items() if k != "graph"})
    db.commit()
    return stats


@router.get("/risk/scenarios", response_model=list[FindingOut])
def scenarios(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    return list(
        db.scalars(
            select(SecurityFinding)
            .where(
                SecurityFinding.environment_id.in_(env_filter(db, p, environment_id)),
                SecurityFinding.finding_type == FindingType.EXPOSURE_SCENARIO,
            )
            .order_by(SecurityFinding.contextual_risk_score.desc().nulls_last())
        )
    )


@router.get("/risk/graph")
def graph(environment_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    get_environment(db, p, environment_id)
    return risk_graph(db, environment_id)
