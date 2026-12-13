from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import NetworkZone, ZonePolicy
from app.services.firewall.zones import ZoneContext, ZoneRef
from app.services.segmentation.engine import ZonePolicyRule


def zone_context(db: Session, environment_id: uuid.UUID) -> tuple[ZoneContext, dict[uuid.UUID, NetworkZone]]:
    zones = list(db.scalars(select(NetworkZone).where(NetworkZone.environment_id == environment_id)))
    refs = [ZoneRef(name=z.name, zone_type=z.zone_type.value, cidrs=z.cidr_ranges, aliases=z.firewall_aliases, id=str(z.id)) for z in zones]
    return ZoneContext(refs), {z.id: z for z in zones}


def zone_policies(db: Session, environment_id: uuid.UUID, zones: dict[uuid.UUID, NetworkZone]) -> list[ZonePolicyRule]:
    out = []
    for p in db.scalars(select(ZonePolicy).where(ZonePolicy.environment_id == environment_id)):
        if p.source_zone_id in zones and p.destination_zone_id in zones:
            out.append(
                ZonePolicyRule(
                    zones[p.source_zone_id].name, zones[p.destination_zone_id].name, p.allowed, p.allowed_ports, p.business_justification
                )
            )
    return out


def zone_for_ip(ctx: ZoneContext, ip: str) -> uuid.UUID | None:
    try:
        z = ctx.zone_for_ip(ip)
    except ValueError:
        return None
    return uuid.UUID(z.id) if z and z.id else None
