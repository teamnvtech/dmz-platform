"""Environments, network zones, zone policies and approved scan scopes."""

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped
from app.core.db import get_db
from app.core.deps import Principal, get_environment, require
from app.core.errors import Conflict, DomainError
from app.core.rbac import ADMIN, READ, SCAN, WRITE
from app.models.entities import Environment, NetworkZone, ScanScope, ZonePolicy
from app.schemas.common import (
    EnvironmentIn,
    EnvironmentOut,
    ScopeIn,
    ScopeOut,
    ZoneIn,
    ZoneOut,
    ZonePolicyIn,
    ZonePolicyOut,
    ZoneUpdate,
)

router = APIRouter(tags=["environments"])


@router.get("/environments", response_model=list[EnvironmentOut])
def list_envs(p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[Environment]:
    return list(db.scalars(select(Environment).where(Environment.organization_id == p.org_id).order_by(Environment.name)))


@router.post("/environments", response_model=EnvironmentOut, status_code=201)
def create_env(body: EnvironmentIn, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> Environment:
    env = Environment(organization_id=p.org_id, **body.model_dump())
    db.add(env)
    try:
        db.flush()
    except IntegrityError as exc:
        raise Conflict("An environment with that name already exists") from exc
    log_action(db, p, "environment.create", "environment", env.id, name=env.name)
    db.commit()
    return env


@router.patch("/environments/{environment_id}", response_model=EnvironmentOut)
def update_env(
    environment_id: uuid.UUID, body: EnvironmentIn, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)
) -> Environment:
    env = get_environment(db, p, environment_id)
    for k, v in body.model_dump().items():
        setattr(env, k, v)
    log_action(db, p, "environment.update", "environment", env.id)
    db.commit()
    return env


@router.delete("/environments/{environment_id}", status_code=204)
def delete_env(environment_id: uuid.UUID, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> None:
    env = get_environment(db, p, environment_id)
    log_action(db, p, "environment.delete", "environment", env.id, name=env.name)
    db.delete(env)
    db.commit()


# ------------------------------------------------------------------ zones
@router.get("/zones", response_model=list[ZoneOut])
def list_zones(
    environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)
) -> list[NetworkZone]:
    ids = env_filter(db, p, environment_id)
    return list(db.scalars(select(NetworkZone).where(NetworkZone.environment_id.in_(ids)).order_by(NetworkZone.trust_level)))


@router.post("/zones", response_model=ZoneOut, status_code=201)
def create_zone(body: ZoneIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> NetworkZone:
    get_environment(db, p, body.environment_id)
    z = NetworkZone(**body.model_dump())
    db.add(z)
    try:
        db.flush()
    except IntegrityError as exc:
        raise Conflict("A zone with that name already exists in the environment") from exc
    log_action(db, p, "zone.create", "network_zone", z.id, name=z.name)
    db.commit()
    return z


@router.patch("/zones/{zone_id}", response_model=ZoneOut)
def update_zone(zone_id: uuid.UUID, body: ZoneUpdate, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> NetworkZone:
    z = scoped(db, p, NetworkZone, zone_id, "Zone")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(z, k, v)
    log_action(db, p, "zone.update", "network_zone", z.id)
    db.commit()
    return z


@router.delete("/zones/{zone_id}", status_code=204)
def delete_zone(zone_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> None:
    z = scoped(db, p, NetworkZone, zone_id, "Zone")
    log_action(db, p, "zone.delete", "network_zone", z.id, name=z.name)
    db.delete(z)
    db.commit()


@router.get("/zone-policies", response_model=list[ZonePolicyOut])
def list_policies(
    environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)
) -> list[ZonePolicy]:
    return list(db.scalars(select(ZonePolicy).where(ZonePolicy.environment_id.in_(env_filter(db, p, environment_id)))))


@router.put("/zone-policies", response_model=ZonePolicyOut)
def upsert_policy(body: ZonePolicyIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> ZonePolicy:
    get_environment(db, p, body.environment_id)
    for zid in (body.source_zone_id, body.destination_zone_id):
        if scoped(db, p, NetworkZone, zid, "Zone").environment_id != body.environment_id:
            raise DomainError("Zones must belong to the environment")
    zp = db.scalar(
        select(ZonePolicy).where(
            ZonePolicy.source_zone_id == body.source_zone_id, ZonePolicy.destination_zone_id == body.destination_zone_id
        )
    )
    if zp is None:
        zp = ZonePolicy(**body.model_dump())
        db.add(zp)
    else:
        for k, v in body.model_dump().items():
            setattr(zp, k, v)
    db.flush()
    log_action(db, p, "zone_policy.upsert", "zone_policy", zp.id, allowed=zp.allowed)
    db.commit()
    return zp


# ----------------------------------------------------------------- scopes
@router.get("/scopes", response_model=list[ScopeOut])
def list_scopes(
    environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)
) -> list[ScanScope]:
    return list(db.scalars(select(ScanScope).where(ScanScope.environment_id.in_(env_filter(db, p, environment_id)))))


@router.post("/scopes", response_model=ScopeOut, status_code=201)
def create_scope(body: ScopeIn, p: Principal = Depends(require(SCAN)), db: Session = Depends(get_db)) -> ScanScope:
    """Scopes are created unapproved. An administrator must approve them before scans can run."""
    get_environment(db, p, body.environment_id)
    if not body.allowed_cidrs and not body.allowed_hostnames:
        raise DomainError("A scope needs at least one allowed CIDR or hostname")
    s = ScanScope(**body.model_dump())
    db.add(s)
    db.flush()
    log_action(db, p, "scope.create", "scan_scope", s.id, cidrs=s.allowed_cidrs, hostnames=s.allowed_hostnames)
    db.commit()
    return s


@router.post("/scopes/{scope_id}/approve", response_model=ScopeOut)
def approve_scope(scope_id: uuid.UUID, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> ScanScope:
    s = scoped(db, p, ScanScope, scope_id, "Scope")
    s.approved_by_id, s.approved_at, s.is_active = p.user.id, datetime.now(UTC), True
    log_action(db, p, "scope.approve", "scan_scope", s.id, reference=s.authorization_reference)
    db.commit()
    return s


@router.post("/scopes/{scope_id}/revoke", response_model=ScopeOut)
def revoke_scope(scope_id: uuid.UUID, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> ScanScope:
    s = scoped(db, p, ScanScope, scope_id, "Scope")
    s.is_active = False
    log_action(db, p, "scope.revoke", "scan_scope", s.id)
    db.commit()
    return s
