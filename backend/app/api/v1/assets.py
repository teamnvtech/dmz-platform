import csv
import io
import ipaddress
import uuid

from fastapi import APIRouter, Body, Depends, File, Form, Query, UploadFile
from fastapi.responses import Response
from sqlalchemy import cast, delete, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped, severity_rank
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, get_environment, require
from app.core.errors import Conflict, DomainError
from app.core.pagination import Page, PageParams, paginate
from app.core.rbac import READ, WRITE
from app.models.entities import Asset, AssetCategory, NetworkZone, SecurityFinding, Service
from app.schemas.common import AssetIn, AssetOut, AssetUpdate, CategoryIn, FindingOut, ServiceOut
from app.services.reports.render import _csv_safe
from app.services.zones_service import zone_context, zone_for_ip

router = APIRouter(tags=["assets"])
DEFAULT_CATEGORIES = [
    "web_server",
    "application_server",
    "reverse_proxy",
    "waf",
    "dns_server",
    "mail_gateway",
    "load_balancer",
    "vpn_gateway",
    "file_transfer",
    "api_gateway",
    "network_appliance",
    "other",
]
CSV_COLUMNS = [
    "hostname",
    "ip_address",
    "asset_type",
    "operating_system",
    "zone",
    "business_owner",
    "technical_owner",
    "business_criticality",
    "internet_exposed",
    "lifecycle_status",
    "tags",
]


@router.get("/assets", response_model=Page[AssetOut])
def list_assets(
    environment_id: uuid.UUID | None = None,
    zone_id: uuid.UUID | None = None,
    q: str | None = None,
    asset_type: str | None = None,
    tag: str | None = None,
    internet_exposed: bool | None = None,
    lifecycle_status: str | None = None,
    authorized: bool | None = None,
    sort: str = Query("ip_address", pattern="^-?(ip_address|hostname|business_criticality|last_seen_at)$"),
    page: PageParams = Depends(),
    p: Principal = Depends(require(READ)),
    db: Session = Depends(get_db),
) -> Page:
    stmt = select(Asset).where(Asset.environment_id.in_(env_filter(db, p, environment_id)))
    if zone_id:
        stmt = stmt.where(Asset.network_zone_id == zone_id)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Asset.hostname.ilike(like), Asset.ip_address.ilike(like), Asset.business_owner.ilike(like)))
    if asset_type:
        stmt = stmt.where(Asset.asset_type == asset_type)
    if internet_exposed is not None:
        stmt = stmt.where(Asset.internet_exposed == internet_exposed)
    if lifecycle_status:
        stmt = stmt.where(Asset.lifecycle_status == lifecycle_status)
    if authorized is not None:
        stmt = stmt.where(Asset.authorized == authorized)
    if tag:
        stmt = stmt.where(cast(Asset.tags, JSONB).contains([tag]))
    col = getattr(Asset, sort.lstrip("-"))
    stmt = stmt.order_by(col.desc() if sort.startswith("-") else col)
    rows, total = paginate(db, stmt, page)
    return Page(items=[AssetOut.model_validate(r) for r in rows], total=total, limit=page.limit, offset=page.offset)


@router.post("/assets", response_model=AssetOut, status_code=201)
def create_asset(body: AssetIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> Asset:
    get_environment(db, p, body.environment_id)
    data = body.model_dump()
    if data["network_zone_id"]:
        scoped(db, p, NetworkZone, data["network_zone_id"], "Zone")
    else:
        ctx, _ = zone_context(db, body.environment_id)
        data["network_zone_id"] = zone_for_ip(ctx, body.ip_address)
    a = Asset(**data)
    db.add(a)
    try:
        db.flush()
    except IntegrityError as exc:
        raise Conflict("An asset with that IP already exists in the environment") from exc
    log_action(db, p, "asset.create", "asset", a.id, ip=a.ip_address)
    db.commit()
    return a


@router.get("/assets/export")
def export_assets(environment_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Response:
    get_environment(db, p, environment_id)
    zones = {z.id: z.name for z in db.scalars(select(NetworkZone).where(NetworkZone.environment_id == environment_id))}
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for a in db.scalars(select(Asset).where(Asset.environment_id == environment_id).order_by(Asset.ip_address)):
        w.writerow(
            [
                _csv_safe(x)
                for x in [
                    a.hostname,
                    a.ip_address,
                    a.asset_type,
                    a.operating_system,
                    zones.get(a.network_zone_id, ""),
                    a.business_owner,
                    a.technical_owner,
                    a.business_criticality,
                    a.internet_exposed,
                    a.lifecycle_status,
                    ";".join(a.tags),
                ]
            ]
        )
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="assets.csv"'})


@router.post("/assets/import")
async def import_assets(
    environment_id: uuid.UUID = Form(...),
    file: UploadFile = File(...),
    p: Principal = Depends(require(WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    get_environment(db, p, environment_id)
    raw = await file.read(get_settings().max_upload_bytes + 1)
    if len(raw) > get_settings().max_upload_bytes:
        raise DomainError("File too large")
    zones = {z.name.lower(): z.id for z in db.scalars(select(NetworkZone).where(NetworkZone.environment_id == environment_id))}
    ctx, _ = zone_context(db, environment_id)
    created = updated = 0
    errors: list[str] = []
    for n, row in enumerate(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))), 2):
        try:
            body = AssetIn(
                environment_id=environment_id,
                hostname=(row.get("hostname") or "").strip(),
                ip_address=(row.get("ip_address") or "").strip(),
                asset_type=(row.get("asset_type") or "other").strip() or "other",
                operating_system=(row.get("operating_system") or "").strip(),
                business_owner=(row.get("business_owner") or "").strip(),
                technical_owner=(row.get("technical_owner") or "").strip(),
                business_criticality=int(row.get("business_criticality") or 3),
                internet_exposed=(row.get("internet_exposed") or "").strip().lower() in {"true", "1", "yes"},
                lifecycle_status=(row.get("lifecycle_status") or "confirmed").strip(),
                tags=[t for t in (row.get("tags") or "").split(";") if t],
            )
        except (ValueError, TypeError) as exc:
            errors.append(f"row {n}: {exc}")
            continue
        zid = zones.get((row.get("zone") or "").strip().lower()) or zone_for_ip(ctx, body.ip_address)
        a = db.scalar(select(Asset).where(Asset.environment_id == environment_id, Asset.ip_address == body.ip_address))
        data = body.model_dump(exclude={"environment_id"})
        data["network_zone_id"] = zid
        if a is None:
            db.add(Asset(environment_id=environment_id, **data))
            created += 1
        else:
            for k, v in data.items():
                setattr(a, k, v)
            updated += 1
    log_action(db, p, "asset.import", "asset", None, created=created, updated=updated, errors=len(errors))
    db.commit()
    return {"created": created, "updated": updated, "errors": errors[:100]}


@router.get("/assets/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> Asset:
    return scoped(db, p, Asset, asset_id, "Asset")


@router.patch("/assets/{asset_id}", response_model=AssetOut)
def update_asset(asset_id: uuid.UUID, body: AssetUpdate, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> Asset:
    a = scoped(db, p, Asset, asset_id, "Asset")
    changes = body.model_dump(exclude_unset=True)
    if changes.get("network_zone_id"):
        scoped(db, p, NetworkZone, changes["network_zone_id"], "Zone")
    if changes.get("authorized") and a.lifecycle_status == "discovered" and "lifecycle_status" not in changes:
        changes["lifecycle_status"] = "confirmed"
    if "internet_exposed" in changes:
        a.exposure_derived = False  # a person's statement replaces the derived value
    for k, v in changes.items():
        setattr(a, k, v)
    log_action(db, p, "asset.update", "asset", a.id, fields=sorted(changes))
    db.commit()
    return a


@router.post("/assets/bulk-delete")
def bulk_delete_assets(
    environment_id: uuid.UUID = Body(...),
    cidr: str = Body(...),
    p: Principal = Depends(require(WRITE)),
    db: Session = Depends(get_db),
) -> dict:
    """Delete every asset of one environment whose address is inside `cidr`,
    with its services and findings. Used to remove imported or test data."""
    get_environment(db, p, environment_id)
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise DomainError(f"Invalid network: {cidr!r}") from exc
    ids = []
    for asset_id, ip in db.execute(select(Asset.id, Asset.ip_address).where(Asset.environment_id == environment_id)):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            ids.append(asset_id)
    for i in range(0, len(ids), 5000):
        db.execute(delete(Asset).where(Asset.id.in_(ids[i : i + 5000])))
    log_action(db, p, "asset.bulk_delete", "environment", environment_id, cidr=str(net), deleted=len(ids))
    db.commit()
    return {"deleted": len(ids), "cidr": str(net)}


@router.delete("/assets/{asset_id}", status_code=204)
def delete_asset(asset_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> None:
    a = scoped(db, p, Asset, asset_id, "Asset")
    log_action(db, p, "asset.delete", "asset", a.id, ip=a.ip_address)
    db.delete(a)
    db.commit()


@router.get("/assets/{asset_id}/services", response_model=list[ServiceOut])
def asset_services(asset_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[Service]:
    a = scoped(db, p, Asset, asset_id, "Asset")
    return list(db.scalars(select(Service).where(Service.asset_id == a.id).order_by(Service.port)))


@router.get("/assets/{asset_id}/vulnerabilities", response_model=list[FindingOut])
def asset_findings(asset_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[SecurityFinding]:
    a = scoped(db, p, Asset, asset_id, "Asset")
    return list(
        db.scalars(
            select(SecurityFinding)
            .where(SecurityFinding.asset_id == a.id)
            .order_by(severity_rank(), SecurityFinding.contextual_risk_score.desc().nulls_last())
        )
    )


@router.get("/asset-categories")
def categories(p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[dict]:
    custom = db.scalars(select(AssetCategory).where(AssetCategory.organization_id == p.org_id))
    return [{"key": k, "label": k.replace("_", " ").title(), "custom": False} for k in DEFAULT_CATEGORIES] + [
        {"key": c.key, "label": c.label, "custom": True} for c in custom
    ]


@router.post("/asset-categories", status_code=201)
def add_category(body: CategoryIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> dict:
    if body.key in DEFAULT_CATEGORIES:
        raise Conflict("Category already exists")
    db.add(AssetCategory(organization_id=p.org_id, key=body.key, label=body.label))
    try:
        db.commit()
    except IntegrityError as exc:
        raise Conflict("Category already exists") from exc
    return {"key": body.key, "label": body.label, "custom": True}
