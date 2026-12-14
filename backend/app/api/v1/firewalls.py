import uuid

from fastapi import APIRouter, Depends, File, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.helpers import env_filter, log_action, scoped, severity_rank
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, get_environment, require
from app.core.errors import DomainError
from app.core.rbac import ADMIN, READ, SCAN, WRITE
from app.models.entities import FirewallConfiguration, FirewallDevice, FirewallRule, SecurityFinding
from app.schemas.common import FindingOut, FirewallConnectionIn, FirewallIn, FirewallOut, RuleOut
from app.services.firewall.parsers.registry import PARSERS
from app.services.firewall_collection import connection_view, set_connection
from app.services.firewall_service import analyze_device, import_configuration
from app.workers import tasks

router = APIRouter(prefix="/firewalls", tags=["firewalls"])


@router.get("/vendors")
def vendors(p: Principal = Depends(require(READ))) -> list[dict]:
    return [{"vendor": k, "name": v.display_name, "parser_version": v.version} for k, v in PARSERS.items()]


@router.get("", response_model=list[FirewallOut])
def list_fw(environment_id: uuid.UUID | None = None, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    return list(db.scalars(select(FirewallDevice).where(FirewallDevice.environment_id.in_(env_filter(db, p, environment_id)))))


@router.post("", response_model=FirewallOut, status_code=201)
def create_fw(body: FirewallIn, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> FirewallDevice:
    get_environment(db, p, body.environment_id)
    if body.vendor not in PARSERS:
        raise DomainError(f"Unsupported vendor. Supported: {', '.join(sorted(PARSERS))}")
    d = FirewallDevice(**body.model_dump())
    db.add(d)
    db.flush()
    log_action(db, p, "firewall.create", "firewall_device", d.id, vendor=d.vendor)
    db.commit()
    return d


@router.get("/{firewall_id}", response_model=FirewallOut)
def get_fw(firewall_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> FirewallDevice:
    return scoped(db, p, FirewallDevice, firewall_id, "Firewall")


@router.delete("/{firewall_id}", status_code=204)
def delete_fw(firewall_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> None:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    env_id = d.environment_id
    log_action(db, p, "firewall.delete", "firewall_device", d.id, hostname=d.hostname, vendor=d.vendor)
    db.delete(d)
    db.commit()
    tasks.run_analysis.delay(str(env_id))  # attack paths that relied on this device's rules are re-evaluated


@router.post("/{firewall_id}/configurations", status_code=201)
async def upload_config(
    firewall_id: uuid.UUID, file: UploadFile = File(...), p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)
) -> dict:
    """Configuration files are untrusted input: size-limited, parsed without
    executing anything (XML via defusedxml), and stored encrypted."""
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    data = await file.read(get_settings().max_upload_bytes + 1)
    if len(data) > get_settings().max_upload_bytes:
        raise DomainError("Configuration file too large")
    result = import_configuration(db, d, file.filename or "config", data, p.user.id)
    log_action(db, p, "firewall.config_import", "firewall_device", d.id, version=result["version"], rules=result["rules"])
    db.commit()
    tasks.run_analysis.delay(str(d.environment_id))
    return result


@router.get("/{firewall_id}/configurations")
def list_configs(firewall_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list[dict]:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    return [
        {
            "version": c.version,
            "filename": c.filename,
            "sha256": c.sha256,
            "imported_at": c.imported_at.isoformat(),
            "warnings": c.parse_warnings,
        }
        for c in db.scalars(
            select(FirewallConfiguration)
            .where(FirewallConfiguration.firewall_device_id == d.id)
            .order_by(FirewallConfiguration.version.desc())
        )
    ]


@router.get("/{firewall_id}/rules", response_model=list[RuleOut])
def rules(firewall_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    return list(db.scalars(select(FirewallRule).where(FirewallRule.firewall_device_id == d.id).order_by(FirewallRule.sequence)))


@router.post("/{firewall_id}/analyze")
def analyze(firewall_id: uuid.UUID, p: Principal = Depends(require(WRITE)), db: Session = Depends(get_db)) -> dict:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    res = analyze_device(db, d)
    log_action(db, p, "firewall.analyze", "firewall_device", d.id)
    db.commit()
    tasks.run_analysis.delay(str(d.environment_id))
    return res.stats


@router.get("/{firewall_id}/findings", response_model=list[FindingOut])
def fw_findings(firewall_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> list:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    return list(
        db.scalars(
            select(SecurityFinding).where(SecurityFinding.firewall_device_id == d.id).order_by(severity_rank(), SecurityFinding.title)
        )
    )


@router.get("/{firewall_id}/connection")
def get_connection(firewall_id: uuid.UUID, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)) -> dict:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    return connection_view(d)


@router.put("/{firewall_id}/connection")
def put_connection(
    firewall_id: uuid.UUID, body: FirewallConnectionIn, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)
) -> dict:
    """Store how to pull this firewall's configuration live. Requires admin
    because it stores device credentials (encrypted, never returned)."""
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    set_connection(db, d, body.model_dump(exclude={"secret"}), body.secret)
    log_action(
        db, p, "firewall.connection_set", "firewall_device", d.id, url=body.url, method=body.method, secret_changed=body.secret is not None
    )
    db.commit()
    return connection_view(d)


@router.delete("/{firewall_id}/connection", status_code=204)
def delete_connection(firewall_id: uuid.UUID, p: Principal = Depends(require(ADMIN)), db: Session = Depends(get_db)) -> None:
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    d.connection, d.encrypted_connection_secret = {}, None
    log_action(db, p, "firewall.connection_removed", "firewall_device", d.id)
    db.commit()


@router.post("/{firewall_id}/collect", status_code=202)
def collect_now(firewall_id: uuid.UUID, p: Principal = Depends(require(SCAN)), db: Session = Depends(get_db)) -> dict:
    """Pull the live configuration now. Runs on the scanner worker; the
    management address must be inside the connection's approved scope."""
    d = scoped(db, p, FirewallDevice, firewall_id, "Firewall")
    if not (d.connection or {}).get("url"):
        raise DomainError("Configure a connection for this firewall first")
    log_action(db, p, "firewall.collect_requested", "firewall_device", d.id)
    db.commit()
    res = tasks.collect_firewall.delay(str(d.id), str(p.user.id))
    out = res.result if res.ready() else None
    return {"task_id": res.id, "result": out}
