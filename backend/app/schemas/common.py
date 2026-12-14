import ipaddress
import re
import uuid
from datetime import date, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.entities import FindingStatus, Role, ZoneType


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


def _cidrs(v: list[str]) -> list[str]:
    return [str(ipaddress.ip_network(c.strip(), strict=False)) for c in v]


# ---------------------------------------------------------------- auth/users
class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class RefreshIn(BaseModel):
    refresh_token: str


class UserOut(ORM):
    id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    full_name: str
    role: Role
    is_active: bool
    created_at: datetime


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = ""
    role: Role = Role.VIEWER
    password: str | None = Field(default=None, min_length=12, max_length=200)
    identity_provider_id: str | None = None


class UserUpdate(BaseModel):
    full_name: str | None = None
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=200)


class OrganizationOut(ORM):
    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    slug: str = Field(pattern=r"^[a-z0-9-]{2,80}$")
    admin_email: EmailStr
    admin_password: str = Field(min_length=12, max_length=200)


# ------------------------------------------------------------- environments
class EnvironmentIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    environment_type: str = "production"


class EnvironmentOut(ORM, EnvironmentIn):
    id: uuid.UUID
    organization_id: uuid.UUID
    created_at: datetime


class ZoneIn(BaseModel):
    environment_id: uuid.UUID
    name: str = Field(min_length=1, max_length=120)
    zone_type: ZoneType
    cidr_ranges: list[str] = []
    firewall_aliases: list[str] = []
    trust_level: int = Field(default=50, ge=0, le=100)
    description: str = ""

    _v = field_validator("cidr_ranges")(_cidrs)


class ZoneUpdate(BaseModel):
    name: str | None = None
    cidr_ranges: list[str] | None = None
    firewall_aliases: list[str] | None = None
    trust_level: int | None = Field(default=None, ge=0, le=100)
    description: str | None = None

    @field_validator("cidr_ranges")
    @classmethod
    def _c(cls, v: list[str] | None) -> list[str] | None:
        return _cidrs(v) if v is not None else None


class ZoneOut(ORM):
    id: uuid.UUID
    environment_id: uuid.UUID
    name: str
    zone_type: ZoneType
    cidr_ranges: list[str]
    firewall_aliases: list[str]
    trust_level: int
    description: str


class ZonePolicyIn(BaseModel):
    environment_id: uuid.UUID
    source_zone_id: uuid.UUID
    destination_zone_id: uuid.UUID
    allowed: bool
    allowed_ports: list[str] = []
    business_justification: str = ""

    @field_validator("allowed_ports")
    @classmethod
    def _p(cls, v: list[str]) -> list[str]:
        for p in v:
            if not re.fullmatch(r"(tcp|udp|any)/\d{1,5}(-\d{1,5})?", p):
                raise ValueError(f"invalid port spec {p!r}; use tcp/443 or tcp/8000-8100")
        return v


class ZonePolicyOut(ORM, ZonePolicyIn):
    id: uuid.UUID


class ScopeIn(BaseModel):
    environment_id: uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    allowed_cidrs: list[str] = []
    allowed_hostnames: list[str] = []
    excluded_cidrs: list[str] = []
    allow_public_ips: bool = False
    max_rate: int = Field(default=100, ge=1, le=10000)
    valid_until: datetime | None = None
    authorization_reference: str = Field(default="", max_length=300)

    _a = field_validator("allowed_cidrs", "excluded_cidrs")(_cidrs)


class ScopeOut(ORM, ScopeIn):
    id: uuid.UUID
    approved_by_id: uuid.UUID | None
    approved_at: datetime | None
    is_active: bool


# ------------------------------------------------------------------- assets
class AssetIn(BaseModel):
    environment_id: uuid.UUID
    hostname: str = ""
    ip_address: str
    asset_type: str = "other"
    operating_system: str = ""
    network_zone_id: uuid.UUID | None = None
    business_owner: str = ""
    technical_owner: str = ""
    business_criticality: int = Field(default=3, ge=1, le=5)
    internet_exposed: bool = False
    lifecycle_status: str = "confirmed"
    authorized: bool = True
    tags: list[str] = []

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, v: str) -> str:
        return str(ipaddress.ip_address(v.strip()))


class AssetUpdate(BaseModel):
    hostname: str | None = None
    asset_type: str | None = None
    operating_system: str | None = None
    network_zone_id: uuid.UUID | None = None
    business_owner: str | None = None
    technical_owner: str | None = None
    business_criticality: int | None = Field(default=None, ge=1, le=5)
    internet_exposed: bool | None = None
    lifecycle_status: str | None = Field(default=None, pattern="^(discovered|confirmed|retired)$")
    authorized: bool | None = None
    tags: list[str] | None = None


class ServiceOut(ORM):
    id: uuid.UUID
    port: int
    protocol: str
    service_name: str
    product: str
    service_version: str
    cpe: str
    detection_source: str
    last_seen_at: datetime


class AssetOut(ORM):
    id: uuid.UUID
    environment_id: uuid.UUID
    hostname: str
    ip_address: str
    mac_address: str | None
    asset_type: str
    operating_system: str
    network_zone_id: uuid.UUID | None
    business_owner: str
    technical_owner: str
    business_criticality: int
    internet_exposed: bool
    lifecycle_status: str
    authorized: bool
    tags: list[str]
    first_discovered_at: datetime
    last_seen_at: datetime
    last_assessed_at: datetime | None


class CategoryIn(BaseModel):
    key: str = Field(pattern=r"^[a-z0-9_-]{2,80}$")
    label: str


# --------------------------------------------------------------- discovery
class JobIn(BaseModel):
    environment_id: uuid.UUID
    scope_id: uuid.UUID
    plugin: str = Field(default="nmap", pattern="^(nmap|nuclei)$")
    # CIDRs, single addresses, ranges (10.0.0.5-10.0.0.40 or 10.0.0.5-40) and approved hostnames.
    # Each item may itself be a comma/space/newline separated list.
    targets: list[str] = Field(default_factory=list, max_length=4096)
    whole_scope: bool = False  # scan every approved range (minus exclusions) instead of `targets`
    options: dict[str, Any] = {}


class AssessmentOut(ORM):
    id: uuid.UUID
    environment_id: uuid.UUID
    scope_id: uuid.UUID | None
    assessment_type: str
    status: str
    targets: list[str]
    configuration: dict[str, Any]
    result_summary: dict[str, Any]
    error: str
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class BatchCancelOut(BaseModel):
    batch_id: uuid.UUID
    cancelled: int
    total: int
    job_ids: list[uuid.UUID]


# ---------------------------------------------------------------- findings
class FindingOut(ORM):
    id: uuid.UUID
    environment_id: uuid.UUID
    finding_type: str
    check_id: str
    title: str
    description: str
    severity: str
    contextual_risk_score: float | None
    risk_factors: list[dict[str, Any]]
    confidence: str
    status: str
    evidence: dict[str, Any]
    remediation: str
    asset_id: uuid.UUID | None
    vulnerability_id: uuid.UUID | None
    firewall_device_id: uuid.UUID | None
    firewall_rule_id: uuid.UUID | None
    source: str
    owner: str
    first_detected_at: datetime
    last_detected_at: datetime
    resolved_at: datetime | None


class FindingUpdate(BaseModel):
    status: FindingStatus | None = None
    owner: str | None = Field(default=None, max_length=200)
    comment: str = Field(default="", max_length=4000)


class RemediationIn(BaseModel):
    assigned_to_id: uuid.UUID | None = None
    due_date: date | None = None
    remediation_description: str = ""
    risk_acceptance_reason: str = ""


class RemediationUpdate(BaseModel):
    assigned_to_id: uuid.UUID | None = None
    status: str | None = Field(default=None, pattern="^(open|in_progress|done|cancelled)$")
    due_date: date | None = None
    remediation_description: str | None = None


class RemediationOut(ORM):
    id: uuid.UUID
    finding_id: uuid.UUID
    assigned_to_id: uuid.UUID | None
    status: str
    due_date: date | None
    remediation_description: str
    risk_acceptance_reason: str
    completed_at: datetime | None
    created_at: datetime


class VulnerabilityOut(ORM):
    id: uuid.UUID
    cve_id: str | None
    external_id: str | None
    title: str
    description: str
    cvss_score: float | None
    cvss_vector: str
    cvss_severity: str | None
    epss_score: float | None
    epss_percentile: float | None
    kev_status: bool
    kev_due_date: date | None
    exploit_available: bool | None
    cwe_ids: list[str]
    references: list[str]
    remediation: str
    last_intelligence_update: datetime | None


# ---------------------------------------------------------------- firewall
class FirewallIn(BaseModel):
    environment_id: uuid.UUID
    vendor: str
    hostname: str = Field(min_length=1, max_length=200)
    model: str = ""
    management_ip: str = ""


class FirewallOut(ORM, FirewallIn):
    id: uuid.UUID
    configuration_version: int
    last_imported_at: datetime | None
    last_collected_at: datetime | None = None
    last_collection_error: str = ""


class FirewallConnectionIn(BaseModel):
    """Live collection settings. ``secret`` is a password, API key or token;
    omit it to keep the stored one, send "" to remove it. It is never returned."""

    url: str = Field(min_length=8, max_length=500)
    username: str = Field(default="", max_length=200)
    secret: str | None = Field(default=None, max_length=4000)
    method: str = Field(default="auto", pattern="^(auto|http)$")
    verify_tls: bool = True
    scope_id: uuid.UUID
    options: dict[str, str] = {}


class RuleOut(ORM):
    id: uuid.UUID
    sequence: int
    rule_identifier: str
    rule_set: str
    source: list[str]
    destination: list[str]
    source_zones: list[str]
    destination_zones: list[str]
    protocol: str
    ports: list[str]
    action: str
    enabled: bool
    logging_enabled: bool
    description: str
    normalized_configuration: dict[str, Any]


# ------------------------------------------------------------ segmentation
class ConnectivityIn(BaseModel):
    environment_id: uuid.UUID
    source_asset_id: uuid.UUID | None = None
    destination_asset_id: uuid.UUID | None = None
    source_zone_id: uuid.UUID | None = None
    destination_zone_id: uuid.UUID | None = None
    protocol: str = Field(default="tcp", pattern="^(tcp|udp|icmp|any)$")
    port: str = Field(default="any", pattern=r"^(any|\d{1,5}(-\d{1,5})?)$")
    evidence_type: str = Field(default="documented", pattern="^(documented|inferred)$")
    status: str = Field(default="permitted", pattern="^(permitted|reachable|unreachable|unknown)$")
    confidence: str = Field(default="medium", pattern="^(high|medium|low)$")
    business_justification: str = ""


class ConnectivityOut(ORM):
    id: uuid.UUID
    environment_id: uuid.UUID
    source_asset_id: uuid.UUID | None
    destination_asset_id: uuid.UUID | None
    source_zone_id: uuid.UUID | None
    destination_zone_id: uuid.UUID | None
    protocol: str
    port: str
    evidence_type: str
    status: str
    confidence: str
    evidence: dict[str, Any]
    business_justification: str
    last_observed_at: datetime


class ValidateIn(BaseModel):
    environment_id: uuid.UUID
    scope_id: uuid.UUID
    source_zone_id: uuid.UUID
    checks: list[dict[str, Any]] = Field(min_length=1, max_length=200)  # {"asset_id"| "ip", "port"}


# ----------------------------------------------------------------- reports
class ReportIn(BaseModel):
    environment_id: uuid.UUID
    report_type: str = Field(pattern="^(executive|vulnerability|firewall|segmentation|inventory|exposure|compliance|remediation)$")
    format: str = Field(pattern="^(pdf|html|csv|json)$")


class ReportOut(ORM):
    id: uuid.UUID
    environment_id: uuid.UUID
    report_type: str
    format: str
    title: str
    generated_at: datetime


class IntegrationIn(BaseModel):
    plugin: str
    name: str = Field(min_length=1, max_length=120)
    enabled: bool = True
    config: dict[str, Any] = {}
    secrets: dict[str, str] = {}


class IntegrationOut(ORM):
    id: uuid.UUID
    plugin: str
    name: str
    enabled: bool
    config: dict[str, Any]
    has_secrets: bool = False


class AskIn(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
    environment_id: uuid.UUID | None = None
