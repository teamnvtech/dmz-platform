"""Relational data model (blueprint Part 10). UUID keys, UTC timestamps,
foreign keys everywhere. Tenancy flows organization -> environment -> data."""

import enum
import uuid
from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base
from app.models.base import IdMixin, TimestampMixin, utcnow

JSONType = JSON().with_variant(JSONB(), "postgresql")


def _enum(e: type[enum.Enum]) -> Enum:
    return Enum(e, native_enum=False, length=40, values_callable=lambda x: [m.value for m in x])


class Role(str, enum.Enum):
    SUPER_ADMIN = "super_admin"
    ORG_ADMIN = "org_admin"
    SECURITY_ADMIN = "security_admin"
    SECURITY_ANALYST = "security_analyst"
    AUDITOR = "auditor"
    VIEWER = "viewer"


class ZoneType(str, enum.Enum):
    INTERNET = "internet"
    EXTERNAL_DMZ = "external_dmz"
    INTERNAL_DMZ = "internal_dmz"
    APPLICATION_DMZ = "application_dmz"
    MANAGEMENT = "management"
    CORPORATE_LAN = "corporate_lan"
    RESTRICTED = "restricted"
    DATABASE = "database"
    CLOUD = "cloud"
    THIRD_PARTY = "third_party"
    CUSTOM = "custom"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(str, enum.Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    IN_PROGRESS = "in_progress"
    MITIGATED = "mitigated"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class FindingType(str, enum.Enum):
    VULNERABILITY = "vulnerability"
    FIREWALL = "firewall"
    SEGMENTATION = "segmentation"
    CONFIGURATION = "configuration"
    WEB = "web"
    EXPOSURE_SCENARIO = "exposure_scenario"
    DRIFT = "drift"


class EvidenceType(str, enum.Enum):
    CONFIGURED = "configured"  # derived from firewall/routing configuration
    OBSERVED = "observed"  # confirmed by an authorized connectivity check or scan
    INFERRED = "inferred"  # derived by reasoning across other evidence
    DOCUMENTED = "documented"  # entered manually by a user


class AssessmentStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Organization(IdMixin, TimestampMixin, Base):
    __tablename__ = "organizations"
    name: Mapped[str] = mapped_column(String(200))
    slug: Mapped[str] = mapped_column(String(80), unique=True)


class User(IdMixin, TimestampMixin, Base):
    __tablename__ = "users"
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(320), unique=True)
    password_hash: Mapped[str | None] = mapped_column(String(200))
    identity_provider_id: Mapped[str | None] = mapped_column(String(300), unique=True)
    full_name: Mapped[str] = mapped_column(String(200), default="")
    role: Mapped[Role] = mapped_column(_enum(Role), default=Role.VIEWER)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RefreshToken(IdMixin, Base):
    __tablename__ = "refresh_tokens"
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Environment(IdMixin, TimestampMixin, Base):
    __tablename__ = "environments"
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    environment_type: Mapped[str] = mapped_column(String(50), default="production")
    __table_args__ = (UniqueConstraint("organization_id", "name"),)


class NetworkZone(IdMixin, TimestampMixin, Base):
    __tablename__ = "network_zones"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    zone_type: Mapped[ZoneType] = mapped_column(_enum(ZoneType))
    cidr_ranges: Mapped[list[str]] = mapped_column(JSONType, default=list)
    # Names used for this zone inside firewall configs (interface names,
    # nameif, PAN zones, FortiGate interfaces) so rules can be mapped.
    firewall_aliases: Mapped[list[str]] = mapped_column(JSONType, default=list)
    trust_level: Mapped[int] = mapped_column(Integer, default=50)  # 0 untrusted .. 100 most trusted
    description: Mapped[str] = mapped_column(Text, default="")
    __table_args__ = (UniqueConstraint("environment_id", "name"),)


class ZonePolicy(IdMixin, TimestampMixin, Base):
    """Intended architecture: which zone-to-zone flows are permitted."""

    __tablename__ = "zone_policies"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    source_zone_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("network_zones.id", ondelete="CASCADE"))
    destination_zone_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("network_zones.id", ondelete="CASCADE"))
    allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    allowed_ports: Mapped[list[str]] = mapped_column(JSONType, default=list)  # e.g. ["tcp/443", "tcp/8080-8090"]
    business_justification: Mapped[str] = mapped_column(Text, default="")
    __table_args__ = (UniqueConstraint("source_zone_id", "destination_zone_id"),)


class ScanScope(IdMixin, TimestampMixin, Base):
    """Approved assessment scope: the authorization boundary for every scan."""

    __tablename__ = "scan_scopes"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    allowed_cidrs: Mapped[list[str]] = mapped_column(JSONType, default=list)
    allowed_hostnames: Mapped[list[str]] = mapped_column(JSONType, default=list)
    excluded_cidrs: Mapped[list[str]] = mapped_column(JSONType, default=list)
    allow_public_ips: Mapped[bool] = mapped_column(Boolean, default=False)
    max_rate: Mapped[int] = mapped_column(Integer, default=100)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    authorization_reference: Mapped[str] = mapped_column(String(300), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class AssetCategory(IdMixin, Base):
    __tablename__ = "asset_categories"
    organization_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    key: Mapped[str] = mapped_column(String(80))
    label: Mapped[str] = mapped_column(String(120))
    __table_args__ = (UniqueConstraint("organization_id", "key"),)


class Asset(IdMixin, TimestampMixin, Base):
    __tablename__ = "assets"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    hostname: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    mac_address: Mapped[str | None] = mapped_column(String(32))
    asset_type: Mapped[str] = mapped_column(String(80), default="other")
    operating_system: Mapped[str] = mapped_column(String(200), default="")
    network_zone_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("network_zones.id", ondelete="SET NULL"))
    business_owner: Mapped[str] = mapped_column(String(200), default="")
    technical_owner: Mapped[str] = mapped_column(String(200), default="")
    business_criticality: Mapped[int] = mapped_column(Integer, default=3)  # 1 (low) .. 5 (mission critical)
    internet_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    # True when analysis (not a person) set internet_exposed. Derived exposure is never fed
    # back into the next analysis and is cleared when the policy no longer exposes the asset.
    exposure_derived: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    # discovered -> confirmed (authorized) -> retired
    lifecycle_status: Mapped[str] = mapped_column(String(30), default="discovered")
    authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    tags: Mapped[list[str]] = mapped_column(JSONType, default=list)
    first_discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    services: Mapped[list["Service"]] = relationship(back_populates="asset", cascade="all, delete-orphan")
    __table_args__ = (UniqueConstraint("environment_id", "ip_address"),)


class Service(IdMixin, Base):
    __tablename__ = "services"
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10), default="tcp")
    service_name: Mapped[str] = mapped_column(String(100), default="")
    product: Mapped[str] = mapped_column(String(200), default="")
    service_version: Mapped[str] = mapped_column(String(100), default="")
    cpe: Mapped[str] = mapped_column(String(300), default="")
    detection_source: Mapped[str] = mapped_column(String(50), default="manual")
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    asset: Mapped[Asset] = relationship(back_populates="services")
    __table_args__ = (UniqueConstraint("asset_id", "port", "protocol"),)


class Assessment(IdMixin, TimestampMixin, Base):
    __tablename__ = "assessments"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    scope_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scan_scopes.id", ondelete="SET NULL"))
    assessment_type: Mapped[str] = mapped_column(String(50))  # discovery, nuclei, import, connectivity
    status: Mapped[AssessmentStatus] = mapped_column(_enum(AssessmentStatus), default=AssessmentStatus.PENDING)
    targets: Mapped[list[str]] = mapped_column(JSONType, default=list)
    configuration: Mapped[dict] = mapped_column(JSONType, default=dict)
    result_summary: Mapped[dict] = mapped_column(JSONType, default=dict)
    error: Mapped[str] = mapped_column(Text, default="")
    task_id: Mapped[str | None] = mapped_column(String(100))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    initiated_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class Vulnerability(IdMixin, Base):
    """Global vulnerability intelligence (not tenant data)."""

    __tablename__ = "vulnerabilities"
    cve_id: Mapped[str | None] = mapped_column(String(40), unique=True)
    external_id: Mapped[str | None] = mapped_column(String(200), unique=True)  # for non-CVE scanner findings
    title: Mapped[str] = mapped_column(String(500), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    cvss_severity: Mapped[Severity | None] = mapped_column(_enum(Severity))
    epss_score: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    kev_status: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_due_date: Mapped[date | None] = mapped_column(Date)
    exploit_available: Mapped[bool | None] = mapped_column(Boolean)
    cwe_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    references: Mapped[list[str]] = mapped_column(JSONType, default=list)
    remediation: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_intelligence_update: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityFinding(IdMixin, Base):
    """Unified finding record for every module. Lifecycle status lives here."""

    __tablename__ = "security_findings"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    finding_type: Mapped[FindingType] = mapped_column(_enum(FindingType), index=True)
    check_id: Mapped[str] = mapped_column(String(100), default="", index=True)
    # Stable identity so re-running an analysis updates rather than duplicates.
    fingerprint: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[Severity] = mapped_column(_enum(Severity), index=True)
    contextual_risk_score: Mapped[float | None] = mapped_column(Float)
    risk_factors: Mapped[list[dict]] = mapped_column(JSONType, default=list)
    confidence: Mapped[str] = mapped_column(String(20), default="medium")  # high / medium / low / uncertain
    status: Mapped[FindingStatus] = mapped_column(_enum(FindingStatus), default=FindingStatus.OPEN, index=True)
    evidence: Mapped[dict] = mapped_column(JSONType, default=dict)
    remediation: Mapped[str] = mapped_column(Text, default="")
    asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="SET NULL"))
    firewall_device_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("firewall_devices.id", ondelete="CASCADE"))
    firewall_rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("firewall_rules.id", ondelete="SET NULL"))
    source: Mapped[str] = mapped_column(String(60), default="")  # engine or plugin that produced it
    owner: Mapped[str] = mapped_column(String(200), default="")
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    __table_args__ = (
        UniqueConstraint("environment_id", "fingerprint"),
        Index("ix_findings_env_status_sev", "environment_id", "status", "severity"),
    )


class AssetVulnerability(IdMixin, Base):
    """Detection details linking a vulnerability to an asset/service. The
    lifecycle status is held by the linked SecurityFinding (see ADR-0003)."""

    __tablename__ = "asset_vulnerabilities"
    asset_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"))
    service_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("services.id", ondelete="SET NULL"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"))
    detection_source: Mapped[str] = mapped_column(String(60))
    affected_component: Mapped[str] = mapped_column(String(300), default="")
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    remediation_notes: Mapped[str] = mapped_column(Text, default="")
    __table_args__ = (UniqueConstraint("asset_id", "vulnerability_id", "affected_component"),)


class FindingStatusHistory(IdMixin, Base):
    __tablename__ = "finding_status_history"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True)
    from_status: Mapped[str | None] = mapped_column(String(40))
    to_status: Mapped[str] = mapped_column(String(40))
    changed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    comment: Mapped[str] = mapped_column(Text, default="")
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class FindingRelationship(IdMixin, Base):
    __tablename__ = "finding_relationships"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True)
    related_finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"))
    relationship_type: Mapped[str] = mapped_column(String(40))  # component_of, enables, duplicates


class FirewallDevice(IdMixin, TimestampMixin, Base):
    __tablename__ = "firewall_devices"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    vendor: Mapped[str] = mapped_column(String(40))
    model: Mapped[str] = mapped_column(String(100), default="")
    hostname: Mapped[str] = mapped_column(String(200))
    management_ip: Mapped[str] = mapped_column(String(64), default="")
    configuration_version: Mapped[int] = mapped_column(Integer, default=0)
    last_imported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Live collection: url, username, method, verify_tls, scope_id, options. The
    # secret (password / API key / token) is stored separately and encrypted.
    connection: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    encrypted_connection_secret: Mapped[bytes | None] = mapped_column(LargeBinary)
    last_collected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_collection_error: Mapped[str] = mapped_column(Text, default="")


class FirewallConfiguration(IdMixin, Base):
    """Imported configuration file, encrypted at rest."""

    __tablename__ = "firewall_configurations"
    firewall_device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("firewall_devices.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    encrypted_content: Mapped[bytes] = mapped_column(LargeBinary)
    parse_warnings: Mapped[list[str]] = mapped_column(JSONType, default=list)
    imported_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class FirewallRule(IdMixin, Base):
    __tablename__ = "firewall_rules"
    firewall_device_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("firewall_devices.id", ondelete="CASCADE"), index=True)
    configuration_version: Mapped[int] = mapped_column(Integer)
    sequence: Mapped[int] = mapped_column(Integer)
    rule_identifier: Mapped[str] = mapped_column(String(200))
    rule_set: Mapped[str] = mapped_column(String(200), default="")
    source: Mapped[list[str]] = mapped_column(JSONType, default=list)
    destination: Mapped[list[str]] = mapped_column(JSONType, default=list)
    source_zones: Mapped[list[str]] = mapped_column(JSONType, default=list)
    destination_zones: Mapped[list[str]] = mapped_column(JSONType, default=list)
    protocol: Mapped[str] = mapped_column(String(20), default="any")
    ports: Mapped[list[str]] = mapped_column(JSONType, default=list)
    action: Mapped[str] = mapped_column(String(20))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    logging_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    description: Mapped[str] = mapped_column(Text, default="")
    normalized_configuration: Mapped[dict] = mapped_column(JSONType, default=dict)


class ConnectivityRelationship(IdMixin, TimestampMixin, Base):
    __tablename__ = "connectivity_relationships"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    source_asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    destination_asset_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    source_zone_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("network_zones.id", ondelete="CASCADE"))
    destination_zone_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("network_zones.id", ondelete="CASCADE"))
    source_cidr: Mapped[str] = mapped_column(String(64), default="")
    destination_cidr: Mapped[str] = mapped_column(String(64), default="")
    protocol: Mapped[str] = mapped_column(String(10), default="tcp")
    port: Mapped[str] = mapped_column(String(40), default="any")
    evidence_type: Mapped[EvidenceType] = mapped_column(_enum(EvidenceType))
    status: Mapped[str] = mapped_column(String(30), default="permitted")  # permitted / reachable / unreachable / unknown
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    firewall_rule_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("firewall_rules.id", ondelete="SET NULL"))
    evidence: Mapped[dict] = mapped_column(JSONType, default=dict)
    business_justification: Mapped[str] = mapped_column(Text, default="")
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ComplianceFramework(IdMixin, Base):
    __tablename__ = "compliance_frameworks"
    key: Mapped[str] = mapped_column(String(60), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(40))


class ComplianceControl(IdMixin, Base):
    __tablename__ = "compliance_controls"
    framework_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compliance_frameworks.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    __table_args__ = (UniqueConstraint("framework_id", "control_id"),)


class FindingControlMapping(IdMixin, Base):
    __tablename__ = "finding_control_mappings"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True)
    control_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("compliance_controls.id", ondelete="CASCADE"))
    mapping_rationale: Mapped[str] = mapped_column(Text, default="")
    assessment_status: Mapped[str] = mapped_column(String(30), default="needs_review")
    assessor_comment: Mapped[str] = mapped_column(Text, default="")
    __table_args__ = (UniqueConstraint("finding_id", "control_id"),)


class EvidenceAttachment(IdMixin, Base):
    __tablename__ = "evidence_attachments"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    content_type: Mapped[str] = mapped_column(String(100))
    encrypted_content: Mapped[bytes] = mapped_column(LargeBinary)
    comment: Mapped[str] = mapped_column(Text, default="")
    uploaded_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RemediationTask(IdMixin, TimestampMixin, Base):
    __tablename__ = "remediation_tasks"
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True)
    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(30), default="open")  # open / in_progress / done / cancelled
    due_date: Mapped[date | None] = mapped_column(Date)
    remediation_description: Mapped[str] = mapped_column(Text, default="")
    risk_acceptance_reason: Mapped[str] = mapped_column(Text, default="")
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Report(IdMixin, Base):
    __tablename__ = "reports"
    environment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    report_type: Mapped[str] = mapped_column(String(50))
    format: Mapped[str] = mapped_column(String(10))
    title: Mapped[str] = mapped_column(String(300))
    content: Mapped[bytes] = mapped_column(LargeBinary)
    generated_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Integration(IdMixin, TimestampMixin, Base):
    __tablename__ = "integrations"
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    plugin: Mapped[str] = mapped_column(String(60))
    name: Mapped[str] = mapped_column(String(120))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict] = mapped_column(JSONType, default=dict)  # non-secret settings
    encrypted_secrets: Mapped[bytes | None] = mapped_column(LargeBinary)
    __table_args__ = (UniqueConstraint("organization_id", "name"),)


class Notification(IdMixin, Base):
    __tablename__ = "notifications"
    organization_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="info")
    read: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AuditLog(IdMixin, Base):
    """Append-only. The migration installs a trigger rejecting UPDATE/DELETE."""

    __tablename__ = "audit_logs"
    organization_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("organizations.id", ondelete="SET NULL"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(100))
    resource_type: Mapped[str] = mapped_column(String(60))
    resource_id: Mapped[str | None] = mapped_column(String(100))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    meta: Mapped[dict] = mapped_column("metadata", JSONType, default=dict)
