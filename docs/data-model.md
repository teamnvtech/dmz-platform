# Data model

All tables use UUID primary keys and `created_at`/`updated_at` timestamps. Enumerations are
stored as strings. Evidence and flexible attributes use JSONB.

```mermaid
erDiagram
  organizations ||--o{ users : has
  organizations ||--o{ environments : has
  organizations ||--o{ integrations : has
  organizations ||--o{ audit_logs : records
  organizations ||--o{ notifications : receives
  users ||--o{ refresh_tokens : holds
  environments ||--o{ network_zones : contains
  environments ||--o{ zone_policies : defines
  environments ||--o{ scan_scopes : authorizes
  environments ||--o{ assets : contains
  environments ||--o{ assessments : runs
  environments ||--o{ firewall_devices : contains
  environments ||--o{ security_findings : contains
  environments ||--o{ connectivity_relationships : documents
  environments ||--o{ reports : produces
  network_zones ||--o{ assets : places
  asset_categories ||--o{ assets : classifies
  assets ||--o{ services : exposes
  assets ||--o{ asset_vulnerabilities : affected_by
  vulnerabilities ||--o{ asset_vulnerabilities : detected_as
  vulnerabilities ||--o{ security_findings : describes
  firewall_devices ||--o{ firewall_configurations : versions
  firewall_devices ||--o{ firewall_rules : contains
  security_findings ||--o{ finding_status_history : tracks
  security_findings ||--o{ finding_relationships : links
  security_findings ||--o{ finding_control_mappings : maps
  security_findings ||--o{ evidence_attachments : supports
  security_findings ||--o{ remediation_tasks : drives
  compliance_frameworks ||--o{ compliance_controls : contains
  compliance_controls ||--o{ finding_control_mappings : mapped_by
```

## Key tables

| Table | Notes |
| --- | --- |
| `scan_scopes` | Allowed CIDRs/hostnames, exclusions, public-IP flag, rate, `authorization_reference`, `approved_by/at`, `valid_until`. Required for any traffic-generating job. |
| `assets` | `authorized` is false for anything discovered or imported until a user confirms it. `internet_exposed` is set manually or derived from firewall policy. |
| `vulnerabilities` | Global CVE/advisory catalog with CVSS, KEV status and due date, EPSS score and percentile. |
| `security_findings` | Unified findings. `fingerprint` is unique per environment so re-imports update instead of duplicating; resolved findings reopen automatically when detected again. |
| `firewall_configurations` | Raw configuration, encrypted with Fernet, with version number and hash for drift detection. |
| `firewall_rules` | Normalized rules for display and search; analysis re-parses the stored configuration. |
| `connectivity_relationships` | Documented, inferred or validated connectivity with evidence type and confidence. |
| `evidence_attachments`, `integrations.encrypted_secrets` | Encrypted at rest. |
| `audit_logs` | Append-only: a PostgreSQL trigger rejects `UPDATE` and `DELETE`. |

Migrations live in `backend/alembic/versions`. CI runs `alembic check` to catch model drift.
