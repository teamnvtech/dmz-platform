# 0003: One findings table with a shared lifecycle

**Status:** Accepted · 2026-12

## Context
Vulnerabilities, web findings, firewall findings, segmentation findings and exposure scenarios
all need status, owner, evidence, compliance mapping, remediation and history.

## Decision
Store all of them in `security_findings` with a `finding_type`, a per-environment `fingerprint`
and type-specific data in JSONB `evidence`. `asset_vulnerabilities` keeps detection details for
the asset-to-CVE relation and links back to the finding.

## Consequences
- One lifecycle implementation (`services/findings.py`): upsert by fingerprint, auto-reopen
  when a resolved finding is detected again, auto-resolve when a source stops reporting it.
- Dashboards, reports and compliance query one table.
- Type-specific fields are less strictly typed; API schemas document the evidence shapes.
