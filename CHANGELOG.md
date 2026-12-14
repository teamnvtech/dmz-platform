# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Live firewall configuration collection over read-only management APIs (PAN-OS, FortiOS,
  Check Point, ASA REST API, OPNsense, generic HTTPS), on demand and daily, scope-enforced,
  with encrypted credentials and unchanged-config detection.
- Demo lab: seven firewall devices (five API simulators, real iptables and nftables rulesets)
  on a management network; `lab/seed.py --live`.
- Discovery targets accept ranges (`10.0.0.5-10.0.0.40`, `10.0.0.5-40`), mixed lists separated
  by commas, spaces or new lines, and an "entire approved scope" option. Requests larger than
  one job (4,096 addresses) are split into several jobs automatically, up to
  `DMZ_SCAN_MAX_HOSTS_PER_REQUEST` (default 262,144). Every address is still checked against
  the approved scope before anything is queued.
- `lab/loadtest.py`: synthetic load test (65,535 assets by default) that exercises the import,
  ingest, analysis, API and report paths without sending any network traffic.
- Delete firewall button on the Firewalls page, with a confirmation step; deleting a device
  re-runs analysis. `POST /assets/bulk-delete` removes all assets of an environment inside a range.
- `lab/loadtest.py --environment "DMZ Lab"` loads the synthetic estate into an existing
  environment; `cleanup` then removes only the load-test data.
- Design proposal for a hosted, agentless deployment (`docs/design/hosted-agentless.md`).

### Changed
- Bulk ingest: scanner results are matched and written in batches (65,535 assets in about
  25 seconds on a laptop-class machine, previously minutes per 8,000).
- Correlation prunes asset-to-asset edges in environments above 2,000 assets so analysis
  stays bounded; assets with exploitable findings are always kept.
- The topology view draws the most exposed assets per zone and shows a count of the rest.

### Fixed
- Findings sort by severity in the order critical, high, medium, low, info (was alphabetical)
  in the findings list, firewall findings, segmentation findings, asset findings and the
  dashboard chart.
- Analysis no longer fails above 65,535 assets in one environment (PostgreSQL bind-parameter
  limit) and stays bounded when a large estate shares an environment with permissive firewall
  rules: lateral movement is modelled between the 15 most severe exploitable assets per zone.
- Two analysis runs for the same environment no longer collide (per-environment lock).
- Repeated analysis runs give the same result: exposure derived by one run is no longer an
  input to the next, and is cleared when the policy stops exposing the asset.
- Refresh-token reuse now revokes all of the user's sessions.
- Posture score no longer collapses to zero when one finding source dominates.

## [0.1.0] - 2026-12-13

First public release of the Community Edition.

### Added
- Firewall parsers: Cisco ASA, FortiGate, Palo Alto PAN-OS, Check Point (Management API JSON),
  pfSense/OPNsense, iptables, nftables; normalized rule model and 17 policy checks; drift detection.
- Zone model, intended zone policy and segmentation engine using configured, observed,
  documented and inferred evidence.
- Attack-path correlation from the Internet to sensitive zones and explainable 0–100 risk scores.
- Scope-enforced Nmap discovery, Nuclei execution, and imports for Nmap, Nuclei, Trivy,
  Greenbone/OpenVAS and OWASP ZAP.
- NVD, CISA KEV and FIRST EPSS enrichment (online and offline).
- Compliance evidence mapping (NIST CSF 2.0, SP 800-53r5, SP 800-41r1, CIS v8, OWASP Top 10).
- Eight report types in PDF, HTML, CSV and JSON.
- Multi-tenant RBAC, OIDC, account lockout, refresh-token rotation, encryption at rest,
  append-only audit log, finding lifecycle and remediation tracking.
- React web UI, REST API with OpenAPI, `dmzctl` CLI, Docker Compose deployment and demo lab.
