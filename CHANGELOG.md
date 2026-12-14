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

### Fixed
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
