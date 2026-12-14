# DMZ Security Posture & Exposure Intelligence Platform

[![CI](https://github.com/teamnvtech/dmz-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/teamnvtech/dmz-platform/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/teamnvtech/dmz-platform?include_prereleases&sort=semver)](https://github.com/teamnvtech/dmz-platform/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/teamnvtech/dmz-platform?style=social)](https://github.com/teamnvtech/dmz-platform/stargazers)

**Community Edition · Apache-2.0**

An open-source platform that answers one question security teams struggle with:
**"If an attacker gets a foothold in our DMZ, what can they actually reach?"**

Vulnerability scanners list CVEs. Firewall auditors list risky rules. Network diagrams
show intended zones. This platform correlates all three, so a medium-severity bug on an
internet-facing web server that the firewall lets reach your database is ranked above a
critical bug on an isolated host, and you can see *why*.

> **Status: early release (v0.2).** Tested end to end in the bundled lab, where five commercial
> firewalls are API simulators and iptables/nftables are real. Feedback from real networks,
> sanitized configs and parser bug reports are very welcome: open an issue.

![Risk intelligence: an attack path from the Internet through the DMZ](docs/images/risk.png)

## What it does

| Area | Capability |
| --- | --- |
| **Firewall analysis** | Parses Cisco ASA, FortiGate, Palo Alto PAN-OS, Check Point (Management API export), pfSense/OPNsense, iptables and nftables into one normalized model. Rule-order-aware checks for any/any rules, shadowed and redundant rules, Internet-to-internal access, exposed management, risky services, missing logging, overly broad NAT, configuration drift between versions and more (FW-001…FW-017). |
| **Live collection** | Optionally pulls each firewall's configuration over its read-only management API (PAN-OS XML API, FortiOS REST, Check Point Management API, ASA REST API, OPNsense API, or any HTTPS URL), on demand and daily. Credentials are encrypted, the management address must be inside an approved scope, and unchanged configurations are not re-imported. |
| **Segmentation** | Models zones (Internet, external/application DMZ, corporate LAN, database, management…) and compares intended policy with *configured* (firewall), *observed* (scans) and *documented* connectivity. Flags DMZ-to-internal paths, missing zone isolation and policy violations (SEG-001…SEG-007). |
| **Exposure correlation** | Builds a reachability graph from firewall flows, NAT and observed services, then finds attack paths from the Internet through DMZ assets to sensitive zones. A hop only counts as exploitable when a vulnerability exists on a port the path actually reaches. |
| **Explainable risk** | Every finding gets a 0–100 contextual score with the factors that produced it (CVSS, KEV, EPSS, exposure, reachability, asset criticality, compensating controls). Scores prioritize; they are not probabilities. |
| **Discovery and imports** | Scope-enforced Nmap discovery (TCP connect, rate limited, no intrusive scripts) and imports from Nmap XML, Nuclei JSONL, Trivy JSON, Greenbone/OpenVAS XML and OWASP ZAP JSON. |
| **Vulnerability intelligence** | NVD, CISA KEV and FIRST EPSS enrichment, online or by file upload for air-gapped sites. |
| **Compliance evidence** | Maps findings to NIST CSF 2.0, NIST SP 800-53r5, NIST SP 800-41r1, CIS Controls v8 and OWASP Top 10 as evidence for an assessor (not a pass/fail verdict). |
| **Reports** | Executive, vulnerability, firewall, segmentation, inventory, exposure, compliance and remediation reports as PDF, HTML, CSV or JSON. |
| **Platform** | Multi-tenant organizations and environments, RBAC (6 roles), OIDC SSO, account lockout, refresh-token rotation, encryption at rest for configs/evidence/secrets, append-only audit log, finding lifecycle and remediation tracking, REST API with OpenAPI docs. |

## Quick start (5 minutes)

Requirements: Docker with Compose v2.

```bash
git clone https://github.com/teamnvtech/dmz-platform.git && cd dmz-platform
cp .env.example .env
# Fill in every CHANGE-ME value. Generate the encryption key with:
docker compose run --rm --no-deps backend dmzctl gen-key
docker compose up -d --build
```

Open <http://localhost:8080> and sign in with `DMZ_BOOTSTRAP_ADMIN_EMAIL` / `DMZ_BOOTSTRAP_ADMIN_PASSWORD`.

### Try it with the demo lab

The lab adds isolated Docker networks that mirror a classic three-tier DMZ, four small target
containers, and **seven firewall devices** on a management network that the platform pulls
configurations from live:

```bash
docker compose -f docker-compose.yml -f lab/docker-compose.lab.yml up -d --build
python3 lab/seed.py --live --email admin@example.com --password '<your bootstrap password>'
```

| Device | Vendor | What it is |
| --- | --- | --- |
| `edge-asa-01` | Cisco ASA | Simulated ASA REST API |
| `dmz-fgt-01` | FortiGate | Simulated FortiOS REST API |
| `core-pa-01` | Palo Alto | Simulated PAN-OS XML API |
| `lab-opnsense-01` | OPNsense | Simulated OPNsense API |
| `cp-gw-01` | Check Point | Simulated Management API |
| `web-01-host-fw` | iptables | **Real** ruleset loaded in the container's kernel, served from `iptables-save` |
| `app-01-host-fw` | nftables | **Real** ruleset loaded in the container's kernel, served from `nft list ruleset` |

The five commercial devices are *API simulators*, not firewall emulators: they serve the sample
configurations in `samples/firewalls/` through the same endpoints, authentication and response
shapes as the real products, so no vendor images or licenses are needed (all seven share one
small image). Edit a sample file and press **Pull live config** to see drift detection.
Against real devices you use the same feature with your device's URL and a read-only account.

Choose the **DMZ Lab** environment. Under **Risk Intelligence** you will see the path
`Internet → dmz-web-01 → dmz-app-01 → int-db-01 → Corporate LAN`, with the firewall rule
and vulnerability behind every hop. Add `--scan` to the seed command to run a real,
scope-restricted Nmap discovery of the lab networks. Without `--live` the seed uploads the
sample files instead of pulling them.

### CLI only: audit a firewall config in CI

```bash
pip install ./backend
dmzctl analyze samples/firewalls/fortigate.conf --zones samples/firewalls/zones.json --fail-on high
dmzctl analyze edge-asa.cfg --format json > findings.json
```

`dmzctl analyze` needs no database. It exits non-zero when findings at or above `--fail-on` exist,
so it can gate firewall change requests in a pipeline. `--format sarif` writes SARIF for GitHub
code scanning.

### GitHub Action: audit firewall-as-code on every pull request

```yaml
permissions:
  contents: read
  security-events: write   # only needed to upload SARIF
jobs:
  firewall-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: teamnvtech/dmz-platform@v0.2.0
        with:
          config: firewalls/edge-fw01.conf
          zones: firewalls/zones.json   # optional, enables segmentation checks
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: dmzctl.sarif
```

### Prebuilt images

Each release publishes amd64 and arm64 images to GitHub Container Registry:
`ghcr.io/teamnvtech/dmz-platform-backend`, `-scanner` and `-frontend`, tagged with the version
and `latest`. SBOMs and checksums are attached to the [release](https://github.com/teamnvtech/dmz-platform/releases).

## Safety model

This is a security tool that can send network traffic, so the defaults are conservative:

- **No scan without an approved scope.** Targets must fall inside an approved, unexpired scope
  (CIDRs, hostnames, exclusions). Hostnames are resolved and *every* resolved address must be in
  scope. Public IPs need explicit opt-in. Results outside scope are discarded.
- **Non-destructive by default.** Nmap runs TCP connect scans without NSE scripts and with a rate
  cap. Nuclei runs exclude `dos`, `intrusive`, `fuzz` and `bruteforce` templates.
  Connectivity validation is a single TCP connect.
- **No traffic leaves your network on its own.** Nuclei runs with out-of-band (interactsh)
  testing and redirects disabled, and every scanner and configuration pull connects to the exact
  address that passed the scope check, so a DNS change cannot redirect it.
- **Scanning is isolated** in a separate worker (`scanner-worker`) that you place where it may
  reach approved targets. The API and web UI never touch target networks.
- **Untrusted input is treated as hostile.** Uploaded configs and reports are size-limited,
  XML is parsed with `defusedxml`, CSV exports are guarded against formula injection.
- **Secrets stay encrypted.** Firewall configurations, evidence attachments and integration
  credentials are encrypted at rest (Fernet); tokens and secrets are redacted from logs.

Only scan networks you own or are authorized in writing to test. See
[docs/threat-model.md](docs/threat-model.md).

## Architecture

```
            ┌────────── nginx (edge, :8080) ──────────┐
            │                                         │
      React UI (static)                     FastAPI REST API ── PostgreSQL
                                                  │
                                       Redis ─────┼───── Celery worker (analysis, intel, reports)
                                                  └───── Celery scanner-worker (Nmap / Nuclei, scope enforced)
```

A modular monolith: parsers, engines and plugins are plain Python packages with typed
interfaces, so they can be tested and reused without the web stack. Details in
[docs/architecture.md](docs/architecture.md).

## Documentation

- [Installation and production hardening](docs/installation.md)
- [Architecture](docs/architecture.md) and [data model](docs/data-model.md)
- [Risk model and scoring](docs/risk-model.md)
- [Writing parser and scanner plugins](docs/plugins.md)
- [REST API](docs/api.md) (interactive docs at `/api/docs`)
- [Threat model](docs/threat-model.md) and [RBAC](docs/security/rbac.md)
- [Architecture decision records](docs/adr/)
- [Hosted, agentless deployment (design proposal)](docs/design/hosted-agentless.md)
- [Project status](PROJECT_STATUS.md) and [roadmap](ROADMAP.md)

## Development

```bash
# Backend (needs PostgreSQL; tests create and drop a dmz_test database)
cd backend && pip install -e ".[dev]"
ruff check app tests && pytest -q

# Frontend
cd frontend && npm ci && npm run dev   # proxies /api to localhost:8000
npm run typecheck && npm test && npm run build
```

Contributions are welcome. Firewall parsers for more vendors and versions, sanitized sample
configs, and scanner importers are the most valuable places to start. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Editions

This repository is the complete **Community Edition** under Apache-2.0, including attack-path
correlation and explainable risk scoring. NV Tech may offer commercial support and additional
enterprise features separately; nothing in this repository depends on them.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party attributions.
