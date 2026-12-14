# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Exposure path grouping keys on the most severe vulnerability of the entry asset, so an asset
  with an extra, lesser finding is no longer split out of its group.
- Exposure paths are grouped by entry zone, entry rule, worst vulnerability and the sensitive
  zones within reach; which of several equivalent routes represents an asset no longer splits
  a group.
- A path's score counts every sensitive zone its title lists, and the representative path is
  chosen the same way on every run (highest score, then shortest), so scores no longer shift
  between runs.

## [0.3.0] - 2026-12-14

### Upgrade notes
- **`REDIS_PASSWORD` is now required** in `.env` (letters and digits; see `.env.example`).
  Redis runs with `requirepass`, and the stack will not start without it.
- The API refuses to start if `DMZ_SECRET_KEY` is a placeholder or under 32 characters, in
  every environment (previously only when `DMZ_ENVIRONMENT=production`), and refuses to create
  the first administrator with the `CHANGE-ME` example password or one under 12 characters.
- NVD/KEV/EPSS import and sync now need a **super administrator** (the data is shared by all
  organizations).

### Security
Fixes from the 0.2.0 security review.
- High: the first-run super administrator could be created with the example password published
  in `.env.example`. Startup now refuses it.
- High: an organization administrator could reset the password of, deactivate or demote a super
  administrator in the same organization. Only a super administrator can change one now.
- High: outside `DMZ_ENVIRONMENT=production` tokens were signed with the public default key, so
  anyone could forge a login. The key check now applies everywhere.
- Nuclei jobs honour the scope's rate limit (`-rl` is capped at the scope's `max_rate`), and
  Nuclei and Nmap options are validated: rate, severity list, `timeout_seconds` (never above
  `DMZ_SCAN_JOB_TIMEOUT_SECONDS`), `host_timeout_minutes`, `skip_ping`; unknown Nuclei options are
  rejected.
- Changing a user's password or role, or deactivating them, revokes their refresh tokens.
- Audit log addresses can no longer be chosen by the client: nginx overwrites
  `X-Forwarded-For`, and the API trusts it only from private addresses
  (`DMZ_FORWARDED_ALLOW_IPS`).
- nginx limits login and token refresh to 10 requests a minute per client address. Failed logins
  for unknown, wrong-password and locked accounts return the same message.
- Non-CVE scanner findings get their own vulnerability record per organization, so one tenant's
  import cannot change the text another tenant sees; NVD sync now replaces scanner-supplied CVE
  titles.
- Intelligence uploads are size-checked and gzip files are decompressed with a 512 MB limit.
- PostgreSQL and Redis moved to an internal `data` network; the frontend container drops all
  capabilities.
- Images: edge, frontend and lab nginx 1.31-alpine, Node 26 build stage, and the backend image
  applies Debian security updates at build time. Dependabot now also watches the compose files.
- CI and release workflows pin every action to a commit SHA and Trivy to a digest; the release
  tag reaches shell steps through `env`, not inline expansion.

### Changed
- Backend dependencies: cryptography 51.0.1, pyjwt 2.15.1, python-multipart 0.0.34, uvicorn
  0.56.0, pydantic 2.14.4, reportlab 5.1.3 (pytest 9.2.0, mypy 2.4.1 for development).
- actions/checkout, setup-python and setup-node v7.

### Fixed
- The release workflow signs in to GHCR before generating image SBOMs, so the
  `assets` job works while the packages are still private.

## [0.2.0] - 2026-12-14

### Security
- Nuclei runs always pass `-no-interactsh` and `-disable-redirects`: out-of-band templates no
  longer call public interactsh servers with details of your targets, and HTTP templates can no
  longer follow redirects to hosts that were never scope-checked.
- Nuclei URL targets with a hostname are pinned to the addresses that passed the scope check
  (the name is sent as the Host header and TLS SNI), so Nuclei never resolves names itself.
- Live firewall collection connects to the management address that passed the scope check
  instead of resolving the hostname again (DNS rebinding), keeps the hostname for TLS
  verification, and stops reading a response as soon as it exceeds the size limit.
- Firewall parsers (Cisco ASA, FortiGate, PAN-OS, Check Point, pfSense/OPNsense) expand nested
  groups once (memoized) and report circular or over-deep references as uncertainty. A small
  configuration with a self-referencing group could previously take minutes to parse.
- Upload endpoints (firewall configurations, scanner imports, asset CSV, evidence, intelligence
  files) run in the worker thread pool instead of the API event loop, so one slow upload can no
  longer stall every other request.

### Added
- Range simulator for the load-test estate (`lab/docker-compose.loadtest.yml`,
  `lab/rangesim/`): an internal Docker network for `10.50.0.0/16` where one container answers
  for every address with per-host open and closed ports, so real discovery scans of 65,000+
  hosts stay on the machine. `lab/loadtest.py scope` creates and approves the matching scope.
- Exposure paths that are the same problem on many assets (same entry zone and rule, same
  vulnerability, same onward reach) are grouped into one scenario that lists the affected
  assets.
- Discovery profile `quick` (top 100 TCP ports, no version detection) for very large ranges.
- Same-zone lateral movement: assets in one zone can reach each other without crossing the
  firewall, so attack paths now include pivots inside a zone as low-confidence `inferred` hops.
- `dmzctl analyze --format sarif` for GitHub code scanning and other SARIF viewers.
- Reusable GitHub Action (`uses: teamnvtech/dmz-platform@v0.2.0`) that audits a firewall
  configuration in CI, fails on a chosen severity and writes SARIF.
- Release workflow: multi-arch (amd64, arm64) images on GHCR
  (`ghcr.io/teamnvtech/dmz-platform-{backend,scanner,frontend}`), the dmzctl package, SBOMs and
  checksums attached to each GitHub release.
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
- Cancel discovery from the UI: a Cancel button on each pending or running job and a
  "Cancel request" button for every job of a split request, both with confirmation.
  New endpoint `POST /discovery/batches/{batch_id}/cancel`; job and batch cancels need the
  `write` permission and are audit-logged (`assessment.cancel`, `assessment.batch_cancel`).
  Queued Celery tasks are revoked, and a running nmap is stopped within about a second.

### Changed
- Bulk ingest: scanner results are matched and written in batches (65,535 assets in about
  25 seconds on a laptop-class machine, previously minutes per 8,000).
- Attack-path search is linear in the size of the graph: one reverse breadth-first search per
  sensitive zone, reporting the shortest compromise path and the shortest access path from each
  internet entry point (plus up to three alternates through other assets), instead of
  enumerating every simple path. With one any-to-any rule, 40 vulnerable assets took 49 s and 80
  never finished; 65,000 now take about 10 s. Results are capped at 5,000 paths.
- Analysis routes asset-to-asset movement through one hub node per firewall flow, so the graph
  grows with sources plus destinations instead of their product.
- Correlation prunes asset-to-asset edges in environments above 2,000 assets so analysis
  stays bounded; assets with exploitable findings are always kept.
- The topology view draws the most exposed assets per zone and shows a count of the rest.

### Fixed
- Host firewall rules for traffic to the host itself (iptables `INPUT`, nftables input hook)
  were treated as transit rules, which made unrelated assets appear to reach sensitive zones.
- The exposure path list showed paths that a later analysis had already resolved.
- Findings sort by severity in the order critical, high, medium, low, info (was alphabetical)
  in the findings list, firewall findings, segmentation findings, asset findings and the
  dashboard chart.
- Analysis no longer fails above 65,535 assets in one environment (PostgreSQL bind-parameter
  limit) and stays bounded when a large estate shares an environment with permissive firewall
  rules (flow hubs keep every exploitable asset in the attack graph; without hubs, lateral
  movement is limited to the 15 most severe exploitable assets per zone).
- Two analysis runs for the same environment no longer collide (per-environment lock).
- Repeated analysis runs give the same result: exposure derived by one run is no longer an
  input to the next, and is cleared when the policy stops exposing the asset.
- Refresh-token reuse now revokes all of the user's sessions.
- Posture score no longer collapses to zero when one finding source dominates.
- The segmentation findings list showed findings that a later analysis had already resolved.
- An exposure path is named after the most severe vulnerability on its entry asset (severity,
  known-exploited, CVSS, EPSS), not whichever the database returned first.
- A cancel that landed while a worker was picking up the job could be overwritten with
  `running`; the worker now claims a job only if it is still active.
- A cancelled scanner that ignores SIGTERM is now killed with SIGKILL after 10 s.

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

[Unreleased]: https://github.com/teamnvtech/dmz-platform/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/teamnvtech/dmz-platform/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/teamnvtech/dmz-platform/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/teamnvtech/dmz-platform/releases/tag/v0.1.0
