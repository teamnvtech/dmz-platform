# Architecture

The platform is a **modular monolith**: one deployable backend with clearly separated
packages, plus a static React UI. This keeps installation simple (one `docker compose up`)
while letting parsers, engines and plugins be tested and reused on their own.

## Components

| Component | Technology | Responsibility |
| --- | --- | --- |
| `nginx` | nginx (unprivileged) | Single origin for UI and API; security headers; TLS termination point |
| `frontend` | React 19, TypeScript, Vite, Tailwind, Recharts, React Flow | Web UI, served as static files |
| `backend` | FastAPI, SQLAlchemy 2, Pydantic 2 | REST API, authentication, RBAC, tenancy, validation |
| `worker` | Celery | Analysis, correlation, intelligence enrichment, notifications |
| `scanner-worker` | Celery + Nmap | The only component that sends traffic to target networks (`scanner` queue) |
| `beat` | Celery beat | Daily firewall config pull (02:30), daily intelligence sync (03:15), hourly re-analysis |
| `postgresql` | PostgreSQL 18 | System of record; JSONB for evidence; append-only audit trigger |
| `redis` | Redis 8 | Task broker and result backend (no persistence required) |

## Backend packages (`backend/app`)

```
core/        config, database, security (JWT, OIDC, bcrypt), RBAC, crypto (Fernet), audit, errors
models/      SQLAlchemy entities (one file; see data-model.md)
schemas/     Pydantic request/response models
api/v1/      routers: auth, admin, environments, assets, discovery, findings, firewalls,
             segmentation, reporting
services/
  scope.py               authorization boundary for every network-touching action
  firewall/              normalized model, zone mapping, analyzer (checks FW-000…FW-017),
                         parsers/ (one module per vendor + registry)
  segmentation/          intended policy vs. evidence (SEG-001…SEG-007)
  risk/                  scoring.py (explainable 0–100) and correlation.py (attack graph)
  plugins/               scanner plugin interface, Nmap, Nuclei, importers, registry
  intel/                 NVD, CISA KEV, FIRST EPSS clients and parsers
  compliance/            control catalog (JSON) and finding-to-control mapper
  reports/               report rendering (ReportLab PDF, Jinja2 HTML, CSV, JSON)
  assistant/             deterministic explanation bundle, optional LLM phrasing
  findings.py            unified finding lifecycle (fingerprint, upsert, auto-reopen, resolve)
workers/     Celery app and tasks
cli.py       `dmzctl` (offline config analysis, admin bootstrap, key generation)
```

## Data flow

1. **Inputs** arrive as firewall configuration uploads or live pulls from device management APIs, scanner report imports, scope-approved
   discovery jobs, manual topology and documented connections, and intelligence feeds.
2. **Normalization.** Vendor parsers emit a `ParsedConfig`; scanner plugins emit a `ScanResult`.
   Nothing downstream knows about vendor syntax.
3. **Analysis.** The firewall analyzer evaluates rules in order and produces findings and
   *effective allow flows* (zone/address/port tuples that survive earlier denies).
   The segmentation engine compares those flows, observed services and documented
   connections with the intended zone policy.
4. **Correlation.** `CorrelationEngine` builds a directed graph (Internet, zones, assets),
   attaches vulnerabilities to the ports they affect, and searches for paths from the Internet
   to sensitive zones. Each scenario records the rule, observation or document behind every hop.
5. **Scoring and storage.** Contextual scores and factors are written to findings. Everything
   lands in `security_findings`, one table with a common lifecycle for vulnerability, firewall,
   segmentation and scenario findings (ADR-0003).
6. **Outputs.** API, UI, reports, notifications and compliance evidence read the same findings.

## Tenancy

Organization → environments → everything else. Every query is filtered by the caller's
organization through `env_ids_for` / `scoped`; objects from another organization return 404,
not 403, so their existence is not disclosed. `super_admin` is the only cross-organization role.

## Background work

API requests never run scans or long analysis inline. They enqueue Celery tasks and return
`202` with a job id. Discovery tasks are routed to the `scanner` queue, consumed only by the
scanner worker. Tasks re-check scope, expiry and cancellation before and during execution.
`DMZ_TASKS_EAGER=true` runs tasks inline for tests and single-process demos.
