# 0007: Hosted edition uses an outbound-only collector, with an API-only tier

**Status:** Proposed (design only) · 2026-12

## Context
A hosted edition must assess a DMZ's corp-facing side, which uses private addresses a cloud
service cannot reach. Options considered: per-host agents, an outbound-only collector per
site, API-only access, site-to-site VPN, and domain trust or domain-joined scanning.

## Decision
- Full coverage uses **one outbound-only collector per site** (container or VM). It runs
  scope-limited discovery and read-only firewall pulls and uploads results over mTLS. The
  cloud never connects inward.
- A **zero-install API-only tier** uses external scanning of verified public ranges plus
  read-only access to cloud provider, firewall-manager, CMDB and EDR APIs, with partial
  coverage stated plainly.
- **Site-to-site VPN** is available on request with a dedicated tunnel and scope filtering.
- **No per-host agents and no domain trust.** Narrow read-only service accounts are used instead.

## Consequences
- Customers install at most one component per network; hosts are untouched.
- A cloud compromise does not give a path into customer networks.
- API-only customers get lower-confidence attack paths, labeled as such.
- Hosted-service code is developed outside this repository; this ADR and
  [docs/design/hosted-agentless.md](../design/hosted-agentless.md) record the design only.
