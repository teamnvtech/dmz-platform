# 0004: Approved scan scope as the authorization boundary

**Status:** Accepted · 2026-12

## Context
A tool that scans networks can be misused against systems the operator is not allowed to test.

## Decision
Every traffic-generating action requires an approved, active, unexpired `scan_scope`. Targets
are validated when the job is created, again in the worker, hostnames are resolved and every
address must be in scope, and plugin results are filtered to scope before storage. Approval
requires the `admin` permission and is audit-logged with an authorization reference.

## Consequences
- Some friction for first-time users (they must create and approve a scope), reduced by the lab seed.
- A single choke point (`services/scope.py`) that is heavily tested.
