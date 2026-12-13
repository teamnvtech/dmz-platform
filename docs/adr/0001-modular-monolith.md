# 0001: Modular monolith with Celery workers

**Status:** Accepted · 2026-12

## Context
The blueprint lists 13 modules. Users are security teams who want a self-hosted tool they can
install in an afternoon; most deployments are single-organization and small.

## Decision
One FastAPI application with internal packages per module, PostgreSQL as the only store, and
Celery workers (general and scanner queues) for anything slow or network-touching.

## Consequences
- One image, one migration history, simple `docker compose up`.
- Module boundaries are enforced by package structure and tests, not network calls.
- Scanner isolation is achieved with a separate worker and queue rather than a separate service.
- If a module needs independent scaling later, its service layer already has no web dependency.
