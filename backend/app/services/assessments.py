"""Stopping discovery jobs.

The database status is the source of truth: a job marked ``cancelled`` is
skipped by the worker if it has not started, and a running scan sees the flag
within about a second (``run_bounded`` polls it) and kills the scanner's
process group. The Celery task is also revoked so queued messages are dropped
without waking a worker. Running tasks are deliberately not terminated with a
signal: that would kill the worker child but leave the scanner process (which
runs in its own session) orphaned and still sending traffic.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from app.core.config import get_settings
from app.models.entities import Assessment, AssessmentStatus

log = logging.getLogger(__name__)

ACTIVE = (AssessmentStatus.PENDING, AssessmentStatus.RUNNING)


def batch_id(a: Assessment) -> str | None:
    return ((a.configuration or {}).get("batch") or {}).get("id")


def revoke_tasks(jobs: list[Assessment]) -> None:
    """Call after the cancellation is committed."""
    task_ids = [a.task_id for a in jobs if a.task_id]
    if not task_ids or get_settings().tasks_eager:
        return
    try:
        from app.workers.celery_app import celery

        celery.control.revoke(task_ids)
    except Exception:  # broker down must not block a cancellation already recorded in the DB
        log.warning("could not revoke %d scanner task(s); workers will skip them from the DB status", len(task_ids), exc_info=True)


def cancel_assessments(jobs: list[Assessment]) -> list[Assessment]:
    """Mark every pending/running job cancelled.
    Returns the jobs that were actually changed. The caller commits, then
    calls ``revoke_tasks`` with the result."""
    now = datetime.now(UTC)
    changed = []
    for a in jobs:
        if a.status not in ACTIVE:
            continue
        if a.status == AssessmentStatus.PENDING:
            a.completed_at = now  # never started; a running job gets completed_at from the worker once nmap is stopped
        a.status = AssessmentStatus.CANCELLED
        changed.append(a)
    return changed
