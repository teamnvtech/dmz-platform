"""Notification engine: in-app notifications plus an optional webhook."""

from __future__ import annotations

import logging
import uuid

import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import Notification

log = logging.getLogger(__name__)


def notify(db: Session, org_id: uuid.UUID, kind: str, title: str, body: str = "", severity: str = "info") -> None:
    db.add(Notification(organization_id=org_id, kind=kind, title=title[:300], body=body, severity=severity))
    url = get_settings().notification_webhook_url
    if url and severity in {"critical", "high"}:
        try:
            httpx.post(url, json={"text": f"[{severity.upper()}] {title}\n{body}"[:3000]}, timeout=10)
        except httpx.HTTPError as exc:  # notifications must never break an assessment
            log.warning("webhook notification failed: %s", exc)
