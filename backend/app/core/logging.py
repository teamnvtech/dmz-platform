"""Structured JSON logging with a redaction filter for secrets."""

import json
import logging
import re
import sys
from datetime import UTC, datetime

_SECRET_RE = re.compile(r"(?i)(password|secret|token|api[_-]?key|authorization)(\"?\s*[:=]\s*\"?)([^\s\",]+)")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": _SECRET_RE.sub(r"\1\2[REDACTED]", record.getMessage()),
        }
        for key in ("request_id", "user_id", "org_id", "path", "status", "duration_ms"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
