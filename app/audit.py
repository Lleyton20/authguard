"""Structured audit log: one JSON object per line, appended to a file.

Every authentication event is recorded so an operator (or an incident
responder) can reconstruct exactly what happened: who tried to log in,
from where, and what the system decided.
"""

import json
import threading
from datetime import datetime, timezone

from .config import settings

_lock = threading.Lock()


def audit(event: str, *, email: str | None = None, ip: str | None = None, detail: str | None = None) -> None:
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "email": email,
        "ip": ip,
        "detail": detail,
    }
    line = json.dumps(record)
    with _lock:
        with open(settings.audit_log_path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
