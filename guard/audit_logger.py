"""Thread-safe JSONL audit logging with an optional webhook callback."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Callable

import httpx

from .schemas import AuditEvent, SecurityContext

DEFAULT_LOG_PATH = Path("logs/security_audit.jsonl")


class AuditLogger:
    """Append-only JSONL audit trail.

    - Thread-safe: every write (file + in-memory mirror) happens under one lock.
    - Optional ``webhook_callback``: called synchronously with the event dict
      for every event (e.g. to forward to a SIEM). Callback errors are
      swallowed so auditing can never crash the request path, but the JSONL
      record is always written first.
    - Optional ``webhook_url``: POSTs the event JSON via httpx (2s timeout).
    """

    def __init__(
        self,
        log_path: str | Path = DEFAULT_LOG_PATH,
        webhook_callback: Callable[[dict[str, Any]], None] | None = None,
        webhook_url: str | None = None,
    ):
        self.log_path = Path(log_path)
        self.webhook_callback = webhook_callback
        self.webhook_url = webhook_url
        self._lock = threading.Lock()
        self.events: list[AuditEvent] = []
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: AuditEvent) -> AuditEvent:
        record = event.model_dump()
        with self._lock:
            self.events.append(event)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        if self.webhook_callback is not None:
            try:
                self.webhook_callback(record)
            except Exception:
                pass  # audit sink must not break the guarded request
        if self.webhook_url:
            try:
                httpx.post(self.webhook_url, json=record, timeout=2.0)
            except Exception:
                pass
        return event

    def log_event(
        self,
        *,
        stage: str,
        action: str,
        reason: str = "",
        context: SecurityContext | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        event = AuditEvent(
            stage=stage,  # type: ignore[arg-type]
            action=action,  # type: ignore[arg-type]
            reason=reason,
            user_id=context.user_id if context else "anonymous",
            role=context.role if context else "guest",
            session_id=context.session_id if context else "default",
            details=details or {},
        )
        return self.log(event)

    def read_events(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        with self._lock:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def clear(self) -> None:
        with self._lock:
            self.events.clear()
            if self.log_path.exists():
                self.log_path.write_text("", encoding="utf-8")
