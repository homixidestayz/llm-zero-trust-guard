"""Pydantic v2 schemas shared across the guard pipeline."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

Role = Literal["guest", "user", "admin"]
Stage = Literal["ingress", "tool_firewall", "egress"]
Action = Literal["allow", "block"]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SecurityContext(BaseModel):
    """Authenticated identity + per-session tool-usage state for one caller."""

    user_id: str = "anonymous"
    role: Role = "guest"
    session_id: str = "default"
    allowed_tools: list[str] = Field(default_factory=list)
    approved_tools: list[str] = Field(default_factory=list)
    session_tool_calls: int = 0
    tool_call_counts: dict[str, int] = Field(default_factory=dict)


class InspectionResult(BaseModel):
    allowed: bool
    stage: Stage
    reason: str = "ok"
    matched_patterns: list[str] = Field(default_factory=list)
    sanitized_text: str | None = None
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)


class ToolPolicy(BaseModel):
    tool_name: str
    required_roles: list[Role]
    max_calls: int = Field(default=10, ge=1)
    requires_approval: bool = False


class AuditEvent(BaseModel):
    timestamp: str = Field(default_factory=_utc_now_iso)
    stage: Stage
    action: Action
    user_id: str = "anonymous"
    role: str = "guest"
    session_id: str = "default"
    reason: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
