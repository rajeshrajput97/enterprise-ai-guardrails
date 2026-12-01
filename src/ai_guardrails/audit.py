"""In-memory audit trail. Replace with a controlled store in a real deployment."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class AuditEvent:
    action: str
    decision: str
    reason: str | None
    provider: str
    inbound_findings: list[dict[str, Any]] = field(default_factory=list)
    outbound_findings: list[dict[str, Any]] = field(default_factory=list)
    injection_hits: list[dict[str, Any]] = field(default_factory=list)
    latency_ms: int = 0
    timestamp: str = field(default_factory=_utcnow)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLog:
    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> AuditEvent:
        self._events.append(event)
        return event

    def list_events(self, limit: int = 20) -> list[dict[str, Any]]:
        return [event.to_dict() for event in self._events[-limit:]]

    def clear(self) -> None:
        self._events.clear()


AUDIT_LOG = AuditLog()
