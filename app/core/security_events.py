"""Central, append-only security event log for the integrated simulation.

Every event carries a UTC timestamp and the device identifier (when known).
Events contain only public status information — never credentials, responses
or private key material.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .security_status import CATEGORIES


@dataclass(frozen=True)
class SecurityEvent:
    """One security-relevant event in the device lifecycle."""

    timestamp: str
    device_id: str | None
    category: str
    action: str
    success: bool
    reason: str
    detail: str
    reference: str | None = None


class SecurityEventLog:
    """In-memory chronological record of integrated security events."""

    def __init__(self) -> None:
        self._events: list[SecurityEvent] = []

    def record(
        self,
        *,
        device_id: str | None,
        category: str,
        action: str,
        success: bool,
        reason: str,
        detail: str,
        reference: str | None = None,
    ) -> SecurityEvent:
        """Append and return a new event."""
        if category not in CATEGORIES:
            raise ValueError(f"Unknown security event category: {category!r}")
        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            device_id=device_id,
            category=category,
            action=action,
            success=success,
            reason=reason,
            detail=detail,
            reference=reference,
        )
        self._events.append(event)
        return event

    def clear(self) -> None:
        """Clear all recorded events during an explicit simulation reset."""
        self._events.clear()

    def all(self) -> tuple[SecurityEvent, ...]:
        """Return every recorded event in chronological order."""
        return tuple(self._events)

    def for_category(self, category: str) -> tuple[SecurityEvent, ...]:
        """Return only events from one category."""
        return tuple(event for event in self._events if event.category == category)

    def successes(self) -> tuple[SecurityEvent, ...]:
        """Return successful events."""
        return tuple(event for event in self._events if event.success)

    def failures(self) -> tuple[SecurityEvent, ...]:
        """Return failed events."""
        return tuple(event for event in self._events if not event.success)

    def __len__(self) -> int:
        return len(self._events)


def format_security_events(events: tuple[SecurityEvent, ...]) -> str:
    """Return a readable central event log table."""
    if not events:
        return "(no security events recorded)"
    lines = [
        f"{'Timestamp':<26} {'Device':<22} {'Category':<14} {'Result':<7} Reason"
    ]
    lines.append("-" * 100)
    for event in events:
        lines.append(
            f"{event.timestamp[:25]:<26} {(event.device_id or '-'):<22} "
            f"{event.category:<14} {('PASS' if event.success else 'FAIL'):<7} "
            f"{event.reason}"
        )
    return "\n".join(lines)
