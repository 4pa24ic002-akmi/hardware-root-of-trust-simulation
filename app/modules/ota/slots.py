"""Persisted A/B firmware slot state and update history for the simulation."""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ...config import DEFAULT_BASELINE_VERSION, get_ota_state_path
from .errors import SlotStateError
from .package import parse_version

logger = logging.getLogger(__name__)

SLOT_A = "A"
SLOT_B = "B"
SLOTS = (SLOT_A, SLOT_B)

SLOT_EMPTY = "empty"
SLOT_PENDING = "pending"
SLOT_HEALTHY = "healthy"
SLOT_FAILED = "failed"
SLOT_STATUSES = (SLOT_EMPTY, SLOT_PENDING, SLOT_HEALTHY, SLOT_FAILED)

HISTORY_INSTALLED = "INSTALLED"
HISTORY_ACTIVATED = "ACTIVATED"
HISTORY_ROLLED_BACK = "ROLLED_BACK"
HISTORY_REJECTED = "REJECTED"
HISTORY_DOWNGRADE_REJECTED = "DOWNGRADE_REJECTED"

STATE_SCHEMA_VERSION = 1


def other_slot(slot: str) -> str:
    """Return the opposite slot name."""
    if slot not in SLOTS:
        raise ValueError(f"Unknown firmware slot: {slot!r}. Expected 'A' or 'B'.")
    return SLOT_B if slot == SLOT_A else SLOT_A


@dataclass
class SlotInfo:
    """State of one simulated firmware slot."""

    name: str
    version: str | None
    package_id: str | None
    installed_at: str | None
    status: str


@dataclass(frozen=True)
class UpdateHistoryEntry:
    """One recorded OTA lifecycle event."""

    package_id: str
    version: str
    action: str
    from_slot: str | None
    to_slot: str | None
    timestamp: str
    detail: str


@dataclass
class DeviceUpdateState:
    """Current A/B slots plus the ordered update history."""

    active_slot: str
    slots: dict[str, SlotInfo]
    history: tuple[UpdateHistoryEntry, ...]


def initial_state() -> DeviceUpdateState:
    """Return a fresh state: slot A holds the trusted baseline version."""
    now = datetime.now(timezone.utc).isoformat()
    return DeviceUpdateState(
        active_slot=SLOT_A,
        slots={
            SLOT_A: SlotInfo(SLOT_A, DEFAULT_BASELINE_VERSION, "BASELINE", now, SLOT_HEALTHY),
            SLOT_B: SlotInfo(SLOT_B, None, None, None, SLOT_EMPTY),
        },
        history=(),
    )


def _state_to_dict(state: DeviceUpdateState) -> dict:
    return {
        "schema_version": STATE_SCHEMA_VERSION,
        "active_slot": state.active_slot,
        "slots": {
            name: {
                "name": slot.name,
                "version": slot.version,
                "package_id": slot.package_id,
                "installed_at": slot.installed_at,
                "status": slot.status,
            }
            for name, slot in state.slots.items()
        },
        "history": [
            {
                "package_id": entry.package_id,
                "version": entry.version,
                "action": entry.action,
                "from_slot": entry.from_slot,
                "to_slot": entry.to_slot,
                "timestamp": entry.timestamp,
                "detail": entry.detail,
            }
            for entry in state.history
        ],
    }


def _state_from_dict(document: dict) -> DeviceUpdateState:
    """Validate a persisted state document before using it."""
    if not isinstance(document, dict) or document.get("schema_version") != STATE_SCHEMA_VERSION:
        raise SlotStateError("Unsupported or missing OTA state schema version.")
    active = document.get("active_slot")
    if active not in SLOTS:
        raise SlotStateError("Stored active slot is invalid.")
    raw_slots = document.get("slots")
    if not isinstance(raw_slots, dict) or set(raw_slots) != set(SLOTS):
        raise SlotStateError("Stored slot data is incomplete.")
    slots: dict[str, SlotInfo] = {}
    for name in SLOTS:
        raw = raw_slots[name]
        if not isinstance(raw, dict) or raw.get("name") != name:
            raise SlotStateError(f"Stored data for slot {name} is invalid.")
        version = raw.get("version")
        if version is not None:
            if not isinstance(version, str):
                raise SlotStateError(f"Stored version for slot {name} is invalid.")
            try:
                parse_version(version)
            except ValueError as exc:
                raise SlotStateError(str(exc)) from exc
        if raw.get("status") not in SLOT_STATUSES:
            raise SlotStateError(f"Stored status for slot {name} is invalid.")
        slots[name] = SlotInfo(
            name=name,
            version=version,
            package_id=raw.get("package_id"),
            installed_at=raw.get("installed_at"),
            status=raw["status"],
        )

    raw_history = document.get("history")
    if not isinstance(raw_history, list):
        raise SlotStateError("Stored update history is invalid.")
    history: list[UpdateHistoryEntry] = []
    for item in raw_history:
        if not isinstance(item, dict):
            raise SlotStateError("Stored history entry is invalid.")
        history.append(
            UpdateHistoryEntry(
                package_id=str(item.get("package_id", "")),
                version=str(item.get("version", "")),
                action=str(item.get("action", "")),
                from_slot=item.get("from_slot"),
                to_slot=item.get("to_slot"),
                timestamp=str(item.get("timestamp", "")),
                detail=str(item.get("detail", "")),
            )
        )
    return DeviceUpdateState(active_slot=active, slots=slots, history=tuple(history))


class OTAStateStore:
    """Load and save simulated slot state as JSON."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path is not None else get_ota_state_path()
        self._lock = threading.RLock()  # API endpoints run in a worker pool

    def load(self) -> DeviceUpdateState:
        """Load persisted state, creating a fresh baseline if none exists."""
        with self._lock:
            if not self.path.exists():
                state = initial_state()
                self.save(state)
                return state
            try:
                document = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SlotStateError(f"Could not load OTA state at {self.path}: {exc}") from exc
            return _state_from_dict(document)

    def reset(self) -> DeviceUpdateState:
        """Explicitly write a fresh baseline state to this store."""
        state = initial_state()
        self.save(state)
        return state

    def save(self, state: DeviceUpdateState) -> None:
        """Persist state to disk."""
        with self._lock:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(
                    json.dumps(_state_to_dict(state), indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            except OSError as exc:
                raise SlotStateError(f"Could not save OTA state at {self.path}: {exc}") from exc


def format_history(history: tuple[UpdateHistoryEntry, ...]) -> str:
    """Return a human-readable update history table."""
    if not history:
        return "(no update events recorded)"
    lines = [
        f"{'Timestamp':<26} {'Action':<20} {'Package':<14} {'Version':<9} Detail"
    ]
    lines.append("-" * 96)
    for entry in history:
        lines.append(
            f"{entry.timestamp[:25]:<26} {entry.action:<20} "
            f"{entry.package_id:<14} {entry.version:<9} {entry.detail}"
        )
    return "\n".join(lines)


def get_update_history(state_path: Path | str | None = None) -> tuple[UpdateHistoryEntry, ...]:
    """Return the recorded update history from persisted state."""
    return OTAStateStore(state_path).load().history


def display_update_history(
    history: tuple[UpdateHistoryEntry, ...] | None = None,
    state_path: Path | str | None = None,
) -> str:
    """Print and return the update history table."""
    entries = history if history is not None else get_update_history(state_path)
    text = format_history(entries)
    print(text)
    return text
