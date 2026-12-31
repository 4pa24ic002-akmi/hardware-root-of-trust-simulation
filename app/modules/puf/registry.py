"""Simulated device registry backed by SQLite.

Only public metadata is stored:

=====================  ==========================================
Column                  Purpose
=====================  ==========================================
device_id               Public, persistent identifier (primary key)
created_at              Registration timestamp (ISO-8601, UTC)
response_commitment     One-way SHA-256 commitment to the simulated response
=====================  ==========================================

The raw simulated response and the derived credential are never written to
the database. The commitment is not a secret; it only lets us detect missing
or corrupted metadata and confirm reproducibility.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ...config import get_database_path
from ...database.connection import connect, initialize_database
from .errors import (
    DeviceAlreadyRegisteredError,
    DeviceMetadataError,
    DeviceNotFoundError,
    InvalidDeviceIdError,
)
from .simulation import generate_device_id, response_commitment, simulate_puf_response, validate_device_id

_COMMITMENT_PATTERN = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class DeviceMetadata:
    """Public, non-secret metadata for one simulated device."""

    device_id: str
    created_at: str
    response_commitment: str


@dataclass(frozen=True)
class DeviceIdentity:
    """Public metadata plus the derived credential.

    The credential is excluded from ``repr`` and has a redacted custom
    representation to reduce the chance of accidental disclosure.
    """

    metadata: DeviceMetadata
    credential: bytes = field(repr=False)

    def __repr__(self) -> str:
        bits = len(self.credential) * 8
        return f"DeviceIdentity(metadata={self.metadata!r}, credential=<redacted {bits}-bit secret>)"


class DeviceRegistry:
    """CRUD-style access to simulated device metadata in SQLite."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else get_database_path()
        self._connection = connect(self.db_path)
        self._lock = threading.RLock()
        with self._lock:
            initialize_database(self._connection)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._connection.close()

    def create(self, device_id: str | None = None) -> DeviceMetadata:
        """Register a new simulated device and return its public metadata.

        If ``device_id`` is omitted, a fresh public identifier is generated.
        The identifier is stored immediately, so later runs reuse it.
        """
        resolved_id = generate_device_id() if device_id is None else validate_device_id(device_id)
        created_at = datetime.now(timezone.utc).isoformat()
        # The response exists only in memory. The database receives a one-way
        # commitment instead of the raw value.
        commitment = response_commitment(simulate_puf_response(resolved_id))

        try:
            with self._lock, self._connection:
                self._connection.execute(
                    "INSERT INTO simulated_devices "
                    "(device_id, created_at, response_commitment) VALUES (?, ?, ?)",
                    (resolved_id, created_at, commitment),
                )
        except sqlite3.IntegrityError as exc:
            raise DeviceAlreadyRegisteredError(
                f"A simulated device with id {resolved_id} is already registered."
            ) from exc
        except sqlite3.Error as exc:
            raise DeviceMetadataError(f"Could not register simulated device: {exc}") from exc

        return DeviceMetadata(resolved_id, created_at, commitment)

    def get(self, device_id: str) -> DeviceMetadata:
        """Return metadata for a registered device.

        Raises ``DeviceNotFoundError`` when absent and ``DeviceMetadataError``
        when the stored row is missing fields or malformed.
        """
        validate_device_id(device_id)
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT device_id, created_at, response_commitment "
                    "FROM simulated_devices WHERE device_id = ?",
                    (device_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise DeviceMetadataError(f"Could not read device metadata: {exc}") from exc

        if row is None:
            raise DeviceNotFoundError(
                f"No simulated device is registered with id {device_id}."
            )
        return self._row_to_metadata(row)

    def exists(self, device_id: str) -> bool:
        """Return ``True`` if a well-formed identifier is registered.

        Malformed identifiers are treated as unregistered (safe default)
        instead of raising, which makes this convenient for access checks.
        """
        try:
            validate_device_id(device_id)
        except InvalidDeviceIdError:
            return False
        try:
            with self._lock:
                row = self._connection.execute(
                    "SELECT 1 FROM simulated_devices WHERE device_id = ?",
                    (device_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise DeviceMetadataError(f"Could not check registration: {exc}") from exc
        return row is not None

    def list_devices(self) -> list[DeviceMetadata]:
        """Return public metadata for every registered simulated device."""
        try:
            with self._lock:
                rows = self._connection.execute(
                    "SELECT device_id, created_at, response_commitment "
                    "FROM simulated_devices ORDER BY created_at, device_id"
                ).fetchall()
        except sqlite3.Error as exc:
            raise DeviceMetadataError(f"Could not list devices: {exc}") from exc
        return [self._row_to_metadata(row) for row in rows]

    @staticmethod
    def _row_to_metadata(row: sqlite3.Row) -> DeviceMetadata:
        """Convert and validate a SQLite row into ``DeviceMetadata``."""
        device_id = row["device_id"]
        created_at = row["created_at"]
        commitment = row["response_commitment"]

        try:
            validate_device_id(device_id)
        except InvalidDeviceIdError as exc:
            raise DeviceMetadataError(f"Stored device id is invalid: {exc}") from exc

        if not isinstance(created_at, str) or not created_at.strip():
            raise DeviceMetadataError(
                f"Missing registration timestamp for device {device_id}."
            )
        try:
            datetime.fromisoformat(created_at)
        except ValueError as exc:
            raise DeviceMetadataError(
                f"Malformed registration timestamp for device {device_id}."
            ) from exc

        if not isinstance(commitment, str) or not _COMMITMENT_PATTERN.fullmatch(commitment):
            raise DeviceMetadataError(
                f"Missing or malformed response commitment for device {device_id}."
            )

        return DeviceMetadata(device_id, created_at, commitment)
