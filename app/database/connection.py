"""SQLite connection and schema helpers for simulated device metadata.

Only non-secret metadata is persisted. The raw simulated PUF response and the
derived credential are deliberately *never* written to this database.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

# Minimum metadata needed to register a simulated device and to verify that
# its response can be reproduced. ``response_commitment`` is a one-way SHA-256
# commitment, not the secret itself.
SCHEMA = """
CREATE TABLE IF NOT EXISTS simulated_devices (
    device_id           TEXT PRIMARY KEY,
    created_at          TEXT NOT NULL,
    response_commitment TEXT NOT NULL
);
"""


def connect(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection and return rows as ``sqlite3.Row`` objects."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # FastAPI runs sync endpoints in a worker thread pool, so the connection
    # must be usable across threads. Callers serialise access with a lock.
    connection = sqlite3.connect(path, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database(connection: sqlite3.Connection) -> None:
    """Create the simulated-device table if it does not already exist."""
    with connection:
        connection.execute(SCHEMA)
