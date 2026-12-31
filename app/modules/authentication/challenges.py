"""Fresh, single-use, expiring authentication challenges.

Nonces come from ``secrets.token_bytes`` (a CSPRNG). A challenge is bound to a
device identifier, expires after a configurable TTL, and is consumed on the
first verification attempt so it cannot be replayed.
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass, replace
from typing import Callable

from .errors import InvalidChallengeError

DEFAULT_CHALLENGE_TTL_SECONDS = 300
NONCE_LENGTH_BYTES = 32
_NONCE_PATTERN = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class AuthChallenge:
    """Public challenge data returned to the device."""

    nonce_hex: str
    device_id: str
    created_at: float
    expires_at: float
    used: bool


def is_valid_nonce(nonce_hex: object) -> bool:
    """Return whether a value looks like a generated 32-byte hex nonce."""
    return isinstance(nonce_hex, str) and bool(_NONCE_PATTERN.fullmatch(nonce_hex))


class ChallengeStore:
    """In-memory store of challenges issued by the simulated server."""

    def __init__(
        self,
        ttl_seconds: float = DEFAULT_CHALLENGE_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("Challenge TTL must be positive.")
        self._ttl = float(ttl_seconds)
        self._clock = clock or time.time
        self._challenges: dict[str, AuthChallenge] = {}
        self._lock = threading.RLock()  # API endpoints run in a worker pool

    @property
    def ttl_seconds(self) -> float:
        """Configured challenge lifetime in seconds."""
        return self._ttl

    def _now(self, now: float | None) -> float:
        return float(now) if now is not None else float(self._clock())

    def create(self, device_id: str, *, now: float | None = None) -> AuthChallenge:
        """Issue a fresh nonce bound to ``device_id``."""
        with self._lock:
            timestamp = self._now(now)
            self._purge_expired(timestamp)
            nonce_hex = secrets.token_bytes(NONCE_LENGTH_BYTES).hex()
            challenge = AuthChallenge(
                nonce_hex=nonce_hex,
                device_id=device_id,
                created_at=timestamp,
                expires_at=timestamp + self._ttl,
                used=False,
            )
            self._challenges[nonce_hex] = challenge
            return challenge

    def get(self, nonce_hex: str) -> AuthChallenge | None:
        """Return a stored challenge, if it exists."""
        with self._lock:
            return self._challenges.get(nonce_hex)

    def mark_used(self, nonce_hex: str) -> AuthChallenge:
        """Consume a challenge so it cannot be used again."""
        with self._lock:
            challenge = self._challenges.get(nonce_hex)
            if challenge is None:
                raise InvalidChallengeError("Challenge nonce is not known to the server.")
            updated = replace(challenge, used=True)
            self._challenges[nonce_hex] = updated
            return updated

    def is_expired(self, challenge: AuthChallenge, *, now: float | None = None) -> bool:
        """Return whether the challenge lifetime has elapsed."""
        return self._now(now) >= challenge.expires_at

    def reject_replayed_challenge(
        self, challenge_or_nonce: AuthChallenge | str
    ) -> bool:
        """Return ``True`` when a challenge was already consumed."""
        with self._lock:
            if isinstance(challenge_or_nonce, AuthChallenge):
                challenge = self._challenges.get(challenge_or_nonce.nonce_hex)
            elif isinstance(challenge_or_nonce, str):
                challenge = self._challenges.get(challenge_or_nonce)
            else:
                return False
            return challenge is not None and challenge.used

    def _purge_expired(self, now: float) -> None:
        """Remove stale challenges to keep the store small."""
        with self._lock:
            expired = [
                nonce
                for nonce, challenge in self._challenges.items()
                if now >= challenge.expires_at
            ]
            for nonce in expired:
                del self._challenges[nonce]


def reject_replayed_challenge(
    store: ChallengeStore, challenge_or_nonce: AuthChallenge | str
) -> bool:
    """Predicate wrapper used by callers that only need the replay decision."""
    return store.reject_replayed_challenge(challenge_or_nonce)
