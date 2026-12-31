"""Server-side challenge-response verification for simulated devices.

The authentication credential is derived from the Phase 1 simulated PUF
response with the purpose ``device-authentication``. It is therefore distinct
from all signing keys and from the generic ``device-credential`` purpose.

The server derives the same credential from the registered device record at
verification time. No credential, response or key material is logged or stored
in the authentication history.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..puf.errors import DeviceMetadataError, DeviceNotFoundError
from ..puf.simulation import validate_device_id
from ..puf.service import SimulatedPUFService
from .challenges import (
    DEFAULT_CHALLENGE_TTL_SECONDS,
    AuthChallenge,
    ChallengeStore,
    is_valid_nonce,
)
from .errors import DeviceNotRegisteredError, InvalidChallengeError

logger = logging.getLogger(__name__)

AUTHENTICATED = "AUTHENTICATED"
REASON_INVALID_DEVICE_ID = "INVALID_DEVICE_ID"
REASON_UNREGISTERED_DEVICE = "UNREGISTERED_DEVICE"
REASON_CHALLENGE_UNKNOWN = "CHALLENGE_UNKNOWN"
REASON_CHALLENGE_DEVICE_MISMATCH = "CHALLENGE_DEVICE_MISMATCH"
REASON_CHALLENGE_REPLAYED = "CHALLENGE_REPLAYED"
REASON_CHALLENGE_EXPIRED = "CHALLENGE_EXPIRED"
REASON_INVALID_RESPONSE = "INVALID_RESPONSE"

AUTH_CREDENTIAL_PURPOSE = "device-authentication"
RESPONSE_DOMAIN = b"phase6|device-auth-response|v1|"
_FINGERPRINT_DOMAIN = b"phase6|auth-credential-fingerprint|v1|"


@dataclass(frozen=True)
class AuthRegistration:
    """Public result of registering a device for authentication."""

    device_id: str
    credential_fingerprint: str
    registered: bool


@dataclass(frozen=True)
class AuthResult:
    """Public outcome of one authentication attempt."""

    success: bool
    reason: str
    device_id: str | None
    nonce_hex: str | None
    message: str


@dataclass(frozen=True)
class AuthEvent:
    """One recorded authentication attempt (never contains secrets)."""

    device_id: str | None
    nonce_hex: str | None
    success: bool
    reason: str
    timestamp: str
    message: str


def compute_response(credential: bytes, device_id: str, nonce_hex: str) -> str:
    """Compute HMAC-SHA256 over a domain-separated device/nonce message."""
    if not isinstance(credential, (bytes, bytearray)) or not credential:
        raise ValueError("Authentication credential must be non-empty bytes.")
    if not is_valid_nonce(nonce_hex):
        raise InvalidChallengeError("Nonce must be 32 lowercase hex bytes.")
    validate_device_id(device_id)
    message = RESPONSE_DOMAIN + device_id.encode("ascii") + b"|" + nonce_hex.encode("ascii")
    return hmac.new(bytes(credential), message, hashlib.sha256).hexdigest()


def format_authentication_history(history: tuple[AuthEvent, ...]) -> str:
    """Return a readable authentication event table."""
    if not history:
        return "(no authentication events recorded)"
    lines = [f"{'Timestamp':<26} {'Device':<22} {'Result':<10} Reason"]
    lines.append("-" * 90)
    for event in history:
        lines.append(
            f"{event.timestamp[:25]:<26} {(event.device_id or '-'):<22} "
            f"{('SUCCESS' if event.success else 'FAIL'):<10} {event.reason}"
        )
    return "\n".join(lines)


class AuthenticationService:
    """Register devices and run single-use challenge-response authentication."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        challenge_ttl_seconds: float = DEFAULT_CHALLENGE_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
        puf_service: SimulatedPUFService | None = None,
    ) -> None:
        self._puf = puf_service if puf_service is not None else SimulatedPUFService(db_path)
        self._challenges = ChallengeStore(challenge_ttl_seconds, clock or time.time)
        self._registered: set[str] = set()
        self._credentials: dict[str, bytes] = {}
        self._history: list[AuthEvent] = []

    def close(self) -> None:
        """Close the underlying simulated PUF registry."""
        self._puf.close()

    def __enter__(self) -> AuthenticationService:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @property
    def ttl_seconds(self) -> float:
        """Challenge lifetime in seconds."""
        return self._challenges.ttl_seconds

    def _credential_for(self, device_id: str) -> bytes:
        """Derive (once) the purpose-separated authentication credential."""
        if device_id not in self._credentials:
            self._credentials[device_id] = self._puf.derive_credential(
                device_id, purpose=AUTH_CREDENTIAL_PURPOSE
            )
        return self._credentials[device_id]

    def _record(self, result: AuthResult) -> None:
        self._history.append(
            AuthEvent(
                device_id=result.device_id,
                nonce_hex=result.nonce_hex,
                success=result.success,
                reason=result.reason,
                timestamp=datetime.now(timezone.utc).isoformat(),
                message=result.message,
            )
        )

    def _finish(
        self,
        *,
        success: bool,
        reason: str,
        device_id: str | None,
        nonce_hex: str | None,
        message: str,
    ) -> AuthResult:
        result = AuthResult(
            success=success,
            reason=reason,
            device_id=device_id,
            nonce_hex=nonce_hex,
            message=message,
        )
        self._record(result)
        if success:
            logger.info("Device authentication succeeded for %s.", device_id)
        else:
            logger.warning(
                "Device authentication failed for %s (reason=%s).", device_id, reason
            )
        return result

    def register_device_for_authentication(
        self, device_id: str | None = None
    ) -> AuthRegistration:
        """Register an existing simulated device (or create a new one).

        Only a public credential fingerprint is returned; the credential itself
        stays in memory on the server side and is never logged or persisted.
        """
        if device_id is None:
            identity = self._puf.create_device()
            resolved_id = identity.metadata.device_id
        else:
            validate_device_id(device_id)
            resolved_id = device_id
            try:
                self._puf.get_metadata(resolved_id)
            except (DeviceNotFoundError, DeviceMetadataError) as exc:
                raise DeviceNotRegisteredError(
                    f"Device {resolved_id} is not registered in the PUF registry."
                ) from exc

        credential = self._credential_for(resolved_id)
        fingerprint = hashlib.sha256(_FINGERPRINT_DOMAIN + credential).hexdigest()
        self._registered.add(resolved_id)
        logger.info(
            "Registered device %s for authentication (credential value not logged).",
            resolved_id,
        )
        return AuthRegistration(resolved_id, fingerprint, True)

    def create_challenge(
        self, device_id: str, *, now: float | None = None
    ) -> AuthChallenge:
        """Issue a fresh single-use nonce bound to a registered device."""
        validate_device_id(device_id)
        if device_id not in self._registered:
            raise DeviceNotRegisteredError(
                f"Device {device_id} is not registered for authentication."
            )
        challenge = self._challenges.create(device_id, now=now)
        logger.info("Issued authentication challenge for %s.", device_id)
        return challenge

    def generate_device_response(self, device_id: str, nonce_hex: str) -> str:
        """Device side: compute HMAC-SHA256 over the issued challenge."""
        validate_device_id(device_id)
        if device_id not in self._registered:
            raise DeviceNotRegisteredError(
                f"Device {device_id} is not registered for authentication."
            )
        if not is_valid_nonce(nonce_hex):
            raise InvalidChallengeError("Nonce must be 32 lowercase hex bytes.")
        response = compute_response(self._credential_for(device_id), device_id, nonce_hex)
        logger.info("Generated authentication response for %s (value not logged).", device_id)
        return response

    def reject_replayed_challenge(
        self, challenge_or_nonce: AuthChallenge | str
    ) -> bool:
        """Return ``True`` when a challenge was already consumed."""
        return self._challenges.reject_replayed_challenge(challenge_or_nonce)

    def verify_device_response(
        self,
        device_id: str,
        nonce_hex: str,
        response_hex: str,
        *,
        now: float | None = None,
    ) -> AuthResult:
        """Server side: verify a device response and consume the challenge.

        Every failure is recorded and returned as an ``AuthResult`` instead of
        raising, so the server always has an auditable outcome.
        """
        try:
            validate_device_id(device_id)
        except ValueError:
            return self._finish(
                success=False,
                reason=REASON_INVALID_DEVICE_ID,
                device_id=None if not isinstance(device_id, str) else device_id,
                nonce_hex=nonce_hex if is_valid_nonce(nonce_hex) else None,
                message="Device identifier is malformed.",
            )

        if device_id not in self._registered:
            return self._finish(
                success=False,
                reason=REASON_UNREGISTERED_DEVICE,
                device_id=device_id,
                nonce_hex=nonce_hex if is_valid_nonce(nonce_hex) else None,
                message="Device is not registered for authentication.",
            )

        if not is_valid_nonce(nonce_hex):
            return self._finish(
                success=False,
                reason=REASON_CHALLENGE_UNKNOWN,
                device_id=device_id,
                nonce_hex=None,
                message="Challenge nonce is malformed or unknown.",
            )

        challenge = self._challenges.get(nonce_hex)
        if challenge is None:
            return self._finish(
                success=False,
                reason=REASON_CHALLENGE_UNKNOWN,
                device_id=device_id,
                nonce_hex=nonce_hex,
                message="Challenge nonce is not known to the server.",
            )
        if challenge.device_id != device_id:
            return self._finish(
                success=False,
                reason=REASON_CHALLENGE_DEVICE_MISMATCH,
                device_id=device_id,
                nonce_hex=nonce_hex,
                message="Challenge was issued to a different device.",
            )
        if self.reject_replayed_challenge(challenge):
            return self._finish(
                success=False,
                reason=REASON_CHALLENGE_REPLAYED,
                device_id=device_id,
                nonce_hex=nonce_hex,
                message="Challenge has already been used.",
            )
        if self._challenges.is_expired(challenge, now=now):
            return self._finish(
                success=False,
                reason=REASON_CHALLENGE_EXPIRED,
                device_id=device_id,
                nonce_hex=nonce_hex,
                message="Challenge has expired.",
            )

        # Consume the nonce on the first attempt: one challenge, one use.
        self._challenges.mark_used(nonce_hex)
        if not isinstance(response_hex, str):
            return self._finish(
                success=False,
                reason=REASON_INVALID_RESPONSE,
                device_id=device_id,
                nonce_hex=nonce_hex,
                message="Response is malformed.",
            )
        expected = compute_response(self._credential_for(device_id), device_id, nonce_hex)
        if not hmac.compare_digest(expected, response_hex):
            return self._finish(
                success=False,
                reason=REASON_INVALID_RESPONSE,
                device_id=device_id,
                nonce_hex=nonce_hex,
                message="HMAC response does not match the expected value.",
            )

        return self._finish(
            success=True,
            reason=AUTHENTICATED,
            device_id=device_id,
            nonce_hex=nonce_hex,
            message="Device proved possession of its authentication credential.",
        )

    def get_authentication_history(self) -> tuple[AuthEvent, ...]:
        """Return all recorded authentication attempts in chronological order."""
        return tuple(self._history)

    def get_credential_fingerprint(self, device_id: str) -> str | None:
        """Return a public fingerprint if the device is registered here."""
        if device_id not in self._registered:
            return None
        return hashlib.sha256(
            _FINGERPRINT_DOMAIN + self._credential_for(device_id)
        ).hexdigest()
