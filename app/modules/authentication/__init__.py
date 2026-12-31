"""Phase 6: simulated device authentication by challenge-response.

A registered simulated device proves possession of its purpose-derived
authentication credential by returning HMAC-SHA256 over a fresh server nonce.

This is a software simulation. It is NOT mutual TLS and NOT hardware-backed
authentication. See README for the differences.
"""

from .challenges import (
    DEFAULT_CHALLENGE_TTL_SECONDS,
    NONCE_LENGTH_BYTES,
    AuthChallenge,
    ChallengeStore,
    is_valid_nonce,
    reject_replayed_challenge,
)
from .errors import (
    AuthenticationError,
    DeviceNotRegisteredError,
    InvalidChallengeError,
)
from .service import (
    AUTHENTICATED,
    REASON_CHALLENGE_DEVICE_MISMATCH,
    REASON_CHALLENGE_EXPIRED,
    REASON_CHALLENGE_REPLAYED,
    REASON_CHALLENGE_UNKNOWN,
    REASON_INVALID_DEVICE_ID,
    REASON_INVALID_RESPONSE,
    REASON_UNREGISTERED_DEVICE,
    AuthEvent,
    AuthRegistration,
    AuthResult,
    AuthenticationService,
    compute_response,
    format_authentication_history,
)

__all__ = [
    "AUTHENTICATED",
    "AuthChallenge",
    "AuthEvent",
    "AuthRegistration",
    "AuthResult",
    "AuthenticationError",
    "AuthenticationService",
    "ChallengeStore",
    "DEFAULT_CHALLENGE_TTL_SECONDS",
    "DeviceNotRegisteredError",
    "InvalidChallengeError",
    "NONCE_LENGTH_BYTES",
    "REASON_CHALLENGE_DEVICE_MISMATCH",
    "REASON_CHALLENGE_EXPIRED",
    "REASON_CHALLENGE_REPLAYED",
    "REASON_CHALLENGE_UNKNOWN",
    "REASON_INVALID_DEVICE_ID",
    "REASON_INVALID_RESPONSE",
    "REASON_UNREGISTERED_DEVICE",
    "compute_response",
    "format_authentication_history",
    "is_valid_nonce",
    "reject_replayed_challenge",
]
