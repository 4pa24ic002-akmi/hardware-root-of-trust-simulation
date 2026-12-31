"""HKDF-SHA256 derivation of a 256-bit device credential.

The credential is derived from the *simulated* PUF response. It is a teaching
example of proper key separation: it is never stored, never logged, and bound
to both a purpose label and the public device identifier via HKDF ``info``.
"""

from __future__ import annotations

import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ...config import HKDF_INFO_PREFIX, HKDF_SALT
from .simulation import validate_device_id

CREDENTIAL_LENGTH_BYTES = 32  # 256 bits
_PURPOSE_PATTERN = re.compile(r"^[a-z0-9-]{1,64}$")


def derive_credential(
    response: bytes,
    device_id: str,
    *,
    purpose: str = "device-credential",
) -> bytes:
    """Derive a 256-bit credential from a simulated PUF response.

    Uses HKDF-SHA256 (RFC 5869) from the ``cryptography`` library. No custom
    cryptographic algorithm is involved.

    Args:
        response: Raw simulated PUF response used as HKDF input key material.
        device_id: Public device identifier, included in HKDF ``info`` so the
            result is bound to this specific simulated device.
        purpose: Domain-separation label. Different purposes produce unrelated
            credentials from the same response.

    Returns:
        32 raw bytes (256 bits). Do not log or persist this value.
    """
    if not isinstance(response, (bytes, bytearray)) or not response:
        raise ValueError("Response must be a non-empty bytes value.")
    validate_device_id(device_id)
    if not isinstance(purpose, str) or not _PURPOSE_PATTERN.fullmatch(purpose):
        raise ValueError(
            "Purpose must be 1-64 lowercase letters, digits or hyphens."
        )

    info = HKDF_INFO_PREFIX + purpose.encode("ascii") + b"|" + device_id.encode("ascii")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=CREDENTIAL_LENGTH_BYTES,
        salt=HKDF_SALT,
        info=info,
    )
    return hkdf.derive(bytes(response))
