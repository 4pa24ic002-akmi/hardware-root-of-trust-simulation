"""Deterministic *simulated* SRAM PUF response generation.

What this module does
---------------------
For a given simulated device identifier, it computes a deterministic 256-bit
response by using HMAC-SHA256 with a clearly labelled, public simulation seed.

What this module explicitly does NOT do
---------------------------------------
* It does not measure any physical SRAM start-up behaviour.
* It is not a real PUF and provides no physical unclonability, no resistance
  to physical attacks, and no hardware-rooted guarantee.
* A real SRAM PUF needs hardware measurements, reliability handling across
  temperature/voltage/aging variations, and error correction or fuzzy
  extraction (for example a helper-data / secure-sketch scheme) so that the
  same key can be reconstructed from noisy readings.

The HMAC here is used only as a *deterministic pseudo-random pattern
generator for teaching purposes*. Because the seed is public, the simulated
response is not a secret in the physical sense.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from ...config import PUF_SIMULATION_SEED_LABEL
from .errors import InvalidDeviceIdError

DEVICE_ID_PATTERN = re.compile(r"^SIM-DEV-[0-9a-f]{16}$")
RESPONSE_LENGTH_BYTES = 32

SIMULATION_SEED_DESCRIPTION = (
    "Public, labelled software simulation seed from app.config "
    "(PUF_SIMULATION_SEED_LABEL). Not hardware-derived and NOT a secret."
)

_RESPONSE_DOMAIN = b"phase1|simulated-sram-puf-response|v1|"
_COMMITMENT_DOMAIN = b"phase1|puf-response-commitment|v1|"


def validate_device_id(device_id: str) -> str:
    """Validate a simulated device identifier and return it unchanged.

    Raises ``InvalidDeviceIdError`` for anything outside the expected format.
    """
    if not isinstance(device_id, str):
        raise InvalidDeviceIdError(
            "Device identifier must be a string, got "
            f"{type(device_id).__name__}."
        )
    if not DEVICE_ID_PATTERN.fullmatch(device_id):
        raise InvalidDeviceIdError(
            "Invalid device identifier. Expected format SIM-DEV- followed by "
            "16 lowercase hexadecimal characters, for example "
            "SIM-DEV-0123456789abcdef."
        )
    return device_id


def generate_device_id() -> str:
    """Create a new *public* identifier for a simulated device.

    Randomness is used once, when the device is created, to choose a public
    label. The identifier is then stored in SQLite, so it stays the same on
    every later run. It is not a secret and is never used as key material.
    """
    return "SIM-DEV-" + secrets.token_hex(8)


def simulate_puf_response(
    device_id: str, seed: bytes = PUF_SIMULATION_SEED_LABEL
) -> bytes:
    """Return the deterministic simulated PUF response for ``device_id``.

    The same validated identifier always yields the same response, including
    across application restarts. Different identifiers yield different
    responses (collision probability is negligible for SHA-256).

    Args:
        device_id: Validated public identifier of the simulated device.
        seed: Labelled simulation seed. Public and constant by design; it is
            supplied as a parameter only to make the simulation explicit.

    Returns:
        A 32-byte response. Treat it as sensitive simulation output and never
        write it to logs or to the database.
    """
    validate_device_id(device_id)
    if not isinstance(seed, (bytes, bytearray)) or not seed:
        raise ValueError("The simulation seed must be a non-empty bytes value.")

    message = _RESPONSE_DOMAIN + device_id.encode("ascii")
    return hmac.new(bytes(seed), message, hashlib.sha256).digest()


def response_commitment(response: bytes) -> str:
    """Return a one-way, non-secret commitment to a simulated response.

    The commitment allows the registry to check that a device still reproduces
    the same response without ever storing the raw response itself.
    """
    if not isinstance(response, (bytes, bytearray)) or not response:
        raise ValueError("Response must be a non-empty bytes value.")
    digest = hashlib.sha256(_COMMITMENT_DOMAIN + bytes(response)).digest()
    return digest.hex()
