"""Phase 1: simulated SRAM PUF and device identity.

Simplified usage::

    from app.modules.puf import SimulatedPUFService

    puf = SimulatedPUFService()
    device = puf.create_device()
    assert puf.is_registered(device.metadata.device_id)
    assert puf.derive_credential(device.metadata.device_id) == device.credential

This is a software simulation only. See ``README.md`` for limitations.
"""

from .derivation import CREDENTIAL_LENGTH_BYTES, derive_credential
from .errors import (
    DeviceAlreadyRegisteredError,
    DeviceMetadataError,
    DeviceNotFoundError,
    InvalidDeviceIdError,
    PUFError,
)
from .registry import DeviceIdentity, DeviceMetadata, DeviceRegistry
from .service import SimulatedPUFService
from .simulation import (
    DEVICE_ID_PATTERN,
    SIMULATION_SEED_DESCRIPTION,
    generate_device_id,
    response_commitment,
    simulate_puf_response,
    validate_device_id,
)

__all__ = [
    "CREDENTIAL_LENGTH_BYTES",
    "DEVICE_ID_PATTERN",
    "DeviceAlreadyRegisteredError",
    "DeviceIdentity",
    "DeviceMetadata",
    "DeviceMetadataError",
    "DeviceNotFoundError",
    "DeviceRegistry",
    "InvalidDeviceIdError",
    "PUFError",
    "SIMULATION_SEED_DESCRIPTION",
    "SimulatedPUFService",
    "derive_credential",
    "generate_device_id",
    "response_commitment",
    "simulate_puf_response",
    "validate_device_id",
]
