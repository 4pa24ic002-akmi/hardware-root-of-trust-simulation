"""High-level API for the Phase 1 simulated PUF subsystem.

This facade joins the simulation, key derivation and registry so callers do
not need to coordinate secrets themselves. All returned secret values are raw
``bytes`` held in memory only; callers are responsible for not logging them.
"""

from __future__ import annotations

import hmac
import logging
from pathlib import Path

from .derivation import derive_credential
from .errors import (
    DeviceMetadataError,
    DeviceNotFoundError,
    InvalidDeviceIdError,
)
from .registry import DeviceIdentity, DeviceMetadata, DeviceRegistry
from .simulation import response_commitment, simulate_puf_response, validate_device_id

logger = logging.getLogger(__name__)


class SimulatedPUFService:
    """Create and use simulated devices with reproducible credentials."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        registry: DeviceRegistry | None = None,
    ) -> None:
        self._registry = registry if registry is not None else DeviceRegistry(db_path)

    def create_device(self, device_id: str | None = None) -> DeviceIdentity:
        """Create a simulated device and derive its 256-bit credential.

        The credential is returned to the caller once and is never persisted
        or logged. The device identifier is public and can be reused later to
        reproduce the same credential.
        """
        metadata = self._registry.create(device_id)
        response = simulate_puf_response(metadata.device_id)
        credential = derive_credential(response, metadata.device_id)
        logger.info(
            "Registered simulated device %s; derived credential (value not logged).",
            metadata.device_id,
        )
        return DeviceIdentity(metadata=metadata, credential=credential)

    def reproduce_response(self, device_id: str) -> bytes:
        """Reproduce the simulated PUF response for a registered device.

        Checks that the device exists and that its stored commitment matches
        the reproduced response, catching missing or corrupted metadata.

        Raises:
            InvalidDeviceIdError: Malformed identifier.
            DeviceNotFoundError: Device is not registered.
            DeviceMetadataError: Metadata is inconsistent with the response.
        """
        validate_device_id(device_id)
        metadata = self._registry.get(device_id)
        response = simulate_puf_response(device_id)

        if not hmac.compare_digest(response_commitment(response), metadata.response_commitment):
            raise DeviceMetadataError(
                f"Simulated PUF response for {device_id} does not match the "
                "stored commitment; device metadata may be corrupted."
            )

        logger.info(
            "Reproduced simulated PUF response for %s (value not logged).",
            device_id,
        )
        return response

    def derive_credential(
        self, device_id: str, *, purpose: str = "device-credential"
    ) -> bytes:
        """Derive the 256-bit credential for a registered simulated device.

        The ``purpose`` argument provides key separation: credentials derived
        for different purposes from the same response are unrelated.
        """
        response = self.reproduce_response(device_id)
        credential = derive_credential(response, device_id, purpose=purpose)
        logger.info(
            "Derived credential for %s, purpose=%s (value not logged).",
            device_id,
            purpose,
        )
        return credential

    def get_metadata(self, device_id: str) -> DeviceMetadata:
        """Return public metadata for a registered simulated device."""
        metadata = self._registry.get(device_id)
        logger.info("Retrieved metadata for simulated device %s.", device_id)
        return metadata

    def is_registered(self, device_id: str) -> bool:
        """Return whether ``device_id`` is a registered simulated device."""
        return self._registry.exists(device_id)

    def verify_device(self, device_id: str) -> bool:
        """Return ``True`` only if a device is registered and reproducible."""
        try:
            self.reproduce_response(device_id)
        except (InvalidDeviceIdError, DeviceNotFoundError, DeviceMetadataError):
            logger.warning("Device verification failed for %s.", device_id)
            return False
        logger.info("Device verification succeeded for %s.", device_id)
        return True

    def list_devices(self) -> list[DeviceMetadata]:
        """Return public metadata for all registered simulated devices."""
        return self._registry.list_devices()

    def close(self) -> None:
        """Close the registry's SQLite connection."""
        self._registry.close()

    def __enter__(self) -> SimulatedPUFService:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
