"""Exceptions raised by the simulated PUF module.

Using specific exception types lets callers distinguish bad input from a
missing registration or damaged/corrupted metadata.
"""

from __future__ import annotations


class PUFError(Exception):
    """Base class for all simulated-PUF errors."""


class InvalidDeviceIdError(PUFError, ValueError):
    """The supplied device identifier is malformed or of the wrong type."""


class DeviceNotFoundError(PUFError, LookupError):
    """No simulated device is registered with the supplied identifier."""


class DeviceAlreadyRegisteredError(PUFError):
    """A device with the supplied identifier already exists."""


class DeviceMetadataError(PUFError):
    """Stored metadata is missing, malformed or internally inconsistent."""
