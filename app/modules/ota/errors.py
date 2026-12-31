"""Exceptions raised by the simulated OTA module."""

from __future__ import annotations


class OTAError(Exception):
    """Base class for OTA simulation errors."""


class PackageError(OTAError):
    """An update package cannot be created, read or parsed."""


class PackageFileError(PackageError):
    """A package file is missing or cannot be written."""


class PackageSignatureError(PackageError):
    """A package cannot be signed with the trusted update key."""


class SlotStateError(OTAError):
    """The persisted A/B slot state is missing or malformed."""


class HealthCheckError(OTAError):
    """A simulated health check could not be performed."""


class OTATamperError(OTAError):
    """A controlled package tampering operation failed."""
