"""Exceptions raised by the simulated filesystem integrity module."""

from __future__ import annotations


class FilesystemIntegrityError(Exception):
    """Base class for filesystem integrity errors."""


class RootFilesystemError(FilesystemIntegrityError):
    """The simulated root filesystem is missing, unreadable, or conflicts."""


class ManifestError(FilesystemIntegrityError):
    """Base class for trusted manifest problems."""


class ManifestMissingError(ManifestError):
    """The trusted manifest file does not exist."""


class ManifestCorruptError(ManifestError):
    """The trusted manifest is malformed or has an invalid structure."""


class ManifestChecksumMismatchError(ManifestError):
    """The manifest contents do not match its own stored checksum."""


class TamperError(FilesystemIntegrityError):
    """A controlled filesystem tampering operation failed."""
