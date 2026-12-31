"""Exceptions raised by the simulated secure-boot module."""

from __future__ import annotations


class SecureBootError(Exception):
    """Base class for secure-boot simulation errors."""


class SigningKeyError(SecureBootError):
    """A signing key is missing, unreadable, or not an Ed25519 key."""


class BootloaderFileError(SecureBootError):
    """The simulated bootloader image is missing, unreadable, or conflicts."""


class SignatureFileError(SecureBootError):
    """The signature sidecar file cannot be written."""


class TamperError(SecureBootError):
    """A controlled tampering operation could not be performed safely."""
