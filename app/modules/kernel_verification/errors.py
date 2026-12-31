"""Exceptions raised by the simulated kernel verification module."""

from __future__ import annotations


class KernelVerificationError(Exception):
    """Base class for kernel verification simulation errors."""


class KernelKeyError(KernelVerificationError):
    """A kernel signing key is missing, unreadable, or not Ed25519."""


class KernelFileError(KernelVerificationError):
    """The simulated kernel image is missing, unreadable, or conflicts."""


class KernelSignatureFileError(KernelVerificationError):
    """The kernel signature sidecar cannot be written."""


class KernelTamperError(KernelVerificationError):
    """A controlled kernel tampering operation failed."""
