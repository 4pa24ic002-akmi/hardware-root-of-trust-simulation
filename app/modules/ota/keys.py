"""Dedicated Ed25519 signing identity for simulated OTA update packages.

The update key must never be reused for bootloader, kernel or device
authentication purposes.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ...config import (
    get_signing_public_key_path,
    get_kernel_public_key_path,
    get_update_private_key_path,
    get_update_public_key_path,
)
from ..secure_boot.errors import SigningKeyError
from ..secure_boot.keys import (
    SigningKeyPairInfo,
    generate_signing_key_pair as _generate_signing_key_pair,
    load_private_key as _load_private_key,
    load_public_key as _load_public_key,
    public_key_fingerprint,
)
from .errors import PackageSignatureError

logger = logging.getLogger(__name__)


def _fingerprint_from(path: Path) -> str | None:
    try:
        return public_key_fingerprint(_load_public_key(path))
    except SigningKeyError:
        return None


def generate_update_signing_key_pair(
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    *,
    overwrite: bool = False,
    bootloader_public_key_path: Path | str | None = None,
    kernel_public_key_path: Path | str | None = None,
) -> SigningKeyPairInfo:
    """Create (or reuse) an update signing identity separate from boot keys."""
    private_path = (
        Path(private_key_path) if private_key_path is not None else get_update_private_key_path()
    )
    public_path = (
        Path(public_key_path) if public_key_path is not None else get_update_public_key_path()
    )
    other_paths = {
        "bootloader": (
            Path(bootloader_public_key_path)
            if bootloader_public_key_path is not None
            else get_signing_public_key_path()
        ),
        "kernel": (
            Path(kernel_public_key_path)
            if kernel_public_key_path is not None
            else get_kernel_public_key_path()
        ),
    }

    info = _generate_signing_key_pair(private_path, public_path, overwrite=overwrite)
    resolved_update = public_path.resolve()
    for label, other in other_paths.items():
        if other.resolve() == resolved_update:
            raise SigningKeyError(
                f"The update public key path must differ from the {label} key path."
            )
        other_fingerprint = _fingerprint_from(other)
        if other_fingerprint is not None and other_fingerprint == info.public_key_fingerprint:
            raise SigningKeyError(
                f"The update signing key is identical to the {label} signing key."
            )

    logger.info("OTA update signing identity ready and separate from boot keys.")
    return info


def load_update_private_key(private_key_path: Path | str | None = None):
    """Load the update private key only for the duration of signing."""
    path = (
        Path(private_key_path)
        if private_key_path is not None
        else get_update_private_key_path()
    )
    try:
        return _load_private_key(path)
    except SigningKeyError as exc:
        raise PackageSignatureError(str(exc)) from exc


def load_update_public_key(public_key_path: Path | str | None = None):
    """Load the trusted update verification key."""
    path = (
        Path(public_key_path) if public_key_path is not None else get_update_public_key_path()
    )
    try:
        return _load_public_key(path)
    except SigningKeyError as exc:
        raise PackageSignatureError(str(exc)) from exc
