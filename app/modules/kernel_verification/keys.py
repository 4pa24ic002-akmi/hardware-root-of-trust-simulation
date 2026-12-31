"""Dedicated Ed25519 signing identity for the simulated kernel stage.

The key generation logic from Phase 2 is reused, but the kernel key files and
signature domain are deliberately different from the bootloader's. A helper
verifies that the two identities never coincide.
"""

from __future__ import annotations

import logging
from pathlib import Path

from ...config import (
    get_kernel_private_key_path,
    get_kernel_public_key_path,
    get_signing_public_key_path,
)
from ..secure_boot.errors import SigningKeyError
from ..secure_boot.keys import (
    SigningKeyPairInfo,
    generate_signing_key_pair as _generate_signing_key_pair,
    load_private_key as _load_private_key,
    load_public_key as _load_public_key,
    public_key_fingerprint,
)
from .errors import KernelKeyError

logger = logging.getLogger(__name__)


def _bootloader_public_path(path: Path | str | None) -> Path:
    return Path(path) if path is not None else get_signing_public_key_path()


def _ensure_separate_identity(
    kernel_fingerprint: str,
    kernel_public_path: Path,
    bootloader_public_path: Path,
) -> None:
    """Reject a kernel identity that is identical to the bootloader identity."""
    if kernel_public_path.resolve() == bootloader_public_path.resolve():
        raise SigningKeyError(
            "The kernel public key path must differ from the bootloader public "
            "key path; boot stages must use separate signing identities."
        )
    try:
        boot_fingerprint = public_key_fingerprint(_load_public_key(bootloader_public_path))
    except SigningKeyError:
        # No bootloader key available in this environment; nothing to compare.
        return
    if boot_fingerprint == kernel_fingerprint:
        raise SigningKeyError(
            "The kernel signing key is identical to the bootloader signing key; "
            "generate a separate kernel identity."
        )


def generate_kernel_signing_key_pair(
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    *,
    overwrite: bool = False,
    bootloader_public_key_path: Path | str | None = None,
) -> SigningKeyPairInfo:
    """Create (or reuse) a kernel Ed25519 identity separate from the bootloader.

    Returns only public information (paths, fingerprint, generation flag).
    """
    private_path = (
        Path(private_key_path) if private_key_path is not None else get_kernel_private_key_path()
    )
    public_path = (
        Path(public_key_path) if public_key_path is not None else get_kernel_public_key_path()
    )
    boot_path = _bootloader_public_path(bootloader_public_key_path)

    if not overwrite and public_path.resolve() == boot_path.resolve():
        raise SigningKeyError(
            "The kernel public key path must differ from the bootloader public "
            "key path; boot stages must use separate signing identities."
        )

    info = _generate_signing_key_pair(private_path, public_path, overwrite=overwrite)
    _ensure_separate_identity(info.public_key_fingerprint, public_path, boot_path)
    logger.info("Kernel signing identity ready and separate from the bootloader identity.")
    return info


def load_kernel_private_key(
    private_key_path: Path | str | None = None,
):
    """Load the kernel private key (used only transiently for signing)."""
    path = (
        Path(private_key_path) if private_key_path is not None else get_kernel_private_key_path()
    )
    try:
        return _load_private_key(path)
    except SigningKeyError as exc:
        raise KernelKeyError(str(exc)) from exc


def load_kernel_public_key(public_key_path: Path | str | None = None):
    """Load the trusted kernel public key used for verification."""
    path = (
        Path(public_key_path) if public_key_path is not None else get_kernel_public_key_path()
    )
    try:
        return _load_public_key(path)
    except SigningKeyError as exc:
        raise KernelKeyError(str(exc)) from exc
