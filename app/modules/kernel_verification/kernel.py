"""Simulated kernel image signing and verification.

The design mirrors the Phase 2 bootloader stage but uses a completely separate
Ed25519 signing identity and a different domain prefix::

    payload = b"phase3|ed25519-kernel-signature|v1|" + sha256(kernel_bytes)

Verification always recomputes the digest from the actual kernel file. A
signature from the bootloader key, or a signature for bootloader bytes, is
therefore rejected at this stage.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from ...config import get_kernel_image_path
from ..secure_boot.bootloader import sha256_hex
from ..secure_boot.keys import public_key_fingerprint
from .errors import (
    KernelFileError,
    KernelKeyError,
    KernelSignatureFileError,
    KernelTamperError,
)
from .keys import load_kernel_private_key, load_kernel_public_key

logger = logging.getLogger(__name__)

BOOT_ALLOWED = "BOOT_ALLOWED"
BOOT_STOPPED = "BOOT_STOPPED"

STAGE_TRUSTED = "KERNEL_STAGE_TRUSTED"
STAGE_REJECTED = "KERNEL_STAGE_REJECTED"

REASON_VALID_SIGNATURE = "SIGNATURE_VALID"
REASON_INVALID_SIGNATURE = "SIGNATURE_INVALID"
REASON_SIGNATURE_MALFORMED = "SIGNATURE_MALFORMED"
REASON_MISSING_SIGNATURE = "KERNEL_SIGNATURE_MISSING"
REASON_MISSING_IMAGE = "KERNEL_FILE_MISSING"
REASON_PUBLIC_KEY_UNAVAILABLE = "PUBLIC_KEY_UNAVAILABLE"

SIGNATURE_DOMAIN = b"phase3|ed25519-kernel-signature|v1|"
ED25519_SIGNATURE_LENGTH = 64
TAMPER_MODES = ("flip-bit", "append", "truncate")

_SAMPLE_KERNEL = (
    b"SIMULATED-KERNEL-IMAGE\n"
    b"format=phase3-sample-v1\n"
    b"version=5.10.0-simulated\n"
    b"note=software-simulation-only\n"
    b"payload=example-kernel-entries\n"
)


@dataclass(frozen=True)
class KernelSignatureInfo:
    """Public result of signing a kernel image."""

    image_path: Path
    signature_path: Path
    image_sha256: str
    public_key_fingerprint: str


@dataclass(frozen=True)
class KernelVerificationResult:
    """Outcome of kernel signature verification and its stage decision."""

    trusted: bool
    decision: str
    reason: str
    image_sha256: str | None
    image_size: int | None
    signature_present: bool
    public_key_fingerprint: str | None

    @property
    def boot_allowed(self) -> bool:
        """Alias for ``trusted`` for readability at call sites."""
        return self.trusted


@dataclass(frozen=True)
class KernelStatus:
    """Public kernel-stage status summary; contains no secret material."""

    image_path: Path
    image_size: int | None
    image_sha256: str | None
    signature_path: Path
    signature_present: bool
    public_key_fingerprint: str | None
    trusted: bool
    decision: str
    reason: str
    stage_status: str


def _resolve_image(image_path: Path | str | None) -> Path:
    return Path(image_path) if image_path is not None else get_kernel_image_path()


def _resolve_signature(signature_path: Path | str | None, image: Path) -> Path:
    return Path(signature_path) if signature_path is not None else image.with_suffix(".sig")


def _signature_payload(image_bytes: bytes) -> bytes:
    return SIGNATURE_DOMAIN + hashlib.sha256(image_bytes).digest()


def _make_result(
    reason: str,
    *,
    image_bytes: bytes | None = None,
    signature_present: bool = False,
    fingerprint: str | None = None,
) -> KernelVerificationResult:
    trusted = reason == REASON_VALID_SIGNATURE
    return KernelVerificationResult(
        trusted=trusted,
        decision=BOOT_ALLOWED if trusted else BOOT_STOPPED,
        reason=reason,
        image_sha256=sha256_hex(image_bytes) if image_bytes is not None else None,
        image_size=len(image_bytes) if image_bytes is not None else None,
        signature_present=signature_present,
        public_key_fingerprint=fingerprint,
    )


def create_sample_kernel(
    image_path: Path | str | None = None, *, overwrite: bool = False
) -> Path:
    """Write a small, deterministic simulated kernel image."""
    path = _resolve_image(image_path)
    if path.exists() and not overwrite:
        raise KernelFileError(
            f"A kernel image already exists at {path}. "
            "Pass overwrite=True to replace it explicitly."
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_SAMPLE_KERNEL)
    except OSError as exc:
        raise KernelFileError(f"Could not create kernel image: {exc}") from exc
    logger.info("Created sample simulated kernel image (%d bytes).", len(_SAMPLE_KERNEL))
    return path


def sign_kernel(
    image_path: Path | str | None = None,
    private_key_path: Path | str | None = None,
    signature_path: Path | str | None = None,
) -> KernelSignatureInfo:
    """Sign the actual kernel bytes with the separate kernel private key."""
    image = _resolve_image(image_path)
    signature = _resolve_signature(signature_path, image)

    try:
        image_bytes = image.read_bytes()
    except OSError as exc:
        raise KernelFileError(f"Could not read kernel image at {image}: {exc}") from exc

    private_key = load_kernel_private_key(private_key_path)
    signature_bytes = private_key.sign(_signature_payload(image_bytes))
    fingerprint = public_key_fingerprint(private_key.public_key())
    del private_key  # Do not keep the secret in memory longer than needed.

    try:
        signature.parent.mkdir(parents=True, exist_ok=True)
        signature.write_bytes(signature_bytes)
    except OSError as exc:
        raise KernelSignatureFileError(
            f"Could not write kernel signature at {signature}: {exc}"
        ) from exc

    info = KernelSignatureInfo(
        image_path=image,
        signature_path=signature,
        image_sha256=sha256_hex(image_bytes),
        public_key_fingerprint=fingerprint,
    )
    logger.info("Signed simulated kernel image (sha256=%s).", info.image_sha256)
    return info


def verify_kernel_signature(
    image_path: Path | str | None = None,
    signature_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
) -> KernelVerificationResult:
    """Verify the kernel signature using the trusted kernel public key.

    The kernel bytes are always re-read from disk; no caller-supplied digest is
    accepted. Expected failures are returned as ``BOOT_STOPPED`` results.
    """
    image = _resolve_image(image_path)
    signature = _resolve_signature(signature_path, image)

    try:
        image_bytes = image.read_bytes()
    except OSError:
        logger.warning("Kernel verification stopped: image unavailable at %s.", image)
        return _make_result(REASON_MISSING_IMAGE)

    try:
        signature_bytes = signature.read_bytes()
    except OSError:
        logger.warning("Kernel verification stopped: signature missing at %s.", signature)
        return _make_result(REASON_MISSING_SIGNATURE, image_bytes=image_bytes)

    if len(signature_bytes) != ED25519_SIGNATURE_LENGTH:
        logger.warning("Kernel verification stopped: malformed signature length.")
        return _make_result(
            REASON_SIGNATURE_MALFORMED, image_bytes=image_bytes, signature_present=True
        )

    try:
        public_key = load_kernel_public_key(public_key_path)
    except KernelKeyError:
        logger.warning("Kernel verification stopped: trusted kernel public key unavailable.")
        return _make_result(
            REASON_PUBLIC_KEY_UNAVAILABLE, image_bytes=image_bytes, signature_present=True
        )

    expected_payload = _signature_payload(image_bytes)
    fingerprint = public_key_fingerprint(public_key)
    try:
        public_key.verify(signature_bytes, expected_payload)
    except InvalidSignature:
        logger.warning(
            "Kernel verification failed (sha256=%s, reason=%s).",
            sha256_hex(image_bytes),
            REASON_INVALID_SIGNATURE,
        )
        return _make_result(
            REASON_INVALID_SIGNATURE,
            image_bytes=image_bytes,
            signature_present=True,
            fingerprint=fingerprint,
        )

    logger.info(
        "Kernel verification succeeded (sha256=%s, decision=%s).",
        sha256_hex(image_bytes),
        BOOT_ALLOWED,
    )
    return _make_result(
        REASON_VALID_SIGNATURE,
        image_bytes=image_bytes,
        signature_present=True,
        fingerprint=fingerprint,
    )


def get_kernel_status(
    image_path: Path | str | None = None,
    signature_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
) -> KernelStatus:
    """Return a public status summary for the kernel verification stage."""
    image = _resolve_image(image_path)
    signature = _resolve_signature(signature_path, image)
    result = verify_kernel_signature(image, signature, public_key_path)
    return KernelStatus(
        image_path=image,
        image_size=result.image_size,
        image_sha256=result.image_sha256,
        signature_path=signature,
        signature_present=signature.exists(),
        public_key_fingerprint=result.public_key_fingerprint,
        trusted=result.trusted,
        decision=result.decision,
        reason=result.reason,
        stage_status=STAGE_TRUSTED if result.trusted else STAGE_REJECTED,
    )


def tamper_kernel_for_test(
    image_path: Path | str | None = None,
    mode: str = "flip-bit",
    *,
    backup: bool = True,
) -> Path:
    """Controlled kernel tampering for tests; the signature is left unchanged."""
    if mode not in TAMPER_MODES:
        raise KernelTamperError(
            "Unsupported tampering mode. Choose one of: " + ", ".join(TAMPER_MODES)
        )

    image = _resolve_image(image_path)
    backup_path = image.with_suffix(image.suffix + ".bak")
    try:
        original = image.read_bytes()
    except OSError as exc:
        raise KernelFileError(f"Could not read kernel image at {image}: {exc}") from exc
    if not original:
        raise KernelTamperError("Cannot tamper with an empty kernel image.")
    if backup and backup_path.exists():
        raise KernelTamperError(
            f"A backup already exists at {backup_path}. "
            "Restore it first instead of overwriting user data."
        )

    if mode == "flip-bit":
        middle = len(original) // 2
        modified = bytearray(original)
        modified[middle] ^= 0x01
        tampered = bytes(modified)
    elif mode == "append":
        tampered = original + b"TAMPERED-KERNEL-TEST\n"
    else:  # truncate
        tampered = original[:-1]

    try:
        if backup:
            backup_path.write_bytes(original)
        image.write_bytes(tampered)
    except OSError as exc:
        raise KernelTamperError(f"Could not apply kernel tampering: {exc}") from exc

    logger.warning(
        "Controlled test: tampered simulated kernel (mode=%s, backup=%s).",
        mode,
        backup_path if backup else "not kept",
    )
    return image


def restore_kernel_from_backup(image_path: Path | str | None = None) -> Path:
    """Restore a tampered kernel image from its controlled-test backup."""
    image = _resolve_image(image_path)
    backup_path = image.with_suffix(image.suffix + ".bak")
    try:
        original = backup_path.read_bytes()
    except OSError as exc:
        raise KernelTamperError(f"No controlled-test backup found at {backup_path}.") from exc
    try:
        image.write_bytes(original)
        backup_path.unlink()
    except OSError as exc:
        raise KernelTamperError(f"Could not restore kernel image: {exc}") from exc
    logger.info("Restored simulated kernel image from controlled-test backup.")
    return image
