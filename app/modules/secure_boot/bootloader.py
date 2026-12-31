"""Simulated bootloader image signing and signature verification.

Security design
---------------
* Signatures use **Ed25519** from the ``cryptography`` library.
* The signed payload is a domain-separated **SHA-256 digest of the actual
  bootloader bytes**::

      payload = b"phase2|ed25519-bootloader-signature|v1|" + sha256(image_bytes)

* Verification always re-reads the image file and recomputes the digest. There
  is deliberately no API for supplying a digest, so a caller cannot ask the
  verifier to check a digest that does not match the file on disk.
* Any failure results in ``BOOT_STOPPED``. Verification is never skipped to
  make a test pass.
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from ...config import get_bootloader_image_path
from .errors import (
    BootloaderFileError,
    SignatureFileError,
    SigningKeyError,
    TamperError,
)
from .keys import load_private_key, load_public_key, public_key_fingerprint

logger = logging.getLogger(__name__)

BOOT_ALLOWED = "BOOT_ALLOWED"
BOOT_STOPPED = "BOOT_STOPPED"

REASON_VALID_SIGNATURE = "SIGNATURE_VALID"
REASON_INVALID_SIGNATURE = "SIGNATURE_INVALID"
REASON_SIGNATURE_MALFORMED = "SIGNATURE_MALFORMED"
REASON_MISSING_SIGNATURE = "SIGNATURE_MISSING"
REASON_MISSING_IMAGE = "BOOTLOADER_FILE_MISSING"
REASON_PUBLIC_KEY_UNAVAILABLE = "PUBLIC_KEY_UNAVAILABLE"

SIGNATURE_DOMAIN = b"phase2|ed25519-bootloader-signature|v1|"
ED25519_SIGNATURE_LENGTH = 64
TAMPER_MODES = ("flip-bit", "append", "truncate")

_SAMPLE_BOOTLOADER = (
    b"SIMULATED-BOOTLOADER-IMAGE\n"
    b"format=phase2-sample-v1\n"
    b"version=1.0.0\n"
    b"note=software-simulation-only\n"
    b"payload=example-boot-instructions\n"
)


@dataclass(frozen=True)
class SignatureInfo:
    """Public result of signing a bootloader image."""

    image_path: Path
    signature_path: Path
    image_sha256: str
    public_key_fingerprint: str


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of a signature verification and its boot decision."""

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
class BootloaderStatus:
    """Summary suitable for a dashboard or CLI; contains no secret material."""

    image_path: Path
    image_size: int | None
    image_sha256: str | None
    signature_path: Path
    signature_present: bool
    public_key_fingerprint: str | None
    trusted: bool
    decision: str
    reason: str


def sha256_hex(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _resolve_image(image_path: Path | str | None) -> Path:
    return Path(image_path) if image_path is not None else get_bootloader_image_path()


def _resolve_signature(signature_path: Path | str | None, image: Path) -> Path:
    return Path(signature_path) if signature_path is not None else image.with_suffix(".sig")


def _signature_payload(image_bytes: bytes) -> bytes:
    """Domain-separated digest that Ed25519 actually signs/verifies."""
    return SIGNATURE_DOMAIN + hashlib.sha256(image_bytes).digest()


def _make_result(
    reason: str,
    *,
    image_bytes: bytes | None = None,
    signature_present: bool = False,
    fingerprint: str | None = None,
) -> VerificationResult:
    trusted = reason == REASON_VALID_SIGNATURE
    return VerificationResult(
        trusted=trusted,
        decision=BOOT_ALLOWED if trusted else BOOT_STOPPED,
        reason=reason,
        image_sha256=sha256_hex(image_bytes) if image_bytes is not None else None,
        image_size=len(image_bytes) if image_bytes is not None else None,
        signature_present=signature_present,
        public_key_fingerprint=fingerprint,
    )


def create_sample_bootloader(
    image_path: Path | str | None = None, *, overwrite: bool = False
) -> Path:
    """Write a small, deterministic simulated bootloader image.

    Existing files are not overwritten unless ``overwrite=True`` is given.
    """
    path = _resolve_image(image_path)
    if path.exists() and not overwrite:
        raise BootloaderFileError(
            f"A bootloader image already exists at {path}. "
            "Pass overwrite=True to replace it explicitly."
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_SAMPLE_BOOTLOADER)
    except OSError as exc:
        raise BootloaderFileError(f"Could not create bootloader image: {exc}") from exc
    logger.info("Created sample simulated bootloader image (%d bytes).", len(_SAMPLE_BOOTLOADER))
    return path


def sign_bootloader(
    image_path: Path | str | None = None,
    private_key_path: Path | str | None = None,
    signature_path: Path | str | None = None,
) -> SignatureInfo:
    """Sign the actual bootloader bytes with the trusted development key.

    The private key is loaded from its protected file, used once, and not
    retained. No private key data is logged or returned.
    """
    image = _resolve_image(image_path)
    signature = _resolve_signature(signature_path, image)

    try:
        image_bytes = image.read_bytes()
    except OSError as exc:
        raise BootloaderFileError(f"Could not read bootloader image at {image}: {exc}") from exc

    private_key = load_private_key(private_key_path)
    signature_bytes = private_key.sign(_signature_payload(image_bytes))
    fingerprint = public_key_fingerprint(private_key.public_key())
    del private_key  # Keep the secret in memory for the shortest possible time.

    try:
        signature.parent.mkdir(parents=True, exist_ok=True)
        signature.write_bytes(signature_bytes)
    except OSError as exc:
        raise SignatureFileError(f"Could not write signature file at {signature}: {exc}") from exc

    info = SignatureInfo(
        image_path=image,
        signature_path=signature,
        image_sha256=sha256_hex(image_bytes),
        public_key_fingerprint=fingerprint,
    )
    logger.info("Signed simulated bootloader image (sha256=%s).", info.image_sha256)
    return info


def verify_bootloader_signature(
    image_path: Path | str | None = None,
    signature_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
) -> VerificationResult:
    """Verify the bootloader signature against the trusted public key.

    The image bytes are always read from disk and the SHA-256 digest is always
    recomputed here. There is intentionally no parameter for a caller-provided
    digest. Every expected failure returns ``BOOT_STOPPED`` instead of raising.
    """
    image = _resolve_image(image_path)
    signature = _resolve_signature(signature_path, image)

    try:
        image_bytes = image.read_bytes()
    except OSError:
        logger.warning("Bootloader verification stopped: image unavailable at %s.", image)
        return _make_result(REASON_MISSING_IMAGE)

    try:
        signature_bytes = signature.read_bytes()
    except OSError:
        logger.warning("Bootloader verification stopped: signature missing at %s.", signature)
        return _make_result(REASON_MISSING_SIGNATURE, image_bytes=image_bytes)

    if len(signature_bytes) != ED25519_SIGNATURE_LENGTH:
        logger.warning("Bootloader verification stopped: malformed signature length.")
        return _make_result(
            REASON_SIGNATURE_MALFORMED, image_bytes=image_bytes, signature_present=True
        )

    try:
        public_key = load_public_key(public_key_path)
    except SigningKeyError:
        logger.warning("Bootloader verification stopped: trusted public key unavailable.")
        return _make_result(
            REASON_PUBLIC_KEY_UNAVAILABLE, image_bytes=image_bytes, signature_present=True
        )

    # Recompute from the real image bytes; never trust an external digest.
    expected_payload = _signature_payload(image_bytes)
    fingerprint = public_key_fingerprint(public_key)
    try:
        public_key.verify(signature_bytes, expected_payload)
    except InvalidSignature:
        logger.warning(
            "Bootloader verification failed (sha256=%s, reason=%s).",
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
        "Bootloader verification succeeded (sha256=%s, decision=%s).",
        sha256_hex(image_bytes),
        BOOT_ALLOWED,
    )
    return _make_result(
        REASON_VALID_SIGNATURE,
        image_bytes=image_bytes,
        signature_present=True,
        fingerprint=fingerprint,
    )


def get_bootloader_status(
    image_path: Path | str | None = None,
    signature_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
) -> BootloaderStatus:
    """Return a public status summary and the simulated boot decision."""
    image = _resolve_image(image_path)
    signature = _resolve_signature(signature_path, image)
    result = verify_bootloader_signature(image, signature, public_key_path)
    return BootloaderStatus(
        image_path=image,
        image_size=result.image_size,
        image_sha256=result.image_sha256,
        signature_path=signature,
        signature_present=signature.exists(),
        public_key_fingerprint=result.public_key_fingerprint,
        trusted=result.trusted,
        decision=result.decision,
        reason=result.reason,
    )


def run_simulated_boot(
    image_path: Path | str | None = None,
    signature_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
) -> BootloaderStatus:
    """Make and log the simulated boot decision.

    A valid signature allows the simulated boot to proceed; any other outcome
    stops it. This function never bypasses verification.
    """
    status = get_bootloader_status(image_path, signature_path, public_key_path)
    if status.trusted:
        logger.info("Simulated boot PROCEEDING: bootloader trusted.")
    else:
        logger.error(
            "Simulated boot STOPPED: bootloader not trusted (reason=%s).", status.reason
        )
    return status


def tamper_bootloader_for_test(
    image_path: Path | str | None = None,
    mode: str = "flip-bit",
    *,
    backup: bool = True,
) -> Path:
    """Controlled tampering of the bootloader image for security testing.

    The signature is intentionally NOT changed, so the next verification must
    fail. By default the original bytes are saved to ``<image>.bak`` and can be
    restored with :func:`restore_bootloader_from_backup`.

    Args:
        image_path: Image to modify.
        mode: ``"flip-bit"``, ``"append"`` or ``"truncate"``.
        backup: Keep a backup copy before modifying.

    Raises:
        TamperError: Invalid mode, empty image, or an existing backup file.
        BootloaderFileError: The image cannot be read or written.
    """
    if mode not in TAMPER_MODES:
        raise TamperError(
            "Unsupported tampering mode. Choose one of: " + ", ".join(TAMPER_MODES)
        )

    image = _resolve_image(image_path)
    backup_path = image.with_suffix(image.suffix + ".bak")
    try:
        original = image.read_bytes()
    except OSError as exc:
        raise BootloaderFileError(f"Could not read bootloader image at {image}: {exc}") from exc
    if not original:
        raise TamperError("Cannot tamper with an empty bootloader image.")
    if backup and backup_path.exists():
        raise TamperError(
            f"A backup already exists at {backup_path}. "
            "Restore it first instead of overwriting user data."
        )

    if mode == "flip-bit":
        middle = len(original) // 2
        modified = bytearray(original)
        modified[middle] ^= 0x01
        tampered = bytes(modified)
    elif mode == "append":
        tampered = original + b"TAMPERED-BOOTLOADER-TEST\n"
    else:  # truncate
        tampered = original[:-1]

    try:
        if backup:
            backup_path.write_bytes(original)
        image.write_bytes(tampered)
    except OSError as exc:
        raise TamperError(f"Could not apply controlled tampering: {exc}") from exc

    logger.warning(
        "Controlled test: tampered simulated bootloader (mode=%s, backup=%s).",
        mode,
        backup_path if backup else "not kept",
    )
    return image


def restore_bootloader_from_backup(image_path: Path | str | None = None) -> Path:
    """Restore a tampered bootloader image from its controlled-test backup."""
    image = _resolve_image(image_path)
    backup_path = image.with_suffix(image.suffix + ".bak")
    try:
        original = backup_path.read_bytes()
    except OSError as exc:
        raise TamperError(f"No controlled-test backup found at {backup_path}.") from exc
    try:
        image.write_bytes(original)
        backup_path.unlink()
    except OSError as exc:
        raise TamperError(f"Could not restore bootloader image: {exc}") from exc
    logger.info("Restored simulated bootloader image from controlled-test backup.")
    return image
