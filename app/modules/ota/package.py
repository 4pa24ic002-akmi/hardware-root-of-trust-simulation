"""Simulated OTA update package format, signing and verification.

Package format (JSON)::

    {
      "schema_version": 1,
      "package_id": "OTA-ABCD1234",
      "version": "1.1.0",
      "target_device": "SIMULATED-DEVICE-V1",
      "payload": "...",
      "created_at": "2026-11-28T...+00:00",
      "signature_hex": "<Ed25519 signature>"
    }

The signature covers the **complete canonical package content** (every field
except ``signature_hex``) with a domain prefix. Verification never trusts a
digest supplied by the caller; it re-serialises the package it actually read.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from ...config import (
    DEFAULT_TARGET_DEVICE,
    get_update_packages_dir,
    get_update_public_key_path,
)
from ..secure_boot.keys import public_key_fingerprint
from .errors import (
    OTATamperError,
    PackageError,
    PackageFileError,
    PackageSignatureError,
)
from .keys import load_update_private_key, load_update_public_key

logger = logging.getLogger(__name__)

PACKAGE_SCHEMA_VERSION = 1
SIGNATURE_DOMAIN = b"phase5|ota-package-signature|v1|"
ED25519_SIGNATURE_LENGTH = 64
VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")

REASON_VALID_SIGNATURE = "SIGNATURE_VALID"
REASON_PACKAGE_MISSING = "PACKAGE_MISSING"
REASON_PACKAGE_INVALID = "PACKAGE_INVALID"
REASON_UNSIGNED_PACKAGE = "UNSIGNED_PACKAGE"
REASON_SIGNATURE_MALFORMED = "SIGNATURE_MALFORMED"
REASON_INVALID_SIGNATURE = "SIGNATURE_INVALID"
REASON_KEY_UNAVAILABLE = "PUBLIC_KEY_UNAVAILABLE"
REASON_INCOMPATIBLE_TARGET = "INCOMPATIBLE_TARGET"

TAMPER_MODES = ("payload", "version", "signature", "remove-signature")


@dataclass(frozen=True)
class PackageVerificationResult:
    """Public outcome of verifying an update package."""

    trusted: bool
    reason: str
    package_id: str | None
    version: str | None
    target_device: str | None
    payload_sha256: str | None
    canonical_sha256: str | None
    signature_present: bool
    public_key_fingerprint: str | None


def parse_version(value: str) -> tuple[int, int, int]:
    """Parse a simple ``major.minor.patch`` version into comparable parts."""
    if not isinstance(value, str) or not VERSION_PATTERN.fullmatch(value):
        raise ValueError("Version must be in major.minor.patch form, e.g. 1.2.0.")
    major, minor, patch = (int(part) for part in value.split("."))
    return major, minor, patch


def canonical_package_bytes(document: dict) -> bytes:
    """Return deterministic bytes for everything the signature must cover."""
    content = {key: value for key, value in document.items() if key != "signature_hex"}
    return json.dumps(
        content, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _load_document(path: Path) -> dict:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PackageFileError(f"Could not read update package at {path}: {exc}") from exc
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageError(f"Update package is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise PackageError("Update package must be a JSON object.")
    return document


def _validate_structure(document: dict) -> None:
    """Validate required package fields, raising ``PackageError`` on failure."""
    if document.get("schema_version") != PACKAGE_SCHEMA_VERSION:
        raise PackageError("Unsupported update package schema version.")
    for field in ("package_id", "version", "target_device", "payload", "created_at"):
        value = document.get(field)
        if not isinstance(value, str) or not value:
            raise PackageError(f"Update package field '{field}' is missing or invalid.")
    parse_version(document["version"])


def create_update_package(
    package_path: Path | str | None = None,
    *,
    version: str = "1.1.0",
    target_device: str = DEFAULT_TARGET_DEVICE,
    payload: str | None = None,
    package_id: str | None = None,
    overwrite: bool = False,
) -> Path:
    """Create a new **unsigned** simulated update package.

    Signing is a separate, explicit step so an unsigned package can be tested.
    Existing package files are not silently overwritten.
    """
    parse_version(version)
    if not isinstance(target_device, str) or not target_device.strip():
        raise PackageError("Target device/platform must be a non-empty string.")

    resolved_id = package_id or f"OTA-{secrets.token_hex(4).upper()}"
    document = {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "package_id": resolved_id,
        "version": version,
        "target_device": target_device,
        "payload": payload or f"simulated firmware payload for version {version}\n",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    path = (
        Path(package_path)
        if package_path is not None
        else get_update_packages_dir() / f"{resolved_id}.json"
    )
    if path.exists() and not overwrite:
        raise PackageFileError(
            f"An update package already exists at {path}. "
            "Pass overwrite=True to replace it explicitly."
        )
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise PackageFileError(f"Could not write update package: {exc}") from exc
    logger.info(
        "Created unsigned update package %s (version %s, target %s).",
        resolved_id,
        version,
        target_device,
    )
    return path


def sign_update_package(
    package_path: Path | str | None = None,
    private_key_path: Path | str | None = None,
    *,
    overwrite: bool = False,
) -> Path:
    """Sign the complete canonical package content with the update key."""
    path = Path(package_path) if package_path is not None else get_update_packages_dir()
    if path.is_dir():
        raise PackageFileError("A specific update package file path is required for signing.")
    document = _load_document(path)
    _validate_structure(document)
    if "signature_hex" in document and not overwrite:
        raise PackageError(
            "Package is already signed. Pass overwrite=True to replace its signature."
        )

    private_key = load_update_private_key(private_key_path)
    signature = private_key.sign(SIGNATURE_DOMAIN + canonical_package_bytes(document))
    del private_key
    document["signature_hex"] = signature.hex()
    try:
        path.write_text(
            json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise PackageFileError(f"Could not write signed package: {exc}") from exc
    logger.info(
        "Signed update package %s version %s (signature value not logged).",
        document["package_id"],
        document["version"],
    )
    return path


def _result(
    reason: str,
    *,
    document: dict | None = None,
    signature_present: bool = False,
    fingerprint: str | None = None,
) -> PackageVerificationResult:
    canonical = canonical_package_bytes(document) if document is not None else b""
    return PackageVerificationResult(
        trusted=reason == REASON_VALID_SIGNATURE,
        reason=reason,
        package_id=document.get("package_id") if document else None,
        version=document.get("version") if document else None,
        target_device=document.get("target_device") if document else None,
        payload_sha256=(
            hashlib.sha256(document["payload"].encode("utf-8")).hexdigest()
            if document and isinstance(document.get("payload"), str)
            else None
        ),
        canonical_sha256=hashlib.sha256(canonical).hexdigest() if document else None,
        signature_present=signature_present,
        public_key_fingerprint=fingerprint,
    )


def verify_update_package(
    package_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    *,
    expected_target: str | None = None,
) -> PackageVerificationResult:
    """Verify a package before it is allowed to change any firmware slot.

    Expected failures are returned as untrusted results rather than raised, so
    the installer can fail closed and record the reason.
    """
    path = Path(package_path) if package_path is not None else get_update_packages_dir()
    if path.is_dir() or not path.exists():
        logger.warning("Update verification stopped: package missing at %s.", path)
        return _result(REASON_PACKAGE_MISSING)

    try:
        document = _load_document(path)
        _validate_structure(document)
    except (PackageError, ValueError):
        logger.warning("Update verification stopped: malformed package at %s.", path)
        return _result(REASON_PACKAGE_INVALID)

    signature_hex = document.get("signature_hex")
    if signature_hex is None:
        logger.warning("Update verification stopped: unsigned package %s.", path)
        return _result(REASON_UNSIGNED_PACKAGE, document=document)
    if not isinstance(signature_hex, str):
        return _result(REASON_SIGNATURE_MALFORMED, document=document, signature_present=True)
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return _result(REASON_SIGNATURE_MALFORMED, document=document, signature_present=True)
    if len(signature) != ED25519_SIGNATURE_LENGTH:
        return _result(REASON_SIGNATURE_MALFORMED, document=document, signature_present=True)

    try:
        public_key = load_update_public_key(public_key_path)
    except PackageSignatureError:
        logger.warning("Update verification stopped: trusted update key unavailable.")
        return _result(
            REASON_KEY_UNAVAILABLE, document=document, signature_present=True
        )

    fingerprint = public_key_fingerprint(public_key)
    payload = SIGNATURE_DOMAIN + canonical_package_bytes(document)
    try:
        public_key.verify(signature, payload)
    except InvalidSignature:
        logger.warning(
            "Update verification failed: signature invalid for package %s.",
            document["package_id"],
        )
        return _result(
            REASON_INVALID_SIGNATURE,
            document=document,
            signature_present=True,
            fingerprint=fingerprint,
        )

    expected = expected_target or DEFAULT_TARGET_DEVICE
    if document["target_device"] != expected:
        logger.warning(
            "Update verification failed: target %s does not match %s.",
            document["target_device"],
            expected,
        )
        return _result(
            REASON_INCOMPATIBLE_TARGET,
            document=document,
            signature_present=True,
            fingerprint=fingerprint,
        )

    logger.info(
        "Update verification succeeded for package %s version %s.",
        document["package_id"],
        document["version"],
    )
    return _result(
        REASON_VALID_SIGNATURE,
        document=document,
        signature_present=True,
        fingerprint=fingerprint,
    )


def _backup_dir(package_path: Path) -> Path:
    """Test backups are kept outside the update package directory."""
    return package_path.parent.parent / "ota_test_backups"


def _resolve_package(package_path: Path | str | None) -> Path:
    return Path(package_path) if package_path is not None else get_update_packages_dir()


def tamper_package_for_test(
    package_path: Path | str | None = None,
    mode: str = "payload",
) -> Path:
    """Controlled tampering of a signed package for security tests.

    Modes: ``payload``, ``version``, ``signature``, ``remove-signature``.
    A backup is saved outside the package directory.
    """
    if mode not in TAMPER_MODES:
        raise OTATamperError(
            "Unsupported tampering mode. Choose one of: " + ", ".join(TAMPER_MODES)
        )
    path = _resolve_package(package_path)
    if path.is_dir() or not path.is_file():
        raise PackageFileError(f"Update package not found at {path}.")

    backup = _backup_dir(path) / (path.name + ".bak")
    if backup.exists():
        raise OTATamperError(
            f"A controlled-test backup already exists at {backup}. "
            "Restore it before tampering again."
        )
    original = path.read_bytes()
    document = _load_document(path)

    if mode == "payload":
        document["payload"] += "\nTAMPERED-PAYLOAD\n"
    elif mode == "version":
        document["version"] = "9.9.9"
    elif mode == "signature":
        signature = document.get("signature_hex", "")
        if not isinstance(signature, str) or not signature:
            raise OTATamperError("Cannot tamper with a signature that does not exist.")
        first = signature[0]
        replacement = "0" if first != "0" else "1"
        document["signature_hex"] = replacement + signature[1:]
    else:  # remove-signature
        document.pop("signature_hex", None)

    try:
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(original)
        path.write_text(
            json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise OTATamperError(f"Could not apply controlled package tampering: {exc}") from exc
    logger.warning(
        "Controlled test: tampered update package %s (mode=%s).", path.name, mode
    )
    return path


def restore_package_from_backup(package_path: Path | str | None = None) -> Path:
    """Restore a package modified by :func:`tamper_package_for_test`."""
    path = _resolve_package(package_path)
    backup = _backup_dir(path) / (path.name + ".bak")
    try:
        original = backup.read_bytes()
    except OSError as exc:
        raise OTATamperError(f"No controlled-test backup found at {backup}.") from exc
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(original)
        backup.unlink()
    except OSError as exc:
        raise OTATamperError(f"Could not restore update package: {exc}") from exc
    logger.info("Restored update package %s from controlled-test backup.", path.name)
    return path
