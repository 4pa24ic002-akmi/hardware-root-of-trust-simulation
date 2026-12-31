"""Phase 5 tests: signed OTA update package creation and verification."""

from __future__ import annotations

import hashlib
import json
import logging
from types import SimpleNamespace

import pytest

from app.modules.ota import (
    OTATamperError,
    PackageError,
    PackageFileError,
    REASON_INCOMPATIBLE_TARGET,
    REASON_INVALID_SIGNATURE,
    REASON_PACKAGE_INVALID,
    REASON_PACKAGE_MISSING,
    REASON_SIGNATURE_MALFORMED,
    REASON_UNSIGNED_PACKAGE,
    REASON_VALID_SIGNATURE,
    canonical_package_bytes,
    restore_package_from_backup,
    sign_update_package,
    tamper_package_for_test,
    verify_update_package,
)
from app.modules.secure_boot import generate_signing_key_pair
from tests.helpers import make_signed_package, prepare_update_identity


@pytest.fixture(autouse=True)
def _identity(assets: SimpleNamespace) -> None:
    generate_signing_key_pair(assets.boot_private, assets.boot_public)
    prepare_update_identity(assets)


def test_valid_signed_update_accepted(assets: SimpleNamespace) -> None:
    """A correctly signed compatible package is trusted."""
    path = make_signed_package(assets, "1.1.0")
    result = verify_update_package(path, assets.ota_public)

    assert result.trusted is True
    assert result.reason == REASON_VALID_SIGNATURE
    assert result.package_id == "OTA-TEST-1_1_0"
    assert result.version == "1.1.0"
    assert result.target_device == "SIMULATED-DEVICE-V1"
    assert result.signature_present is True
    assert result.payload_sha256 == hashlib.sha256(
        b"simulated firmware payload for version 1.1.0\n"
    ).hexdigest()
    assert len(result.canonical_sha256 or "") == 64
    assert result.public_key_fingerprint is not None


def test_modified_update_rejected(assets: SimpleNamespace) -> None:
    """Changing the payload after signing invalidates the signature."""
    path = make_signed_package(assets, "1.1.0")
    tamper_package_for_test(path, mode="payload")

    result = verify_update_package(path, assets.ota_public)
    assert result.trusted is False
    assert result.reason == REASON_INVALID_SIGNATURE

    restore_package_from_backup(path)
    assert verify_update_package(path, assets.ota_public).trusted is True


def test_unsigned_update_rejected(assets: SimpleNamespace) -> None:
    """A created-but-not-signed package is rejected."""
    path = make_signed_package(assets, "1.1.0", signed=False)

    result = verify_update_package(path, assets.ota_public)
    assert result.trusted is False
    assert result.reason == REASON_UNSIGNED_PACKAGE
    assert result.signature_present is False


def test_wrong_device_platform_rejected(assets: SimpleNamespace) -> None:
    """A valid signature for another target is incompatible with this device."""
    path = make_signed_package(assets, "1.1.0", target="OTHER-PLATFORM")

    result = verify_update_package(path, assets.ota_public)
    assert result.trusted is False
    assert result.reason == REASON_INCOMPATIBLE_TARGET
    assert result.target_device == "OTHER-PLATFORM"

    # The same package is accepted when that target is explicitly expected.
    assert verify_update_package(
        path, assets.ota_public, expected_target="OTHER-PLATFORM"
    ).trusted is True


def test_missing_update_package_handled_safely(assets: SimpleNamespace) -> None:
    """Missing packages produce safe rejection results, not crashes."""
    missing = assets.updates_dir / "does_not_exist.json"

    result = verify_update_package(missing, assets.ota_public)
    assert result.trusted is False
    assert result.reason == REASON_PACKAGE_MISSING

    with pytest.raises(PackageFileError):
        sign_update_package(missing, assets.ota_private)


def test_corrupted_package_rejected(assets: SimpleNamespace) -> None:
    """Malformed JSON is reported as an invalid package."""
    path = make_signed_package(assets, "1.1.0")
    path.write_text("{not json", encoding="utf-8")

    result = verify_update_package(path, assets.ota_public)
    assert result.trusted is False
    assert result.reason == REASON_PACKAGE_INVALID


def test_malformed_and_removed_signatures(assets: SimpleNamespace) -> None:
    """Bad signature encodings and removed signatures are rejected distinctly."""
    path = make_signed_package(assets, "1.1.0")
    document = json.loads(path.read_text(encoding="utf-8"))

    document["signature_hex"] = "zz" * 64
    path.write_text(json.dumps(document), encoding="utf-8")
    assert verify_update_package(path, assets.ota_public).reason == REASON_SIGNATURE_MALFORMED

    fresh = make_signed_package(assets, "1.2.0")
    tamper_package_for_test(fresh, mode="remove-signature")
    assert verify_update_package(fresh, assets.ota_public).reason == REASON_UNSIGNED_PACKAGE


def test_wrong_signing_key_rejected(assets: SimpleNamespace) -> None:
    """Bootloader keys cannot verify update packages (separate identities)."""
    path = make_signed_package(assets, "1.1.0")

    result = verify_update_package(path, assets.boot_public)
    assert result.trusted is False
    assert result.reason == REASON_INVALID_SIGNATURE


def test_signing_is_explicit_and_not_silent(assets: SimpleNamespace) -> None:
    """Created packages are unsigned and already-signed ones need overwrite."""
    path = make_signed_package(assets, "1.1.0", signed=False)
    assert "signature_hex" not in json.loads(path.read_text(encoding="utf-8"))

    sign_update_package(path, assets.ota_private)
    assert verify_update_package(path, assets.ota_public).trusted is True

    with pytest.raises(PackageError):
        sign_update_package(path, assets.ota_private)
    sign_update_package(path, assets.ota_private, overwrite=True)
    assert verify_update_package(path, assets.ota_public).trusted is True


def test_canonical_content_excludes_signature(assets: SimpleNamespace) -> None:
    """Changing only the signature field does not change the signed content."""
    path = make_signed_package(assets, "1.1.0")
    document = json.loads(path.read_text(encoding="utf-8"))
    before = canonical_package_bytes(document)

    document["signature_hex"] = "0" * 128
    after = canonical_package_bytes(document)
    assert before == after
    assert b"signature_hex" not in before


def test_tamper_backup_protection(assets: SimpleNamespace) -> None:
    """Controlled tampering protects backups and validates its mode."""
    path = make_signed_package(assets, "1.1.0")

    with pytest.raises(OTATamperError):
        tamper_package_for_test(path, mode="delete-everything")
    tamper_package_for_test(path, mode="version")
    with pytest.raises(OTATamperError):
        tamper_package_for_test(path, mode="version")
    restore_package_from_backup(path)
    assert verify_update_package(path, assets.ota_public).trusted is True


def test_update_private_key_not_logged(
    assets: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """No private key material appears in OTA logs."""
    with caplog.at_level(logging.DEBUG):
        path = make_signed_package(assets, "1.1.0")
        verify_update_package(path, assets.ota_public)

    assert assets.ota_private.read_text(encoding="ascii") not in caplog.text
    assert "PRIVATE KEY" not in caplog.text
