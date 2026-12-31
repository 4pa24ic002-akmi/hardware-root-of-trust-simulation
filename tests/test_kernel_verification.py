"""Phase 3 tests: kernel signature verification and key separation."""

from __future__ import annotations

import hashlib
import logging
from types import SimpleNamespace

import pytest

from app.modules.kernel_verification import (
    BOOT_ALLOWED,
    BOOT_STOPPED,
    KernelFileError,
    KernelKeyError,
    KernelTamperError,
    REASON_INVALID_SIGNATURE,
    REASON_MISSING_IMAGE,
    REASON_MISSING_SIGNATURE,
    REASON_PUBLIC_KEY_UNAVAILABLE,
    REASON_SIGNATURE_MALFORMED,
    REASON_VALID_SIGNATURE,
    STAGE_REJECTED,
    STAGE_TRUSTED,
    create_sample_kernel,
    generate_kernel_signing_key_pair,
    get_kernel_status,
    restore_kernel_from_backup,
    sign_kernel,
    tamper_kernel_for_test,
    verify_kernel_signature,
)
from app.modules.secure_boot.errors import SigningKeyError
from tests.helpers import prepare_boot_assets


def _verify(assets: SimpleNamespace, public_key=None):
    return verify_kernel_signature(
        assets.kernel_image, assets.kernel_signature, public_key or assets.kernel_public
    )


def test_valid_kernel_accepted(assets: SimpleNamespace) -> None:
    """The original signed kernel is trusted."""
    prepare_boot_assets(assets)
    result = _verify(assets)

    assert result.trusted is True
    assert result.boot_allowed is True
    assert result.decision == BOOT_ALLOWED
    assert result.reason == REASON_VALID_SIGNATURE
    assert result.image_sha256 == hashlib.sha256(assets.kernel_image.read_bytes()).hexdigest()
    assert result.image_size == len(assets.kernel_image.read_bytes())
    assert result.signature_present is True

    status = get_kernel_status(assets.kernel_image, assets.kernel_signature, assets.kernel_public)
    assert status.trusted is True
    assert status.stage_status == STAGE_TRUSTED
    assert status.decision == BOOT_ALLOWED


def test_modified_kernel_rejected(assets: SimpleNamespace) -> None:
    """Changing kernel bytes invalidates its signature."""
    prepare_boot_assets(assets)
    original = assets.kernel_image.read_bytes()

    tamper_kernel_for_test(assets.kernel_image, mode="append")
    result = _verify(assets)
    assert result.trusted is False
    assert result.decision == BOOT_STOPPED
    assert result.reason == REASON_INVALID_SIGNATURE
    assert get_kernel_status(
        assets.kernel_image, assets.kernel_signature, assets.kernel_public
    ).stage_status == STAGE_REJECTED

    restore_kernel_from_backup(assets.kernel_image)
    assert assets.kernel_image.read_bytes() == original
    assert _verify(assets).trusted is True


def test_wrong_signature_rejected(assets: SimpleNamespace) -> None:
    """Fabricated and bootloader signatures are both rejected for the kernel."""
    prepare_boot_assets(assets)

    assets.kernel_signature.write_bytes(b"\x00" * 64)
    assert _verify(assets).reason == REASON_INVALID_SIGNATURE

    # A real signature from the bootloader key/domain must not verify here.
    assets.kernel_signature.write_bytes(assets.boot_signature.read_bytes())
    assert _verify(assets).reason == REASON_INVALID_SIGNATURE


def test_missing_kernel_rejected(assets: SimpleNamespace) -> None:
    """A missing kernel image is reported safely, not crashed on."""
    generate_kernel_signing_key_pair(
        assets.kernel_private, assets.kernel_public, bootloader_public_key_path=assets.boot_public
    )

    result = _verify(assets)
    assert result.trusted is False
    assert result.decision == BOOT_STOPPED
    assert result.reason == REASON_MISSING_IMAGE
    assert result.image_sha256 is None

    status = get_kernel_status(assets.kernel_image, assets.kernel_signature, assets.kernel_public)
    assert status.stage_status == STAGE_REJECTED
    assert status.image_size is None

    with pytest.raises(KernelFileError):
        sign_kernel(assets.kernel_image, assets.kernel_private, assets.kernel_signature)
    with pytest.raises(KernelFileError):
        tamper_kernel_for_test(assets.kernel_image)


def test_missing_public_key_handled_safely(assets: SimpleNamespace) -> None:
    """Verification fails closed when the trusted kernel key is unavailable."""
    prepare_boot_assets(assets)
    assets.kernel_public.unlink()

    result = _verify(assets)
    assert result.trusted is False
    assert result.reason == REASON_PUBLIC_KEY_UNAVAILABLE
    assert result.decision == BOOT_STOPPED


def test_unsigned_kernel_rejected(assets: SimpleNamespace) -> None:
    """A kernel with no signature is rejected."""
    prepare_boot_assets(assets)
    assets.kernel_signature.unlink()

    result = _verify(assets)
    assert result.trusted is False
    assert result.reason == REASON_MISSING_SIGNATURE
    assert result.signature_present is False


def test_malformed_signature_rejected(assets: SimpleNamespace) -> None:
    """A truncated signature is rejected before key verification."""
    prepare_boot_assets(assets)
    assets.kernel_signature.write_bytes(b"short")

    assert _verify(assets).reason == REASON_SIGNATURE_MALFORMED


def test_bootloader_key_cannot_verify_kernel(assets: SimpleNamespace) -> None:
    """Cross-stage key reuse is rejected (separate signing identities)."""
    prepare_boot_assets(assets)

    result = _verify(assets, public_key=assets.boot_public)
    assert result.trusted is False
    assert result.reason == REASON_INVALID_SIGNATURE
    assert result.public_key_fingerprint != _verify(assets).public_key_fingerprint


def test_kernel_identity_cannot_match_bootloader_identity(
    assets: SimpleNamespace,
) -> None:
    """Key generation refuses a kernel identity identical to the bootloader's."""
    prepare_boot_assets(assets)

    with pytest.raises(SigningKeyError):
        generate_kernel_signing_key_pair(
            assets.kernel_private,
            assets.kernel_public,
            bootloader_public_key_path=assets.kernel_public,
        )


def test_missing_kernel_key_is_a_kernel_error(assets: SimpleNamespace) -> None:
    """A missing kernel signing key raises a module-specific error."""
    create_sample_kernel(assets.kernel_image)

    with pytest.raises(KernelKeyError):
        sign_kernel(assets.kernel_image, assets.kernel_private, assets.kernel_signature)


def test_tamper_backup_protection(assets: SimpleNamespace) -> None:
    """A second tamper cannot silently overwrite an existing backup."""
    prepare_boot_assets(assets)

    tamper_kernel_for_test(assets.kernel_image)
    with pytest.raises(KernelTamperError):
        tamper_kernel_for_test(assets.kernel_image)
    with pytest.raises(KernelTamperError):
        tamper_kernel_for_test(assets.kernel_image, mode="delete")
    restore_kernel_from_backup(assets.kernel_image)
    assert _verify(assets).trusted is True


def test_sample_kernel_not_silently_overwritten(assets: SimpleNamespace) -> None:
    """Existing kernel files are protected unless overwrite is explicit."""
    create_sample_kernel(assets.kernel_image)
    original = assets.kernel_image.read_bytes()

    with pytest.raises(KernelFileError):
        create_sample_kernel(assets.kernel_image)
    assert assets.kernel_image.read_bytes() == original
    create_sample_kernel(assets.kernel_image, overwrite=True)
    assert assets.kernel_image.read_bytes() == original


def test_kernel_secrets_not_logged(
    assets: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Kernel private keys never appear in logs."""
    with caplog.at_level(logging.DEBUG):
        prepare_boot_assets(assets)
        _verify(assets)

    private_pem = assets.kernel_private.read_text(encoding="ascii")
    assert private_pem not in caplog.text
    assert "PRIVATE KEY" not in caplog.text
