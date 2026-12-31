"""Phase 2 tests: Ed25519 bootloader signature verification and boot decision."""

from __future__ import annotations

import hashlib
import logging
from types import SimpleNamespace
from pathlib import Path

import pytest

from app.modules.secure_boot import (
    BOOT_ALLOWED,
    BOOT_STOPPED,
    BootloaderFileError,
    REASON_INVALID_SIGNATURE,
    REASON_MISSING_IMAGE,
    REASON_MISSING_SIGNATURE,
    REASON_PUBLIC_KEY_UNAVAILABLE,
    REASON_SIGNATURE_MALFORMED,
    REASON_VALID_SIGNATURE,
    TamperError,
    create_sample_bootloader,
    generate_signing_key_pair,
    get_bootloader_status,
    restore_bootloader_from_backup,
    run_simulated_boot,
    sign_bootloader,
    tamper_bootloader_for_test,
    verify_bootloader_signature,
)


@pytest.fixture
def env(tmp_path: Path) -> SimpleNamespace:
    """Isolated key/image/signature paths for each test."""
    image = tmp_path / "simulated_device" / "bootloader" / "bootloader.bin"
    return SimpleNamespace(
        tmp=tmp_path,
        private=tmp_path / "keys" / "dev_private.pem",
        public=tmp_path / "keys" / "dev_public.pem",
        image=image,
        signature=image.with_suffix(".sig"),
    )


def _prepared(env: SimpleNamespace) -> None:
    """Generate keys, create an image and sign it."""
    generate_signing_key_pair(env.private, env.public)
    create_sample_bootloader(env.image)
    sign_bootloader(env.image, env.private, env.signature)


def _verify(env: SimpleNamespace, public_key: Path | None = None):
    return verify_bootloader_signature(env.image, env.signature, public_key or env.public)


def test_original_signed_bootloader_accepted(env: SimpleNamespace) -> None:
    """A validly signed original image is trusted and boot is allowed."""
    _prepared(env)
    result = _verify(env)

    assert result.trusted is True
    assert result.boot_allowed is True
    assert result.decision == BOOT_ALLOWED
    assert result.reason == REASON_VALID_SIGNATURE
    assert result.signature_present is True
    assert result.image_sha256 == hashlib.sha256(env.image.read_bytes()).hexdigest()
    assert result.image_size == len(env.image.read_bytes())

    status = get_bootloader_status(env.image, env.signature, env.public)
    assert status.trusted is True
    assert status.decision == BOOT_ALLOWED

    boot = run_simulated_boot(env.image, env.signature, env.public)
    assert boot.decision == BOOT_ALLOWED


def test_modified_bootloader_rejected(env: SimpleNamespace) -> None:
    """Any change to the image invalidates the signature and stops boot."""
    _prepared(env)
    original = env.image.read_bytes()

    tamper_bootloader_for_test(env.image, mode="append")
    assert env.image.read_bytes() != original

    result = _verify(env)
    assert result.trusted is False
    assert result.decision == BOOT_STOPPED
    assert result.reason == REASON_INVALID_SIGNATURE
    assert run_simulated_boot(env.image, env.signature, env.public).decision == BOOT_STOPPED

    restore_bootloader_from_backup(env.image)
    assert env.image.read_bytes() == original
    assert _verify(env).trusted is True


def test_invalid_signature_rejected(env: SimpleNamespace) -> None:
    """A fabricated signature is rejected."""
    _prepared(env)
    env.signature.write_bytes(b"\x00" * 64)

    result = _verify(env)
    assert result.trusted is False
    assert result.reason == REASON_INVALID_SIGNATURE
    assert result.decision == BOOT_STOPPED


def test_missing_signature_rejected(env: SimpleNamespace) -> None:
    """A missing signature file stops the simulated boot safely."""
    _prepared(env)
    env.signature.unlink()

    result = _verify(env)
    assert result.trusted is False
    assert result.reason == REASON_MISSING_SIGNATURE
    assert result.signature_present is False

    status = get_bootloader_status(env.image, env.signature, env.public)
    assert status.decision == BOOT_STOPPED
    assert status.signature_present is False


def test_incorrect_public_key_rejected(env: SimpleNamespace, tmp_path: Path) -> None:
    """A signature from another key is rejected by the trusted public key."""
    _prepared(env)
    other_private = tmp_path / "other_keys" / "other_private.pem"
    other_public = tmp_path / "other_keys" / "other_public.pem"
    generate_signing_key_pair(other_private, other_public)

    result = _verify(env, public_key=other_public)
    assert result.trusted is False
    assert result.reason == REASON_INVALID_SIGNATURE
    assert result.public_key_fingerprint != _verify(env).public_key_fingerprint


def test_missing_bootloader_file_handled_safely(env: SimpleNamespace) -> None:
    """Missing image yields a stopped decision instead of an exception."""
    generate_signing_key_pair(env.private, env.public)

    result = _verify(env)
    assert result.trusted is False
    assert result.reason == REASON_MISSING_IMAGE
    assert result.decision == BOOT_STOPPED
    assert result.image_sha256 is None

    status = get_bootloader_status(env.image, env.signature, env.public)
    assert status.decision == BOOT_STOPPED
    assert status.image_size is None

    with pytest.raises(BootloaderFileError):
        sign_bootloader(env.image, env.private, env.signature)
    with pytest.raises(BootloaderFileError):
        tamper_bootloader_for_test(env.image)


def test_verification_uses_actual_image_bytes(env: SimpleNamespace) -> None:
    """A caller cannot substitute a digest; the file bytes are always hashed."""
    _prepared(env)
    original = env.image.read_bytes()
    altered = original.replace(b"version=1.0.0", b"version=9.9.9")
    assert len(altered) == len(original)
    env.image.write_bytes(altered)

    # Same length and same signature, different bytes: still rejected.
    assert _verify(env).reason == REASON_INVALID_SIGNATURE


def test_malformed_and_unavailable_key_cases(env: SimpleNamespace) -> None:
    """Short signatures and a missing public key are handled explicitly."""
    _prepared(env)
    env.signature.write_bytes(b"short")
    assert _verify(env).reason == REASON_SIGNATURE_MALFORMED

    sign_bootloader(env.image, env.private, env.signature)  # restore signature
    env.public.unlink()
    assert _verify(env).reason == REASON_PUBLIC_KEY_UNAVAILABLE


def test_key_pair_generation_is_idempotent_and_public_only(
    env: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Key files persist; returned info contains no secret material."""
    with caplog.at_level(logging.DEBUG):
        first = generate_signing_key_pair(env.private, env.public)
        second = generate_signing_key_pair(env.private, env.public)

    assert first.generated_new_key is True
    assert second.generated_new_key is False
    assert first.public_key_fingerprint == second.public_key_fingerprint
    assert len(first.public_key_fingerprint) == 64
    assert "PRIVATE KEY" not in repr(first)
    assert not hasattr(first, "private_key")

    private_pem = env.private.read_text(encoding="ascii")
    assert "PRIVATE KEY" in private_pem
    assert "PUBLIC KEY" in env.public.read_text(encoding="ascii")
    assert private_pem not in caplog.text
    assert "PRIVATE KEY" not in caplog.text


def test_tamper_modes_and_backup_protection(env: SimpleNamespace) -> None:
    """All tamper modes invalidate the signature and backups protect data."""
    _prepared(env)
    original = env.image.read_bytes()

    for mode in ("flip-bit", "append", "truncate"):
        tamper_bootloader_for_test(env.image, mode=mode)
        assert env.image.read_bytes() != original
        assert _verify(env).reason == REASON_INVALID_SIGNATURE
        restore_bootloader_from_backup(env.image)
        assert env.image.read_bytes() == original

    tamper_bootloader_for_test(env.image)
    with pytest.raises(TamperError):
        tamper_bootloader_for_test(env.image)  # must not overwrite existing backup
    with pytest.raises(TamperError):
        tamper_bootloader_for_test(env.image, mode="delete-image")
    restore_bootloader_from_backup(env.image)
    assert not env.image.with_suffix(".bin.bak").exists()


def test_sample_image_is_not_silently_overwritten(env: SimpleNamespace) -> None:
    """Existing user files are protected unless overwrite is explicit."""
    create_sample_bootloader(env.image)
    first = env.image.read_bytes()
    with pytest.raises(BootloaderFileError):
        create_sample_bootloader(env.image)
    assert env.image.read_bytes() == first
    create_sample_bootloader(env.image, overwrite=True)
    assert env.image.read_bytes() == first
