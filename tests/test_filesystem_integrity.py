"""Phase 4 tests: root filesystem integrity verification."""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest

from app.modules.filesystem_integrity import (
    BOOT_ALLOWED,
    BOOT_STOPPED,
    ManifestError,
    POLICY_IGNORE,
    POLICY_REPORT,
    POLICY_REJECT,
    REASON_FILE_MISSING,
    REASON_FILE_MODIFIED,
    REASON_INTEGRITY_OK,
    REASON_MANIFEST_CHECKSUM_MISMATCH,
    REASON_MANIFEST_MISSING,
    REASON_ROOT_MISSING,
    REASON_UNEXPECTED_FILE,
    SAMPLE_FILE_NAMES,
    STATUS_MISSING,
    STATUS_MODIFIED,
    STATUS_PASS,
    STATUS_UNEXPECTED,
    TamperError,
    add_unexpected_file_for_test,
    create_sample_rootfs,
    create_trusted_manifest,
    remove_unexpected_file_for_test,
    restore_rootfs_file_from_backup,
    tamper_rootfs_file_for_test,
    verify_filesystem_integrity,
)


def _setup(assets: SimpleNamespace) -> None:
    """Create the sample rootfs and its one-time trusted manifest."""
    create_sample_rootfs(assets.rootfs)
    create_trusted_manifest(assets.rootfs, assets.manifest)


def _verify(assets: SimpleNamespace, policy: str = POLICY_REPORT):
    return verify_filesystem_integrity(
        assets.rootfs, assets.manifest, unexpected_policy=policy
    )


def test_untouched_filesystem_passes(assets: SimpleNamespace) -> None:
    """All four initial files match their trusted hashes."""
    _setup(assets)
    report = _verify(assets)

    assert report.trusted is True
    assert report.boot_allowed is True
    assert report.decision == BOOT_ALLOWED
    assert report.reason == REASON_INTEGRITY_OK
    assert report.total_files_checked == len(SAMPLE_FILE_NAMES) == 4
    assert report.files_passed == 4
    assert report.files_failed == 0
    assert all(status.status == STATUS_PASS for status in report.files)
    assert report.unexpected_files == ()
    assert tuple(status.path for status in report.files) == SAMPLE_FILE_NAMES


def test_modified_file_fails(assets: SimpleNamespace) -> None:
    """Appending to a known file is detected as a hash mismatch."""
    _setup(assets)
    tamper_rootfs_file_for_test(assets.rootfs, "system_config.txt", mode="append")

    report = _verify(assets)
    assert report.trusted is False
    assert report.decision == BOOT_STOPPED
    assert report.reason == REASON_FILE_MODIFIED
    assert report.files_failed == 1
    entry = next(status for status in report.files if status.path == "system_config.txt")
    assert entry.status == STATUS_MODIFIED
    assert entry.expected_sha256 != entry.actual_sha256

    restore_rootfs_file_from_backup(assets.rootfs, "system_config.txt")
    assert _verify(assets).trusted is True


def test_deleted_file_fails(assets: SimpleNamespace) -> None:
    """A deleted known file is reported as missing."""
    _setup(assets)
    tamper_rootfs_file_for_test(assets.rootfs, "device_settings.ini", mode="delete")

    report = _verify(assets)
    assert report.trusted is False
    assert report.reason == REASON_FILE_MISSING
    entry = next(status for status in report.files if status.path == "device_settings.ini")
    assert entry.status == STATUS_MISSING
    assert entry.actual_sha256 is None

    restore_rootfs_file_from_backup(assets.rootfs, "device_settings.ini")
    assert _verify(assets).trusted is True


@pytest.mark.parametrize(
    "policy, expected_trusted, expect_listed, expected_reason",
    [
        (POLICY_IGNORE, True, False, REASON_INTEGRITY_OK),
        (POLICY_REPORT, True, True, REASON_INTEGRITY_OK),
        (POLICY_REJECT, False, True, REASON_UNEXPECTED_FILE),
    ],
)
def test_unexpected_file_reported_according_to_policy(
    assets: SimpleNamespace,
    policy: str,
    expected_trusted: bool,
    expect_listed: bool,
    expected_reason: str,
) -> None:
    """Policy controls whether an extra file is listed and/or fails the check."""
    _setup(assets)
    add_unexpected_file_for_test(assets.rootfs, "unexpected_note.txt")
    try:
        report = _verify(assets, policy=policy)

        assert report.trusted is expected_trusted
        assert report.reason == expected_reason
        assert report.unexpected_policy == policy
        assert ("unexpected_note.txt" in report.unexpected_files) is expect_listed
        listed = [s for s in report.files if s.status == STATUS_UNEXPECTED]
        assert bool(listed) is expect_listed
        expected_total = 5 if expect_listed else 4
        assert report.total_files_checked == expected_total
    finally:
        remove_unexpected_file_for_test(assets.rootfs, "unexpected_note.txt")


def test_empty_filesystem_is_handled_safely(assets: SimpleNamespace) -> None:
    """An empty rootfs with an empty manifest verifies without crashing."""
    assets.rootfs.mkdir(parents=True, exist_ok=True)
    create_trusted_manifest(assets.rootfs, assets.manifest)

    report = _verify(assets)
    assert report.trusted is True
    assert report.total_files_checked == 0
    assert report.files_passed == 0
    assert report.files_failed == 0
    assert report.files == ()


def test_missing_manifest_fails_closed(assets: SimpleNamespace) -> None:
    """No trusted manifest means the filesystem cannot be trusted."""
    create_sample_rootfs(assets.rootfs)

    report = _verify(assets)
    assert report.trusted is False
    assert report.decision == BOOT_STOPPED
    assert report.reason == REASON_MANIFEST_MISSING
    assert report.manifest_present is False


def test_manifest_modification_is_detected(assets: SimpleNamespace) -> None:
    """Editing a trusted hash invalidates the manifest checksum."""
    _setup(assets)
    document = json.loads(assets.manifest.read_text(encoding="utf-8"))
    document["files"]["system_config.txt"] = "0" * 64
    assets.manifest.write_text(json.dumps(document, indent=2), encoding="utf-8")
    changed = assets.manifest.read_bytes()

    report = _verify(assets)
    assert report.trusted is False
    assert report.reason == REASON_MANIFEST_CHECKSUM_MISMATCH
    assert report.files_failed == 0  # verification stops before per-file checks

    # Verification must not repair or overwrite the manifest.
    assert assets.manifest.read_bytes() == changed
    with pytest.raises(ManifestError):
        create_trusted_manifest(assets.rootfs, assets.manifest)


def test_manifest_is_outside_rootfs(assets: SimpleNamespace) -> None:
    """The reference hashes are not stored where ordinary tampering occurs."""
    _setup(assets)
    assert not assets.manifest.is_relative_to(assets.rootfs)
    assert "rootfs_manifest.json" not in SAMPLE_FILE_NAMES
    assert all(path.is_file() for path in assets.rootfs.iterdir())


def test_verification_never_regenerates_trusted_hashes(
    assets: SimpleNamespace,
) -> None:
    """Detecting tampering does not silently refresh the manifest."""
    _setup(assets)
    snapshot = assets.manifest.read_bytes()

    tamper_rootfs_file_for_test(assets.rootfs, "startup_service.py")
    assert _verify(assets).trusted is False
    assert assets.manifest.read_bytes() == snapshot

    restore_rootfs_file_from_backup(assets.rootfs, "startup_service.py")
    assert _verify(assets).trusted is True
    assert assets.manifest.read_bytes() == snapshot


def test_missing_rootfs_fails_closed(assets: SimpleNamespace) -> None:
    """A deleted root filesystem directory is reported, not crashed on."""
    _setup(assets)
    shutil.rmtree(assets.rootfs)

    report = _verify(assets)
    assert report.trusted is False
    assert report.reason == REASON_ROOT_MISSING
    assert len(report.files) == 4
    assert all(status.status == STATUS_MISSING for status in report.files)


def test_tamper_backup_protection(assets: SimpleNamespace) -> None:
    """A second tamper cannot overwrite an existing controlled-test backup."""
    _setup(assets)
    tamper_rootfs_file_for_test(assets.rootfs, "security_policy.json")
    with pytest.raises(TamperError):
        tamper_rootfs_file_for_test(assets.rootfs, "security_policy.json")
    with pytest.raises(TamperError):
        tamper_rootfs_file_for_test(assets.rootfs, "../escape.txt")
    restore_rootfs_file_from_backup(assets.rootfs, "security_policy.json")
    assert _verify(assets).trusted is True


def test_invalid_unexpected_policy_rejected(assets: SimpleNamespace) -> None:
    """An unknown policy is rejected rather than silently ignored."""
    _setup(assets)
    with pytest.raises(ValueError):
        verify_filesystem_integrity(
            assets.rootfs, assets.manifest, unexpected_policy="allow-all"
        )
