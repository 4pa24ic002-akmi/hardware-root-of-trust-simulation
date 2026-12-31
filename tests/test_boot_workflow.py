"""Phase 3/4 tests: sequential bootloader -> kernel -> filesystem boot workflow."""

from __future__ import annotations

import logging
from datetime import datetime
from types import SimpleNamespace

import pytest

from app.core.boot_workflow import (
    BootEventLog,
    REASON_ALL_CHECKS_PASSED,
    REASON_BOOTLOADER_FAILED,
    REASON_FILESYSTEM_FAILED,
    REASON_KERNEL_FAILED,
    STAGE_BOOTLOADER,
    STAGE_FILESYSTEM,
    STAGE_KERNEL,
    STAGE_WORKFLOW,
    run_trusted_boot,
)
from app.modules.filesystem_integrity import (
    REASON_FILE_MODIFIED,
    POLICY_REJECT,
    add_unexpected_file_for_test,
    tamper_rootfs_file_for_test,
)
from app.modules.kernel_verification import (
    REASON_INVALID_SIGNATURE,
    REASON_MISSING_IMAGE,
    STAGE_TRUSTED,
    tamper_kernel_for_test,
)
from app.modules.secure_boot import (
    create_sample_bootloader,
    generate_signing_key_pair,
    sign_bootloader,
    tamper_bootloader_for_test,
)
from tests.helpers import prepare_boot_assets


def _workflow(
    assets: SimpleNamespace,
    event_log: BootEventLog | None = None,
    *,
    unexpected_policy: str | None = None,
):
    kwargs = {}
    if unexpected_policy is not None:
        kwargs["unexpected_file_policy"] = unexpected_policy
    return run_trusted_boot(
        bootloader_image=assets.boot_image,
        bootloader_signature=assets.boot_signature,
        bootloader_public_key=assets.boot_public,
        kernel_image=assets.kernel_image,
        kernel_signature=assets.kernel_signature,
        kernel_public_key=assets.kernel_public,
        rootfs_path=assets.rootfs,
        rootfs_manifest_path=assets.manifest,
        event_log=event_log,
        **kwargs,
    )


def test_all_stages_valid(assets: SimpleNamespace) -> None:
    """All signatures and the filesystem check pass: boot is allowed."""
    prepare_boot_assets(assets)
    report = _workflow(assets)

    assert report.all_checks_passed is True
    assert report.decision == "BOOT_ALLOWED"
    assert report.stopped_at is None
    assert report.kernel_stage_trusted is True
    assert report.bootloader.trusted is True
    assert report.kernel is not None and report.kernel.trusted is True
    assert report.kernel.stage_status == STAGE_TRUSTED
    assert report.filesystem is not None and report.filesystem.trusted is True
    assert [event.stage for event in report.events] == [
        STAGE_BOOTLOADER,
        STAGE_KERNEL,
        STAGE_FILESYSTEM,
        STAGE_WORKFLOW,
    ]
    assert report.events[-1].reason == REASON_ALL_CHECKS_PASSED


def test_bootloader_failure_stops_before_kernel(assets: SimpleNamespace) -> None:
    """A bootloader failure stops the workflow before any later stage."""
    prepare_boot_assets(assets)
    tamper_bootloader_for_test(assets.boot_image, mode="append")
    # Also corrupt later stages to prove the workflow never reaches them.
    tamper_kernel_for_test(assets.kernel_image, mode="append")
    tamper_rootfs_file_for_test(assets.rootfs, "system_config.txt")

    report = _workflow(assets)

    assert report.decision == "BOOT_STOPPED"
    assert report.all_checks_passed is False
    assert report.stopped_at == STAGE_BOOTLOADER
    assert report.kernel is None
    assert report.filesystem is None
    assert report.kernel_stage_trusted is False
    assert report.bootloader.trusted is False
    assert [event.stage for event in report.events] == [STAGE_BOOTLOADER, STAGE_WORKFLOW]
    assert report.events[-1].reason == REASON_BOOTLOADER_FAILED
    assert not any(
        event.stage in (STAGE_KERNEL, STAGE_FILESYSTEM) for event in report.events
    )


def test_kernel_failure_stops_workflow(assets: SimpleNamespace) -> None:
    """A kernel failure stops boot before the filesystem stage."""
    prepare_boot_assets(assets)
    tamper_kernel_for_test(assets.kernel_image, mode="append")
    tamper_rootfs_file_for_test(assets.rootfs, "system_config.txt")

    report = _workflow(assets)

    assert report.decision == "BOOT_STOPPED"
    assert report.stopped_at == STAGE_KERNEL
    assert report.all_checks_passed is False
    assert report.kernel_stage_trusted is False
    assert report.bootloader.trusted is True
    assert report.kernel is not None and report.kernel.trusted is False
    assert report.kernel.reason == REASON_INVALID_SIGNATURE
    assert report.filesystem is None
    assert report.events[-1].reason == REASON_KERNEL_FAILED
    assert not any(event.stage == STAGE_FILESYSTEM for event in report.events)


def test_filesystem_failure_stops_workflow(assets: SimpleNamespace) -> None:
    """A modified filesystem file stops boot at the filesystem stage."""
    prepare_boot_assets(assets)
    tamper_rootfs_file_for_test(assets.rootfs, "security_policy.json", mode="append")

    report = _workflow(assets)

    assert report.decision == "BOOT_STOPPED"
    assert report.stopped_at == STAGE_FILESYSTEM
    assert report.all_checks_passed is False
    assert report.bootloader.trusted is True
    assert report.kernel is not None and report.kernel.trusted is True
    # Kernel passed, so its stage remains trusted even though overall boot stopped.
    assert report.kernel_stage_trusted is True
    assert report.filesystem is not None and report.filesystem.trusted is False
    assert report.filesystem.reason == REASON_FILE_MODIFIED
    assert report.events[-1].reason == REASON_FILESYSTEM_FAILED


def test_reject_policy_propagates_to_workflow(assets: SimpleNamespace) -> None:
    """The configured unexpected-file policy affects the boot decision."""
    prepare_boot_assets(assets)
    add_unexpected_file_for_test(assets.rootfs, "surprise.txt")

    report = _workflow(assets, unexpected_policy=POLICY_REJECT)

    assert report.decision == "BOOT_STOPPED"
    assert report.stopped_at == STAGE_FILESYSTEM
    assert report.filesystem is not None
    assert "surprise.txt" in report.filesystem.unexpected_files


def test_missing_kernel_stops_workflow(assets: SimpleNamespace) -> None:
    """A missing kernel image stops the workflow at the kernel stage."""
    generate_signing_key_pair(assets.boot_private, assets.boot_public)
    create_sample_bootloader(assets.boot_image)
    sign_bootloader(assets.boot_image, assets.boot_private, assets.boot_signature)

    report = _workflow(assets)

    assert report.decision == "BOOT_STOPPED"
    assert report.stopped_at == STAGE_KERNEL
    assert report.bootloader.trusted is True
    assert report.kernel is not None
    assert report.kernel.reason == REASON_MISSING_IMAGE
    assert report.kernel_stage_trusted is False
    assert report.filesystem is None


def test_missing_bootloader_stops_workflow(assets: SimpleNamespace) -> None:
    """A missing bootloader image stops boot before any later stage."""
    prepare_boot_assets(assets)
    assets.boot_image.unlink()

    report = _workflow(assets)

    assert report.decision == "BOOT_STOPPED"
    assert report.stopped_at == STAGE_BOOTLOADER
    assert report.kernel is None
    assert report.filesystem is None


def test_events_are_recorded_with_timestamp_and_reason(
    assets: SimpleNamespace,
) -> None:
    """Structured events are complete and safe to display."""
    prepare_boot_assets(assets)
    provided_log = BootEventLog()
    report = _workflow(assets, event_log=provided_log)

    assert len(provided_log) == 4
    assert report.events == provided_log.all()
    for event in report.events:
        assert datetime.fromisoformat(event.timestamp)
        assert event.message
        assert event.reason
        assert isinstance(event.trusted, bool)
    for event in report.events[:2]:  # signature stages report an image digest
        assert event.image_sha256 is not None
    assert "checked" in report.events[2].message  # filesystem stage counts


def test_workflow_logs_contain_no_secrets(
    assets: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Workflow logging reports decisions only, never key bytes."""
    with caplog.at_level(logging.DEBUG):
        prepare_boot_assets(assets)
        _workflow(assets)

    boot_pem = assets.boot_private.read_text(encoding="ascii")
    kernel_pem = assets.kernel_private.read_text(encoding="ascii")
    assert boot_pem not in caplog.text
    assert kernel_pem not in caplog.text
    assert "PRIVATE KEY" not in caplog.text
