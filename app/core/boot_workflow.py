"""Sequential simulated boot workflow: bootloader, kernel, then filesystem.

The workflow enforces fail-closed ordering:

1. Verify the bootloader. If it fails, stop **before** touching later stages.
2. Verify the kernel. If it fails, stop before the filesystem check.
3. Verify root filesystem integrity. If it fails, stop.
4. Only when all three pass is the overall boot decision trusted.

Each stage produces a structured :class:`BootEvent` in addition to normal
logging. Events are held in memory in this phase; later phases may persist them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ..modules.filesystem_integrity import (
    POLICY_REPORT,
    FilesystemReport,
    verify_filesystem_integrity,
)
from ..modules.kernel_verification.kernel import (
    STAGE_TRUSTED,
    KernelStatus,
    get_kernel_status,
)
from ..modules.secure_boot.bootloader import (
    BOOT_ALLOWED,
    BOOT_STOPPED,
    BootloaderStatus,
    get_bootloader_status,
)

logger = logging.getLogger(__name__)

STAGE_BOOTLOADER = "bootloader"
STAGE_KERNEL = "kernel"
STAGE_FILESYSTEM = "filesystem"
STAGE_WORKFLOW = "workflow"

REASON_ALL_CHECKS_PASSED = "ALL_CHECKS_PASSED"
REASON_BOOTLOADER_FAILED = "BOOTLOADER_VERIFICATION_FAILED"
REASON_KERNEL_FAILED = "KERNEL_VERIFICATION_FAILED"
REASON_FILESYSTEM_FAILED = "FILESYSTEM_INTEGRITY_FAILED"


@dataclass(frozen=True)
class BootEvent:
    """One structured boot verification event (no secret material)."""

    stage: str
    trusted: bool
    decision: str
    reason: str
    image_sha256: str | None
    timestamp: str
    message: str


class BootEventLog:
    """Append-only in-memory record of boot verification events."""

    def __init__(self) -> None:
        self._events: list[BootEvent] = []

    def record(
        self,
        stage: str,
        trusted: bool,
        decision: str,
        reason: str,
        image_sha256: str | None,
        message: str,
    ) -> BootEvent:
        """Append and return a new event with a UTC timestamp."""
        event = BootEvent(
            stage=stage,
            trusted=trusted,
            decision=decision,
            reason=reason,
            image_sha256=image_sha256,
            timestamp=datetime.now(timezone.utc).isoformat(),
            message=message,
        )
        self._events.append(event)
        return event

    def all(self) -> tuple[BootEvent, ...]:
        """Return all recorded events in chronological order."""
        return tuple(self._events)

    def __len__(self) -> int:
        return len(self._events)


@dataclass(frozen=True)
class BootReport:
    """Public result of the whole sequential trusted-boot simulation."""

    bootloader: BootloaderStatus
    kernel: KernelStatus | None
    filesystem: FilesystemReport | None
    decision: str
    stopped_at: str | None
    kernel_stage_trusted: bool
    all_checks_passed: bool
    events: tuple[BootEvent, ...]


def run_trusted_boot(
    *,
    bootloader_image: Path | str | None = None,
    bootloader_signature: Path | str | None = None,
    bootloader_public_key: Path | str | None = None,
    kernel_image: Path | str | None = None,
    kernel_signature: Path | str | None = None,
    kernel_public_key: Path | str | None = None,
    rootfs_path: Path | str | None = None,
    rootfs_manifest_path: Path | str | None = None,
    unexpected_file_policy: str = POLICY_REPORT,
    event_log: BootEventLog | None = None,
) -> BootReport:
    """Run bootloader, kernel and filesystem verification in strict order.

    A failure at any stage stops the sequence immediately. Later stages are
    never verified (and never trusted) when an earlier stage fails.
    """
    events = event_log if event_log is not None else BootEventLog()

    # Stage 1: bootloader.
    bootloader = get_bootloader_status(
        bootloader_image, bootloader_signature, bootloader_public_key
    )
    events.record(
        STAGE_BOOTLOADER,
        bootloader.trusted,
        bootloader.decision,
        bootloader.reason,
        bootloader.image_sha256,
        "Bootloader signature verification completed.",
    )

    if not bootloader.trusted:
        logger.error(
            "Trusted boot STOPPED at bootloader stage (reason=%s); "
            "kernel and filesystem not checked.",
            bootloader.reason,
        )
        events.record(
            STAGE_WORKFLOW,
            False,
            BOOT_STOPPED,
            REASON_BOOTLOADER_FAILED,
            bootloader.image_sha256,
            "Boot stopped before kernel verification.",
        )
        return BootReport(
            bootloader=bootloader,
            kernel=None,
            filesystem=None,
            decision=BOOT_STOPPED,
            stopped_at=STAGE_BOOTLOADER,
            kernel_stage_trusted=False,
            all_checks_passed=False,
            events=events.all(),
        )

    # Stage 2: kernel — reached only after a trusted bootloader.
    kernel = get_kernel_status(kernel_image, kernel_signature, kernel_public_key)
    events.record(
        STAGE_KERNEL,
        kernel.trusted,
        kernel.decision,
        kernel.reason,
        kernel.image_sha256,
        "Kernel signature verification completed.",
    )

    if not kernel.trusted:
        logger.error("Trusted boot STOPPED at kernel stage (reason=%s).", kernel.reason)
        events.record(
            STAGE_WORKFLOW,
            False,
            BOOT_STOPPED,
            REASON_KERNEL_FAILED,
            kernel.image_sha256,
            "Boot stopped after kernel verification failure.",
        )
        return BootReport(
            bootloader=bootloader,
            kernel=kernel,
            filesystem=None,
            decision=BOOT_STOPPED,
            stopped_at=STAGE_KERNEL,
            kernel_stage_trusted=False,
            all_checks_passed=False,
            events=events.all(),
        )

    # Stage 3: root filesystem — reached only after bootloader and kernel pass.
    filesystem = verify_filesystem_integrity(
        rootfs_path,
        rootfs_manifest_path,
        unexpected_policy=unexpected_file_policy,
    )
    events.record(
        STAGE_FILESYSTEM,
        filesystem.trusted,
        filesystem.decision,
        filesystem.reason,
        None,
        (
            f"Filesystem check: {filesystem.total_files_checked} checked, "
            f"{filesystem.files_passed} passed, {filesystem.files_failed} failed."
        ),
    )

    if not filesystem.trusted:
        logger.error(
            "Trusted boot STOPPED at filesystem stage (reason=%s).", filesystem.reason
        )
        events.record(
            STAGE_WORKFLOW,
            False,
            BOOT_STOPPED,
            REASON_FILESYSTEM_FAILED,
            None,
            "Boot stopped after filesystem integrity failure.",
        )
        return BootReport(
            bootloader=bootloader,
            kernel=kernel,
            filesystem=filesystem,
            decision=BOOT_STOPPED,
            stopped_at=STAGE_FILESYSTEM,
            kernel_stage_trusted=True,
            all_checks_passed=False,
            events=events.all(),
        )

    # All stages passed.
    kernel_trusted = kernel.stage_status == STAGE_TRUSTED
    logger.info(
        "Trusted boot COMPLETED: bootloader, kernel and filesystem checks passed."
    )
    events.record(
        STAGE_WORKFLOW,
        True,
        BOOT_ALLOWED,
        REASON_ALL_CHECKS_PASSED,
        kernel.image_sha256,
        "Bootloader, kernel and filesystem stages trusted.",
    )
    return BootReport(
        bootloader=bootloader,
        kernel=kernel,
        filesystem=filesystem,
        decision=BOOT_ALLOWED,
        stopped_at=None,
        kernel_stage_trusted=kernel_trusted,
        all_checks_passed=True,
        events=events.all(),
    )
