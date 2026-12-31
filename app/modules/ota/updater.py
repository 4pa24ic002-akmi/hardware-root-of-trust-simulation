"""High-level simulated OTA installer: verify, stage, check, activate/rollback.

OTA is a lifecycle operation. It is deliberately NOT part of the boot workflow:
boot verification always uses the currently active slot's files.

The install procedure is fail-closed:

1. Verify the package signature and target compatibility.
2. Reject versions that are not newer than the active version.
3. Stage the approved package into the inactive slot (not yet active).
4. Run a simulated health check.
5. Activate the new slot on success; roll back to the previous working slot
   on failure.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ...config import DEFAULT_TARGET_DEVICE, get_update_public_key_path
from .errors import SlotStateError
from .package import (
    PackageVerificationResult,
    parse_version,
    verify_update_package,
)
from .slots import (
    HISTORY_ACTIVATED,
    HISTORY_DOWNGRADE_REJECTED,
    HISTORY_INSTALLED,
    HISTORY_REJECTED,
    HISTORY_ROLLED_BACK,
    SLOT_HEALTHY,
    SLOT_PENDING,
    SLOT_FAILED,
    DeviceUpdateState,
    OTAStateStore,
    SlotInfo,
    UpdateHistoryEntry,
    other_slot,
)

logger = logging.getLogger(__name__)

HEALTH_OK = "HEALTH_OK"
HEALTH_FAILED = "HEALTH_FAILED"

REASON_UPDATE_APPLIED = "UPDATE_APPLIED"
REASON_INSTALL_VERIFICATION_FAILED = "INSTALL_VERIFICATION_FAILED"
REASON_DOWNGRADE_REJECTED = "DOWNGRADE_REJECTED"
REASON_HEALTH_CHECK_FAILED = "HEALTH_CHECK_FAILED"


@dataclass(frozen=True)
class HealthCheckResult:
    """Result of the simulated post-install health check."""

    healthy: bool
    status: str
    detail: str


@dataclass(frozen=True)
class InstallResult:
    """Public result of an attempted OTA installation."""

    success: bool
    reason: str
    active_slot: str
    previous_active_slot: str
    installed_slot: str | None
    installed_version: str | None
    rolled_back: bool
    history: tuple[UpdateHistoryEntry, ...]


def run_health_check(
    *, healthy: bool = True, detail: str | None = None
) -> HealthCheckResult:
    """Simulate a post-install health check.

    Callers control the outcome explicitly with ``healthy`` so failure paths
    can be tested without weakening verification.
    """
    status = HEALTH_OK if healthy else HEALTH_FAILED
    message = detail or (
        "Simulated post-install health check passed."
        if healthy
        else "Simulated post-install health check failed."
    )
    if healthy:
        logger.info("OTA health check PASSED: %s", message)
    else:
        logger.warning("OTA health check FAILED: %s", message)
    return HealthCheckResult(healthy=healthy, status=status, detail=message)


def _entry(
    package_id: str,
    version: str,
    action: str,
    from_slot: str | None,
    to_slot: str | None,
    detail: str,
) -> UpdateHistoryEntry:
    return UpdateHistoryEntry(
        package_id=package_id,
        version=version,
        action=action,
        from_slot=from_slot,
        to_slot=to_slot,
        timestamp=datetime.now(timezone.utc).isoformat(),
        detail=detail,
    )


class OTAUpdater:
    """Install verified updates into simulated A/B firmware slots."""

    def __init__(
        self,
        state_path: Path | str | None = None,
        *,
        target_device: str = DEFAULT_TARGET_DEVICE,
        update_public_key: Path | str | None = None,
    ) -> None:
        self._store = OTAStateStore(state_path)
        self._target_device = target_device
        self._public_key = (
            Path(update_public_key)
            if update_public_key is not None
            else get_update_public_key_path()
        )
        self._state = self._store.load()

    @property
    def state(self) -> DeviceUpdateState:
        """Return the current simulated slot state."""
        return self._state

    @property
    def history(self) -> tuple[UpdateHistoryEntry, ...]:
        """Return the recorded update history."""
        return self._state.history

    def reset_state(self) -> DeviceUpdateState:
        """Explicitly reset this simulation to the trusted baseline state."""
        self._state = self._store.reset()
        logger.info("OTA simulation state reset to baseline.")
        return self._state

    def _persist(self) -> None:
        self._store.save(self._state)

    def _record(
        self,
        package_id: str,
        version: str,
        action: str,
        from_slot: str | None,
        to_slot: str | None,
        detail: str,
    ) -> None:
        self._state.history += (
            _entry(package_id, version, action, from_slot, to_slot, detail),
        )

    def _result(
        self,
        *,
        success: bool,
        reason: str,
        previous_active: str,
        installed_slot: str | None,
        installed_version: str | None,
        rolled_back: bool,
    ) -> InstallResult:
        return InstallResult(
            success=success,
            reason=reason,
            active_slot=self._state.active_slot,
            previous_active_slot=previous_active,
            installed_slot=installed_slot,
            installed_version=installed_version,
            rolled_back=rolled_back,
            history=self._state.history,
        )

    def install_update(
        self,
        package_path: Path | str | None = None,
        *,
        health_check_ok: bool = True,
        health_check: HealthCheckResult | None = None,
    ) -> InstallResult:
        """Verify, stage and (on success) activate an update package.

        A rejected package or a failed health check never changes the active
        slot. Every outcome is recorded in the update history.
        """
        previous_active = self._state.active_slot

        verification: PackageVerificationResult = verify_update_package(
            package_path, self._public_key, expected_target=self._target_device
        )
        if not verification.trusted:
            self._record(
                verification.package_id or "unknown",
                verification.version or "unknown",
                HISTORY_REJECTED,
                None,
                None,
                f"Update rejected: {verification.reason}.",
            )
            self._persist()
            logger.error("OTA install rejected: %s.", verification.reason)
            return self._result(
                success=False,
                reason=verification.reason,
                previous_active=previous_active,
                installed_slot=None,
                installed_version=None,
                rolled_back=False,
            )

        version = verification.version or "unknown"
        package_id = verification.package_id or "unknown"
        active_version = self._state.slots[previous_active].version
        if active_version and parse_version(version) <= parse_version(active_version):
            self._record(
                package_id,
                version,
                HISTORY_DOWNGRADE_REJECTED,
                None,
                None,
                f"Version {version} is not newer than active {active_version}.",
            )
            self._persist()
            logger.error(
                "OTA install rejected: downgrade from %s to %s.", active_version, version
            )
            return self._result(
                success=False,
                reason=REASON_DOWNGRADE_REJECTED,
                previous_active=previous_active,
                installed_slot=None,
                installed_version=None,
                rolled_back=False,
            )

        inactive = other_slot(previous_active)
        self._state.slots[inactive] = SlotInfo(
            name=inactive,
            version=version,
            package_id=package_id,
            installed_at=datetime.now(timezone.utc).isoformat(),
            status=SLOT_PENDING,
        )
        self._record(
            package_id,
            version,
            HISTORY_INSTALLED,
            None,
            inactive,
            f"Staged verified version {version} in slot {inactive}.",
        )
        self._persist()
        logger.info(
            "Staged update %s version %s in inactive slot %s.",
            package_id,
            version,
            inactive,
        )

        check = health_check or run_health_check(healthy=health_check_ok)
        if check.healthy:
            self._state.active_slot = inactive
            self._state.slots[inactive].status = SLOT_HEALTHY
            self._record(
                package_id,
                version,
                HISTORY_ACTIVATED,
                previous_active,
                inactive,
                f"Slot {inactive} activated after successful health check.",
            )
            self._persist()
            logger.info("OTA update applied: slot %s is now active.", inactive)
            return self._result(
                success=True,
                reason=REASON_UPDATE_APPLIED,
                previous_active=previous_active,
                installed_slot=inactive,
                installed_version=version,
                rolled_back=False,
            )

        self.rollback(failed_slot=inactive)
        return self._result(
            success=False,
            reason=REASON_HEALTH_CHECK_FAILED,
            previous_active=previous_active,
            installed_slot=inactive,
            installed_version=version,
            rolled_back=True,
        )

    def activate_slot(self, slot: str) -> str:
        """Explicitly activate a slot that holds a valid installed version."""
        if slot not in self._state.slots:
            raise ValueError(f"Unknown firmware slot: {slot!r}.")
        info = self._state.slots[slot]
        if info.version is None:
            raise SlotStateError(f"Slot {slot} is empty and cannot be activated.")
        previous = self._state.active_slot
        self._state.active_slot = slot
        info.status = SLOT_HEALTHY
        self._record(
            info.package_id or "unknown",
            info.version or "unknown",
            HISTORY_ACTIVATED,
            previous,
            slot,
            "Slot activated explicitly.",
        )
        self._persist()
        logger.info("Activated firmware slot %s.", slot)
        return slot

    def rollback(self, failed_slot: str | None = None) -> str:
        """Return to the previous working slot after a failed update.

        Args:
            failed_slot: Slot holding the failed update. Defaults to the slot
                currently inactive (the usual manual-rollback case).

        Returns:
            The slot that is active after rollback.
        """
        failed = failed_slot or other_slot(self._state.active_slot)
        if failed not in self._state.slots:
            raise ValueError(f"Unknown firmware slot: {failed!r}.")
        target = other_slot(failed)
        failed_info = self._state.slots[failed]
        failed_info.status = SLOT_FAILED
        self._state.active_slot = target
        self._record(
            failed_info.package_id or "unknown",
            failed_info.version or "unknown",
            HISTORY_ROLLED_BACK,
            failed,
            target,
            f"Rolled back from failed slot {failed} to working slot {target}.",
        )
        self._persist()
        logger.warning("OTA rollback complete: slot %s is active again.", target)
        return target
