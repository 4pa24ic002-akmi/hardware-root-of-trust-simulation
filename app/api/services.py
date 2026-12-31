"""Controlled service layer for the security dashboard API.

The API never accepts arbitrary filesystem paths. All artefacts are referenced
by server-generated identifiers or by internally configured paths, so a client
cannot read or modify unrelated files.
"""

from __future__ import annotations

import functools
import logging
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

from ..config import (
    DEFAULT_TARGET_DEVICE,
    get_bootloader_image_path,
    get_database_path,
    get_kernel_image_path,
    get_kernel_private_key_path,
    get_kernel_public_key_path,
    get_ota_state_path,
    get_rootfs_manifest_path,
    get_rootfs_path,
    get_signing_private_key_path,
    get_signing_public_key_path,
    get_update_packages_dir,
    get_update_private_key_path,
    get_update_public_key_path,
)
from ..core import (
    CATEGORY_AUTHENTICATION,
    CATEGORY_LIFECYCLE,
    DeviceSecurityOrchestrator,
    OrchestratorConfig,
    TRUSTED,
    UNKNOWN,
)
from ..modules.filesystem_integrity import (
    create_sample_rootfs,
    create_trusted_manifest,
    restore_rootfs_file_from_backup,
    tamper_rootfs_file_for_test,
)
from ..modules.kernel_verification import (
    create_sample_kernel,
    generate_kernel_signing_key_pair,
    restore_kernel_from_backup,
    sign_kernel,
    tamper_kernel_for_test,
)
from ..modules.ota import (
    OTAUpdater,
    create_update_package,
    generate_update_signing_key_pair,
    parse_version,
    restore_package_from_backup,
    sign_update_package,
    tamper_package_for_test,
    verify_update_package,
)
from ..modules.ota.slots import HISTORY_ROLLED_BACK
from ..modules.secure_boot import (
    create_sample_bootloader,
    generate_signing_key_pair,
    restore_bootloader_from_backup,
    sign_bootloader,
    tamper_bootloader_for_test,
)

logger = logging.getLogger(__name__)

STAGES = ("bootloader", "kernel", "filesystem")
UNREGISTERED_TEST_ID = "SIM-DEV-ffffffffffffffff"
TEST_FILESYSTEM_FILE = "system_config.txt"


def _synchronized(method):
    """Serialise dashboard operations run in FastAPI's worker thread pool."""

    @functools.wraps(method)
    def wrapped(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapped


@dataclass
class DashboardConfig:
    """All paths used by the dashboard; defaults match project layout."""

    puf_db_path: Path | str | None = None
    ota_state_path: Path | str | None = None
    bootloader_image: Path | str | None = None
    bootloader_private_key: Path | str | None = None
    bootloader_public_key: Path | str | None = None
    kernel_image: Path | str | None = None
    kernel_private_key: Path | str | None = None
    kernel_public_key: Path | str | None = None
    rootfs_path: Path | str | None = None
    rootfs_manifest_path: Path | str | None = None
    update_private_key: Path | str | None = None
    update_public_key: Path | str | None = None
    updates_dir: Path | str | None = None
    target_device: str = DEFAULT_TARGET_DEVICE

    @property
    def boot_image(self) -> Path:
        return (
            Path(self.bootloader_image)
            if self.bootloader_image is not None
            else get_bootloader_image_path()
        )

    @property
    def kernel_path(self) -> Path:
        return (
            Path(self.kernel_image)
            if self.kernel_image is not None
            else get_kernel_image_path()
        )

    @property
    def rootfs(self) -> Path:
        return Path(self.rootfs_path) if self.rootfs_path else get_rootfs_path()

    @property
    def manifest(self) -> Path:
        return (
            Path(self.rootfs_manifest_path)
            if self.rootfs_manifest_path
            else get_rootfs_manifest_path()
        )

    @property
    def updates(self) -> Path:
        return Path(self.updates_dir) if self.updates_dir else get_update_packages_dir()

    def orchestrator_config(self) -> OrchestratorConfig:
        return OrchestratorConfig(
            puf_db_path=self.puf_db_path or get_database_path(),
            bootloader_image=self.boot_image,
            bootloader_signature=self.boot_image.with_suffix(".sig"),
            bootloader_public_key=(
                self.bootloader_public_key or get_signing_public_key_path()
            ),
            kernel_image=self.kernel_path,
            kernel_signature=self.kernel_path.with_suffix(".sig"),
            kernel_public_key=self.kernel_public_key or get_kernel_public_key_path(),
            rootfs_path=self.rootfs,
            rootfs_manifest_path=self.manifest,
            updates_dir=self.updates,
            update_public_key=self.update_public_key or get_update_public_key_path(),
            ota_state_path=self.ota_state_path or get_ota_state_path(),
            target_device=self.target_device,
        )


class DashboardService:
    """Safe operations behind the dashboard endpoints."""

    def __init__(self, config: DashboardConfig | None = None) -> None:
        self._lock = threading.RLock()
        self.config = config or DashboardConfig()
        self.orchestrator = DeviceSecurityOrchestrator(self.config.orchestrator_config())

        self._packages: dict[str, Path] = {}
        self._last_boot: dict = {}
        self._last_auth: dict = {}
        self._last_update: dict = {}
        self._stage_status: dict[str, dict] = {
            stage: {
                "trusted": None,
                "reason": None,
                "detail": "Not checked yet.",
                "digest": None,
            }
            for stage in STAGES
        }
        active_version = self.orchestrator.get_ota_state().active_slot
        state = self.orchestrator.get_ota_state()
        version = state.slots[active_version].version or "1.0.0"
        self._version_parts = list(parse_version(version))

    # ------------------------------------------------------------------
    # Setup / reset
    # ------------------------------------------------------------------

    @_synchronized
    def initialize(self) -> None:
        """Create development artefacts and trusted references once."""
        boot_private = (
            Path(self.config.bootloader_private_key)
            if self.config.bootloader_private_key
            else get_signing_private_key_path()
        )
        boot_public = (
            Path(self.config.bootloader_public_key)
            if self.config.bootloader_public_key
            else get_signing_public_key_path()
        )
        kernel_private = (
            Path(self.config.kernel_private_key)
            if self.config.kernel_private_key
            else get_kernel_private_key_path()
        )
        kernel_public = (
            Path(self.config.kernel_public_key)
            if self.config.kernel_public_key
            else get_kernel_public_key_path()
        )
        update_private = (
            Path(self.config.update_private_key)
            if self.config.update_private_key
            else get_update_private_key_path()
        )
        update_public = (
            Path(self.config.update_public_key)
            if self.config.update_public_key
            else get_update_public_key_path()
        )

        generate_signing_key_pair(boot_private, boot_public)
        generate_kernel_signing_key_pair(
            kernel_private, kernel_public, bootloader_public_key_path=boot_public
        )
        generate_update_signing_key_pair(
            update_private,
            update_public,
            bootloader_public_key_path=boot_public,
            kernel_public_key_path=kernel_public,
        )

        if self.config.boot_image.with_suffix(self.config.boot_image.suffix + ".bak").exists():
            restore_bootloader_from_backup(self.config.boot_image)
        if self.config.kernel_path.with_suffix(self.config.kernel_path.suffix + ".bak").exists():
            restore_kernel_from_backup(self.config.kernel_path)

        if not self.config.boot_image.exists():
            create_sample_bootloader(self.config.boot_image)
        if not self.config.kernel_path.exists():
            create_sample_kernel(self.config.kernel_path)
        if not self.config.rootfs.exists() or not any(self.config.rootfs.iterdir()):
            create_sample_rootfs(self.config.rootfs)
        if not self.config.manifest.exists():
            create_trusted_manifest(self.config.rootfs, self.config.manifest)

        sign_bootloader(self.config.boot_image, boot_private)
        sign_kernel(self.config.kernel_path, kernel_private)
        logger.info("Dashboard simulation assets are ready.")

    def close(self) -> None:
        self.orchestrator.close()

    def _record_test(
        self, action: str, success: bool, reason: str, detail: str
    ) -> None:
        self.orchestrator.record_event(
            CATEGORY_LIFECYCLE, action, success, reason, detail
        )

    # ------------------------------------------------------------------
    # Read-only views
    # ------------------------------------------------------------------

    @_synchronized
    def overview(self) -> dict:
        devices = self.orchestrator.list_registered_devices()
        total = len(devices)
        trusted = 1 if total and self.orchestrator.trust_status == TRUSTED else 0
        return {
            "total_devices": total,
            "trusted_devices": trusted,
            "untrusted_devices": total - trusted,
            "trust_status": self.orchestrator.trust_status,
            "device_id": self.orchestrator.device_id,
            "latest_events": [
                asdict(event) for event in self.orchestrator.get_security_events()[-5:]
            ],
            "simulation_notice": (
                "Educational software simulation. No physical PUF, TPM, secure "
                "boot ROM, mTLS or real OTA deployment."
            ),
        }

    @_synchronized
    def identity(self) -> dict:
        return asdict(self.orchestrator.get_identity_status())

    @_synchronized
    def stage_status(self) -> dict:
        return {stage: dict(values) for stage, values in self._stage_status.items()}

    @_synchronized
    def auth_history(self) -> list[dict]:
        return [
            asdict(event)
            for event in self.orchestrator.get_security_events()
            if event.category == CATEGORY_AUTHENTICATION
        ]

    @_synchronized
    def events(self, limit: int = 100) -> list[dict]:
        all_events = self.orchestrator.get_security_events()
        return [asdict(event) for event in all_events[-limit:]]

    @_synchronized
    def ota_status(self) -> dict:
        state = self.orchestrator.get_ota_state()
        slots = {
            name: {
                "version": slot.version,
                "status": slot.status,
                "package_id": slot.package_id,
                "installed_at": slot.installed_at,
            }
            for name, slot in state.slots.items()
        }
        history = [asdict(entry) for entry in state.history]
        return {
            "active_slot": state.active_slot,
            "slots": slots,
            "installed_version": slots[state.active_slot]["version"],
            "history": history,
            "last_rollback": any(
                entry["action"] == HISTORY_ROLLED_BACK for entry in history
            ),
            "last_update": self._last_update,
        }

    @_synchronized
    def packages(self) -> list[dict]:
        return [self.package_info(package_id) for package_id in self._packages]

    @_synchronized
    def package_info(self, package_id: str) -> dict:
        """Read-only package summary; does not add audit events."""
        path = self._get_package(package_id)
        result = verify_update_package(
            path,
            self.config.update_public_key or get_update_public_key_path(),
            expected_target=self.config.target_device,
        )
        return {
            "package_id": package_id,
            "version": result.version,
            "target_device": result.target_device,
            "signature_trusted": result.trusted,
            "signature_status": result.reason,
            "payload_sha256": result.payload_sha256,
        }

    def _get_package(self, package_id: str) -> Path:
        try:
            return self._packages[package_id]
        except KeyError as exc:
            raise KeyError(f"Unknown update package: {package_id}") from exc

    # ------------------------------------------------------------------
    # Lifecycle operations
    # ------------------------------------------------------------------

    @_synchronized
    def register_device(self, device_id: str | None = None) -> dict:
        return asdict(self.orchestrator.register_device(device_id))

    @_synchronized
    def run_boot(self) -> dict:
        outcome = self.orchestrator.boot()
        self._last_boot = {
            "success": outcome.success,
            "trust_status": outcome.trust_status,
            "device_id": outcome.device_id,
            "stopped_at": outcome.stopped_at,
            "reason": outcome.reason,
        }
        if outcome.report is not None:
            for event in outcome.report.events:
                if event.stage in self._stage_status:
                    self._stage_status[event.stage] = {
                        "trusted": event.trusted,
                        "reason": event.reason,
                        "detail": event.message,
                        "digest": event.image_sha256,
                    }
        return dict(self._last_boot, stages=self.stage_status())

    @_synchronized
    def verify_bootloader(self) -> dict:
        status = self.orchestrator.verify_bootloader()
        self._stage_status["bootloader"] = {
            "trusted": status.trusted,
            "reason": status.reason,
            "detail": "Bootloader signature verification.",
            "digest": status.image_sha256,
        }
        return dict(self._stage_status["bootloader"])

    @_synchronized
    def verify_kernel(self) -> dict:
        status = self.orchestrator.verify_kernel()
        self._stage_status["kernel"] = {
            "trusted": status.trusted,
            "reason": status.reason,
            "detail": "Kernel signature verification.",
            "digest": status.image_sha256,
        }
        return dict(self._stage_status["kernel"])

    @_synchronized
    def verify_filesystem(self) -> dict:
        report = self.orchestrator.verify_filesystem()
        self._stage_status["filesystem"] = {
            "trusted": report.trusted,
            "reason": report.reason,
            "detail": (
                f"{report.total_files_checked} checked, "
                f"{report.files_passed} passed, {report.files_failed} failed."
            ),
            "digest": None,
        }
        return dict(self._stage_status["filesystem"])

    @_synchronized
    def authenticate(self, device_id: str | None = None) -> dict:
        result = self.orchestrator.authenticate_device(device_id)
        self._last_auth = asdict(result)
        return dict(self._last_auth)

    def _create_package(
        self, *, signed: bool = True, target_device: str | None = None
    ) -> dict:
        """Create a server-owned package; never accepts a client file path."""
        self._version_parts[2] += 1
        version = ".".join(str(part) for part in self._version_parts)
        package_id = f"DASH-{len(self._packages) + 1:03d}"
        path = create_update_package(
            self.config.updates / f"{package_id}.json",
            version=version,
            target_device=target_device or self.config.target_device,
            package_id=package_id,
            overwrite=True,
        )
        if signed:
            private_key = (
                Path(self.config.update_private_key)
                if self.config.update_private_key
                else get_update_private_key_path()
            )
            sign_update_package(path, private_key)
        self._packages[package_id] = path
        return self.package_info(package_id)

    @_synchronized
    def create_package(self) -> dict:
        return self._create_package()

    @_synchronized
    def verify_package(self, package_id: str) -> dict:
        result = self.orchestrator.verify_update(self._get_package(package_id))
        return {
            "package_id": package_id,
            "trusted": result.trusted,
            "reason": result.reason,
            "version": result.version,
            "target_device": result.target_device,
            "signature_present": result.signature_present,
            "payload_sha256": result.payload_sha256,
        }

    @_synchronized
    def install_package(self, package_id: str, health_check_ok: bool = True) -> dict:
        outcome = self.orchestrator.apply_update(
            self._get_package(package_id), health_check_ok=health_check_ok
        )
        self._last_update = {
            "success": outcome.success,
            "reason": outcome.reason,
            "device_id": outcome.device_id,
            "active_slot": outcome.active_slot,
            "rolled_back": outcome.rolled_back,
        }
        return dict(self._last_update)

    # ------------------------------------------------------------------
    # Controlled security demonstrations (fixed operations only)
    # ------------------------------------------------------------------

    @_synchronized
    def simulate_bootloader_tamper(self) -> dict:
        if self.config.boot_image.with_suffix(self.config.boot_image.suffix + ".bak").exists():
            restore_bootloader_from_backup(self.config.boot_image)
        tamper_bootloader_for_test(self.config.boot_image, mode="append")
        self._record_test(
            "test_bootloader_tamper",
            False,
            "BOOTLOADER_TAMPERED",
            "Controlled bootloader modification applied for testing.",
        )
        return {"action": "bootloader_tamper", "applied": True}

    @_synchronized
    def simulate_kernel_tamper(self) -> dict:
        if self.config.kernel_path.with_suffix(self.config.kernel_path.suffix + ".bak").exists():
            restore_kernel_from_backup(self.config.kernel_path)
        tamper_kernel_for_test(self.config.kernel_path, mode="append")
        self._record_test(
            "test_kernel_tamper",
            False,
            "KERNEL_TAMPERED",
            "Controlled kernel modification applied for testing.",
        )
        return {"action": "kernel_tamper", "applied": True}

    @_synchronized
    def simulate_filesystem_tamper(self) -> dict:
        backup = self.config.rootfs.parent / f"{self.config.rootfs.name}_test_backups"
        if (backup / f"{TEST_FILESYSTEM_FILE}.bak").exists():
            restore_rootfs_file_from_backup(self.config.rootfs, TEST_FILESYSTEM_FILE)
        tamper_rootfs_file_for_test(self.config.rootfs, TEST_FILESYSTEM_FILE, mode="append")
        self._record_test(
            "test_filesystem_tamper",
            False,
            "FILESYSTEM_TAMPERED",
            "Controlled rootfs file modification applied for testing.",
        )
        return {"action": "filesystem_tamper", "applied": True}

    @_synchronized
    def test_unsigned_update(self) -> dict:
        package = self._create_package(signed=False)
        result = self.install_package(package["package_id"])
        self._record_test(
            "test_unsigned_update",
            False,
            result["reason"],
            "Unsigned update package submitted for installation.",
        )
        return dict(result, package_id=package["package_id"])

    @_synchronized
    def test_incompatible_update(self) -> dict:
        package = self._create_package(target_device="OTHER-DEVICE")
        result = self.install_package(package["package_id"])
        self._record_test(
            "test_incompatible_update",
            False,
            result["reason"],
            "Update package for another platform submitted for installation.",
        )
        return dict(result, package_id=package["package_id"])

    @_synchronized
    def test_invalid_update(self) -> dict:
        package = self.create_package()
        path = self._get_package(package["package_id"])
        tamper_package_for_test(path, mode="payload")
        result = self.install_package(package["package_id"])
        self._record_test(
            "test_invalid_update",
            False,
            result["reason"],
            "Controlled tampered update submitted for installation.",
        )
        return dict(result, package_id=package["package_id"])

    @_synchronized
    def simulate_health_failure(self) -> dict:
        package = self.create_package()
        result = self.install_package(package["package_id"], health_check_ok=False)
        self._record_test(
            "test_health_failure",
            False,
            result["reason"],
            "Controlled health-check failure during OTA installation.",
        )
        return dict(result, package_id=package["package_id"])

    @_synchronized
    def attempt_unregistered_auth(self) -> dict:
        result = self.authenticate(UNREGISTERED_TEST_ID)
        self._record_test(
            "test_unregistered_auth",
            False,
            result["reason"],
            "Authentication attempted with an unregistered device identifier.",
        )
        return result

    @_synchronized
    def clear_activity_history(self) -> dict:
        """Clear activity history without resetting device or security state."""
        self.orchestrator.events.clear()
        self._last_auth = {}
        return {
            "cleared": True,
            "events_remaining": len(self.orchestrator.get_security_events()),
        }

    @_synchronized
    def reset_simulation(self) -> dict:
        """Restore controlled artefacts and return to a clean baseline."""
        restored: list[str] = []
        if self.config.boot_image.with_suffix(self.config.boot_image.suffix + ".bak").exists():
            restore_bootloader_from_backup(self.config.boot_image)
            restored.append("bootloader")
        if self.config.kernel_path.with_suffix(self.config.kernel_path.suffix + ".bak").exists():
            restore_kernel_from_backup(self.config.kernel_path)
            restored.append("kernel")
        backup = self.config.rootfs.parent / f"{self.config.rootfs.name}_test_backups"
        if (backup / f"{TEST_FILESYSTEM_FILE}.bak").exists():
            restore_rootfs_file_from_backup(self.config.rootfs, TEST_FILESYSTEM_FILE)
            restored.append("filesystem")
        for package_id, path in list(self._packages.items()):
            if path.with_suffix(path.suffix + ".bak").exists():
                restore_package_from_backup(path)
                restored.append(package_id)

        boot_private = (
            Path(self.config.bootloader_private_key)
            if self.config.bootloader_private_key
            else get_signing_private_key_path()
        )
        kernel_private = (
            Path(self.config.kernel_private_key)
            if self.config.kernel_private_key
            else get_kernel_private_key_path()
        )
        sign_bootloader(self.config.boot_image, boot_private)
        sign_kernel(self.config.kernel_path, kernel_private)
        OTAUpdater(
            self.config.ota_state_path or get_ota_state_path(),
            update_public_key=self.config.update_public_key or get_update_public_key_path(),
            target_device=self.config.target_device,
        ).reset_state()

        self._last_boot = {}
        self._last_auth = {}
        self._last_update = {}
        self._stage_status = {
            stage: {
                "trusted": None,
                "reason": None,
                "detail": "Not checked yet.",
                "digest": None,
            }
            for stage in STAGES
        }
        self._version_parts = [1, 0, 0]
        # Clear historical events after restoring the simulation.
        self.orchestrator.events.clear()

        return {"reset": True, "restored": restored}
