"""Central orchestrator for the complete simulated device security lifecycle.

The orchestrator connects existing modules without reimplementing any
cryptography:

* Phase 1 ``SimulatedPUFService`` supplies device identity and credentials.
* ``run_trusted_boot`` performs bootloader -> kernel -> filesystem checks.
* ``AuthenticationService`` performs challenge-response authentication.
* ``OTAUpdater`` verifies and installs updates with A/B slots and rollback.

Lifecycle operations are gated: authentication and updates require a trusted
boot, and updates additionally require a successful authentication unless that
check is explicitly disabled for a test.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from ..config import (
    DEFAULT_TARGET_DEVICE,
    get_bootloader_image_path,
    get_database_path,
    get_kernel_image_path,
    get_kernel_public_key_path,
    get_rootfs_manifest_path,
    get_rootfs_path,
    get_signing_public_key_path,
    get_update_public_key_path,
)
from ..modules.authentication import (
    REASON_UNREGISTERED_DEVICE,
    AuthResult,
    AuthenticationService,
)
from ..modules.filesystem_integrity import FilesystemReport, verify_filesystem_integrity
from ..modules.kernel_verification import KernelStatus, get_kernel_status
from ..modules.ota import (
    DeviceUpdateState,
    InstallResult,
    OTAError,
    OTAUpdater,
    PackageVerificationResult,
    verify_update_package,
)
from ..modules.puf import DeviceMetadata, SimulatedPUFService
from ..modules.secure_boot import BootloaderStatus, get_bootloader_status
from .boot_workflow import (
    BOOT_ALLOWED,
    STAGE_BOOTLOADER,
    STAGE_FILESYSTEM,
    STAGE_KERNEL,
    BootReport,
    run_trusted_boot,
)
from .security_events import SecurityEvent, SecurityEventLog
from .security_status import (
    CATEGORY_AUTHENTICATION,
    CATEGORY_BOOT,
    CATEGORY_IDENTITY,
    CATEGORY_LIFECYCLE,
    CATEGORY_UPDATE,
    REASON_DEVICE_NOT_TRUSTED,
    REASON_DEVICE_REGISTERED,
    REASON_IDENTITY_ESTABLISHED,
    REASON_IDENTITY_FAILED,
    REASON_UPDATE_UNAUTHORIZED,
    TRUSTED,
    UNTRUSTED,
    UNKNOWN,
)

logger = logging.getLogger(__name__)


@dataclass
class OrchestratorConfig:
    """Paths and policies for one simulated device lifecycle."""

    device_id: str | None = None
    puf_db_path: Path | str | None = None
    bootloader_image: Path | str | None = None
    bootloader_signature: Path | str | None = None
    bootloader_public_key: Path | str | None = None
    kernel_image: Path | str | None = None
    kernel_signature: Path | str | None = None
    kernel_public_key: Path | str | None = None
    rootfs_path: Path | str | None = None
    rootfs_manifest_path: Path | str | None = None
    unexpected_file_policy: str = "report"
    updates_dir: Path | str | None = None
    update_public_key: Path | str | None = None
    ota_state_path: Path | str | None = None
    target_device: str = DEFAULT_TARGET_DEVICE
    challenge_ttl_seconds: float = 300.0


@dataclass(frozen=True)
class BootOutcome:
    """Result of the integrated boot sequence."""

    success: bool
    trust_status: str
    device_id: str | None
    stopped_at: str | None
    reason: str
    report: BootReport | None


@dataclass(frozen=True)
class UpdateOutcome:
    """Result of an integrated update request."""

    success: bool
    reason: str
    device_id: str | None
    active_slot: str | None
    rolled_back: bool
    result: InstallResult | None


@dataclass(frozen=True)
class DeviceIdentityStatus:
    """Public identity status; contains no credential material."""

    device_id: str | None
    registered: bool
    puf_verified: bool
    credential_derived: bool
    credential_fingerprint: str | None
    created_at: str | None


class DeviceSecurityOrchestrator:
    """Run a complete simulated trusted boot and post-boot lifecycle."""

    def __init__(
        self,
        config: OrchestratorConfig | None = None,
        *,
        event_log: SecurityEventLog | None = None,
    ) -> None:
        self.config = config or OrchestratorConfig()
        self.events = event_log if event_log is not None else SecurityEventLog()

        self._boot_image = Path(
            self.config.bootloader_image
            if self.config.bootloader_image is not None
            else get_bootloader_image_path()
        )
        self._kernel_image = Path(
            self.config.kernel_image
            if self.config.kernel_image is not None
            else get_kernel_image_path()
        )

        self._puf = SimulatedPUFService(self.config.puf_db_path or get_database_path())
        # Share the PUF service so identity/credential logic exists in one place.
        self._auth = AuthenticationService(
            db_path=self.config.puf_db_path or get_database_path(),
            puf_service=self._puf,
            challenge_ttl_seconds=self.config.challenge_ttl_seconds,
        )
        self._ota = OTAUpdater(
            self.config.ota_state_path,
            update_public_key=self.config.update_public_key or get_update_public_key_path(),
            target_device=self.config.target_device,
        )

        self._device_id: str | None = None
        self._trust_status = UNKNOWN
        self._boot_report: BootReport | None = None

    def close(self) -> None:
        """Close shared resources."""
        self._puf.close()

    def __enter__(self) -> DeviceSecurityOrchestrator:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @property
    def trust_status(self) -> str:
        """Current simulated device trust state."""
        return self._trust_status

    @property
    def device_id(self) -> str | None:
        """Identifier established during boot, if any."""
        return self._device_id

    @property
    def boot_report(self) -> BootReport | None:
        """Detailed report from the most recent boot attempt."""
        return self._boot_report

    def get_security_events(self) -> tuple[SecurityEvent, ...]:
        """Return all central security events."""
        return self.events.all()

    def record_event(
        self,
        category: str,
        action: str,
        success: bool,
        reason: str,
        detail: str,
    ) -> SecurityEvent:
        """Record a controlled security-test event in the central log."""
        return self._record(category, action, success, reason, detail)

    def _record(
        self,
        category: str,
        action: str,
        success: bool,
        reason: str,
        detail: str,
        reference: str | None = None,
        device_id: str | None = None,
    ) -> SecurityEvent:
        return self.events.record(
            device_id=device_id if device_id is not None else self._device_id,
            category=category,
            action=action,
            success=success,
            reason=reason,
            detail=detail,
            reference=reference,
        )

    def _load_device_identity(self) -> None:
        """Load an existing simulated device or register a new one."""
        if self.config.device_id is not None:
            device_id = self.config.device_id
            if not self._puf.is_registered(device_id):
                self._puf.create_device(device_id)
        else:
            existing = self._puf.list_devices()
            if existing:
                device_id = existing[0].device_id
            else:
                device_id = self._puf.create_device().metadata.device_id
        self._device_id = device_id

    def boot(self) -> BootOutcome:
        """Run identity establishment followed by the trusted boot sequence."""
        self._trust_status = UNKNOWN
        self._boot_report = None

        # Steps 1-2: load device information and establish its identity.
        try:
            self._load_device_identity()
            identity_ok = self._puf.verify_device(self._device_id)  # type: ignore[arg-type]
            if identity_ok:
                self._auth.register_device_for_authentication(self._device_id)
        except Exception as exc:  # orchestration boundary; do not leak secrets
            reason = REASON_IDENTITY_FAILED
            detail = f"Device identity could not be established ({type(exc).__name__})."
            self._record(CATEGORY_IDENTITY, "establish_identity", False, reason, detail)
            self._trust_status = UNTRUSTED
            logger.error("Boot stopped: device identity could not be established.")
            return BootOutcome(
                success=False,
                trust_status=UNTRUSTED,
                device_id=self._device_id,
                stopped_at="identity",
                reason=reason,
                report=None,
            )

        self._record(
            CATEGORY_IDENTITY,
            "establish_identity",
            True,
            REASON_IDENTITY_ESTABLISHED,
            "Simulated device identity loaded and verified.",
        )

        # Steps 3-8: bootloader, kernel and filesystem checks (fail-closed).
        boot_report = run_trusted_boot(
            bootloader_image=self._boot_image,
            bootloader_signature=(
                self.config.bootloader_signature
                if self.config.bootloader_signature is not None
                else self._boot_image.with_suffix(".sig")
            ),
            bootloader_public_key=(
                self.config.bootloader_public_key or get_signing_public_key_path()
            ),
            kernel_image=self._kernel_image,
            kernel_signature=(
                self.config.kernel_signature
                if self.config.kernel_signature is not None
                else self._kernel_image.with_suffix(".sig")
            ),
            kernel_public_key=self.config.kernel_public_key or get_kernel_public_key_path(),
            rootfs_path=self.config.rootfs_path or get_rootfs_path(),
            rootfs_manifest_path=self.config.rootfs_manifest_path or get_rootfs_manifest_path(),
            unexpected_file_policy=self.config.unexpected_file_policy,
        )
        self._boot_report = boot_report

        for stage_event in boot_report.events:
            self._record(
                CATEGORY_BOOT,
                stage_event.stage,
                stage_event.trusted,
                stage_event.reason,
                stage_event.message,
                stage_event.image_sha256,
            )

        trusted = boot_report.decision == BOOT_ALLOWED
        self._trust_status = TRUSTED if trusted else UNTRUSTED
        reason = boot_report.events[-1].reason if boot_report.events else "UNKNOWN"
        self._record(
            CATEGORY_LIFECYCLE,
            "boot_decision",
            trusted,
            reason,
            (
                "All required boot checks passed."
                if trusted
                else f"Boot stopped at {boot_report.stopped_at}."
            ),
        )
        if trusted:
            logger.info("Device %s is TRUSTED after boot.", self._device_id)
        else:
            logger.error("Device %s is UNTRUSTED after boot.", self._device_id)

        return BootOutcome(
            success=trusted,
            trust_status=self._trust_status,
            device_id=self._device_id,
            stopped_at=boot_report.stopped_at,
            reason=reason,
            report=boot_report,
        )

    def authenticate_device(self, device_id: str | None = None) -> AuthResult:
        """Request authentication for a device after a trusted boot."""
        resolved = device_id or self._device_id
        if self._trust_status != TRUSTED or resolved is None:
            result = AuthResult(
                success=False,
                reason=REASON_DEVICE_NOT_TRUSTED,
                device_id=resolved,
                nonce_hex=None,
                message="Authentication requires a trusted boot first.",
            )
            self._record(
                CATEGORY_AUTHENTICATION,
                "authenticate",
                False,
                result.reason,
                result.message,
            )
            return result

        try:
            challenge = self._auth.create_challenge(resolved)
            response = self._auth.generate_device_response(resolved, challenge.nonce_hex)
            result = self._auth.verify_device_response(
                resolved, challenge.nonce_hex, response
            )
        except Exception as exc:  # e.g. unregistered device id
            reason = (
                REASON_UNREGISTERED_DEVICE
                if "not registered" in str(exc).lower()
                else "AUTHENTICATION_ERROR"
            )
            result = AuthResult(
                success=False,
                reason=reason,
                device_id=resolved,
                nonce_hex=None,
                message=f"Authentication could not be completed ({type(exc).__name__}).",
            )

        self._record(
            CATEGORY_AUTHENTICATION,
            "authenticate",
            result.success,
            result.reason,
            result.message,
            result.nonce_hex,
            device_id=resolved,
        )
        return result

    def apply_update(
        self,
        package_path: Path | str,
        *,
        health_check_ok: bool = True,
        require_authentication: bool = True,
    ) -> UpdateOutcome:
        """Verify and install an update after boot and authentication."""
        if self._trust_status != TRUSTED:
            reason = REASON_DEVICE_NOT_TRUSTED
            detail = "Updates require a trusted boot first."
            self._record(CATEGORY_UPDATE, "apply_update", False, reason, detail)
            return UpdateOutcome(False, reason, self._device_id, None, False, None)

        if require_authentication and not any(
            event.category == CATEGORY_AUTHENTICATION
            and event.success
            and event.device_id == self._device_id
            for event in self.events.all()
        ):
            reason = REASON_UPDATE_UNAUTHORIZED
            detail = "Updates require a successful device authentication."
            self._record(CATEGORY_UPDATE, "apply_update", False, reason, detail)
            return UpdateOutcome(False, reason, self._device_id, None, False, None)

        try:
            install = self._ota.install_update(
                package_path, health_check_ok=health_check_ok
            )
        except OTAError as exc:
            reason = "UPDATE_ERROR"
            detail = f"Update could not be applied ({type(exc).__name__})."
            self._record(CATEGORY_UPDATE, "apply_update", False, reason, detail)
            return UpdateOutcome(False, reason, self._device_id, None, False, None)

        self._record(
            CATEGORY_UPDATE,
            "apply_update",
            install.success,
            install.reason,
            (
                f"Update {install.installed_version} installed in slot "
                f"{install.installed_slot}."
                if install.success
                else f"Update rejected: {install.reason}."
            ),
        )
        return UpdateOutcome(
            success=install.success,
            reason=install.reason,
            device_id=self._device_id,
            active_slot=self._ota.state.active_slot,
            rolled_back=install.rolled_back,
            result=install,
        )

    # ------------------------------------------------------------------
    # Read-only and standalone operations used by the dashboard API.
    # These reuse module verification; they never modify artefacts.
    # ------------------------------------------------------------------

    def register_device(self, device_id: str | None = None) -> DeviceIdentityStatus:
        """Register a simulated device for identity and authentication."""
        if device_id is None:
            registered = self._puf.create_device()
            resolved = registered.metadata.device_id
            created_at = registered.metadata.created_at
        elif self._puf.is_registered(device_id):
            metadata = self._puf.get_metadata(device_id)
            resolved = metadata.device_id
            created_at = metadata.created_at
        else:
            registered = self._puf.create_device(device_id)
            resolved = registered.metadata.device_id
            created_at = registered.metadata.created_at

        auth_info = self._auth.register_device_for_authentication(resolved)
        self._device_id = resolved
        self._record(
            CATEGORY_IDENTITY,
            "register_device",
            True,
            REASON_DEVICE_REGISTERED,
            "Simulated device registered for identity and authentication.",
        )
        return DeviceIdentityStatus(
            device_id=resolved,
            registered=True,
            puf_verified=True,
            credential_derived=True,
            credential_fingerprint=auth_info.credential_fingerprint,
            created_at=created_at,
        )

    def get_identity_status(self, device_id: str | None = None) -> DeviceIdentityStatus:
        """Return public identity status without exposing credentials."""
        resolved = device_id or self._device_id
        if resolved is None or not self._puf.is_registered(resolved):
            return DeviceIdentityStatus(None, False, False, False, None, None)
        metadata: DeviceMetadata = self._puf.get_metadata(resolved)
        verified = self._puf.verify_device(resolved)
        fingerprint = self._auth.get_credential_fingerprint(resolved)
        return DeviceIdentityStatus(
            device_id=resolved,
            registered=True,
            puf_verified=verified,
            credential_derived=fingerprint is not None,
            credential_fingerprint=fingerprint,
            created_at=metadata.created_at,
        )

    def verify_bootloader(self) -> BootloaderStatus:
        """Standalone bootloader signature check (does not change trust)."""
        status = get_bootloader_status(
            self._boot_image,
            (
                self.config.bootloader_signature
                if self.config.bootloader_signature is not None
                else self._boot_image.with_suffix(".sig")
            ),
            self.config.bootloader_public_key or get_signing_public_key_path(),
        )
        self._record(
            CATEGORY_BOOT,
            STAGE_BOOTLOADER,
            status.trusted,
            status.reason,
            "Standalone bootloader verification requested.",
            status.image_sha256,
        )
        return status

    def verify_kernel(self) -> KernelStatus:
        """Standalone kernel signature check (does not change trust)."""
        status = get_kernel_status(
            self._kernel_image,
            (
                self.config.kernel_signature
                if self.config.kernel_signature is not None
                else self._kernel_image.with_suffix(".sig")
            ),
            self.config.kernel_public_key or get_kernel_public_key_path(),
        )
        self._record(
            CATEGORY_BOOT,
            STAGE_KERNEL,
            status.trusted,
            status.reason,
            "Standalone kernel verification requested.",
            status.image_sha256,
        )
        return status

    def verify_filesystem(self) -> FilesystemReport:
        """Standalone root filesystem integrity check (does not change trust)."""
        report = verify_filesystem_integrity(
            self.config.rootfs_path or get_rootfs_path(),
            self.config.rootfs_manifest_path or get_rootfs_manifest_path(),
            unexpected_policy=self.config.unexpected_file_policy,
        )
        self._record(
            CATEGORY_BOOT,
            STAGE_FILESYSTEM,
            report.trusted,
            report.reason,
            "Standalone filesystem integrity check requested.",
        )
        return report

    def verify_update(self, package_path: Path | str) -> PackageVerificationResult:
        """Verify an update package without installing it."""
        result = verify_update_package(
            package_path,
            self.config.update_public_key or get_update_public_key_path(),
            expected_target=self.config.target_device,
        )
        self._record(
            CATEGORY_UPDATE,
            "verify_package",
            result.trusted,
            result.reason,
            "Standalone update package verification requested.",
        )
        return result

    def get_ota_state(self) -> DeviceUpdateState:
        """Return the current simulated A/B slot state and history."""
        return self._ota.state

    def list_registered_devices(self) -> tuple[DeviceMetadata, ...]:
        """Return public metadata for registered simulated devices."""
        return tuple(self._puf.list_devices())
