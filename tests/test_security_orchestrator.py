"""Phase 7 end-to-end tests for the integrated device security lifecycle."""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

import pytest

from app.config import DEFAULT_TARGET_DEVICE
from app.core import (
    CATEGORY_AUTHENTICATION,
    CATEGORY_BOOT,
    CATEGORY_IDENTITY,
    CATEGORY_UPDATE,
    DeviceSecurityOrchestrator,
    OrchestratorConfig,
    REASON_DEVICE_NOT_TRUSTED,
    REASON_IDENTITY_ESTABLISHED,
    REASON_UPDATE_UNAUTHORIZED,
    TRUSTED,
    UNTRUSTED,
    format_security_events,
)
from app.core.boot_workflow import (
    REASON_BOOTLOADER_FAILED,
    REASON_FILESYSTEM_FAILED,
    REASON_KERNEL_FAILED,
    STAGE_BOOTLOADER,
    STAGE_FILESYSTEM,
    STAGE_KERNEL,
    STAGE_WORKFLOW,
)
from app.modules.authentication import (
    AUTHENTICATED,
    REASON_UNREGISTERED_DEVICE,
    compute_response,
)
from app.modules.filesystem_integrity import tamper_rootfs_file_for_test
from app.modules.kernel_verification import tamper_kernel_for_test
from app.modules.ota import (
    REASON_HEALTH_CHECK_FAILED,
    REASON_INVALID_SIGNATURE,
    REASON_UPDATE_APPLIED,
    OTAUpdater,
    restore_package_from_backup,
    tamper_package_for_test,
)
from app.modules.puf import SimulatedPUFService
from app.modules.secure_boot import tamper_bootloader_for_test
from tests.helpers import (
    make_signed_package,
    prepare_boot_assets,
    prepare_update_identity,
)


@pytest.fixture
def env(assets: SimpleNamespace) -> SimpleNamespace:
    """Prepare every module's assets in isolated temporary paths."""
    prepare_boot_assets(assets)
    prepare_update_identity(assets)
    return assets


def _config(env: SimpleNamespace, **overrides) -> OrchestratorConfig:
    values = dict(
        puf_db_path=env.tmp / "data" / "puf.db",
        bootloader_image=env.boot_image,
        bootloader_signature=env.boot_signature,
        bootloader_public_key=env.boot_public,
        kernel_image=env.kernel_image,
        kernel_signature=env.kernel_signature,
        kernel_public_key=env.kernel_public,
        rootfs_path=env.rootfs,
        rootfs_manifest_path=env.manifest,
        update_public_key=env.ota_public,
        ota_state_path=env.ota_state,
        target_device=DEFAULT_TARGET_DEVICE,
    )
    values.update(overrides)
    return OrchestratorConfig(**values)


def _orchestrator(env: SimpleNamespace, **overrides) -> DeviceSecurityOrchestrator:
    return DeviceSecurityOrchestrator(_config(env, **overrides))


def _active_slot(env: SimpleNamespace) -> str:
    return OTAUpdater(
        env.ota_state, update_public_key=env.ota_public, target_device=DEFAULT_TARGET_DEVICE
    ).state.active_slot


def test_completely_trusted_device(env: SimpleNamespace) -> None:
    """Identity plus all three boot stages pass, and events are complete."""
    with _orchestrator(env) as device:
        outcome = device.boot()

        assert outcome.success is True
        assert outcome.trust_status == TRUSTED
        assert outcome.stopped_at is None
        assert outcome.device_id is not None
        assert outcome.report is not None
        assert [e.stage for e in outcome.report.events] == [
            STAGE_BOOTLOADER,
            STAGE_KERNEL,
            STAGE_FILESYSTEM,
            STAGE_WORKFLOW,
        ]

        events = device.get_security_events()
        assert len(events) == 6
        assert events[0].category == CATEGORY_IDENTITY
        assert events[0].reason == REASON_IDENTITY_ESTABLISHED
        assert len([e for e in events if e.category == CATEGORY_BOOT]) == 4
        for event in events:
            assert event.device_id == outcome.device_id
            assert datetime.fromisoformat(event.timestamp)
            assert event.reason
        assert REASON_IDENTITY_ESTABLISHED in format_security_events(events)


def test_bootloader_tampering_stops_boot(env: SimpleNamespace) -> None:
    """A modified bootloader stops boot before later stages and gates lifecycle."""
    tamper_bootloader_for_test(env.boot_image, mode="append")
    with _orchestrator(env) as device:
        outcome = device.boot()

        assert outcome.success is False
        assert outcome.trust_status == UNTRUSTED
        assert outcome.stopped_at == STAGE_BOOTLOADER
        assert outcome.reason == REASON_BOOTLOADER_FAILED
        assert device.authenticate_device().reason == REASON_DEVICE_NOT_TRUSTED
        assert device.apply_update("unused.json").reason == REASON_DEVICE_NOT_TRUSTED


def test_kernel_tampering_stops_boot(env: SimpleNamespace) -> None:
    """A modified kernel stops boot at the kernel stage."""
    tamper_kernel_for_test(env.kernel_image, mode="append")
    with _orchestrator(env) as device:
        outcome = device.boot()

        assert outcome.success is False
        assert outcome.stopped_at == STAGE_KERNEL
        assert outcome.reason == REASON_KERNEL_FAILED
        assert device.trust_status == UNTRUSTED
        assert not any(e.category == CATEGORY_UPDATE for e in device.get_security_events())


def test_filesystem_tampering_marks_device_untrusted(env: SimpleNamespace) -> None:
    """A modified filesystem file marks the device untrusted and stops boot."""
    tamper_rootfs_file_for_test(env.rootfs, "system_config.txt")
    with _orchestrator(env) as device:
        outcome = device.boot()

        assert outcome.success is False
        assert outcome.stopped_at == STAGE_FILESYSTEM
        assert outcome.reason == REASON_FILESYSTEM_FAILED
        assert device.trust_status == UNTRUSTED
        assert device.authenticate_device().success is False


def test_valid_ota_update(env: SimpleNamespace) -> None:
    """An authenticated trusted device can install a valid signed update."""
    package = make_signed_package(env, "1.1.0")
    with _orchestrator(env) as device:
        assert device.boot().success is True
        assert device.authenticate_device().success is True

        outcome = device.apply_update(package)

        assert outcome.success is True
        assert outcome.reason == REASON_UPDATE_APPLIED
        assert outcome.active_slot == "B"
        assert outcome.rolled_back is False
        assert _active_slot(env) == "B"
        assert any(e.category == CATEGORY_UPDATE and e.success for e in device.get_security_events())


def test_invalid_ota_update(env: SimpleNamespace) -> None:
    """A tampered package is rejected without changing firmware slots."""
    package = make_signed_package(env, "1.1.0")
    tamper_package_for_test(package, mode="payload")
    try:
        with _orchestrator(env) as device:
            assert device.boot().success is True
            assert device.authenticate_device().success is True

            outcome = device.apply_update(package)

            assert outcome.success is False
            assert outcome.reason == REASON_INVALID_SIGNATURE
            assert outcome.rolled_back is False
            assert _active_slot(env) == "A"
            assert any(
                e.category == CATEGORY_UPDATE and not e.success
                for e in device.get_security_events()
            )
    finally:
        restore_package_from_backup(package)


def test_rollback_after_update_failure(env: SimpleNamespace) -> None:
    """A failed health check rolls back to the previously working slot."""
    package = make_signed_package(env, "1.1.0")
    with _orchestrator(env) as device:
        assert device.boot().success is True
        assert device.authenticate_device().success is True

        outcome = device.apply_update(package, health_check_ok=False)

        assert outcome.success is False
        assert outcome.reason == REASON_HEALTH_CHECK_FAILED
        assert outcome.rolled_back is True
        assert outcome.active_slot == "A"
        assert _active_slot(env) == "A"


def test_successful_device_authentication(env: SimpleNamespace) -> None:
    """A trusted registered device authenticates with challenge-response."""
    with _orchestrator(env) as device:
        assert device.boot().success is True
        result = device.authenticate_device()

        assert result.success is True
        assert result.reason == AUTHENTICATED
        auth_events = [e for e in device.get_security_events() if e.category == CATEGORY_AUTHENTICATION]
        assert len(auth_events) == 1
        assert auth_events[0].success is True


def test_unauthorized_device_authentication(env: SimpleNamespace) -> None:
    """An unregistered device cannot authenticate and the failure is recorded."""
    unknown_id = "SIM-DEV-ffffffffffffffff"
    with _orchestrator(env) as device:
        assert device.boot().success is True
        result = device.authenticate_device(unknown_id)

        assert result.success is False
        assert result.reason == REASON_UNREGISTERED_DEVICE
        auth_events = [e for e in device.get_security_events() if e.category == CATEGORY_AUTHENTICATION]
        assert len(auth_events) == 1
        assert auth_events[0].success is False
        assert auth_events[0].device_id == unknown_id


def test_update_requires_authentication(env: SimpleNamespace) -> None:
    """A trusted device must authenticate before an update is allowed."""
    package = make_signed_package(env, "1.1.0")
    with _orchestrator(env) as device:
        assert device.boot().success is True

        outcome = device.apply_update(package)

        assert outcome.success is False
        assert outcome.reason == REASON_UPDATE_UNAUTHORIZED
        assert _active_slot(env) == "A"


def test_no_secrets_in_central_events(env: SimpleNamespace) -> None:
    """Central events never contain the authentication credential or response."""
    with _orchestrator(env) as device:
        assert device.boot().success is True
        auth = device.authenticate_device()
        events_repr = repr(device.get_security_events())

        with SimulatedPUFService(db_path=env.tmp / "data" / "puf.db") as puf:
            credential = puf.derive_credential(
                device.device_id, purpose="device-authentication"  # type: ignore[arg-type]
            )
        response = compute_response(credential, device.device_id, auth.nonce_hex)  # type: ignore[arg-type]

        assert credential.hex() not in events_repr
        assert response not in events_repr
        assert "PRIVATE KEY" not in events_repr
