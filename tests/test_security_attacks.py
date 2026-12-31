"""Phase 9 structured security attack simulation and validation.

Test identifiers match docs/security-test-plan.md and docs/security-test-report.md.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.api.services import DashboardConfig
from app.main import create_app
from app.modules.authentication import (
    AuthenticationService,
    REASON_CHALLENGE_EXPIRED,
    REASON_CHALLENGE_REPLAYED,
    REASON_INVALID_RESPONSE,
    REASON_UNREGISTERED_DEVICE,
    compute_response,
)
from app.modules.filesystem_integrity import (
    REASON_FILE_MODIFIED,
    TamperError as FilesystemTamperError,
    add_unexpected_file_for_test,
    create_sample_rootfs,
    create_trusted_manifest,
    verify_filesystem_integrity,
)
from app.modules.kernel_verification import get_kernel_status
from app.modules.ota import (
    OTAUpdater,
    REASON_DOWNGRADE_REJECTED,
    REASON_HEALTH_CHECK_FAILED,
    REASON_INCOMPATIBLE_TARGET,
    REASON_INVALID_SIGNATURE,
    REASON_UNSIGNED_PACKAGE,
    SlotStateError,
)
from app.modules.puf import SimulatedPUFService
from app.modules.secure_boot import get_bootloader_status
from tests.helpers import prepare_boot_assets, prepare_update_identity


@pytest.fixture
def env(assets: SimpleNamespace):
    """A fully prepared isolated dashboard and its temporary artefacts."""
    prepare_boot_assets(assets)
    prepare_update_identity(assets)
    config = DashboardConfig(
        puf_db_path=assets.tmp / "data" / "attack_puf.db",
        ota_state_path=assets.tmp / "data" / "attack_ota.json",
        bootloader_image=assets.boot_image,
        bootloader_private_key=assets.boot_private,
        bootloader_public_key=assets.boot_public,
        kernel_image=assets.kernel_image,
        kernel_private_key=assets.kernel_private,
        kernel_public_key=assets.kernel_public,
        rootfs_path=assets.rootfs,
        rootfs_manifest_path=assets.manifest,
        update_private_key=assets.ota_private,
        update_public_key=assets.ota_public,
        updates_dir=assets.updates_dir,
    )
    with TestClient(create_app(config)) as client:
        yield SimpleNamespace(assets=assets, client=client, config=config)


def _events(env: SimpleNamespace) -> list[dict]:
    return env.client.get("/api/events?limit=500").json()


def _has_event(env: SimpleNamespace, reason: str, success: bool = False) -> bool:
    return any(
        event["reason"] == reason and event["success"] is success
        for event in _events(env)
    )


def _trusted(env: SimpleNamespace) -> dict:
    boot = env.client.post("/api/boot/run").json()
    assert boot["success"] is True
    auth = env.client.post("/api/auth/request", json={}).json()
    assert auth["success"] is True
    return auth


def test_ST01_bootloader_modification(env: SimpleNamespace) -> None:
    """Tampered bootloader stops boot and records the signature failure."""
    env.client.post("/api/test/bootloader-tamper")
    result = env.client.post("/api/boot/run").json()

    assert result["success"] is False
    assert result["stopped_at"] == "bootloader"
    assert result["reason"] == "BOOTLOADER_VERIFICATION_FAILED"
    assert _has_event(env, REASON_INVALID_SIGNATURE)


def test_ST02_kernel_modification(env: SimpleNamespace) -> None:
    """Tampered kernel stops boot at the kernel stage."""
    env.client.post("/api/test/kernel-tamper")
    result = env.client.post("/api/boot/run").json()

    assert result["success"] is False
    assert result["stopped_at"] == "kernel"
    assert result["reason"] == "KERNEL_VERIFICATION_FAILED"
    assert _has_event(env, REASON_INVALID_SIGNATURE)


def test_ST03_root_filesystem_modification(env: SimpleNamespace) -> None:
    """Modified rootfs file marks the device untrusted and stops boot."""
    env.client.post("/api/test/filesystem-tamper")
    result = env.client.post("/api/boot/run").json()

    assert result["success"] is False
    assert result["stopped_at"] == "filesystem"
    assert result["reason"] == "FILESYSTEM_INTEGRITY_FAILED"
    assert env.client.get("/api/status").json()["trust_status"] == "UNTRUSTED"
    assert _has_event(env, REASON_FILE_MODIFIED)


def test_ST04_unsigned_ota_package(env: SimpleNamespace) -> None:
    """An unsigned package is rejected without changing the active slot."""
    _trusted(env)
    result = env.client.post("/api/test/unsigned-update").json()

    assert result["success"] is False
    assert result["reason"] == REASON_UNSIGNED_PACKAGE
    assert env.client.get("/api/ota/status").json()["active_slot"] == "A"
    assert _has_event(env, REASON_UNSIGNED_PACKAGE)


def test_ST05_modified_ota_package(env: SimpleNamespace) -> None:
    """A tampered signed package is rejected before installation."""
    _trusted(env)
    result = env.client.post("/api/test/invalid-update").json()

    assert result["success"] is False
    assert result["reason"] == REASON_INVALID_SIGNATURE
    assert env.client.get("/api/ota/status").json()["active_slot"] == "A"
    assert _has_event(env, REASON_INVALID_SIGNATURE)


def test_ST06_incompatible_platform(env: SimpleNamespace) -> None:
    """A validly signed package for another platform is rejected."""
    _trusted(env)
    result = env.client.post("/api/test/incompatible-update").json()

    assert result["success"] is False
    assert result["reason"] == REASON_INCOMPATIBLE_TARGET
    assert env.client.get("/api/ota/status").json()["active_slot"] == "A"
    assert _has_event(env, REASON_INCOMPATIBLE_TARGET)


def test_ST07_failed_update_health_check(env: SimpleNamespace) -> None:
    """A failed health check rolls back to the previously working slot."""
    _trusted(env)
    result = env.client.post("/api/test/health-failure").json()

    assert result["success"] is False
    assert result["reason"] == REASON_HEALTH_CHECK_FAILED
    assert result["rolled_back"] is True
    assert env.client.get("/api/ota/status").json()["active_slot"] == "A"
    assert _has_event(env, REASON_HEALTH_CHECK_FAILED)


def test_ST08_unauthorized_authentication(env: SimpleNamespace) -> None:
    """An unregistered device cannot authenticate."""
    assert env.client.post("/api/boot/run").json()["success"] is True
    result = env.client.post("/api/test/unregistered-auth").json()

    assert result["success"] is False
    assert result["reason"] == REASON_UNREGISTERED_DEVICE
    history = env.client.get("/api/auth/history").json()
    assert any(not event["success"] for event in history)


def test_ST09_invalid_challenge_response(assets: SimpleNamespace) -> None:
    """A modified HMAC response is rejected and recorded in auth history."""
    db_path = assets.tmp / "data" / "attack_auth.db"
    with SimulatedPUFService(db_path=db_path) as puf:
        service = AuthenticationService(db_path=db_path, puf_service=puf)
        device = service.register_device_for_authentication()
        challenge = service.create_challenge(device.device_id)
        response = service.generate_device_response(device.device_id, challenge.nonce_hex)
        bad = ("0" if response[0] != "0" else "1") + response[1:]
        result = service.verify_device_response(
            device.device_id, challenge.nonce_hex, bad
        )
        assert result.success is False
        assert result.reason == REASON_INVALID_RESPONSE
        assert any(
            not event.success for event in service.get_authentication_history()
        )
        service.close()


def test_ST10_replayed_challenge(assets: SimpleNamespace) -> None:
    """A consumed nonce cannot be used a second time."""
    db_path = assets.tmp / "data" / "attack_replay.db"
    with SimulatedPUFService(db_path=db_path) as puf:
        service = AuthenticationService(db_path=db_path, puf_service=puf)
        device = service.register_device_for_authentication()
        challenge = service.create_challenge(device.device_id)
        response = service.generate_device_response(device.device_id, challenge.nonce_hex)

        first = service.verify_device_response(
            device.device_id, challenge.nonce_hex, response
        )
        second = service.verify_device_response(
            device.device_id, challenge.nonce_hex, response
        )
        assert first.success is True
        assert second.success is False
        assert second.reason == REASON_CHALLENGE_REPLAYED
        service.close()


def test_ST11_expired_challenge(assets: SimpleNamespace) -> None:
    """A correct response for an expired nonce is rejected."""
    db_path = assets.tmp / "data" / "attack_expiry.db"
    with SimulatedPUFService(db_path=db_path) as puf:
        service = AuthenticationService(db_path=db_path, puf_service=puf)
        device = service.register_device_for_authentication()
        issued = 1000.0
        challenge = service.create_challenge(device.device_id, now=issued)
        response = service.generate_device_response(device.device_id, challenge.nonce_hex)
        result = service.verify_device_response(
            device.device_id,
            challenge.nonce_hex,
            response,
            now=issued + service.ttl_seconds + 1,
        )
        assert result.success is False
        assert result.reason == REASON_CHALLENGE_EXPIRED
        service.close()


def test_ST12_secret_exposure_via_api(env: SimpleNamespace) -> None:
    """Public API responses contain no private keys or authentication secrets."""
    auth = _trusted(env)
    with SimulatedPUFService(db_path=env.config.puf_db_path) as puf:
        credential = puf.derive_credential(
            auth["device_id"], purpose="device-authentication"
        )
    response = compute_response(credential, auth["device_id"], auth["nonce_hex"])

    texts = [
        env.client.get(endpoint).text
        for endpoint in (
            "/", "/api/status", "/api/devices/identity", "/api/boot/status",
            "/api/ota/status", "/api/ota/packages", "/api/events",
            "/api/auth/history", "/openapi.json",
        )
    ]
    combined = "\n".join(texts)
    assert "PRIVATE KEY" not in combined
    assert env.assets.boot_private.read_text(encoding="ascii") not in combined
    assert env.assets.ota_private.read_text(encoding="ascii") not in combined
    assert credential.hex() not in combined
    assert response not in combined


def test_ST13_malformed_inputs(env: SimpleNamespace) -> None:
    """Invalid request data is rejected with HTTP 422."""
    client = env.client
    assert client.post("/api/devices/register", json={"device_id": "../etc"}).status_code == 422
    assert client.post("/api/auth/request", json={"device_id": "bad"}).status_code == 422
    assert client.post("/api/ota/install", json={"package_id": "../../secret"}).status_code == 422
    assert client.post("/api/ota/verify", json={"package_id": "ok", "extra": 1}).status_code == 422
    assert client.get("/api/events?limit=-1").status_code == 422
    assert client.get("/api/events?limit=9999").status_code == 422


def test_ST14_missing_files_and_invalid_state(env: SimpleNamespace) -> None:
    """Missing files and corrupted trusted state fail closed without crashing."""
    assets = env.assets

    assets.boot_image.unlink()
    assert get_bootloader_status(
        assets.boot_image, assets.boot_signature, assets.boot_public
    ).trusted is False
    assert env.client.get("/api/boot/bootloader").json()["trusted"] is False

    assets.manifest.write_text('{"files": {}}', encoding="utf-8")
    report = verify_filesystem_integrity(assets.rootfs, assets.manifest)
    assert report.trusted is False

    assets.ota_state.write_text("{invalid", encoding="utf-8")
    with pytest.raises(SlotStateError):
        OTAUpdater(assets.ota_state, update_public_key=assets.ota_public)


def test_ST15_repeated_requests(env: SimpleNamespace) -> None:
    """Repeated boot/auth/install requests stay consistent and single-use."""
    for _ in range(3):
        assert env.client.post("/api/boot/run").json()["success"] is True

    nonces = []
    for _ in range(3):
        result = env.client.post("/api/auth/request", json={}).json()
        assert result["success"] is True
        nonces.append(result["nonce_hex"])
    assert len(set(nonces)) == 3

    package_id = env.client.post("/api/ota/packages").json()["package_id"]
    first = env.client.post(
        "/api/ota/install", json={"package_id": package_id}
    ).json()
    second = env.client.post(
        "/api/ota/install", json={"package_id": package_id}
    ).json()
    assert first["success"] is True
    assert second["success"] is False
    assert second["reason"] == REASON_DOWNGRADE_REJECTED
    assert env.client.get("/api/ota/status").json()["active_slot"] == "B"


def test_ST16_path_traversal_and_unsafe_access(env: SimpleNamespace) -> None:
    """Traversal inputs are rejected and no file outside the simulation is touched."""
    assets = env.assets
    with pytest.raises(FilesystemTamperError):
        add_unexpected_file_for_test(assets.rootfs, "../outside.txt")
    with pytest.raises(FilesystemTamperError):
        from app.modules.filesystem_integrity import tamper_rootfs_file_for_test

        tamper_rootfs_file_for_test(assets.rootfs, "../outside.txt")
    assert not (assets.rootfs.parent / "outside.txt").exists()
    assert env.client.post(
        "/api/ota/install", json={"package_id": "../outside"}
    ).status_code == 422


def test_ST17_secret_handling_in_logs(
    env: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Attack flows never log private keys, credentials or HMAC responses."""
    with caplog.at_level(logging.DEBUG):
        auth = _trusted(env)
        env.client.post("/api/test/invalid-update")
        env.client.post("/api/test/unregistered-auth")
        env.client.post("/api/boot/run")

    with SimulatedPUFService(db_path=env.config.puf_db_path) as puf:
        credential = puf.derive_credential(
            auth["device_id"], purpose="device-authentication"
        )
    response = compute_response(credential, auth["device_id"], auth["nonce_hex"])
    text = caplog.text
    assert "PRIVATE KEY" not in text
    assert credential.hex() not in text
    assert response not in text


def test_ST18_negative_baseline(env: SimpleNamespace) -> None:
    """After attacks, reset restores trusted boot and valid updates still work."""
    env.client.post("/api/test/bootloader-tamper")
    assert env.client.post("/api/boot/run").json()["success"] is False

    reset = env.client.post("/api/test/reset").json()
    assert reset["reset"] is True
    assert env.client.post("/api/boot/run").json()["success"] is True

    auth = env.client.post("/api/auth/request", json={}).json()
    assert auth["success"] is True
    package_id = env.client.post("/api/ota/packages").json()["package_id"]
    installed = env.client.post(
        "/api/ota/install", json={"package_id": package_id}
    ).json()
    assert installed["success"] is True
