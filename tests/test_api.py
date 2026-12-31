"""Phase 8 tests: FastAPI dashboard endpoints and controlled demonstrations."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.api.services import DashboardConfig
from app.modules.authentication import compute_response
from app.modules.puf import SimulatedPUFService

STATIC_DIR = Path(__file__).resolve().parent.parent / "app" / "static"


@pytest.fixture
def client(assets: SimpleNamespace):
    """An isolated dashboard app backed by temporary artefacts."""
    config = DashboardConfig(
        puf_db_path=assets.tmp / "data" / "api_puf.db",
        ota_state_path=assets.tmp / "data" / "api_ota.json",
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
    app = create_app(config)
    with TestClient(app) as test_client:
        yield test_client


def _boot_and_auth(client: TestClient) -> dict:
    boot = client.post("/api/boot/run").json()
    assert boot["success"] is True
    auth = client.post("/api/auth/request", json={}).json()
    assert auth["success"] is True
    return auth


def test_dashboard_loads(client: TestClient) -> None:
    """The HTML page and static assets are served."""
    response = client.get("/")
    assert response.status_code == 200
    assert "Security Dashboard" in response.text
    assert "Trusted Boot" in response.text
    assert "Security Testing" in response.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_initial_overview(client: TestClient) -> None:
    """Overview reflects real backend state, not hardcoded indicators."""
    data = client.get("/api/status").json()
    assert data["total_devices"] == 0
    assert data["trusted_devices"] == 0
    assert data["untrusted_devices"] == 0
    assert data["trust_status"] == "UNKNOWN"
    assert data["latest_events"] == []
    assert "simulation" in data["simulation_notice"].lower()


def test_device_registration_and_identity(client: TestClient) -> None:
    """Registration returns public identity data and no credentials."""
    response = client.post("/api/devices/register", json={})
    assert response.status_code == 201
    registered = response.json()
    assert registered["device_id"].startswith("SIM-DEV-")
    assert registered["registered"] is True
    assert "credential" not in registered
    assert len(registered["credential_fingerprint"]) == 64

    identity = client.get("/api/devices/identity").json()
    assert identity["device_id"] == registered["device_id"]
    assert identity["puf_verified"] is True
    assert identity["credential_derived"] is True
    assert datetime.fromisoformat(identity["created_at"])


def test_invalid_requests(client: TestClient) -> None:
    """Bad input is rejected with 422 and unknown packages with 404."""
    assert client.post("/api/devices/register", json={"device_id": "BAD"}).status_code == 422
    assert client.post("/api/auth/request", json={"device_id": "nope"}).status_code == 422
    assert client.post(
        "/api/ota/install", json={"package_id": "../secret"}
    ).status_code == 422
    assert client.post(
        "/api/ota/verify", json={"package_id": "x", "extra": 1}
    ).status_code == 422
    assert client.get("/api/events?limit=0").status_code == 422
    assert client.post(
        "/api/ota/install", json={"package_id": "DASH-999"}
    ).status_code == 404


def test_full_boot_and_stage_endpoints(client: TestClient) -> None:
    """Full boot and individual verification stages report real results."""
    boot = client.post("/api/boot/run").json()
    assert boot["success"] is True
    assert boot["trust_status"] == "TRUSTED"
    assert boot["stopped_at"] is None
    assert all(
        stage["trusted"] is True for stage in boot["stages"].values()
    )

    stage_status = client.get("/api/boot/status").json()
    assert set(stage_status) == {"bootloader", "kernel", "filesystem"}
    assert all(item["trusted"] is True for item in stage_status.values())

    for endpoint in ("/api/boot/bootloader", "/api/boot/kernel", "/api/boot/filesystem"):
        assert client.get(endpoint).json()["trusted"] is True


def test_ota_lifecycle(client: TestClient) -> None:
    """A signed package is verified and installed through the API."""
    _boot_and_auth(client)
    created = client.post("/api/ota/packages").json()
    assert created["signature_trusted"] is True
    package_id = created["package_id"]

    verified = client.post("/api/ota/verify", json={"package_id": package_id}).json()
    assert verified["trusted"] is True
    assert verified["reason"] == "SIGNATURE_VALID"

    installed = client.post(
        "/api/ota/install", json={"package_id": package_id}
    ).json()
    assert installed["success"] is True
    assert installed["active_slot"] == "B"

    status = client.get("/api/ota/status").json()
    assert status["active_slot"] == "B"
    assert status["installed_version"] == created["version"]
    assert len(status["history"]) >= 2


def test_invalid_update_and_rollback(client: TestClient) -> None:
    """Controlled tests reject a bad update and roll back after failure."""
    _boot_and_auth(client)

    bad = client.post("/api/test/invalid-update").json()
    assert bad["success"] is False
    assert bad["reason"] == "SIGNATURE_INVALID"
    assert client.get("/api/ota/status").json()["active_slot"] == "A"

    failed = client.post("/api/test/health-failure").json()
    assert failed["success"] is False
    assert failed["reason"] == "HEALTH_CHECK_FAILED"
    assert failed["rolled_back"] is True
    assert client.get("/api/ota/status").json()["last_rollback"] is True


def test_authentication_success_and_unauthorized(client: TestClient) -> None:
    """Registered and unregistered authentication outcomes are reported."""
    boot = client.post("/api/boot/run").json()
    assert boot["success"] is True

    allowed = client.post("/api/auth/request", json={}).json()
    assert allowed["success"] is True
    assert allowed["reason"] == "AUTHENTICATED"

    denied = client.post("/api/test/unregistered-auth").json()
    assert denied["success"] is False
    assert denied["reason"] == "UNREGISTERED_DEVICE"

    history = client.get("/api/auth/history").json()
    assert len(history) == 2
    assert [event["success"] for event in history] == [True, False]


def test_tampering_detection_and_reset(client: TestClient) -> None:
    """Controlled tampering stops boot; reset restores a trusted boot."""
    client.post("/api/test/bootloader-tamper")
    stopped = client.post("/api/boot/run").json()
    assert stopped["success"] is False
    assert stopped["stopped_at"] == "bootloader"

    reset = client.post("/api/test/reset").json()
    assert reset["reset"] is True
    assert "bootloader" in reset["restored"]
    assert client.post("/api/boot/run").json()["success"] is True


def test_events_include_timestamps_and_device_ids(client: TestClient) -> None:
    """Central events are timestamped and attributed to a device."""
    _boot_and_auth(client)
    events = client.get("/api/events").json()
    assert len(events) >= 6
    for event in events:
        assert datetime.fromisoformat(event["timestamp"])
        assert event["device_id"] is not None
        assert event["category"] in {"identity", "boot", "authentication", "update", "lifecycle"}
        assert event["reason"]


def test_no_secrets_exposed_by_api(client: TestClient, assets: SimpleNamespace) -> None:
    """Responses never include credentials, private keys or HMAC responses."""
    auth = _boot_and_auth(client)
    with SimulatedPUFService(db_path=assets.tmp / "data" / "api_puf.db") as puf:
        credential = puf.derive_credential(
            auth["device_id"], purpose="device-authentication"
        )
    response = compute_response(credential, auth["device_id"], auth["nonce_hex"])

    texts = []
    for endpoint in (
        "/api/status", "/api/devices/identity", "/api/ota/status",
        "/api/ota/packages", "/api/events", "/api/auth/history",
    ):
        texts.append(client.get(endpoint).text)
    combined = "\n".join(texts)
    assert credential.hex() not in combined
    assert response not in combined
    assert "PRIVATE KEY" not in combined


def test_frontend_controls_reference_live_endpoints(client: TestClient) -> None:
    """Dashboard buttons are wired to endpoints that actually respond."""
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    endpoints = [
        "/api/boot/run", "/api/boot/status", "/api/auth/request",
        "/api/ota/packages", "/api/ota/status", "/api/test/reset",
        "/api/test/bootloader-tamper", "/api/test/unregistered-auth",
    ]
    for endpoint in endpoints:
        assert endpoint in js
    for button_id in (
        "boot-btn", "auth-btn", "create-package", "install-package",
        "test-bootloader", "test-invalid-update", "reset-btn", "events-body",
    ):
        assert f'id="{button_id}"' in html
    assert client.get("/api/boot/status").status_code == 200
    assert client.get("/api/ota/status").status_code == 200
