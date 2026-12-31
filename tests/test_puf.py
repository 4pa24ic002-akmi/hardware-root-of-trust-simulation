"""Phase 1 tests: simulated PUF, device identity and credential derivation."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import HKDF_INFO_PREFIX, HKDF_SALT
from app.database.connection import connect
from app.modules.puf import (
    CREDENTIAL_LENGTH_BYTES,
    DEVICE_ID_PATTERN,
    DeviceAlreadyRegisteredError,
    DeviceMetadataError,
    DeviceNotFoundError,
    InvalidDeviceIdError,
    SimulatedPUFService,
    derive_credential,
    response_commitment,
    simulate_puf_response,
    validate_device_id,
)

KNOWN_ID = "SIM-DEV-0123456789abcdef"


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    """Give each test its own temporary SQLite database."""
    return tmp_path / "puf.db"


@pytest.fixture
def service(db_path: Path):
    """Yield a service backed by the per-test database."""
    with SimulatedPUFService(db_path) as instance:
        yield instance


def test_create_device(service: SimulatedPUFService, db_path: Path) -> None:
    """A new device gets a valid public ID, metadata and a 256-bit credential."""
    device = service.create_device()

    assert DEVICE_ID_PATTERN.fullmatch(device.metadata.device_id)
    assert device.metadata.created_at
    assert len(device.metadata.response_commitment) == 64
    assert len(device.credential) == CREDENTIAL_LENGTH_BYTES == 32
    assert service.is_registered(device.metadata.device_id)
    assert service.get_metadata(device.metadata.device_id) == device.metadata

    # The ID is persisted, so a second registry sees the same device.
    with SimulatedPUFService(db_path) as second_service:
        assert second_service.is_registered(device.metadata.device_id)


def test_create_device_with_explicit_id(service: SimulatedPUFService) -> None:
    """Callers may supply their own well-formed public device identifier."""
    device = service.create_device(KNOWN_ID)
    assert device.metadata.device_id == KNOWN_ID
    assert service.is_registered(KNOWN_ID)


def test_duplicate_device_rejected(service: SimulatedPUFService) -> None:
    """Registering the same identifier twice fails safely."""
    service.create_device(KNOWN_ID)
    with pytest.raises(DeviceAlreadyRegisteredError):
        service.create_device(KNOWN_ID)


def test_same_device_reproduces_response_after_restart(
    service: SimulatedPUFService, db_path: Path
) -> None:
    """Response and credential survive a fresh service (application restart)."""
    device = service.create_device()
    device_id = device.metadata.device_id
    response = service.reproduce_response(device_id)
    credential = service.derive_credential(device_id)

    with SimulatedPUFService(db_path) as restarted:
        assert restarted.reproduce_response(device_id) == response
        assert restarted.derive_credential(device_id) == credential
        assert restarted.get_metadata(device_id) == device.metadata
        assert restarted.verify_device(device_id) is True


def test_different_devices_have_different_responses(
    service: SimulatedPUFService,
) -> None:
    """Each simulated device has a distinct identity, response and credential."""
    first = service.create_device()
    second = service.create_device()

    assert first.metadata.device_id != second.metadata.device_id
    assert (
        service.reproduce_response(first.metadata.device_id)
        != service.reproduce_response(second.metadata.device_id)
    )
    assert first.credential != second.credential
    assert first.metadata.response_commitment != second.metadata.response_commitment


def test_credential_is_standard_hkdf_sha256(service: SimulatedPUFService) -> None:
    """Derivation matches HKDF-SHA256 and is domain-separated."""
    device = service.create_device(KNOWN_ID)
    response = simulate_puf_response(KNOWN_ID)
    derived = derive_credential(response, KNOWN_ID)

    assert derived == device.credential
    assert len(derived) == 32
    assert derived != response  # credential is not the raw simulated response
    assert derive_credential(response, KNOWN_ID) == derived

    # Independent HKDF-SHA256 construction using the same declared parameters.
    expected = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=HKDF_SALT,
        info=HKDF_INFO_PREFIX + b"device-credential|" + KNOWN_ID.encode("ascii"),
    ).derive(response)
    assert derived == expected

    # Different purposes must produce unrelated credentials (key separation).
    assert derive_credential(response, KNOWN_ID, purpose="auth-key") != derived


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        None,
        123,
        b"SIM-DEV-0123456789abcdef",
        "SIM-DEV-ABCDEF0123456789",
        "SIM-DEV-0123456789abcde",
        "SIM-DEV-0123456789abcdef0",
        "SIM-DEV_0123456789abcdef",
        "  SIM-DEV-0123456789abcdef",
        "../SIM-DEV-0123456789abcdef",
    ],
)
def test_invalid_device_identifiers(
    service: SimulatedPUFService, bad_id: object
) -> None:
    """Malformed identifiers are rejected everywhere without crashing."""
    with pytest.raises(InvalidDeviceIdError):
        validate_device_id(bad_id)  # type: ignore[arg-type]
    with pytest.raises(InvalidDeviceIdError):
        simulate_puf_response(bad_id)  # type: ignore[arg-type]
    with pytest.raises(InvalidDeviceIdError):
        service.reproduce_response(bad_id)  # type: ignore[arg-type]
    with pytest.raises(InvalidDeviceIdError):
        service.get_metadata(bad_id)  # type: ignore[arg-type]
    if bad_id is not None:  # None is the documented "generate an ID" signal.
        with pytest.raises(InvalidDeviceIdError):
            service.create_device(bad_id)  # type: ignore[arg-type]
    assert service.is_registered(bad_id) is False  # type: ignore[arg-type]
    assert service.verify_device(bad_id) is False  # type: ignore[arg-type]


def test_unknown_device(service: SimulatedPUFService) -> None:
    """Unregistered devices cannot produce responses or credentials."""
    with pytest.raises(DeviceNotFoundError):
        service.get_metadata(KNOWN_ID)
    with pytest.raises(DeviceNotFoundError):
        service.reproduce_response(KNOWN_ID)
    with pytest.raises(DeviceNotFoundError):
        service.derive_credential(KNOWN_ID)
    assert service.is_registered(KNOWN_ID) is False
    assert service.verify_device(KNOWN_ID) is False


def test_missing_device_metadata(service: SimulatedPUFService, db_path: Path) -> None:
    """An empty stored timestamp is detected as missing metadata."""
    device = service.create_device(KNOWN_ID)
    with connect(db_path) as connection:
        connection.execute(
            "UPDATE simulated_devices SET created_at = '' WHERE device_id = ?",
            (KNOWN_ID,),
        )

    with pytest.raises(DeviceMetadataError):
        service.get_metadata(device.metadata.device_id)
    with pytest.raises(DeviceMetadataError):
        service.reproduce_response(device.metadata.device_id)
    assert service.verify_device(device.metadata.device_id) is False


def test_corrupted_response_commitment(
    service: SimulatedPUFService, db_path: Path
) -> None:
    """A modified commitment is detected even when its format still looks valid."""
    device = service.create_device(KNOWN_ID)
    with connect(db_path) as connection:
        connection.execute(
            "UPDATE simulated_devices SET response_commitment = ? WHERE device_id = ?",
            ("0" * 64, KNOWN_ID),
        )

    # Format is valid, so metadata retrieval succeeds, but consistency fails.
    assert service.get_metadata(KNOWN_ID).response_commitment == "0" * 64
    with pytest.raises(DeviceMetadataError):
        service.reproduce_response(KNOWN_ID)
    with pytest.raises(DeviceMetadataError):
        service.derive_credential(KNOWN_ID)
    assert service.verify_device(KNOWN_ID) is False


def test_malformed_commitment(service: SimulatedPUFService, db_path: Path) -> None:
    """A non-hexadecimal commitment is reported as corrupted metadata."""
    service.create_device(KNOWN_ID)
    with connect(db_path) as connection:
        connection.execute(
            "UPDATE simulated_devices SET response_commitment = ? WHERE device_id = ?",
            ("not-a-sha256-hash", KNOWN_ID),
        )
    with pytest.raises(DeviceMetadataError):
        service.get_metadata(KNOWN_ID)


def test_secrets_are_not_written_to_database(
    service: SimulatedPUFService, db_path: Path
) -> None:
    """Only non-secret metadata is persisted in SQLite."""
    device = service.create_device(KNOWN_ID)
    response = service.reproduce_response(KNOWN_ID)
    db_bytes = Path(db_path).read_bytes()

    assert response.hex().encode("ascii") not in db_bytes
    assert response not in db_bytes
    assert device.credential.hex().encode("ascii") not in db_bytes
    assert device.credential not in db_bytes
    assert device.metadata.response_commitment.encode("ascii") in db_bytes


def test_minimal_database_schema(db_path: Path) -> None:
    """The database stores exactly three minimal metadata columns."""
    with SimulatedPUFService(db_path):
        with connect(db_path) as connection:
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(simulated_devices)")
            }
    assert columns == {"device_id", "created_at", "response_commitment"}


def test_secrets_are_not_logged(
    service: SimulatedPUFService, caplog: pytest.LogCaptureFixture
) -> None:
    """Normal INFO/DEBUG logs never include raw secrets or commitments."""
    with caplog.at_level(logging.DEBUG):
        device = service.create_device(KNOWN_ID)
        response = service.reproduce_response(KNOWN_ID)
        credential = service.derive_credential(KNOWN_ID)
        service.verify_device(KNOWN_ID)

    message = caplog.text
    assert response.hex() not in message
    assert credential.hex() not in message
    assert response_commitment(response) not in message
    assert device.metadata.response_commitment not in message
