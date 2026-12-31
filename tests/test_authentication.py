"""Phase 6 tests: device challenge-response authentication."""

from __future__ import annotations

import logging
import secrets
from types import SimpleNamespace

import pytest

from app.modules.authentication import (
    AUTHENTICATED,
    AuthenticationService,
    DeviceNotRegisteredError,
    REASON_CHALLENGE_DEVICE_MISMATCH,
    REASON_CHALLENGE_EXPIRED,
    REASON_CHALLENGE_REPLAYED,
    REASON_CHALLENGE_UNKNOWN,
    REASON_INVALID_DEVICE_ID,
    REASON_INVALID_RESPONSE,
    REASON_UNREGISTERED_DEVICE,
    compute_response,
    format_authentication_history,
    is_valid_nonce,
    reject_replayed_challenge,
)
from app.modules.puf import SimulatedPUFService


@pytest.fixture
def auth(assets: SimpleNamespace):
    """A service with one registered simulated device."""
    with AuthenticationService(db_path=assets.tmp / "data" / "auth.db") as service:
        registration = service.register_device_for_authentication()
        yield service, registration


def _authenticate(service: AuthenticationService, device_id: str, *, now=None):
    challenge = service.create_challenge(device_id, now=now)
    response = service.generate_device_response(device_id, challenge.nonce_hex)
    return challenge, service.verify_device_response(
        device_id, challenge.nonce_hex, response, now=now
    )


def test_registered_device_authenticates_successfully(auth) -> None:
    """A registered device produces the expected HMAC response."""
    service, registration = auth
    challenge, result = _authenticate(service, registration.device_id)

    assert result.success is True
    assert result.reason == AUTHENTICATED
    assert result.device_id == registration.device_id
    assert result.nonce_hex == challenge.nonce_hex
    assert len(challenge.nonce_hex) == 64
    assert is_valid_nonce(challenge.nonce_hex)
    assert len(service.get_authentication_history()) == 1
    assert service.get_authentication_history()[0].success is True


def test_unregistered_device_rejected(auth) -> None:
    """An unknown device cannot authenticate or be registered for auth."""
    service, _ = auth
    unknown_id = "SIM-DEV-ffffffffffffffff"
    random_nonce = secrets.token_hex(32)

    result = service.verify_device_response(unknown_id, random_nonce, "0" * 64)
    assert result.success is False
    assert result.reason == REASON_UNREGISTERED_DEVICE

    with pytest.raises(DeviceNotRegisteredError):
        service.register_device_for_authentication(unknown_id)


def test_invalid_response_rejected(auth) -> None:
    """A modified HMAC response is rejected with constant-time comparison."""
    service, registration = auth
    challenge = service.create_challenge(registration.device_id)
    response = service.generate_device_response(registration.device_id, challenge.nonce_hex)
    tampered = ("0" if response[0] != "0" else "1") + response[1:]

    result = service.verify_device_response(
        registration.device_id, challenge.nonce_hex, tampered
    )
    assert result.success is False
    assert result.reason == REASON_INVALID_RESPONSE


def test_expired_challenge_rejected(auth) -> None:
    """A challenge used after its TTL is rejected even with a correct response."""
    service, registration = auth
    issued_at = 1000.0
    challenge = service.create_challenge(registration.device_id, now=issued_at)
    response = service.generate_device_response(registration.device_id, challenge.nonce_hex)

    result = service.verify_device_response(
        registration.device_id,
        challenge.nonce_hex,
        response,
        now=issued_at + service.ttl_seconds + 1,
    )
    assert result.success is False
    assert result.reason == REASON_CHALLENGE_EXPIRED


def test_replayed_challenge_rejected(auth) -> None:
    """A consumed nonce cannot be used a second time."""
    service, registration = auth
    challenge = service.create_challenge(registration.device_id)
    response = service.generate_device_response(registration.device_id, challenge.nonce_hex)

    first = service.verify_device_response(
        registration.device_id, challenge.nonce_hex, response
    )
    second = service.verify_device_response(
        registration.device_id, challenge.nonce_hex, response
    )

    assert first.success is True
    assert second.success is False
    assert second.reason == REASON_CHALLENGE_REPLAYED
    assert service.reject_replayed_challenge(challenge.nonce_hex) is True
    assert reject_replayed_challenge(service._challenges, challenge.nonce_hex) is True


def test_incorrect_device_identifier_rejected(auth) -> None:
    """Malformed IDs and mismatched device/challenge pairs are rejected."""
    service, registration = auth

    malformed = service.verify_device_response("not-a-device", secrets.token_hex(32), "0" * 64)
    assert malformed.success is False
    assert malformed.reason == REASON_INVALID_DEVICE_ID

    other = service.register_device_for_authentication()
    challenge = service.create_challenge(registration.device_id)
    response = service.generate_device_response(registration.device_id, challenge.nonce_hex)
    mismatch = service.verify_device_response(
        other.device_id, challenge.nonce_hex, response
    )
    assert mismatch.reason == REASON_CHALLENGE_DEVICE_MISMATCH


def test_unknown_challenge_rejected(auth) -> None:
    """An unknown nonce is rejected without crashing."""
    service, registration = auth

    result = service.verify_device_response(
        registration.device_id, secrets.token_hex(32), "0" * 64
    )
    assert result.success is False
    assert result.reason == REASON_CHALLENGE_UNKNOWN


def test_challenges_are_fresh(auth) -> None:
    """Each challenge uses a new CSPRNG nonce."""
    service, registration = auth
    first = service.create_challenge(registration.device_id)
    second = service.create_challenge(registration.device_id)

    assert first.nonce_hex != second.nonce_hex
    assert is_valid_nonce(first.nonce_hex) and is_valid_nonce(second.nonce_hex)


def test_authentication_credential_is_purpose_separated(auth, assets: SimpleNamespace) -> None:
    """A response computed with another credential purpose is rejected."""
    service, registration = auth
    with SimulatedPUFService(db_path=assets.tmp / "data" / "auth.db") as puf:
        wrong_credential = puf.derive_credential(
            registration.device_id, purpose="device-credential"
        )

    challenge = service.create_challenge(registration.device_id)
    wrong_response = compute_response(
        wrong_credential, registration.device_id, challenge.nonce_hex
    )
    result = service.verify_device_response(
        registration.device_id, challenge.nonce_hex, wrong_response
    )
    assert result.reason == REASON_INVALID_RESPONSE


def test_no_secrets_in_logs_or_history(
    auth, assets: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Credentials and responses never appear in logs or history records."""
    service, registration = auth
    with caplog.at_level(logging.DEBUG):
        challenge = service.create_challenge(registration.device_id)
        response = service.generate_device_response(registration.device_id, challenge.nonce_hex)
        service.verify_device_response(
            registration.device_id, challenge.nonce_hex, response
        )

    with SimulatedPUFService(db_path=assets.tmp / "data" / "auth.db") as puf:
        credential = puf.derive_credential(
            registration.device_id, purpose="device-authentication"
        )
    assert credential.hex() not in caplog.text
    assert response not in caplog.text
    for event in service.get_authentication_history():
        assert response not in repr(event)
        assert credential.hex() not in repr(event)
    assert "PRIVATE KEY" not in caplog.text


def test_history_records_failures_and_successes(auth) -> None:
    """Both outcomes are recorded and can be displayed."""
    service, registration = auth
    _, first = _authenticate(service, registration.device_id)

    challenge = service.create_challenge(registration.device_id)
    bad = service.verify_device_response(
        registration.device_id, challenge.nonce_hex, "0" * 64
    )

    history = service.get_authentication_history()
    assert len(history) == 2
    assert [event.success for event in history] == [True, False]
    assert history[0].reason == AUTHENTICATED
    assert history[1].reason == REASON_INVALID_RESPONSE
    text = format_authentication_history(history)
    assert AUTHENTICATED in text
    assert REASON_INVALID_RESPONSE in text
    assert first.success is True and bad.success is False
