"""Runnable demonstration for Phase 6: device challenge-response authentication.

Run from the project root::

    python scripts/demo_phase6.py

The demo registers a simulated device, authenticates it successfully, then shows
rejection of an unregistered device, an invalid response, an expired challenge
and a replayed challenge. No credential values are printed.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
    stream=sys.stdout,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.modules.authentication import (  # noqa: E402
    AuthenticationService,
    format_authentication_history,
)


def mask(value: str, visible: int = 12) -> str:
    """Show only a short, non-secret preview of a public/hashed value."""
    return value[:visible] + "..." if len(value) > visible else value


def main() -> int:
    print("=" * 82)
    print("PHASE 6 DEMO - DEVICE CHALLENGE-RESPONSE AUTHENTICATION")
    print("Software simulation: NOT mutual TLS and NOT hardware-backed identity.")
    print("=" * 82)

    db_path = PROJECT_ROOT / "data" / "demo_auth.db"
    with AuthenticationService(db_path=db_path) as auth:
        print("\n[1/6] Registering a simulated device for authentication...")
        registration = auth.register_device_for_authentication()
        print(f"    Device identifier         : {registration.device_id}")
        print(f"    Credential fingerprint    : {mask(registration.credential_fingerprint)}")
        print("    Credential value          : <redacted; never stored or printed>")
        print(f"    Challenge TTL (seconds)   : {auth.ttl_seconds:.0f}")

        print("\n[2/6] Successful authentication...")
        challenge = auth.create_challenge(registration.device_id)
        response = auth.generate_device_response(registration.device_id, challenge.nonce_hex)
        result = auth.verify_device_response(
            registration.device_id, challenge.nonce_hex, response
        )
        print(f"    Nonce (preview)           : {mask(challenge.nonce_hex)}")
        print("    Response                  : <redacted; HMAC value not printed>")
        print(f"    Result                    : success={result.success}, reason={result.reason}")

        print("\n[3/6] Unregistered device...")
        unknown_id = "SIM-DEV-ffffffffffffffff"
        unknown = auth.verify_device_response(
            unknown_id, "a" * 64, "b" * 64
        )
        print(f"    Result                    : success={unknown.success}, reason={unknown.reason}")

        print("\n[4/6] Invalid HMAC response...")
        bad_challenge = auth.create_challenge(registration.device_id)
        good_response = auth.generate_device_response(
            registration.device_id, bad_challenge.nonce_hex
        )
        tampered = ("0" if good_response[0] != "0" else "1") + good_response[1:]
        bad = auth.verify_device_response(
            registration.device_id, bad_challenge.nonce_hex, tampered
        )
        print(f"    Result                    : success={bad.success}, reason={bad.reason}")

        print("\n[5/6] Expired challenge...")
        issued_at = 1000.0
        old_challenge = auth.create_challenge(registration.device_id, now=issued_at)
        old_response = auth.generate_device_response(
            registration.device_id, old_challenge.nonce_hex
        )
        expired = auth.verify_device_response(
            registration.device_id,
            old_challenge.nonce_hex,
            old_response,
            now=issued_at + auth.ttl_seconds + 1,
        )
        print(f"    Result                    : success={expired.success}, reason={expired.reason}")

        print("\n[6/6] Replayed challenge...")
        replay_challenge = auth.create_challenge(registration.device_id)
        replay_response = auth.generate_device_response(
            registration.device_id, replay_challenge.nonce_hex
        )
        first = auth.verify_device_response(
            registration.device_id, replay_challenge.nonce_hex, replay_response
        )
        replayed = auth.verify_device_response(
            registration.device_id, replay_challenge.nonce_hex, replay_response
        )
        print(f"    First attempt             : {first.reason}")
        print(f"    Second attempt            : {replayed.reason}")

        print("\nAuthentication history:")
        print(format_authentication_history(auth.get_authentication_history()))

    print("\n" + "-" * 82)
    print("How this differs from production")
    print("- No mutual TLS: there are no X.509 certificates, no TLS session and no")
    print("  server-to-device authentication; only the device proves possession.")
    print("- No hardware-backed identity: the credential is derived in software")
    print("  from a simulated PUF seed, not measured from physical SRAM or held in")
    print("  a TPM/secure element. Anyone with the public seed can recompute it.")
    print("- Nonces and single-use state are in memory only; a real deployment needs")
    print("  secure nonce storage, clock synchronisation, rate limiting and replay")
    print("  protection that survives process restarts.")
    print("- This simulation does not establish encrypted communication.")
    print("- The web dashboard is intentionally not implemented in this phase.")
    print("-" * 82)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
