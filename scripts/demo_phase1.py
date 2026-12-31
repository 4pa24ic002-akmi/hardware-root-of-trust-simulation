"""Runnable demonstration for Phase 1: simulated SRAM PUF and device identity.

Run from the project root::

    python scripts/demo_phase1.py

The demo creates two simulated devices, shows only public (non-secret)
information, compares their simulated responses and derived credentials, and
reproduces a response after creating a new service to simulate a restart.
"""

from __future__ import annotations

import argparse
import hmac
import sys
from pathlib import Path

# Allow running this file directly from any working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_database_path  # noqa: E402
from app.modules.puf import SimulatedPUFService  # noqa: E402


def public_fingerprint(commitment: str) -> str:
    """Show a short, non-secret prefix of a one-way commitment."""
    return commitment[:16] + "..."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--db",
        type=Path,
        default=get_database_path(),
        help="SQLite path for the simulated device registry.",
    )
    args = parser.parse_args()

    print("=" * 72)
    print("PHASE 1 DEMO - SIMULATED SRAM PUF AND DEVICE IDENTITY")
    print("Software simulation only: NOT a physical PUF, TPM or hardware RoT.")
    print("=" * 72)
    print(f"\nRegistry database: {args.db}")
    print("\n[1/4] Creating two simulated devices...")

    with SimulatedPUFService(args.db) as puf:
        device_a = puf.create_device()
        device_b = puf.create_device()

        for label, device in (("A", device_a), ("B", device_b)):
            print(f"\n  Device {label}")
            print(f"    Public identifier : {device.metadata.device_id}")
            print(f"    Registered at     : {device.metadata.created_at}")
            print(
                "    Response commitment (one-way, public): "
                f"{public_fingerprint(device.metadata.response_commitment)}"
            )
            print("    Credential        : <redacted; held in memory only>")

        print("\n[2/4] Comparing simulated identities (no secret values shown)...")
        response_a = puf.reproduce_response(device_a.metadata.device_id)
        response_b = puf.reproduce_response(device_b.metadata.device_id)
        credential_a = puf.derive_credential(device_a.metadata.device_id)
        credential_b = puf.derive_credential(device_b.metadata.device_id)

        print(
            "    Different device identifiers : "
            f"{device_a.metadata.device_id != device_b.metadata.device_id}"
        )
        print(
            "    Different simulated responses: "
            f"{not hmac.compare_digest(response_a, response_b)}"
        )
        print(
            "    Different 256-bit credentials: "
            f"{not hmac.compare_digest(credential_a, credential_b)}"
        )

        print("\n[3/4] Simulating an application restart...")
        with SimulatedPUFService(args.db) as restarted:
            same_response = hmac.compare_digest(
                restarted.reproduce_response(device_a.metadata.device_id),
                response_a,
            )
            same_credential = hmac.compare_digest(
                restarted.derive_credential(device_a.metadata.device_id),
                credential_a,
            )
            print(f"    Response reproduced after restart : {same_response}")
            print(f"    Credential reproduced after restart: {same_credential}")

        print("\n[4/4] Checking metadata and registration...")
        print(f"    Device A registered  : {puf.is_registered(device_a.metadata.device_id)}")
        print(f"    Device A verified    : {puf.verify_device(device_a.metadata.device_id)}")
        metadata_a = puf.get_metadata(device_a.metadata.device_id)
        print(
            "    Metadata (A)         : "
            f"id={metadata_a.device_id}, registered_at={metadata_a.created_at}, "
            f"commitment={public_fingerprint(metadata_a.response_commitment)}"
        )
        print(f"    Registered devices   : {len(puf.list_devices())}")

    print("\n" + "-" * 72)
    print("Security notes")
    print("- This is a software simulation. The 'response' is a deterministic")
    print("  pattern produced with a public, labelled simulation seed. It is not")
    print("  a physical SRAM PUF measurement and offers no hardware guarantees.")
    print("- Raw simulated responses and derived credentials are never stored in")
    print("  SQLite and are not printed here; only public metadata is shown.")
    print("- A real PUF needs hardware measurements, reliability handling across")
    print("  environmental changes, and error correction / fuzzy extraction.")
    print("- HKDF-SHA256 is used only to derive the simulated credential from the")
    print("  simulated response; no custom cryptographic algorithm is used.")
    print("-" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
