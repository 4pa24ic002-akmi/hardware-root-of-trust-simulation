"""Runnable demonstration for Phase 2: simulated secure bootloader verification.

Run from the project root::

    python scripts/demo_phase2.py

The demo signs a sample bootloader image with a development Ed25519 key, shows
a trusted boot decision, then applies controlled tampering to show that the
simulated boot process stops. The image is always restored afterwards.
No private key material is displayed.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

# Show security event logs inline, in deterministic order with demo output.
logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s: %(message)s",
    stream=sys.stdout,
)

# Allow running this file directly from any working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import (  # noqa: E402
    get_bootloader_image_path,
    get_signing_private_key_path,
    get_signing_public_key_path,
)
from app.modules.secure_boot import (  # noqa: E402
    create_sample_bootloader,
    generate_signing_key_pair,
    restore_bootloader_from_backup,
    run_simulated_boot,
    sign_bootloader,
    tamper_bootloader_for_test,
)


def print_status(label: str, status: object) -> None:
    """Print only public status fields (never key material)."""
    print(f"\n  {label}")
    print(f"    image SHA-256    : {status.image_sha256}")
    print(f"    signature present: {status.signature_present}")
    print(f"    public key       : {status.public_key_fingerprint}")
    print(f"    decision         : {status.decision}")
    print(f"    reason           : {status.reason}")


def main() -> int:
    private_path = get_signing_private_key_path()
    public_path = get_signing_public_key_path()
    image_path = get_bootloader_image_path()

    print("=" * 72)
    print("PHASE 2 DEMO - ED25519 SECURE BOOTLOADER VERIFICATION")
    print("Software simulation: not real hardware secure boot or ROM verification.")
    print("=" * 72)

    print("\n[1/5] Preparing development Ed25519 signing key pair...")
    print(f"    Private key path : {private_path}  (outside app/, never displayed)")
    print(f"    Public key path  : {public_path}")
    key_info = generate_signing_key_pair(private_path, public_path)
    print(f"    New key generated: {key_info.generated_new_key}")
    print(f"    Public fingerprint (safe to show): {key_info.public_key_fingerprint}")

    print("\n[2/5] Preparing sample simulated bootloader image...")
    if not image_path.exists():
        create_sample_bootloader(image_path)
    print(f"    Image path : {image_path}")
    print(f"    Image size : {image_path.stat().st_size} bytes")

    print("\n[3/5] Signing the actual image bytes with the private key...")
    signature = sign_bootloader(image_path, private_path)
    print(f"    Signature path : {signature.signature_path}")
    print(f"    SHA-256 digest : {signature.image_sha256}")
    trusted = run_simulated_boot(image_path, signature.signature_path, public_path)
    print_status("Trusted bootloader result", trusted)
    print(f"    => Simulated boot allowed: {trusted.trusted}")

    print("\n[4/5] Controlled tampering test (signature left unchanged)...")
    try:
        tamper_bootloader_for_test(image_path, mode="append")
        tampered = run_simulated_boot(image_path, signature.signature_path, public_path)
        print_status("Tampered bootloader result", tampered)
        print(f"    => Simulated boot stopped: {not tampered.trusted}")
    finally:
        # Always restore the sample image so repeated runs stay reliable.
        if image_path.with_suffix(".bin.bak").exists():
            restore_bootloader_from_backup(image_path)

    print("\n[5/5] Verifying after restore...")
    restored = run_simulated_boot(image_path, signature.signature_path, public_path)
    print(f"    => Boot decision after restore: {restored.decision}")

    print("\n" + "-" * 72)
    print("Security notes")
    print("- Ed25519 signatures verify a domain-separated SHA-256 digest that is")
    print("  recomputed from the actual bootloader file bytes on every check.")
    print("- No caller-supplied digest is accepted; the private key is stored in")
    print("  keys/ outside app/, never logged, and never returned by the API.")
    print("- This is a simulated boot decision only. Real secure boot needs ROM")
    print("  verification, hardware-protected keys, and signed chain-of-trust.")
    print("- Kernel verification is intentionally NOT implemented in this phase.")
    print("-" * 72)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
