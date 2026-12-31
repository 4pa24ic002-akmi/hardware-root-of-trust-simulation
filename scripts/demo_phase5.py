"""Runnable demonstration for Phase 5: simulated secure OTA updates.

Run from the project root::

    python scripts/demo_phase5.py

The demo shows a valid signed update being installed and activated, a tampered
update being rejected, a failed health check causing rollback to the previous
working slot, and a downgrade attempt being blocked. No real firmware is
deployed to any device.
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

from app.config import (  # noqa: E402
    DEFAULT_TARGET_DEVICE,
    get_update_packages_dir,
    get_update_public_key_path,
)
from app.modules.ota import (  # noqa: E402
    DeviceUpdateState,
    OTAUpdater,
    create_update_package,
    display_update_history,
    generate_update_signing_key_pair,
    restore_package_from_backup,
    sign_update_package,
    tamper_package_for_test,
)


def print_slots(label: str, state: DeviceUpdateState) -> None:
    """Print the simulated A/B slot state (public fields only)."""
    print(f"\n  {label}")
    print(f"    {'Slot':<6} {'Status':<10} {'Version':<10} Package")
    print("    " + "-" * 52)
    for name in ("A", "B"):
        slot = state.slots[name]
        print(
            f"    {name:<6} {slot.status:<10} {slot.version or '-':<10} "
            f"{slot.package_id or '-'}"
        )
    print("    " + "-" * 52)
    print(f"    Active slot: {state.active_slot}")


def make_package(version: str, *, target: str = DEFAULT_TARGET_DEVICE) -> Path:
    """Create and sign a demo package with a stable, explicit identifier."""
    package_id = f"DEMO-{version.replace('.', '_')}"
    path = create_update_package(
        get_update_packages_dir() / f"{package_id}.json",
        version=version,
        target_device=target,
        package_id=package_id,
        overwrite=True,  # explicit: this demo owns its package files
    )
    return sign_update_package(path)


def main() -> int:
    print("=" * 82)
    print("PHASE 5 DEMO - SECURE OTA UPDATE VERIFICATION AND ROLLBACK")
    print("Software simulation only: no real embedded device is updated.")
    print("=" * 82)

    print("\n[1/5] Preparing an update-specific Ed25519 signing identity...")
    key_info = generate_update_signing_key_pair()
    print(f"    Update public key fingerprint: {key_info.public_key_fingerprint}")
    print(f"    Public key path              : {get_update_public_key_path()}")

    state_path = PROJECT_ROOT / "data" / "demo_ota_state.json"
    updater = OTAUpdater(state_path=state_path, update_public_key=get_update_public_key_path())
    updater.reset_state()  # explicit reset of this demo's own state file
    print("\n[2/5] Initial slot state...")
    print_slots("Baseline", updater.state)

    print("\n[3/5] Installing a valid signed update (v1.1.0)...")
    good = make_package("1.1.0")
    result = updater.install_update(good)
    print(f"    Result : success={result.success}, reason={result.reason}")
    print(f"    Staged : slot {result.installed_slot}, version {result.installed_version}")
    print_slots("After successful update", updater.state)

    print("\n[4/5] Rejecting a tampered update (v1.2.0)...")
    tampered = make_package("1.2.0")
    try:
        tamper_package_for_test(tampered, mode="payload")
        rejected = updater.install_update(tampered)
        print(f"    Result : success={rejected.success}, reason={rejected.reason}")
        print(f"    Active slot unchanged: {updater.state.active_slot}")
    finally:
        restore_package_from_backup(tampered)

    print("\n[5/5] Failed health check -> rollback, then downgrade rejection...")
    failing = make_package("1.3.0")
    failed = updater.install_update(failing, health_check_ok=False)
    print(f"    Failed update: reason={failed.reason}, rolled_back={failed.rolled_back}")
    print_slots("After rollback", updater.state)

    downgrade = make_package("1.0.9")
    down_result = updater.install_update(downgrade)
    print(f"    Older version: reason={down_result.reason}")
    print_slots("Final slot state", updater.state)

    print("\nUpdate history:")
    display_update_history(updater.history)

    print("\n" + "-" * 82)
    print("Security notes")
    print("- Packages are signed over their complete canonical JSON content with")
    print("  a dedicated update key, distinct from boot and kernel signing keys.")
    print("- Verification happens BEFORE any slot is modified; unsigned, modified,")
    print("  incompatible and older versions are rejected and recorded.")
    print("- A/B slots and health checks are simulated in software. This is NOT")
    print("  real OTA deployment or firmware installation on a physical device.")
    print("- OTA is a lifecycle operation and is deliberately not a boot stage.")
    print("-" * 82)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
