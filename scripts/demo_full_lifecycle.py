"""Complete simulated device security lifecycle demonstration (Phase 7).

Run from the project root::

    python scripts/demo_full_lifecycle.py

This single script boots a simulated device through identity, bootloader,
kernel and filesystem checks, authenticates it, installs a valid signed update,
rejects a tampered update, and rolls back after a failed health check. The
central security event log is printed at the end.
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
    get_bootloader_image_path,
    get_kernel_image_path,
    get_rootfs_manifest_path,
    get_rootfs_path,
    get_signing_public_key_path,
    get_signing_private_key_path,
    get_kernel_private_key_path,
    get_kernel_public_key_path,
    get_update_packages_dir,
    get_update_public_key_path,
)
from app.core import (  # noqa: E402
    DeviceSecurityOrchestrator,
    OrchestratorConfig,
    format_security_events,
)
from app.modules.filesystem_integrity import (  # noqa: E402
    create_sample_rootfs,
    create_trusted_manifest,
)
from app.modules.kernel_verification import (  # noqa: E402
    create_sample_kernel,
    generate_kernel_signing_key_pair,
    sign_kernel,
)
from app.modules.ota import (  # noqa: E402
    OTAUpdater,
    create_update_package,
    generate_update_signing_key_pair,
    restore_package_from_backup,
    sign_update_package,
    tamper_package_for_test,
)
from app.modules.secure_boot import (  # noqa: E402
    create_sample_bootloader,
    generate_signing_key_pair,
    sign_bootloader,
)


def _prepare_assets() -> None:
    """Create missing sample images/keys, manifest and signed boot images."""
    generate_signing_key_pair(get_signing_private_key_path(), get_signing_public_key_path())
    generate_kernel_signing_key_pair(
        get_kernel_private_key_path(),
        get_kernel_public_key_path(),
        bootloader_public_key_path=get_signing_public_key_path(),
    )
    generate_update_signing_key_pair()

    boot_image = get_bootloader_image_path()
    kernel_image = get_kernel_image_path()
    rootfs = get_rootfs_path()
    manifest = get_rootfs_manifest_path()
    if not boot_image.exists():
        create_sample_bootloader(boot_image)
    if not kernel_image.exists():
        create_sample_kernel(kernel_image)
    if not rootfs.exists() or not any(rootfs.iterdir()):
        create_sample_rootfs(rootfs)
    if not manifest.exists():
        create_trusted_manifest(rootfs, manifest)
    sign_bootloader(boot_image, get_signing_private_key_path())
    sign_kernel(kernel_image, get_kernel_private_key_path())


def _make_package(version: str) -> Path:
    package_id = f"LIFECYCLE-{version.replace('.', '_')}"
    path = create_update_package(
        get_update_packages_dir() / f"{package_id}.json",
        version=version,
        package_id=package_id,
        overwrite=True,
    )
    return sign_update_package(path)


def main() -> int:
    print("=" * 84)
    print("PHASE 7 DEMO - COMPLETE SIMULATED DEVICE SECURITY LIFECYCLE")
    print("Educational simulation only: no physical device, TPM or real OTA.")
    print("=" * 84)

    print("\n[0/6] Preparing sample assets...")
    _prepare_assets()
    puf_db = PROJECT_ROOT / "data" / "demo_full_devices.db"
    ota_state = PROJECT_ROOT / "data" / "demo_full_ota_state.json"
    OTAUpdater(state_path=ota_state, update_public_key=get_update_public_key_path()).reset_state()
    print("    Sample devices, images, manifest and keys are ready.")

    config = OrchestratorConfig(puf_db_path=puf_db, ota_state_path=ota_state)

    with DeviceSecurityOrchestrator(config) as device:
        print("\n[1/6] Boot: identity -> bootloader -> kernel -> filesystem...")
        boot = device.boot()
        print(f"    Device identifier : {boot.device_id}")
        print(f"    Trust status      : {boot.trust_status}")
        print(f"    Decision          : {'SUCCESS' if boot.success else 'STOPPED'}")
        print(f"    Stopped at        : {boot.stopped_at or 'none'}")
        print(f"    Reason            : {boot.reason}")
        for event in device.get_security_events():
            if event.category == "boot":
                print(
                    f"      {event.action:<12} {'PASS' if event.success else 'FAIL':<4} "
                    f"{event.reason}"
                )

        print("\n[2/6] Post-boot device authentication...")
        auth = device.authenticate_device()
        print(f"    success={auth.success}, reason={auth.reason}")

        print("\n[3/6] Valid signed update installation...")
        good_package = _make_package("1.1.0")
        update = device.apply_update(good_package)
        print(
            f"    success={update.success}, reason={update.reason}, "
            f"active_slot={update.active_slot}, rolled_back={update.rolled_back}"
        )

        print("\n[4/6] Tampered update rejection...")
        bad_package = _make_package("1.2.0")
        try:
            tamper_package_for_test(bad_package, mode="payload")
            rejected = device.apply_update(bad_package)
            print(
                f"    success={rejected.success}, reason={rejected.reason}, "
                f"active_slot={rejected.active_slot}"
            )
        finally:
            restore_package_from_backup(bad_package)

        print("\n[5/6] Failed health check -> rollback...")
        failing_package = _make_package("1.3.0")
        failed = device.apply_update(failing_package, health_check_ok=False)
        print(
            f"    success={failed.success}, reason={failed.reason}, "
            f"rolled_back={failed.rolled_back}, active_slot={failed.active_slot}"
        )

        print("\n[6/6] Central security event log...")
        print(format_security_events(device.get_security_events()))

    print("\n" + "-" * 84)
    print("Security notes")
    print("- The orchestrator reuses each module's verification; it does not")
    print("  duplicate crypto or bypass any module's checks.")
    print("- Boot is fail-closed; lifecycle operations require a trusted boot and")
    print("  updates additionally require successful authentication.")
    print("- This is a software simulation: no physical PUF, TPM, mTLS, secure")
    print("  boot ROM, or real OTA deployment is implemented.")
    print("- The web dashboard is intentionally not implemented in this phase.")
    print("-" * 84)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
