"""Runnable demonstration for Phase 3: sequential bootloader + kernel verification.

Run from the project root::

    python scripts/demo_phase3.py

The demo shows a clear result for each verification stage, then demonstrates
that a tampered kernel stops the workflow at the kernel stage and that a
tampered bootloader stops it earlier (the kernel is never checked). All images
are restored from their controlled-test backups afterwards.
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

# Show security event logs inline, in the same order as demo output.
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
    get_kernel_private_key_path,
    get_kernel_public_key_path,
    get_signing_private_key_path,
    get_signing_public_key_path,
)
from app.core.boot_workflow import BootReport, run_trusted_boot  # noqa: E402
from app.modules.kernel_verification import (  # noqa: E402
    create_sample_kernel,
    generate_kernel_signing_key_pair,
    restore_kernel_from_backup,
    sign_kernel,
    tamper_kernel_for_test,
)
from app.modules.secure_boot import (  # noqa: E402
    create_sample_bootloader,
    generate_signing_key_pair,
    restore_bootloader_from_backup,
    sign_bootloader,
    tamper_bootloader_for_test,
)
from app.modules.secure_boot.keys import load_public_key, public_key_fingerprint  # noqa: E402


def print_report(title: str, report: BootReport) -> None:
    """Print a compact per-stage result table (public fields only)."""
    print(f"\n  {title}")
    print(f"    {'Stage':<12} {'Decision':<14} {'Reason':<28} SHA-256 (first 16)")
    print("    " + "-" * 76)
    print(
        f"    {'bootloader':<12} {report.bootloader.decision:<14} "
        f"{report.bootloader.reason:<28} "
        f"{(report.bootloader.image_sha256 or '-')[:16]}"
    )
    if report.kernel is None:
        print(f"    {'kernel':<12} {'NOT EXECUTED':<14} {'-':<28} -")
    else:
        print(
            f"    {'kernel':<12} {report.kernel.decision:<14} "
            f"{report.kernel.reason:<28} "
            f"{(report.kernel.image_sha256 or '-')[:16]}"
        )
    print("    " + "-" * 76)
    print(
        f"    OVERALL: {report.decision} | stopped_at={report.stopped_at or 'none'} "
        f"| kernel_stage_trusted={report.kernel_stage_trusted}"
    )


def _parameters():
    boot_image = get_bootloader_image_path()
    kernel_image = get_kernel_image_path()
    return dict(
        bootloader_image=boot_image,
        bootloader_signature=boot_image.with_suffix(".sig"),
        bootloader_public_key=get_signing_public_key_path(),
        kernel_image=kernel_image,
        kernel_signature=kernel_image.with_suffix(".sig"),
        kernel_public_key=get_kernel_public_key_path(),
    )


def main() -> int:
    params = _parameters()
    boot_image = params["bootloader_image"]
    kernel_image = params["kernel_image"]

    print("=" * 78)
    print("PHASE 3 DEMO - SEQUENTIAL BOOTLOADER AND KERNEL VERIFICATION")
    print("Software simulation: not real hardware secure boot.")
    print("=" * 78)

    print("\n[1/4] Preparing separate Ed25519 signing identities...")
    boot_key = generate_signing_key_pair(
        get_signing_private_key_path(), get_signing_public_key_path()
    )
    kernel_key = generate_kernel_signing_key_pair(
        get_kernel_private_key_path(),
        get_kernel_public_key_path(),
        bootloader_public_key_path=get_signing_public_key_path(),
    )
    boot_fp = public_key_fingerprint(load_public_key(get_signing_public_key_path()))
    print(f"    Bootloader key fingerprint : {boot_fp}")
    print(f"    Kernel key fingerprint     : {kernel_key.public_key_fingerprint}")
    print(f"    Identities are distinct    : {boot_fp != kernel_key.public_key_fingerprint}")
    print(f"    (bootloader key generated now: {boot_key.generated_new_key})")

    print("\n[2/4] Preparing and signing sample images...")
    # Recover from any interrupted previous demo before touching the images.
    if boot_image.with_suffix(".bin.bak").exists():
        restore_bootloader_from_backup(boot_image)
    if kernel_image.with_suffix(".bin.bak").exists():
        restore_kernel_from_backup(kernel_image)
    if not boot_image.exists():
        create_sample_bootloader(boot_image)
    if not kernel_image.exists():
        create_sample_kernel(kernel_image)
    boot_sig = sign_bootloader(boot_image, get_signing_private_key_path())
    kernel_sig = sign_kernel(kernel_image, get_kernel_private_key_path())
    print(f"    Bootloader image: {boot_image} ({boot_image.stat().st_size} bytes)")
    print(f"    Kernel image    : {kernel_image} ({kernel_image.stat().st_size} bytes)")
    print(f"    Bootloader sig  : {boot_sig.signature_path}")
    print(f"    Kernel sig      : {kernel_sig.signature_path}")

    print("\n[3/4] Healthy sequential boot...")
    healthy = run_trusted_boot(**params)
    print_report("Healthy images", healthy)

    print("\n[4/4] Controlled tampering scenarios...")
    try:
        tamper_kernel_for_test(kernel_image, mode="append")
        kernel_failure = run_trusted_boot(**params)
        print_report("Tampered kernel", kernel_failure)
    finally:
        if kernel_image.with_suffix(".bin.bak").exists():
            restore_kernel_from_backup(kernel_image)

    try:
        tamper_bootloader_for_test(boot_image, mode="append")
        boot_failure = run_trusted_boot(**params)
        print_report("Tampered bootloader", boot_failure)
    finally:
        if boot_image.with_suffix(".bin.bak").exists():
            restore_bootloader_from_backup(boot_image)

    final = run_trusted_boot(**params)
    print(f"\n    After restore: {final.decision}")

    print("\n    Verification events recorded during the healthy boot:")
    for event in healthy.events:
        print(
            f"      {event.stage:<11} trusted={str(event.trusted):<5} "
            f"reason={event.reason:<20} at {event.timestamp}"
        )

    print("\n" + "-" * 78)
    print("Security notes")
    print("- Bootloader and kernel use separate Ed25519 identities and separate")
    print("  signature domains; each signature covers a digest recomputed from")
    print("  the actual image bytes.")
    print("- The workflow is fail-closed: a bootloader failure stops boot before")
    print("  the kernel is ever verified.")
    print("- This is a simulated boot decision, not real hardware secure boot.")
    print("- Filesystem integrity verification is intentionally NOT implemented.")
    print("-" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
