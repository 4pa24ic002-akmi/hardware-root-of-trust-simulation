"""Runnable demonstration for Phase 4: root filesystem integrity verification.

Run from the project root::

    python scripts/demo_phase4.py

The demo prints a per-file integrity report, runs the full three-stage boot
workflow, then shows detection of modified, deleted and unexpected files and a
tampered trusted manifest. All images/files are restored afterwards.
"""

from __future__ import annotations

import json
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
    get_kernel_private_key_path,
    get_kernel_public_key_path,
    get_rootfs_manifest_path,
    get_rootfs_path,
    get_signing_private_key_path,
    get_signing_public_key_path,
)
from app.core.boot_workflow import BootReport, run_trusted_boot  # noqa: E402
from app.modules.filesystem_integrity import (  # noqa: E402
    FilesystemReport,
    POLICY_REPORT,
    POLICY_REJECT,
    add_unexpected_file_for_test,
    create_sample_rootfs,
    create_trusted_manifest,
    remove_unexpected_file_for_test,
    restore_rootfs_file_from_backup,
    tamper_rootfs_file_for_test,
    verify_filesystem_integrity,
)
from app.modules.kernel_verification import (  # noqa: E402
    create_sample_kernel,
    generate_kernel_signing_key_pair,
    sign_kernel,
)
from app.modules.secure_boot import (  # noqa: E402
    create_sample_bootloader,
    generate_signing_key_pair,
    sign_bootloader,
)


def print_filesystem_report(label: str, report: FilesystemReport) -> None:
    """Print a per-file integrity table using only public status fields."""
    print(f"\n  {label}")
    print(f"    {'File':<26} {'Status':<12} SHA-256 (first 12)")
    print("    " + "-" * 60)
    for item in report.files:
        digest = item.actual_sha256 or item.expected_sha256 or "-"
        print(f"    {item.path:<26} {item.status:<12} {digest[:12]}")
    print("    " + "-" * 60)
    print(
        f"    Total files checked: {report.total_files_checked} | "
        f"passed: {report.files_passed} | failed: {report.files_failed} | "
        f"trusted: {report.trusted} | reason: {report.reason}"
    )


def print_boot_report(label: str, report: BootReport) -> None:
    """Print one line per boot verification stage."""
    print(f"\n  {label}")
    print(f"    {'Stage':<12} {'Decision':<14} {'Reason':<30} Detail")
    print("    " + "-" * 82)
    print(
        f"    {'bootloader':<12} {report.bootloader.decision:<14} "
        f"{report.bootloader.reason:<30} signature check"
    )
    if report.kernel is None:
        print(f"    {'kernel':<12} {'NOT EXECUTED':<14} {'-':<30} -")
    else:
        print(
            f"    {'kernel':<12} {report.kernel.decision:<14} "
            f"{report.kernel.reason:<30} signature check"
        )
    if report.filesystem is None:
        print(f"    {'filesystem':<12} {'NOT EXECUTED':<14} {'-':<30} -")
    else:
        fs = report.filesystem
        print(
            f"    {'filesystem':<12} {fs.decision:<14} {fs.reason:<30} "
            f"{fs.total_files_checked} checked, {fs.files_passed} passed, "
            f"{fs.files_failed} failed"
        )
    print("    " + "-" * 82)
    print(f"    OVERALL: {report.decision} | stopped_at={report.stopped_at or 'none'}")


def main() -> int:
    boot_image = get_bootloader_image_path()
    kernel_image = get_kernel_image_path()
    rootfs = get_rootfs_path()
    manifest = get_rootfs_manifest_path()

    print("=" * 82)
    print("PHASE 4 DEMO - ROOT FILESYSTEM INTEGRITY VERIFICATION")
    print("Software simulation: a SHA-256 manifest, NOT production dm-verity.")
    print("=" * 82)

    print("\n[1/5] Preparing all three trusted boot stages...")
    generate_signing_key_pair(get_signing_private_key_path(), get_signing_public_key_path())
    generate_kernel_signing_key_pair(
        get_kernel_private_key_path(),
        get_kernel_public_key_path(),
        bootloader_public_key_path=get_signing_public_key_path(),
    )
    if not boot_image.exists():
        create_sample_bootloader(boot_image)
    if not kernel_image.exists():
        create_sample_kernel(kernel_image)
    if not rootfs.exists() or not any(rootfs.iterdir()):
        create_sample_rootfs(rootfs)
    if not manifest.exists():
        create_trusted_manifest(rootfs, manifest)
    else:
        print("    Trusted manifest already exists; it is NOT regenerated.")
    sign_bootloader(boot_image, get_signing_private_key_path())
    sign_kernel(kernel_image, get_kernel_private_key_path())
    print(f"    Root filesystem : {rootfs}")
    print(f"    Trusted manifest: {manifest}  (outside the root filesystem)")

    def workflow(**kwargs):
        return run_trusted_boot(
            bootloader_image=boot_image,
            bootloader_signature=boot_image.with_suffix(".sig"),
            bootloader_public_key=get_signing_public_key_path(),
            kernel_image=kernel_image,
            kernel_signature=kernel_image.with_suffix(".sig"),
            kernel_public_key=get_kernel_public_key_path(),
            rootfs_path=rootfs,
            rootfs_manifest_path=manifest,
            **kwargs,
        )

    print("\n[2/5] Untouched filesystem report and full boot workflow...")
    clean_report = verify_filesystem_integrity(rootfs, manifest)
    print_filesystem_report("Clean filesystem", clean_report)
    print_boot_report("All stages healthy", workflow())

    print("\n[3/5] Modified and deleted file detection...")
    for mode, filename in (("append", "system_config.txt"), ("delete", "device_settings.ini")):
        try:
            tamper_rootfs_file_for_test(rootfs, filename, mode=mode)
            report = workflow()
            print_filesystem_report(f"Tampered file ({mode})", report.filesystem)
            print(f"    => Boot stopped at: {report.stopped_at}")
        finally:
            restore_rootfs_file_from_backup(rootfs, filename)

    print("\n[4/5] Unexpected file policy...")
    add_unexpected_file_for_test(rootfs, "unexpected_note.txt")
    try:
        reported = workflow(unexpected_file_policy=POLICY_REPORT)
        rejected = workflow(unexpected_file_policy=POLICY_REJECT)
        print(
            f"    policy=report -> overall={reported.decision}, "
            f"unexpected listed={reported.filesystem.unexpected_files}"
        )
        print(
            f"    policy=reject -> overall={rejected.decision}, "
            f"stopped_at={rejected.stopped_at}"
        )
    finally:
        remove_unexpected_file_for_test(rootfs, "unexpected_note.txt")

    print("\n[5/5] Trusted manifest tampering detection...")
    original_manifest = manifest.read_bytes()
    try:
        document = json.loads(original_manifest.decode("utf-8"))
        document["files"]["security_policy.json"] = "0" * 64
        manifest.write_text(json.dumps(document, indent=2), encoding="utf-8")
        check = verify_filesystem_integrity(rootfs, manifest)
        print(f"    trusted={check.trusted} | reason={check.reason}")
    finally:
        manifest.write_bytes(original_manifest)
    final = workflow()
    print(f"\n    After all restores: {final.decision}")

    print("\n" + "-" * 82)
    print("Security notes")
    print("- The trusted manifest is stored outside the root filesystem and is")
    print("  created once. Verification never regenerates reference hashes.")
    print("- A tampered manifest is detected via its internal checksum; a real")
    print("  product needs a signed manifest or dm-verity root hash anchored in")
    print("  the verified boot chain.")
    print("- This is a simulated integrity check, not production dm-verity.")
    print("- OTA updates, rollback and device authentication are not implemented.")
    print("-" * 82)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
