"""Shared setup helpers for trusted-boot tests."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from app.config import DEFAULT_TARGET_DEVICE
from app.modules.filesystem_integrity import (
    create_sample_rootfs,
    create_trusted_manifest,
)
from app.modules.ota import (
    create_update_package,
    generate_update_signing_key_pair,
    sign_update_package,
)
from app.modules.kernel_verification import (
    create_sample_kernel,
    generate_kernel_signing_key_pair,
    sign_kernel,
)
from app.modules.secure_boot import (
    create_sample_bootloader,
    generate_signing_key_pair,
    sign_bootloader,
)


def prepare_boot_assets(assets: SimpleNamespace) -> None:
    """Create separate bootloader/kernel keys, images and valid signatures."""
    generate_signing_key_pair(assets.boot_private, assets.boot_public)
    create_sample_bootloader(assets.boot_image)
    sign_bootloader(assets.boot_image, assets.boot_private, assets.boot_signature)

    generate_kernel_signing_key_pair(
        assets.kernel_private,
        assets.kernel_public,
        bootloader_public_key_path=assets.boot_public,
    )
    create_sample_kernel(assets.kernel_image)
    sign_kernel(assets.kernel_image, assets.kernel_private, assets.kernel_signature)

    create_sample_rootfs(assets.rootfs)
    create_trusted_manifest(assets.rootfs, assets.manifest)


def prepare_update_identity(assets: SimpleNamespace) -> None:
    """Create the separate update signing key pair."""
    generate_update_signing_key_pair(
        assets.ota_private,
        assets.ota_public,
        bootloader_public_key_path=assets.boot_public,
        kernel_public_key_path=assets.kernel_public,
    )


def make_signed_package(
    assets: SimpleNamespace,
    version: str,
    *,
    target: str = DEFAULT_TARGET_DEVICE,
    package_id: str | None = None,
    signed: bool = True,
) -> Path:
    """Create (and optionally sign) an update package in the test directory."""
    suffix = "" if target == DEFAULT_TARGET_DEVICE else "-OTHER"
    resolved_id = package_id or f"OTA-TEST-{version.replace('.', '_')}{suffix}"
    path = create_update_package(
        assets.updates_dir / f"{resolved_id}.json",
        version=version,
        target_device=target,
        package_id=resolved_id,
    )
    if signed:
        sign_update_package(path, assets.ota_private)
    return path
