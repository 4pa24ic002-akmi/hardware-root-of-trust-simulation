"""Shared pytest fixtures for the security simulation tests."""

from __future__ import annotations

from types import SimpleNamespace
from pathlib import Path

import pytest


@pytest.fixture
def assets(tmp_path: Path) -> SimpleNamespace:
    """Isolated bootloader and kernel paths, keys, images and signatures."""
    boot_image = tmp_path / "simulated_device" / "bootloader" / "bootloader.bin"
    kernel_image = tmp_path / "simulated_device" / "kernel" / "kernel.bin"
    rootfs = tmp_path / "simulated_device" / "rootfs"
    updates_dir = tmp_path / "simulated_device" / "updates"
    return SimpleNamespace(
        updates_dir=updates_dir,
        ota_private=tmp_path / "keys" / "update_private.pem",
        ota_public=tmp_path / "keys" / "update_public.pem",
        ota_state=tmp_path / "data" / "ota_state.json",
        tmp=tmp_path,
        rootfs=rootfs,
        manifest=tmp_path / "trust_manifest" / "rootfs_manifest.json",
        boot_private=tmp_path / "keys" / "boot_private.pem",
        boot_public=tmp_path / "keys" / "boot_public.pem",
        boot_image=boot_image,
        boot_signature=boot_image.with_suffix(".sig"),
        kernel_private=tmp_path / "keys" / "kernel_private.pem",
        kernel_public=tmp_path / "keys" / "kernel_public.pem",
        kernel_image=kernel_image,
        kernel_signature=kernel_image.with_suffix(".sig"),
    )
