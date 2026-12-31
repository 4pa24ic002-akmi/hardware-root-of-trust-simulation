"""Configuration constants for Phase 1 (simulated PUF and device identity).

Security note
-------------
``PUF_SIMULATION_SEED_LABEL`` is deliberately a public, clearly labelled
constant. It is a *simulation seed*, not a secret and not a hardware-derived
value. Anyone who knows the seed and a device identifier can recompute the
simulated response. This is expected and must not be mistaken for the
behaviour of a real physical PUF.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Public, labelled simulation seed. Never presented as a hardware secret.
PUF_SIMULATION_SEED_LABEL: bytes = (
    b"PHASE1-SIMULATED-SRAM-PUF-SEED-v1|SOFTWARE-SIMULATION-NOT-A-REAL-PUF"
)

# Non-secret HKDF parameters. Domain separation keeps credentials distinct
# from any future key material derived for another purpose.
HKDF_SALT: bytes = b"phase1-device-credential-v1|hkdf-salt"
HKDF_INFO_PREFIX: bytes = b"phase1|device-credential|"

# ---------------------------------------------------------------------------
# Phase 2: secure bootloader verification (development simulation)
# ---------------------------------------------------------------------------
# The private signing key is stored in ``keys/`` at the project root: a sibling
# of ``app/`` (the public application package), deliberately NOT inside it and
# NOT in any web-served/static directory. See README for production caveats.


def get_signing_private_key_path() -> Path:
    """Return the development Ed25519 private key path (env override allowed)."""
    configured = os.environ.get("SECURE_BOOT_PRIVATE_KEY_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "keys" / "dev_bootloader_ed25519.pem"


def get_signing_public_key_path() -> Path:
    """Return the trusted Ed25519 public key path (env override allowed)."""
    configured = os.environ.get("SECURE_BOOT_PUBLIC_KEY_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "keys" / "dev_bootloader_ed25519_public.pem"


def get_bootloader_image_path() -> Path:
    """Return the simulated bootloader image path (env override allowed)."""
    configured = os.environ.get("BOOTLOADER_IMAGE_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "simulated_device" / "bootloader" / "bootloader.bin"


# ---------------------------------------------------------------------------
# Phase 3: kernel signature verification (separate signing identity)
# ---------------------------------------------------------------------------
# The kernel uses DIFFERENT key files and a DIFFERENT signature domain from
# the bootloader. Never reuse a bootloader key for the kernel stage.


def get_kernel_private_key_path() -> Path:
    """Return the development kernel Ed25519 private key path."""
    configured = os.environ.get("KERNEL_SIGNING_PRIVATE_KEY_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "keys" / "dev_kernel_ed25519.pem"


def get_kernel_public_key_path() -> Path:
    """Return the trusted kernel Ed25519 public key path."""
    configured = os.environ.get("KERNEL_SIGNING_PUBLIC_KEY_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "keys" / "dev_kernel_ed25519_public.pem"


def get_kernel_image_path() -> Path:
    """Return the simulated kernel image path."""
    configured = os.environ.get("KERNEL_IMAGE_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "simulated_device" / "kernel" / "kernel.bin"


# ---------------------------------------------------------------------------
# Phase 4: root filesystem integrity verification
# ---------------------------------------------------------------------------
# The trusted manifest lives OUTSIDE the simulated root filesystem. Ordinary
# tests that modify files under the rootfs therefore cannot silently update
# the reference hashes. Verification never writes to this manifest.


def get_rootfs_path() -> Path:
    """Return the simulated root filesystem directory."""
    configured = os.environ.get("ROOTFS_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "simulated_device" / "rootfs"


def get_rootfs_manifest_path() -> Path:
    """Return the trusted rootfs manifest path (outside the root filesystem)."""
    configured = os.environ.get("ROOTFS_MANIFEST_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "trust_manifest" / "rootfs_manifest.json"


# ---------------------------------------------------------------------------
# Phase 5: secure OTA update simulation (lifecycle operation, not a boot stage)
# ---------------------------------------------------------------------------
# Updates use their own signing identity, separate from boot/kernel keys.


DEFAULT_TARGET_DEVICE = "SIMULATED-DEVICE-V1"
DEFAULT_BASELINE_VERSION = "1.0.0"


def get_update_private_key_path() -> Path:
    """Return the development OTA update Ed25519 private key path."""
    configured = os.environ.get("OTA_SIGNING_PRIVATE_KEY_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "keys" / "dev_update_ed25519.pem"


def get_update_public_key_path() -> Path:
    """Return the trusted OTA update Ed25519 public key path."""
    configured = os.environ.get("OTA_SIGNING_PUBLIC_KEY_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "keys" / "dev_update_ed25519_public.pem"


def get_update_packages_dir() -> Path:
    """Return the directory holding simulated update packages."""
    configured = os.environ.get("OTA_PACKAGES_DIR")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "simulated_device" / "updates"


def get_ota_state_path() -> Path:
    """Return the JSON file storing simulated A/B slot state and history."""
    configured = os.environ.get("OTA_STATE_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "data" / "ota_state.json"


def get_database_path() -> Path:
    """Return the SQLite path, allowing an environment-variable override.

    The override is useful for tests and for running several independent
    demonstrations without touching the default database.
    """
    configured = os.environ.get("PUF_DB_PATH")
    if configured:
        return Path(configured).expanduser()
    return PROJECT_ROOT / "data" / "phase1_devices.db"
