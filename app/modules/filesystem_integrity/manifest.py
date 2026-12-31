"""Trusted SHA-256 manifest creation and validation.

The manifest is stored outside the simulated root filesystem. It is created
only by an explicit setup call and is never written by verification. A checksum
over the canonical file-hash mapping lets verification detect tampering with
the manifest itself.

Limitation: a checksum is only a self-consistency check. A production system
needs a digitally signed manifest whose trust anchor is part of the verified
boot chain (or a dm-verity root hash protected by that chain).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from ...config import get_rootfs_manifest_path, get_rootfs_path
from ..secure_boot.bootloader import sha256_hex
from .errors import (
    ManifestChecksumMismatchError,
    ManifestCorruptError,
    ManifestError,
    ManifestMissingError,
    RootFilesystemError,
)

logger = logging.getLogger(__name__)

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_CHECKSUM_DOMAIN = b"phase4|rootfs-manifest-checksum|v1|"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def collect_file_hashes(root: Path) -> dict[str, str]:
    """Return ``{relative_posix_path: sha256_hex}`` for files under ``root``.

    Symlinks are skipped so verification never follows links outside the
    simulated root filesystem.
    """
    if not root.is_dir():
        raise RootFilesystemError(f"Root filesystem directory not found: {root}")
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(root).as_posix()
        try:
            hashes[relative] = sha256_hex(path.read_bytes())
        except OSError as exc:
            raise RootFilesystemError(
                f"Could not read root filesystem file {path}: {exc}"
            ) from exc
    return hashes


def manifest_checksum(files: dict[str, str]) -> str:
    """Return a checksum over the canonical manifest file-hash mapping."""
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    payload = MANIFEST_CHECKSUM_DOMAIN + b"|" + canonical.encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def create_trusted_manifest(
    root: Path | str | None = None,
    manifest_path: Path | str | None = None,
    *,
    overwrite: bool = False,
) -> Path:
    """Create the trusted manifest from the current root filesystem contents.

    This is an explicit setup action. It refuses to replace an existing
    manifest unless ``overwrite=True`` is supplied, so ordinary test operations
    cannot silently refresh the reference hashes after tampering.
    """
    root_path = Path(root) if root is not None else get_rootfs_path()
    path = (
        Path(manifest_path)
        if manifest_path is not None
        else get_rootfs_manifest_path()
    )

    if path.exists() and not overwrite:
        raise ManifestError(
            f"A trusted manifest already exists at {path}. "
            "Pass overwrite=True to replace it explicitly."
        )

    files = collect_file_hashes(root_path)
    document = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": files,
        "checksum": manifest_checksum(files),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ManifestError(f"Could not write trusted manifest at {path}: {exc}") from exc

    logger.info(
        "Created trusted rootfs manifest with %d file(s) at %s.", len(files), path
    )
    return path


def load_trusted_manifest(
    manifest_path: Path | str | None = None,
) -> dict[str, str]:
    """Load and validate the trusted manifest, returning its file-hash map.

    Raises a specific ``ManifestError`` subclass for missing, corrupt or
    checksum-mismatched manifests so callers can report the right reason.
    """
    path = (
        Path(manifest_path)
        if manifest_path is not None
        else get_rootfs_manifest_path()
    )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ManifestMissingError(
            f"Trusted rootfs manifest not found at {path}: {exc}"
        ) from exc

    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestCorruptError(f"Trusted manifest is not valid JSON: {exc}") from exc

    if not isinstance(document, dict):
        raise ManifestCorruptError("Trusted manifest must be a JSON object.")
    if document.get("schema_version") != MANIFEST_SCHEMA_VERSION:
        raise ManifestCorruptError(
            f"Unsupported manifest schema version: {document.get('schema_version')!r}"
        )

    files = document.get("files")
    if not isinstance(files, dict) or not all(
        isinstance(name, str) and name and isinstance(digest, str) and _HEX64.fullmatch(digest)
        for name, digest in files.items()
    ):
        raise ManifestCorruptError(
            "Manifest 'files' must map non-empty paths to SHA-256 hex digests."
        )

    stored_checksum = document.get("checksum")
    if not isinstance(stored_checksum, str) or not _HEX64.fullmatch(stored_checksum):
        raise ManifestCorruptError("Manifest checksum is missing or malformed.")

    actual_checksum = manifest_checksum(files)
    if not hmac.compare_digest(stored_checksum, actual_checksum):
        raise ManifestChecksumMismatchError(
            "Trusted manifest contents do not match its stored checksum."
        )

    return files
