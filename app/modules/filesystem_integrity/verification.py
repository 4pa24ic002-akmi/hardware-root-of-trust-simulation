"""Simulated root filesystem integrity verification and reporting.

A trusted manifest is created once from the initial files and stored outside
the root filesystem. Verification compares current file hashes against that
manifest and never updates the reference values.

This demonstrates integrity checking with SHA-256; it is NOT production-grade
dm-verity. See README for the full limitation statement.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from ...config import get_rootfs_manifest_path, get_rootfs_path
from .errors import (
    ManifestChecksumMismatchError,
    ManifestCorruptError,
    ManifestError,
    ManifestMissingError,
    RootFilesystemError,
    TamperError,
)
from .manifest import collect_file_hashes, load_trusted_manifest

logger = logging.getLogger(__name__)

BOOT_ALLOWED = "BOOT_ALLOWED"
BOOT_STOPPED = "BOOT_STOPPED"

STATUS_PASS = "PASS"
STATUS_MODIFIED = "MODIFIED"
STATUS_MISSING = "MISSING"
STATUS_UNEXPECTED = "UNEXPECTED"
STATUS_ERROR = "ERROR"

POLICY_IGNORE = "ignore"
POLICY_REPORT = "report"
POLICY_REJECT = "reject"
UNEXPECTED_POLICIES = (POLICY_IGNORE, POLICY_REPORT, POLICY_REJECT)

REASON_INTEGRITY_OK = "INTEGRITY_OK"
REASON_FILE_MODIFIED = "FILE_MODIFIED"
REASON_FILE_MISSING = "FILE_MISSING"
REASON_UNEXPECTED_FILE = "UNEXPECTED_FILE"
REASON_MANIFEST_MISSING = "MANIFEST_MISSING"
REASON_MANIFEST_INVALID = "MANIFEST_INVALID"
REASON_MANIFEST_CHECKSUM_MISMATCH = "MANIFEST_CHECKSUM_MISMATCH"
REASON_ROOT_MISSING = "ROOTFS_MISSING"
REASON_ROOT_UNREADABLE = "ROOTFS_UNREADABLE"

SAMPLE_FILES: dict[str, bytes] = {
    "system_config.txt": (
        b"mode=simulation\nlog_level=info\nverification=strict\n"
    ),
    "startup_service.py": (
        b"# Simulated startup service (not executed)\n"
        b"def start():\n    return 'ok'\n"
    ),
    "security_policy.json": (
        b'{"policy": "simulated", "signature_required": true, "version": 1}\n'
    ),
    "device_settings.ini": (
        b"[device]\nid=SIMULATED\nsecure_boot=enabled\n"
    ),
}
SAMPLE_FILE_NAMES = tuple(sorted(SAMPLE_FILES))
_TAMPER_MARKER = b"TAMPERED-CONTENT\n"


@dataclass(frozen=True)
class FileStatus:
    """Verification outcome for one file in the simulated root filesystem."""

    path: str
    status: str
    expected_sha256: str | None
    actual_sha256: str | None
    detail: str


@dataclass(frozen=True)
class FilesystemReport:
    """Public filesystem integrity report with an overall decision."""

    root: Path
    manifest_path: Path
    total_files_checked: int
    files_passed: int
    files_failed: int
    trusted: bool
    decision: str
    reason: str
    unexpected_policy: str
    manifest_present: bool
    files: tuple[FileStatus, ...]
    unexpected_files: tuple[str, ...]

    @property
    def boot_allowed(self) -> bool:
        """Alias for ``trusted`` for readability at call sites."""
        return self.trusted

    @property
    def all_checks_passed(self) -> bool:
        """Alias for ``trusted``."""
        return self.trusted


def _resolve_root(root: Path | str | None) -> Path:
    return Path(root) if root is not None else get_rootfs_path()


def _resolve_manifest(manifest_path: Path | str | None) -> Path:
    return (
        Path(manifest_path)
        if manifest_path is not None
        else get_rootfs_manifest_path()
    )


def _safe_relative(relative_path: str) -> Path:
    """Reject absolute paths, traversal and empty names in test helpers."""
    if not isinstance(relative_path, str):
        raise TamperError("A relative file path must be a string.")
    candidate = Path(relative_path)
    if (
        candidate.is_absolute()
        or not candidate.parts
        or ".." in candidate.parts
        or candidate.name in ("", ".", "..")
    ):
        raise TamperError(
            "Test file paths must be relative and must not contain '..'."
        )
    return candidate


def create_sample_rootfs(
    root: Path | str | None = None, *, overwrite: bool = False
) -> Path:
    """Create the simulated root filesystem with four deterministic files.

    Existing files are not silently replaced; pass ``overwrite=True`` to do so.
    """
    root_path = _resolve_root(root)
    if root_path.exists():
        if not root_path.is_dir():
            raise RootFilesystemError(
                f"Root filesystem path is not a directory: {root_path}"
            )
        if any(root_path.iterdir()) and not overwrite:
            raise RootFilesystemError(
                f"Root filesystem at {root_path} is not empty. "
                "Pass overwrite=True to replace it explicitly."
            )
    try:
        root_path.mkdir(parents=True, exist_ok=True)
        for name, content in SAMPLE_FILES.items():
            (root_path / name).write_bytes(content)
    except OSError as exc:
        raise RootFilesystemError(f"Could not create sample rootfs: {exc}") from exc
    logger.info(
        "Created simulated root filesystem with %d sample file(s) at %s.",
        len(SAMPLE_FILES),
        root_path,
    )
    return root_path


def _failed_report(
    root: Path,
    manifest: Path,
    reason: str,
    *,
    manifest_present: bool,
    unexpected_policy: str = POLICY_REPORT,
    files: tuple[FileStatus, ...] = (),
) -> FilesystemReport:
    return FilesystemReport(
        root=root,
        manifest_path=manifest,
        total_files_checked=len(files),
        files_passed=sum(status.status == STATUS_PASS for status in files),
        files_failed=sum(status.status != STATUS_PASS for status in files),
        trusted=False,
        decision=BOOT_STOPPED,
        reason=reason,
        unexpected_policy=unexpected_policy,
        manifest_present=manifest_present,
        files=files,
        unexpected_files=tuple(
            status.path for status in files if status.status == STATUS_UNEXPECTED
        ),
    )


def verify_filesystem_integrity(
    root: Path | str | None = None,
    manifest_path: Path | str | None = None,
    *,
    unexpected_policy: str = POLICY_REPORT,
) -> FilesystemReport:
    """Verify the simulated root filesystem against the trusted manifest.

    ``unexpected_policy`` controls how files that are not in the manifest are
    handled: ``ignore`` (not reported), ``report`` (listed but not a failure)
    or ``reject`` (listed and the overall result becomes untrusted).

    Verification is read-only: it never creates or updates the manifest.
    """
    if unexpected_policy not in UNEXPECTED_POLICIES:
        raise ValueError(
            "Unexpected-file policy must be one of: "
            + ", ".join(UNEXPECTED_POLICIES)
        )

    root_path = _resolve_root(root)
    manifest = _resolve_manifest(manifest_path)

    try:
        trusted_files = load_trusted_manifest(manifest)
    except ManifestMissingError:
        return _failed_report(
            root_path,
            manifest,
            REASON_MANIFEST_MISSING,
            manifest_present=False,
            unexpected_policy=unexpected_policy,
        )
    except ManifestChecksumMismatchError:
        logger.warning("Filesystem verification stopped: manifest checksum mismatch.")
        return _failed_report(
            root_path,
            manifest,
            REASON_MANIFEST_CHECKSUM_MISMATCH,
            manifest_present=True,
            unexpected_policy=unexpected_policy,
        )
    except (ManifestCorruptError, ManifestError):
        logger.warning("Filesystem verification stopped: trusted manifest is invalid.")
        return _failed_report(
            root_path,
            manifest,
            REASON_MANIFEST_INVALID,
            manifest_present=True,
            unexpected_policy=unexpected_policy,
        )

    if not root_path.is_dir():
        missing = tuple(
            FileStatus(name, STATUS_MISSING, digest, None, "Root filesystem is missing.")
            for name, digest in sorted(trusted_files.items())
        )
        return _failed_report(
            root_path,
            manifest,
            REASON_ROOT_MISSING,
            manifest_present=True,
            unexpected_policy=unexpected_policy,
            files=missing,
        )

    try:
        current_files = collect_file_hashes(root_path)
    except RootFilesystemError:
        return _failed_report(
            root_path,
            manifest,
            REASON_ROOT_UNREADABLE,
            manifest_present=True,
            unexpected_policy=unexpected_policy,
        )

    statuses: list[FileStatus] = []
    for name in sorted(trusted_files):
        expected = trusted_files[name]
        if name not in current_files:
            statuses.append(
                FileStatus(name, STATUS_MISSING, expected, None, "File is missing.")
            )
            continue
        actual = current_files[name]
        if actual == expected:
            statuses.append(
                FileStatus(name, STATUS_PASS, expected, actual, "Hash matches manifest.")
            )
        else:
            statuses.append(
                FileStatus(
                    name, STATUS_MODIFIED, expected, actual, "Hash differs from manifest."
                )
            )

    unexpected_names: list[str] = []
    for name in sorted(current_files):
        if name not in trusted_files:
            if unexpected_policy == POLICY_IGNORE:
                continue
            unexpected_names.append(name)
            statuses.append(
                FileStatus(
                    name,
                    STATUS_UNEXPECTED,
                    None,
                    current_files[name],
                    "File is not listed in the trusted manifest.",
                )
            )

    files = tuple(statuses)
    passed = sum(status.status == STATUS_PASS for status in files)
    failed = sum(status.status != STATUS_PASS for status in files)
    has_modified = any(status.status == STATUS_MODIFIED for status in files)
    has_missing = any(status.status == STATUS_MISSING for status in files)
    has_error = any(status.status == STATUS_ERROR for status in files)
    has_unexpected = bool(unexpected_names)

    if has_modified:
        reason = REASON_FILE_MODIFIED
    elif has_missing:
        reason = REASON_FILE_MISSING
    elif has_error:
        reason = REASON_ROOT_UNREADABLE
    elif has_unexpected and unexpected_policy == POLICY_REJECT:
        reason = REASON_UNEXPECTED_FILE
    else:
        reason = REASON_INTEGRITY_OK

    trusted = reason == REASON_INTEGRITY_OK
    report = FilesystemReport(
        root=root_path,
        manifest_path=manifest,
        total_files_checked=len(files),
        files_passed=passed,
        files_failed=failed,
        trusted=trusted,
        decision=BOOT_ALLOWED if trusted else BOOT_STOPPED,
        reason=reason,
        unexpected_policy=unexpected_policy,
        manifest_present=True,
        files=files,
        unexpected_files=tuple(unexpected_names),
    )
    if trusted:
        logger.info(
            "Filesystem integrity PASSED: %d checked, %d passed, %d failed "
            "(unexpected policy=%s).",
            report.total_files_checked,
            report.files_passed,
            report.files_failed,
            unexpected_policy,
        )
    else:
        logger.warning(
            "Filesystem integrity FAILED: %d checked, %d passed, %d failed "
            "(reason=%s).",
            report.total_files_checked,
            report.files_passed,
            report.files_failed,
            reason,
        )
    return report


def _backup_dir(root: Path) -> Path:
    """Controlled-test backups live OUTSIDE the simulated root filesystem."""
    return root.parent / f"{root.name}_test_backups"


def tamper_rootfs_file_for_test(
    root: Path | str | None = None,
    relative_path: str = "system_config.txt",
    mode: str = "append",
) -> Path:
    """Modify or delete a known file, keeping a backup outside the rootfs.

    Modes: ``append``, ``replace``, ``delete``. The trusted manifest is never
    touched, so verification must detect this change.
    """
    if mode not in ("append", "replace", "delete"):
        raise TamperError("Mode must be 'append', 'replace' or 'delete'.")
    root_path = _resolve_root(root)
    relative = _safe_relative(relative_path)
    target = root_path / relative
    if not target.is_file():
        raise RootFilesystemError(f"Root filesystem file not found: {target}")

    backup = _backup_dir(root_path) / (relative.as_posix() + ".bak")
    if backup.exists():
        raise TamperError(
            f"A controlled-test backup already exists at {backup}. "
            "Restore it before tampering again."
        )
    original = target.read_bytes()
    try:
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(original)
        if mode == "append":
            target.write_bytes(original + _TAMPER_MARKER)
        elif mode == "replace":
            target.write_bytes(_TAMPER_MARKER)
        else:  # delete
            target.unlink()
    except OSError as exc:
        raise TamperError(f"Could not apply controlled filesystem tampering: {exc}") from exc

    logger.warning(
        "Controlled test: tampered rootfs file %s (mode=%s, backup outside rootfs).",
        relative.as_posix(),
        mode,
    )
    return target


def restore_rootfs_file_from_backup(
    root: Path | str | None = None,
    relative_path: str = "system_config.txt",
) -> Path:
    """Restore a file modified by :func:`tamper_rootfs_file_for_test`."""
    root_path = _resolve_root(root)
    relative = _safe_relative(relative_path)
    backup = _backup_dir(root_path) / (relative.as_posix() + ".bak")
    try:
        original = backup.read_bytes()
    except OSError as exc:
        raise TamperError(f"No controlled-test backup found at {backup}.") from exc
    target = root_path / relative
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(original)
        backup.unlink()
    except OSError as exc:
        raise TamperError(f"Could not restore rootfs file: {exc}") from exc
    logger.info("Restored rootfs file %s from controlled-test backup.", relative.as_posix())
    return target


def add_unexpected_file_for_test(
    root: Path | str | None = None,
    relative_path: str = "unexpected_note.txt",
    content: bytes | None = None,
) -> Path:
    """Create an extra file that is not listed in the trusted manifest."""
    root_path = _resolve_root(root)
    relative = _safe_relative(relative_path)
    target = root_path / relative
    if target.exists():
        raise RootFilesystemError(f"Test file already exists: {target}")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if content is not None else b"unexpected test file\n")
    except OSError as exc:
        raise TamperError(f"Could not create test file: {exc}") from exc
    logger.warning(
        "Controlled test: added unexpected rootfs file %s.", relative.as_posix()
    )
    return target


def remove_unexpected_file_for_test(
    root: Path | str | None = None,
    relative_path: str = "unexpected_note.txt",
) -> None:
    """Remove a file previously created by :func:`add_unexpected_file_for_test`."""
    root_path = _resolve_root(root)
    relative = _safe_relative(relative_path)
    target = root_path / relative
    if target.exists():
        target.unlink()
        logger.info("Removed controlled-test rootfs file %s.", relative.as_posix())
