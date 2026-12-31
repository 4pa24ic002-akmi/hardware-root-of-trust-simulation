"""Development Ed25519 signing key management for the boot simulation.

The private key is stored in a dedicated directory outside the public
application package (``app/``) and is loaded only transiently for signing.
It is never included in returned objects, API data or log messages.

These are development-only keys. A real product would use hardware-protected
keys, a proper key management service and a revocation/rotation process.
"""

from __future__ import annotations

import hashlib
import logging
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ...config import get_signing_private_key_path, get_signing_public_key_path
from .errors import SigningKeyError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SigningKeyPairInfo:
    """Public information about a signing key pair.

    Deliberately contains no key object and no key bytes, so it is safe to
    return to callers or display in a dashboard.
    """

    private_key_path: Path
    public_key_path: Path
    public_key_fingerprint: str
    generated_new_key: bool


def public_key_fingerprint(key: Ed25519PublicKey) -> str:
    """Return a public SHA-256 fingerprint of an Ed25519 public key."""
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def _restrict_private_key_permissions(path: Path) -> None:
    """Best-effort owner-only permissions for the private key file."""
    try:
        path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    except OSError as exc:  # Windows may ignore POSIX mode bits.
        logger.debug("Could not restrict private key file permissions: %s", exc)


def _write_private_key(path: Path, key: Ed25519PrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(data)
    _restrict_private_key_permissions(path)


def _write_public_key(path: Path, key: Ed25519PrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(data)


def load_private_key(private_key_path: Path | str | None = None) -> Ed25519PrivateKey:
    """Load the Ed25519 private key used for signing.

    The key object exists only in memory for the duration of the caller's
    operation; it is never logged or returned by public API functions.
    """
    path = Path(private_key_path) if private_key_path is not None else get_signing_private_key_path()
    try:
        data = path.read_bytes()
        key = serialization.load_pem_private_key(data, password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise SigningKeyError(
            f"Could not load the Ed25519 private key at {path}. "
            "Generate a development key pair first."
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningKeyError("The signing key is not an Ed25519 private key.")
    return key


def load_public_key(public_key_path: Path | str | None = None) -> Ed25519PublicKey:
    """Load the trusted Ed25519 public key used for verification."""
    path = Path(public_key_path) if public_key_path is not None else get_signing_public_key_path()
    try:
        data = path.read_bytes()
        key = serialization.load_pem_public_key(data)
    except (OSError, ValueError, TypeError) as exc:
        raise SigningKeyError(
            f"Could not load the Ed25519 public key at {path}."
        ) from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SigningKeyError("The verification key is not an Ed25519 public key.")
    return key


def generate_signing_key_pair(
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    *,
    overwrite: bool = False,
) -> SigningKeyPairInfo:
    """Create (or reuse) a development Ed25519 signing key pair.

    Args:
        private_key_path: Destination for the private key. Defaults to the
            protected ``keys/`` directory outside ``app/``.
        public_key_path: Destination for the public key.
        overwrite: Explicitly replace existing key files with a new key pair.

    Returns:
        ``SigningKeyPairInfo`` containing only paths, a public fingerprint and
        whether a new key was generated. No secret material is returned.

    Raises:
        SigningKeyError: If existing key files conflict or cannot be written.
    """
    private_path = (
        Path(private_key_path) if private_key_path is not None else get_signing_private_key_path()
    )
    public_path = (
        Path(public_key_path) if public_key_path is not None else get_signing_public_key_path()
    )

    generated_new_key = False
    try:
        if overwrite or not private_path.exists():
            if public_path.exists() and not overwrite:
                raise SigningKeyError(
                    "A public key already exists but the private key is missing. "
                    "Pass overwrite=True to replace the key pair explicitly."
                )
            private_key = Ed25519PrivateKey.generate()
            generated_new_key = True
            _write_private_key(private_path, private_key)
            _write_public_key(public_path, private_key)
        else:
            private_key = load_private_key(private_path)
            if public_path.exists():
                existing_public = load_public_key(public_path)
                if public_key_fingerprint(existing_public) != public_key_fingerprint(
                    private_key.public_key()
                ):
                    raise SigningKeyError(
                        "The existing public key does not match the private key."
                    )
            else:
                _write_public_key(public_path, private_key)
    except OSError as exc:
        raise SigningKeyError(f"Could not write signing key files: {exc}") from exc

    logger.info(
        "Development Ed25519 signing key pair ready (new key generated: %s).",
        generated_new_key,
    )
    return SigningKeyPairInfo(
        private_key_path=private_path,
        public_key_path=public_path,
        public_key_fingerprint=public_key_fingerprint(private_key.public_key()),
        generated_new_key=generated_new_key,
    )
