"""Phase 2: Ed25519 signature verification for a simulated bootloader.

Minimal usage::

    from app.modules.secure_boot import (
        create_sample_bootloader,
        generate_signing_key_pair,
        sign_bootloader,
        run_simulated_boot,
    )

    generate_signing_key_pair()
    create_sample_bootloader()
    sign_bootloader()
    status = run_simulated_boot()
    print(status.decision)  # "BOOT_ALLOWED" only when the signature is valid

This is a software simulation of a boot decision. It does not implement real
hardware secure boot, ROM verification or a trusted platform module.
"""

from .bootloader import (
    BOOT_ALLOWED,
    BOOT_STOPPED,
    REASON_INVALID_SIGNATURE,
    REASON_MISSING_IMAGE,
    REASON_MISSING_SIGNATURE,
    REASON_PUBLIC_KEY_UNAVAILABLE,
    REASON_SIGNATURE_MALFORMED,
    REASON_VALID_SIGNATURE,
    BootloaderStatus,
    SignatureInfo,
    VerificationResult,
    create_sample_bootloader,
    get_bootloader_status,
    restore_bootloader_from_backup,
    run_simulated_boot,
    sha256_hex,
    sign_bootloader,
    tamper_bootloader_for_test,
    verify_bootloader_signature,
)
from .errors import (
    BootloaderFileError,
    SecureBootError,
    SignatureFileError,
    SigningKeyError,
    TamperError,
)
from .keys import (
    SigningKeyPairInfo,
    generate_signing_key_pair,
    load_public_key,
    public_key_fingerprint,
)

__all__ = [
    "BOOT_ALLOWED",
    "BOOT_STOPPED",
    "BootloaderFileError",
    "BootloaderStatus",
    "REASON_INVALID_SIGNATURE",
    "REASON_MISSING_IMAGE",
    "REASON_MISSING_SIGNATURE",
    "REASON_PUBLIC_KEY_UNAVAILABLE",
    "REASON_SIGNATURE_MALFORMED",
    "REASON_VALID_SIGNATURE",
    "SecureBootError",
    "SignatureFileError",
    "SignatureInfo",
    "SigningKeyPairInfo",
    "SigningKeyError",
    "TamperError",
    "VerificationResult",
    "create_sample_bootloader",
    "generate_signing_key_pair",
    "get_bootloader_status",
    "load_public_key",
    "public_key_fingerprint",
    "restore_bootloader_from_backup",
    "run_simulated_boot",
    "sha256_hex",
    "sign_bootloader",
    "tamper_bootloader_for_test",
    "verify_bootloader_signature",
]
