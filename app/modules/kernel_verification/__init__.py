"""Phase 3: Ed25519 signature verification for a simulated kernel.

The kernel uses its own signing identity (separate key files and a separate
signature domain) from the bootloader. This is a software simulation of a boot
stage, not real kernel verification in hardware.
"""

from .kernel import (
    BOOT_ALLOWED,
    BOOT_STOPPED,
    REASON_INVALID_SIGNATURE,
    REASON_MISSING_IMAGE,
    REASON_MISSING_SIGNATURE,
    REASON_PUBLIC_KEY_UNAVAILABLE,
    REASON_SIGNATURE_MALFORMED,
    REASON_VALID_SIGNATURE,
    STAGE_REJECTED,
    STAGE_TRUSTED,
    KernelSignatureInfo,
    KernelStatus,
    KernelVerificationResult,
    create_sample_kernel,
    get_kernel_status,
    restore_kernel_from_backup,
    sha256_hex,
    sign_kernel,
    tamper_kernel_for_test,
    verify_kernel_signature,
)
from .errors import (
    KernelFileError,
    KernelKeyError,
    KernelSignatureFileError,
    KernelTamperError,
    KernelVerificationError,
)
from .keys import (
    generate_kernel_signing_key_pair,
    load_kernel_private_key,
    load_kernel_public_key,
)

__all__ = [
    "BOOT_ALLOWED",
    "BOOT_STOPPED",
    "KernelFileError",
    "KernelKeyError",
    "KernelSignatureFileError",
    "KernelSignatureInfo",
    "KernelStatus",
    "KernelTamperError",
    "KernelVerificationError",
    "KernelVerificationResult",
    "REASON_INVALID_SIGNATURE",
    "REASON_MISSING_IMAGE",
    "REASON_MISSING_SIGNATURE",
    "REASON_PUBLIC_KEY_UNAVAILABLE",
    "REASON_SIGNATURE_MALFORMED",
    "REASON_VALID_SIGNATURE",
    "STAGE_REJECTED",
    "STAGE_TRUSTED",
    "create_sample_kernel",
    "generate_kernel_signing_key_pair",
    "get_kernel_status",
    "load_kernel_private_key",
    "load_kernel_public_key",
    "restore_kernel_from_backup",
    "sha256_hex",
    "sign_kernel",
    "tamper_kernel_for_test",
    "verify_kernel_signature",
]
