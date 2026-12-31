# TEST 2 — Secure Bootloader Verification Test Report

**Date:** 2026-11-28
**Module:** `app/modules/secure_boot/`
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5
**Method:** Isolated temporary directory with development Ed25519 key pairs, a
sample bootloader image and its signature sidecar. No project implementation
code was changed.
**Secret handling:** No signature bytes or key material are printed below; only
decision flags, reason codes and byte-comparison counts are reported.

## Test results

| ID | Test | Procedure | Expected | Actual | Status |
| --- | --- | --- | --- | --- | --- |
| BOOT-01 | Verify original signed bootloader | Created sample image, signed it with the trusted private key, called `verify_bootloader_signature()` | ACCEPTED (`SIGNATURE_VALID`) | `trusted=True`, `reason=SIGNATURE_VALID` | **PASS** |
| BOOT-02 | Modify one byte of the image | Flipped one bit in one byte using the controlled tamper helper, recomputed SHA-256 from file bytes, verified again | REJECTED (`SIGNATURE_INVALID`); digest changes | `trusted=False`, `reason=SIGNATURE_INVALID`, `changed_bytes=1`, `sha256_changed=True` | **PASS** |
| BOOT-03 | Verify unsigned bootloader | Created a second sample image without producing a signature file | REJECTED (`SIGNATURE_MISSING`) | `trusted=False`, `reason=SIGNATURE_MISSING`, `signature_exists=False` | **PASS** |
| BOOT-04 | Verify with incorrect public key | Generated a separate, valid Ed25519 key pair and used its public key | REJECTED (`SIGNATURE_INVALID`) | `trusted=False`, `reason=SIGNATURE_INVALID` | **PASS** |
| BOOT-05 | Missing bootloader file | Verified a path that does not exist | SAFE FAILURE, no exception | No exception; `trusted=False`, `reason=BOOTLOADER_FILE_MISSING` | **PASS** |
| BOOT-06 | Decision uses actual image bytes | Inspected the public verifier's parameters and the byte/digest comparison from BOOT-02 | No caller-supplied digest accepted | Parameters are `['image_path', 'public_key_path', 'signature_path']`; no `digest` parameter; one-byte change altered SHA-256 and invalidated the signature | **PASS** |

**Focused scenario result:** 6/6 checks passed (`ALL_PASS=true`).

The module logged the verification outcomes (`SIGNATURE_INVALID`,
`SIGNATURE_MISSING`, `BOOTLOADER_FILE_MISSING`) with the image SHA-256 digest,
but no signature or private key material.

## Corroborating automated suite

```powershell
python -m pytest tests/test_secure_boot.py -q -ra --tb=short
```

**Result: 11 passed** (no failures, errors or skips). Those tests additionally
cover malformed signatures, missing keys, key-pair idempotency, tamper backup
protection and no-silent-overwrite behaviour.

## Errors observed

None. All rejections were the expected defensive outcomes returned as
verification results; no unexpected exception was raised.

## Important limitations

- This is a **software simulation** of bootloader verification. There is no
  ROM code, no hardware trust anchor and no execution of the simulated image.
- Signing keys are development PEM files in `keys/`, not hardware-protected.
- The signature covers a domain-separated SHA-256 digest of the image bytes;
  this is Ed25519 verification, not a hardware secure-boot implementation.
- Tampering was performed with the controlled test helper on a temporary file;
  no project artefact was modified.

## Conclusion

The bootloader verification module accepts the original signed image and
rejects a one-byte modification, an unsigned image, a wrong verification key
and a missing file. The decision is recomputed from the actual image bytes on
every verification and cannot be overridden by a caller-supplied digest.
