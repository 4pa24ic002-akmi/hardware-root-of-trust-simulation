# TEST 3 — Kernel Signature Verification Test Report

**Date:** 2026-11-28
**Module:** `app/modules/kernel_verification/`
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5
**Method:** Isolated temporary directory with a dedicated development Ed25519
kernel key pair, a sample kernel image and its signature sidecar. The boot-workflow
check used separate temporary bootloader/kernel/rootfs artefacts. No project
implementation code was changed.
**Secret handling:** No key or signature bytes are printed; only decision flags,
reason codes and file lengths are reported.

## Test results

| ID | Test | Procedure | Expected | Actual | Status |
| --- | --- | --- | --- | --- | --- |
| KERN-01 | Verify original signed kernel | Signed the sample kernel with the trusted kernel key, then called `verify_kernel_signature()` | ACCEPTED (`SIGNATURE_VALID`) | `trusted=True`, `reason=SIGNATURE_VALID` | **PASS** |
| KERN-02 | Modify the kernel file | Appended bytes with the controlled tamper helper | File changes | 133 → 154 bytes | **PASS** |
| KERN-03 | Verify modified kernel | Verified the modified file with the original signature | REJECTED (`SIGNATURE_INVALID`) | `trusted=False`, `reason=SIGNATURE_INVALID` | **PASS** |
| KERN-04 | Verify unsigned kernel | Created a second kernel image with no signature file | REJECTED (`KERNEL_SIGNATURE_MISSING`) | `trusted=False`, `reason=KERNEL_SIGNATURE_MISSING` | **PASS** |
| KERN-05 | Verify incorrect signature | Replaced the sidecar with a fabricated 64-byte signature over the original image | REJECTED (`SIGNATURE_INVALID`) | `trusted=False`, `reason=SIGNATURE_INVALID` | **PASS** |
| KERN-06 | Verify missing kernel file | Verified a non-existent kernel path | SAFE FAILURE, no exception | No exception; `trusted=False`, `reason=KERNEL_FILE_MISSING` | **PASS** |
| KERN-07 | Boot workflow stops on kernel failure | Tampered the kernel, ran `run_trusted_boot()` with valid bootloader and rootfs | `BOOT_STOPPED` at `kernel`; filesystem not checked | `decision=BOOT_STOPPED`, `stopped_at=kernel`, `bootloader_trusted=True`, filesystem not checked | **PASS** |

**Focused scenario result:** 7/7 checks passed (`ALL_PASS=true`).

The module logged verification outcomes (`SIGNATURE_INVALID`,
`KERNEL_SIGNATURE_MISSING`, `KERNEL_FILE_MISSING`) with the kernel SHA-256
digest. No key material or signature value was logged or printed.

## Corroborating automated suite

```powershell
python -m pytest tests/test_kernel_verification.py -q -ra --tb=short
```

**Result: 13 passed** (no failures, errors or skips). Those tests additionally
cover malformed signatures, missing public keys, cross-key rejection (a
bootloader key cannot verify a kernel), key-identity separation, backup
protection and no-silent-overwrite behaviour.

## Errors observed

- The first run of the temporary test harness stopped with
  `KernelFileError: A kernel image already exists ... Pass overwrite=True`.
  **Cause:** the harness setup helper tried to create a sample kernel at a path
  that the focused scenario had already populated. This was a test-harness
  setup mistake, not an implementation defect — the module correctly refused a
  silent overwrite. The harness was corrected to use a separate image path, and
  all seven checks then passed.

No unexpected exceptions occurred in the application code during the final run.

## Important limitations

- This is a software simulation: no real kernel is loaded or executed, and the
  image is a text placeholder.
- The signature covers a domain-separated SHA-256 digest using a development
  Ed25519 key stored in a PEM file, not a hardware-protected key.
- Tampering was applied only to temporary files with the controlled helper.
- The boot-workflow check verifies ordering and fail-closed behaviour, not
  real hardware boot enforcement.

## Conclusion

The kernel verification module accepts the original signed kernel and rejects a
modified file, a missing signature, a fabricated signature and a missing file.
A kernel failure stops the simulated boot sequence at the kernel stage, and the
filesystem stage is not executed.
