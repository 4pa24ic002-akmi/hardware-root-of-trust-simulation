# TEST 4 — Root Filesystem Integrity Test Report

**Date:** 2026-11-29
**Module:** `app/modules/filesystem_integrity/`
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5
**Method:** Isolated temporary root filesystem and trusted manifest outside the
rootfs. Controlled tampering helpers were used for all modifications. No
project implementation code was changed.
**Secret handling:** No hash or digest values are printed; only statuses,
reason codes and counts are reported.

## Test results

| ID | Test | Procedure | Expected | Actual | Status |
| --- | --- | --- | --- | --- | --- |
| FS-01 | Verify original root filesystem | Created four sample files and a one-time trusted manifest; ran verification | INTEGRITY PASS | `trusted=True`, `reason=INTEGRITY_OK`, 4 checked / 4 passed / 0 failed | **PASS** |
| FS-02 | Modify `system_config.txt` | Appended bytes with the controlled tamper helper | File status `MODIFIED`, hash differs from reference | `status=MODIFIED`, `hash_mismatch=True` | **PASS** |
| FS-03 | Re-run integrity verification after modification | Verified against unchanged manifest | INTEGRITY FAIL | `trusted=False`, `reason=FILE_MODIFIED`, 1 failed | **PASS** |
| FS-04 | Delete a required system file | Deleted `device_settings.ini` via the controlled helper | File status `MISSING`, no actual digest | `status=MISSING`, `actual_digest_present=False` | **PASS** |
| FS-05 | Re-run verification after deletion | Verified against unchanged manifest | INTEGRITY FAIL | `trusted=False`, `reason=FILE_MISSING`, 1 failed | **PASS** |
| FS-06 | Add an unexpected file | Created `unexpected_note.txt` in the rootfs | Extra file present | File created | **PASS** |
| FS-07 | Verify unexpected file policy | Verified with `ignore`, `report` and `reject` policies | Reported according to policy | `ignore`: trusted, not listed, 4 checked; `report`: trusted, listed, 5 checked; `reject`: untrusted, `UNEXPECTED_FILE`, listed, 5 checked | **PASS** |
| FS-08 | Modify trusted manifest | Changed one stored hash inside the manifest JSON | DETECTED or REJECTED | `trusted=False`, `reason=MANIFEST_CHECKSUM_MISMATCH` | **PASS** |
| FS-09 | No automatic hash regeneration | Compared manifest bytes before and after verification | Verification must not rewrite the manifest | Manifest unchanged by verification and still differs from original | **PASS** |
| FS-10 | Manifest overwrite protection | Called `create_trusted_manifest()` again on the existing manifest | Refuse to overwrite by default | `ManifestError` raised | **PASS** |

**Focused scenario result:** 10/10 checks passed (`ALL_PASS=true`).

## Corroborating automated suite

```powershell
python -m pytest tests/test_filesystem_integrity.py -q -ra --tb=short
```

**Result: 14 passed** (no failures, errors or skips). Those tests additionally
cover manifest absence, empty filesystem, manifest stored outside the rootfs,
missing rootfs, backup protection and invalid-policy rejection.

## Errors observed

None. All integrity failures were expected defensive results; the only
exception was the intended `ManifestError` when attempting an unauthorised
manifest overwrite.

## Important limitations

- This is a **simple SHA-256 manifest**, not production-grade dm-verity, a
  signed filesystem, or a hardware-anchored measured boot.
- The manifest checksum is a self-consistency check, **not a digital
  signature**. An attacker who can write the manifest could also recompute the
  checksum; this test only demonstrates detection of an unsophisticated edit.
- Verification never regenerates trusted hashes, but the explicit
  `overwrite=True` option exists for intentional setup by an operator.
- All modifications were applied to isolated temporary files using controlled
  helpers; no real system files were touched.

## Conclusion

The filesystem integrity module passes the untouched filesystem, detects
modified and missing required files, reports unexpected files according to the
configured policy, and detects or safely rejects modification of the trusted
manifest. Verification did not regenerate trusted hashes after tampering.
