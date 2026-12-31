# TEST 5 — Secure OTA Update and Rollback Test Report

**Date:** 2026-11-29
**Module:** `app/modules/ota/`
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5
**Method:** Isolated temporary update signing key, package directory and JSON
OTA state. All packages and state files were created in a temporary directory.
No project implementation code was changed.
**Secret handling:** No signature or key bytes are printed; only reason codes,
slot names and version numbers are reported.

## Test results

| ID | Test | Procedure | Expected | Actual | Status |
| --- | --- | --- | --- | --- | --- |
| OTA-01 | Create valid update package | Created v1.1.0 package for `SIMULATED-DEVICE-V1` | Package exists with correct version | `exists=True`, `version=1.1.0` | **PASS** |
| OTA-02 | Sign package | Signed with the dedicated update private key | Signature present | `signature_present=True` | **PASS** |
| OTA-03 | Verify signature | Verified with the trusted update public key | ACCEPTED | `trusted=True`, `reason=SIGNATURE_VALID` | **PASS** |
| OTA-04 | Install into inactive slot | Installed v1.1.0 with a healthy result | Staged in B (A was active) | `success=True`, `installed_slot=B`, `previous=A` | **PASS** |
| OTA-05 | Simulate successful health check | Health check outcome `healthy=True` | No rollback | `success=True`, `rolled_back=False` | **PASS** |
| OTA-06 | New slot becomes active | Inspected slot state after install | Active slot B, version 1.1.0 | `active_slot=B`, `version=1.1.0` | **PASS** |
| OTA-07 | Create and modify another update | Created v1.2.0, tampered its payload | Verification fails | `verification_reason=SIGNATURE_INVALID` | **PASS** |
| OTA-08 | Attempt to install modified update | Installed the tampered package | REJECTED | `success=False`, `reason=SIGNATURE_INVALID` | **PASS** |
| OTA-09 | Rejection leaves slots unchanged | Inspected active slot/version after rejection | Still B / 1.1.0 | `active_slot=B`, `version=1.1.0` | **PASS** |
| OTA-10 | Failed health check | Created v1.3.0 and installed with `health_check_ok=False` | Failure with rollback | `success=False`, `reason=HEALTH_CHECK_FAILED`, `rolled_back=True` | **PASS** |
| OTA-11 | Rollback to previous working slot | Inspected slot state after failed update | Active B with healthy 1.1.0 retained | `active_slot=B`, `version=1.1.0`, `status=healthy` | **PASS** |
| OTA-12 | Disallowed older version | Created and signed v1.0.9, attempted install | REJECTED | `success=False`, `reason=DOWNGRADE_REJECTED` | **PASS** |
| OTA-13 | Slot unchanged after downgrade attempt | Inspected active slot/version | Still B / 1.1.0 | `active_slot=B`, `version=1.1.0` | **PASS** |
| OTA-14 | Update history recorded | Counted history entries | Events retained | 6 history entries | **PASS** |

**Focused scenario result:** 14/14 checks passed (`ALL_PASS=true`).

The previous active version (B / 1.1.0) remained available and healthy after the
failed update; the failed v1.3.0 was staged into inactive slot A and marked
failed, so the working slot was preserved.

## Corroborating automated suites

```powershell
python -m pytest tests/test_ota_slots.py tests/test_update_package.py -q -ra --tb=short
```

**Result: 24 passed** (no failures, errors or skips). These cover package format
and signing, unsigned/modified/wrong-target/malformed packages, slot activation,
rollback, version policy, state persistence and history display.

## Errors observed

- The first run of the temporary harness ended with
  `AttributeError: 'OTAUpdater' object has no attribute 'close'` because the
  harness attempted cleanup through a method that the class does not provide.
  This was a **harness error**, not an implementation defect (`OTAUpdater` keeps
  no open connection). The call was removed and the full scenario was rerun
  successfully.

No unexpected application exceptions occurred during the final run.

## Important limitations

- This is a software simulation. No firmware is transferred to, or installed
  on, a physical embedded device.
- The health check is a caller-controlled boolean, not a real device diagnostic.
- The version policy is a simple `major.minor.patch` monotonic comparison, not
  a hardware anti-rollback mechanism.
- Slots and history are stored in a JSON file; there is no secure storage or
  hardware-protected version counter.
- All packages were created and modified in an isolated temporary directory.

## Conclusion

The OTA module accepted and installed a valid signed update, rejected a
tampered update without changing slots, rolled back to the previously working
slot after a failed health check while preserving version 1.1.0, and rejected a
disallowed older version. All outcomes were recorded in the update history.
