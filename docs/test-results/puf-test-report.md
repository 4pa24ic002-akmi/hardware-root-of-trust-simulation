# TEST 1 — Simulated PUF Test Report

**Date:** 2026-11-28
**Module:** `app/modules/puf/`
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5
**Method:** Isolated temporary SQLite database; a fresh `SimulatedPUFService`
instance was created against the same database to simulate an application
restart. No project implementation code was changed.
**Secret handling:** No raw simulated response or derived credential value is
printed in this report. Only boolean comparisons, lengths and exception types
are reported.

## Test results

| ID | Test | Procedure | Expected | Actual | Status |
| --- | --- | --- | --- | --- | --- |
| PUF-01 | Create Device A | `create_device()` on an empty temporary database | Public ID with format `SIM-DEV-<16 hex>` | Valid 24-character ID produced | **PASS** |
| PUF-02 | Generate simulated PUF response for A | `reproduce_response(id_a)` | 32-byte deterministic response | 32 bytes produced (value not printed) | **PASS** |
| PUF-03 | Generate device credential for A | `derive_credential(id_a)` | 256-bit credential | 32 bytes produced (value not printed) | **PASS** |
| PUF-04 | Reproduce response after restart | Closed first service; new `SimulatedPUFService(same_db)`; reproduced response | Byte-for-byte equal to original | Equal | **PASS** |
| PUF-05 | Reproduce credential after restart | New service instance; derived credential again | Byte-for-byte equal to original | Equal | **PASS** |
| PUF-06 | Confirm identity reproducible | Compared metadata, response and credential across the restart | All three identical | All three identical | **PASS** |
| PUF-07 | Create Device B | `create_device()` on the same database | Distinct valid public ID | Distinct ID produced | **PASS** |
| PUF-08 | Different simulated responses | Reproduced both devices' responses | Responses differ | Differ | **PASS** |
| PUF-09 | Different credentials | Derived both devices' credentials | Credentials differ | Differ | **PASS** |
| PUF-10 | Invalid device identifier | Six malformed inputs (empty, `None`, integer, wrong format, wrong case, wrong length) submitted to `reproduce_response()` | Each raises `InvalidDeviceIdError` | 6/6 raised `InvalidDeviceIdError` | **PASS** |
| PUF-11 | Missing metadata | Stored `created_at` set to empty string via direct SQLite update in the temporary DB | `get_metadata()` raises `DeviceMetadataError` | Raised `DeviceMetadataError` | **PASS** |
| PUF-12 | Corrupted metadata | Stored `response_commitment` replaced with a wrong 64-hex value after restoring `created_at` | `reproduce_response()` raises `DeviceMetadataError` | Raised `DeviceMetadataError` | **PASS** |

**Focused scenario result:** 12/12 checks passed (`ALL_PASS=true`).

## Corroborating automated suite

```powershell
python -m pytest tests/test_puf.py -q -ra --tb=short
```

**Result: 23 passed** (no failures, errors or skips). These existing tests cover
device creation, restart reproducibility, device separation, HKDF derivation,
invalid identifiers, unknown devices, missing/corrupted metadata, no secret in
the SQLite file, minimal schema, and no secrets in logs.

## Errors observed

None. No exceptions other than the expected defensive
`InvalidDeviceIdError` and `DeviceMetadataError` were raised; those were the
intended rejection outcomes for PUF-10…PUF-12.

## Important limitations

- The "restart" was simulated by closing the service and opening a new one
  against the same SQLite file, not by terminating and relaunching a full
  process. The persistence mechanism under test (stored public metadata plus a
  fixed labelled simulation seed) is the same one a real restart would use.
- The simulated PUF response is derived from a **public, labelled software
  seed**, not measured from physical SRAM. It provides reproducibility for a
  teaching demonstration, not physical unclonability or hardware-rooted trust.
- Metadata corruption was injected by directly editing the temporary SQLite
  database; this tests fail-closed validation, not resistance to an attacker
  with database write access.
- No credential, response or commitment value is reproduced in this report.

## Conclusion

The simulated PUF module behaves as expected: the same simulated device
reproduces its identity across a service restart, two simulated devices have
different responses and credentials, and invalid identifiers or damaged
metadata are safely rejected.
