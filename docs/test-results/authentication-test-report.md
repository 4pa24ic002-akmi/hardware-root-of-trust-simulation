# TEST 6 — Device Authentication Test Report

**Date:** 2026-11-29
**Module:** `app/modules/authentication/`
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5
**Method:** Isolated temporary PUF registry database; `AuthenticationService`
used a shared `SimulatedPUFService`. A root logger handler captured all log
messages during the flow for secret-leakage analysis. No project implementation
code was changed.
**Secret handling:** No credential, HMAC response or nonce value is printed;
only reason codes, lengths and boolean comparisons appear below.

## Test results

| ID | Test | Procedure | Expected | Actual | Status |
| --- | --- | --- | --- | --- | --- |
| AUTH-01 | Register Device A | `register_device_for_authentication()` | Registered, valid public ID, 64-char fingerprint | `registered=True`, `fingerprint_length=64` | **PASS** |
| AUTH-02 | Generate fresh challenges | Created two challenges for A | 64 hex chars, distinct nonces | `nonce_length=64`, `nonces_distinct=True` | **PASS** |
| AUTH-03 | Generate correct HMAC response | `generate_device_response()` with challenge nonce | 64 hex chars (HMAC-SHA256 = 32 bytes) | `response_hex_length=64` | **PASS** |
| AUTH-04 | Verify Device A | Submitted correct response | AUTHENTICATED | `success=True`, `reason=AUTHENTICATED` | **PASS** |
| AUTH-05 | Unregistered Device B | Verified a valid-format but unregistered ID | REJECTED | `success=False`, `reason=UNREGISTERED_DEVICE` | **PASS** |
| AUTH-06 | Incorrect HMAC response | Flipped one character of a valid response | REJECTED | `success=False`, `reason=INVALID_RESPONSE` | **PASS** |
| AUTH-07 | Replay accepted challenge | Verified the same nonce/response a second time | REJECTED | `success=False`, `reason=CHALLENGE_REPLAYED` | **PASS** |
| AUTH-08 | Expired challenge | Issued at t, verified at t + TTL + 1 with correct response | REJECTED | `success=False`, `reason=CHALLENGE_EXPIRED` | **PASS** |
| AUTH-09 | Constant-time comparison | Inspected `AuthenticationService.verify_device_response` source | Uses constant-time HMAC verification | `hmac.compare_digest` present in verifier source | **PASS** |
| AUTH-10 | No secrets in logs | Captured DEBUG logs during a fresh register/challenge/response/verify flow | No credential or response in logs | `credential_hex_absent=True`, `response_absent=True`, `private_key_absent=True` | **PASS** |

**Focused scenario result:** 10/10 checks passed (`ALL_PASS=true`).

## Corroborating automated suite

```powershell
python -m pytest tests/test_authentication.py -q -ra --tb=short
```

**Result: 11 passed** (no failures, errors or skips). Those tests additionally
cover invalid/malformed device IDs, unknown challenges, purpose-separated
credentials, fresh nonces, authentication history and no secrets in logs/history.

## Errors observed

Two errors occurred in the **temporary test harness**, not in the implementation:

1. The first run attempted to inspect a non-existent module-level
   `verify_device_response` function and raised `AttributeError`. Verification
   is a method of `AuthenticationService`; the harness was corrected.
2. The second run reported AUTH-03 as failed because the harness expected
   **128** hex characters for an HMAC-SHA256 response. The correct length is
   **64** hex characters (32 bytes). The assertion was corrected and the full
   scenario was rerun successfully.

No unexpected application exceptions or implementation defects were found.

## Important limitations

- This is a software simulation. The authentication credential is derived from
  a public labelled PUF simulation seed, not measured from hardware or held in
  a secure element.
- Challenge state and used-nonce tracking are in-memory and reset on restart.
- The simulation does not provide TLS/mTLS, server authentication, encryption,
  rate limiting, attestation or device provisioning/rotation.
- Log capture covered the module's own logging during the scenario; it is not
  a proof about all possible runtime paths.

## Conclusion

A registered device with a correct HMAC response is authenticated. Unregistered
devices, altered responses, replayed challenges and expired challenges are all
safely rejected. Verification uses `hmac.compare_digest`, and no credential or
HMAC response appeared in captured logs.
