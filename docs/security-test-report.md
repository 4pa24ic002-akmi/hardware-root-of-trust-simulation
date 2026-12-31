# Security Test Report — Phase 9

**Project:** Hardware Root of Trust-Enabled Trusted Boot, Secure Software Updates and Device Authentication (software simulation)
**Date:** 2026-11-28
**Environment:** Windows 11, Python 3.12.10, pytest 8.3.5, FastAPI 0.115.6, cryptography 44.0.3
**Plan:** `docs/security-test-plan.md`
**Automated suite:** `tests/test_security_attacks.py`

## Execution summary

```powershell
python -m pytest -q
```

**Result: 146 passed, 1 benign deprecation warning** (anyio `BlockingPortal` alias from Starlette's TestClient). All 18 structured security tests (ST-01…ST-18) passed.

Every expected defensive outcome was asserted together with its recorded event where applicable. Verification was never disabled to obtain a pass, and trusted reference values were never regenerated after tampering.

## Detailed results

| ID | Attack scenario | Test procedure | Expected result | Actual result | Status |
| --- | --- | --- | --- | --- | --- |
| ST-01 | Bootloader image modification | `POST /api/test/bootloader-tamper`, then `POST /api/boot/run`; inspect result and event log. | Boot stops at `bootloader`; workflow reason `BOOTLOADER_VERIFICATION_FAILED`; stage event `SIGNATURE_INVALID`. | Boot stopped at `bootloader`; workflow reason matched; stage event `SIGNATURE_INVALID` present; device UNTRUSTED. | **PASS** |
| ST-02 | Kernel image modification | `POST /api/test/kernel-tamper`, then full boot. | Boot stops at `kernel`; workflow reason `KERNEL_VERIFICATION_FAILED`; stage event `SIGNATURE_INVALID`. | Boot stopped at `kernel`; workflow reason matched; stage event present. | **PASS** |
| ST-03 | Root filesystem file modification | `POST /api/test/filesystem-tamper`, then full boot; check trust status. | Boot stops at `filesystem`; workflow reason `FILESYSTEM_INTEGRITY_FAILED`; stage event `FILE_MODIFIED`; device UNTRUSTED. | All conditions matched; overview reported `UNTRUSTED`. | **PASS** |
| ST-04 | Unsigned OTA package | `POST /api/test/unsigned-update` after trusted boot. | `UNSIGNED_PACKAGE`; no slot change; failure event. | Rejected `UNSIGNED_PACKAGE`; slot remained A; event recorded. | **PASS** |
| ST-05 | Modified OTA package | `POST /api/test/invalid-update` after trusted boot. | `SIGNATURE_INVALID`; no slot change; failure event. | Rejected `SIGNATURE_INVALID`; slot remained A; event recorded. | **PASS** |
| ST-06 | Incompatible device/platform | `POST /api/test/incompatible-update` after trusted boot. | `INCOMPATIBLE_TARGET`; no slot change; failure event. | Rejected `INCOMPATIBLE_TARGET`; slot remained A; event recorded. | **PASS** |
| ST-07 | Failed update health check | `POST /api/test/health-failure`. | `HEALTH_CHECK_FAILED`, `rolled_back=true`, previous slot active; event recorded. | Failure reason matched, `rolled_back=true`, slot A active; event recorded. | **PASS** |
| ST-08 | Unauthorized device authentication | `POST /api/test/unregistered-auth` after boot. | `UNREGISTERED_DEVICE`; auth history records failure. | Rejected `UNREGISTERED_DEVICE`; auth history contained the failure. | **PASS** |
| ST-09 | Invalid challenge-response | Module-level: altered HMAC response submitted to `verify_device_response`. | `INVALID_RESPONSE`; auth history records failure. | Rejected `INVALID_RESPONSE`; failure recorded. | **PASS** |
| ST-10 | Replayed authentication challenge | Verify a correct response twice with the same nonce. | First `AUTHENTICATED`, second `CHALLENGE_REPLAYED`. | Matched exactly. | **PASS** |
| ST-11 | Expired authentication challenge | Issue at t, verify at t + TTL + 1 with correct HMAC. | `CHALLENGE_EXPIRED`. | Rejected `CHALLENGE_EXPIRED`. | **PASS** |
| ST-12 | Secret exposure through public API | Scan `/`, `/api/status`, identity, boot/status, OTA, events, auth history and `/openapi.json` for PEM keys, credential hex and HMAC responses. | No secret material present. | No private key, credential or response found in any response body. | **PASS** |
| ST-13 | Malformed inputs | Invalid device IDs, traversal-style package IDs, extra JSON fields, out-of-range `limit`. | HTTP 422 with validation detail. | All malformed requests returned 422. | **PASS** |
| ST-14 | Missing files / invalid state | Delete bootloader image; corrupt manifest; corrupt OTA state. | Safe rejection (`BOOTLOADER_FILE_MISSING`, untrusted manifest, `SlotStateError`), no crash. | All cases failed closed as expected; API stage endpoint reported `trusted=false`. | **PASS** |
| ST-15 | Repeated requests | Three boots, three authentications, install same package twice. | Stable decisions, distinct nonces, second install rejected as downgrade. | All boots succeeded; three distinct nonces; second install `DOWNGRADE_REJECTED`; slot B active. | **PASS** |
| ST-16 | Unsafe file access / path traversal | `../` paths in rootfs test helpers and package ID via API. | Rejected locally or 422; no external file created. | `TamperError` raised locally; API returned 422; no file created outside rootfs. | **PASS** |
| ST-17 | Secret handling in logs | Capture DEBUG logs during trusted boot, invalid update, unauthorized auth and tampered boot. | No private keys, credentials or HMAC responses in logs. | No secret material found in captured logs. | **PASS** |
| ST-18 | Negative baseline | Reset after attacks, then boot, authenticate and install a valid package. | Trusted boot and valid update succeed. | Reset restored baseline; boot `TRUSTED`; valid update installed successfully. | **PASS** |

## Issues found and fixed during review

1. **Thread-safety of shared state.** FastAPI executes synchronous endpoints in a worker thread pool. SQLite connections, the in-memory challenge store and OTA state store were created on a different thread than some requests. Fixed by enabling cross-thread SQLite access with a registry lock, adding re-entrant locks to `ChallengeStore`, `OTAStateStore` and `DashboardService`, and serialising dashboard operations.
2. **Hard-coded backup suffixes.** Dashboard restore checks assumed `.bin`/`.json` extensions. Replaced with generic `path.suffix + ".bak"` so configured artefact names work correctly.
3. **Missing import.** The controlled filesystem-tampering endpoint referenced `tamper_rootfs_file_for_test` without importing it; added.
4. **Additional controlled tests.** Added `/api/test/unsigned-update` and `/api/test/incompatible-update` so ST-04 and ST-06 are reproducible through the API without arbitrary file paths.
5. **Test expectation precision.** Clarified that `BootOutcome.reason` is a workflow-level reason while the underlying module reason is recorded as a stage event; tests and plan now assert both.

No cryptographic verification was weakened, and no trusted manifest was regenerated during any test.

## Limitations and disclaimer

- These results demonstrate the **expected defensive behaviour of this prototype only** under a limited, scripted set of inputs.
- This work is **not a penetration test**, vulnerability assessment, security certification or evidence of production security. Passing automated tests does not imply the application is secure.
- The prototype has no physical PUF, TPM, secure boot ROM, mTLS, encrypted channel, real OTA deployment, hardware key protection or production-grade anti-rollback.
- No fuzzing, dependency CVE scanning, TLS/configuration review, load testing, multi-user authorization review or physical hardware testing was performed.
- Challenge and event state are in-memory and reset on server restart; the dashboard has no authentication and is intended for local demonstration bound to `127.0.0.1`.
- Attack simulations modify only fixed, server-owned simulation artefacts; no arbitrary user files are accessed.
