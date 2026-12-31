# Security Test Plan — Phase 9

## 1. Scope

This plan covers the **software simulation only**: the six mechanisms
implemented in Phases 1–8 and their FastAPI/dashboard integration. It does
**not** cover a physical SRAM PUF, TPM, hardware secure boot, mTLS, real OTA
deployment or any production environment.

| Area | Modules under test |
| --- | --- |
| Device identity | `app/modules/puf/` |
| Bootloader / kernel verification | `app/modules/secure_boot/`, `app/modules/kernel_verification/` |
| Filesystem integrity | `app/modules/filesystem_integrity/` |
| OTA updates | `app/modules/ota/` |
| Authentication | `app/modules/authentication/` |
| Orchestration / API / UI | `app/core/`, `app/api/`, `app/static/` |

## 2. Environment and method

- Windows 11, Python 3.12.10, `pytest` 8.3.5, FastAPI 0.115.6, `cryptography` 44.0.3.
- Tests use isolated temporary directories for every key, image, database and
  state file. No real user files are modified.
- Two test styles are used:
  1. **Module-level** tests for cryptographic primitives and state machines
     (challenge replay/expiry, HMAC verification).
  2. **API-level** tests with FastAPI `TestClient` for end-to-end behaviour,
     HTTP status codes and the central security event log.
- Controlled failures are triggered only through server-owned operations. No
  test supplies an arbitrary filesystem path to the API.
- Every expected defensive outcome is asserted, and the corresponding failure
  is checked in the event log.

## 3. Test matrix

| ID | Attack scenario | Procedure summary | Expected result |
| --- | --- | --- | --- |
| ST-01 | Bootloader image modification | Tamper the configured bootloader image via the controlled test endpoint, run full boot. | Boot stops at `bootloader`; workflow reason `BOOTLOADER_VERIFICATION_FAILED`; stage event `SIGNATURE_INVALID` recorded. |
| ST-02 | Kernel image modification | Tamper the kernel image, run full boot. | Boot stops at `kernel`; workflow reason `KERNEL_VERIFICATION_FAILED`; stage event `SIGNATURE_INVALID` recorded. |
| ST-03 | Root filesystem file modification | Tamper a known rootfs file, run full boot. | Boot stops at `filesystem`; workflow reason `FILESYSTEM_INTEGRITY_FAILED`; stage event `FILE_MODIFIED`; device UNTRUSTED. |
| ST-04 | Unsigned OTA package | Create an unsigned package with a controlled test and install it. | Rejected `UNSIGNED_PACKAGE`; no slot change; event recorded. |
| ST-05 | Modified OTA package | Tamper a signed package payload and install it. | Rejected `SIGNATURE_INVALID`; no slot change; event recorded. |
| ST-06 | Incompatible platform | Create a signed package for `OTHER-DEVICE` and install it. | Rejected `INCOMPATIBLE_TARGET`; no slot change; event recorded. |
| ST-07 | Failed update health check | Install a valid package with simulated health failure. | `HEALTH_CHECK_FAILED`, `rolled_back=true`, previous slot stays active; event recorded. |
| ST-08 | Unauthorized device authentication | Request authentication with an unregistered device ID. | Rejected `UNREGISTERED_DEVICE`; auth failure event recorded. |
| ST-09 | Invalid challenge-response | Submit an altered HMAC response to the authentication service. | Rejected `INVALID_RESPONSE`; auth history records failure. |
| ST-10 | Replayed authentication challenge | Verify a valid response twice using the same nonce. | First `AUTHENTICATED`, second `CHALLENGE_REPLAYED`. |
| ST-11 | Expired authentication challenge | Issue challenge at t, verify at t + TTL + 1 with correct HMAC. | Rejected `CHALLENGE_EXPIRED`. |
| ST-12 | Secret exposure via public API | Scan all dashboard/API responses and logs for private keys, credentials and HMAC responses. | No secret material present. |
| ST-13 | Malformed inputs | Invalid device IDs, invalid package IDs, extra fields, invalid query limits. | HTTP 422 with validation detail. |
| ST-14 | Missing files / invalid state | Remove boot artefacts, corrupt the trusted manifest and OTA state. | Safe rejection (`*_MISSING` / `MANIFEST_CHECKSUM_MISMATCH` / `SlotStateError`), no crash. |
| ST-15 | Repeated requests | Repeat boot, verification, authentication and package installation requests. | Stable decisions, single-use nonces preserved, no duplicate activation. |
| ST-16 | Unsafe file access / traversal | Attempt `../` paths in test helpers and package IDs via the API. | Rejected locally (`TamperError`) or HTTP 422; no file outside simulation touched. |
| ST-17 | Secret handling in logs | Capture DEBUG logs during all attack flows and inspect them. | No private keys, raw credentials or HMAC responses logged. |
| ST-18 | Negative baseline | Run the trusted boot and a valid OTA update after resets. | Trusted boot succeeds; valid update still installs. |

## 4. Success criteria

A test passes only when both the immediate result and the recorded event (where
applicable) match the expected rejection. Tests must not disable verification
or modify the trusted reference values to obtain a pass.

## 5. Limitations

- Passing automated tests demonstrates **expected behaviour of this prototype
  only**. It is not a penetration test, a vulnerability assessment, a security
  certification, or evidence of production security.
- The simulation has no real attacker model beyond file/content modification,
  malformed API input and misuse of protocol state.
- No fuzzing, load testing, dependency vulnerability scanning, TLS review or
  physical hardware testing was performed.
- In-memory challenge/event state is reset when the server restarts.
