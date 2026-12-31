# Post-Testing Security Review

**Date:** 2026-11-29
**Reviewer role:** Senior Python QA / cybersecurity testing engineer
**Scope:** All six security mechanisms, `app/core` orchestration, FastAPI API,
static dashboard, test suite and all seven stage test reports.
**Restrictions honoured:** No source code was modified, no existing report was
deleted or overwritten, and no result below is claimed without re-execution or
direct code inspection. This review creates only this file.

## 1. Overall review summary

All seven reported test stages were re-executed during this review. The full
automated suite and each focused scenario script reproduced the reported
outcomes. The implementation satisfies the **functional expectations of an
educational software simulation**: the six mechanisms detect their targeted
tampering, reject invalid inputs, and operate together in the intended boot
and lifecycle order.

The implementation does **not** provide physical hardware security, production
secure boot, dm-verity, mTLS, attestation, or a hardened production API. Those
are documented out-of-scope limitations, not hidden claims. A small number of
real weaknesses and documentation inaccuracies remain; they are graded below.

**Final assessment: Pass with Issues** (see section 8).

## 2. Test results for all seven stages

Verification method in this review:

```powershell
python -m pytest -q -ra --tb=short
# plus re-execution of each *_focused_test.py in the approved temp directory
```

Full suite result (re-executed now): **146 passed, 0 failed, 0 skipped,
1 benign Starlette/anyio DeprecationWarning**, ~17 s.

| Stage | Report | Focused result (re-run) | Corroborating pytest | Re-verified here? | Notes |
| --- | --- | --- | --- | --- | --- |
| 1 — Simulated PUF | `docs/test-results/puf-test-report.md` | 12/12 `ALL_PASS=true` | `tests/test_puf.py` — 23 passed | Yes | Restart simulated by new service instance; disclosed in report |
| 2 — Bootloader | `docs/test-results/bootloader-test-report.md` | 6/6 `ALL_PASS=true` | `tests/test_secure_boot.py` — 11 passed | Yes | Byte-level change and digest recomputation confirmed |
| 3 — Kernel | `docs/test-results/kernel-test-report.md` | 7/7 `ALL_PASS=true` | `tests/test_kernel_verification.py` — 13 passed | Yes | Earlier harness setup error documented and corrected |
| 4 — Filesystem | `docs/test-results/filesystem-test-report.md` | 10/10 `ALL_PASS=true` | `tests/test_filesystem_integrity.py` — 14 passed | Yes | Manifest checksum is not a signature (limitation disclosed) |
| 5 — OTA | `docs/test-results/ota-test-report.md` | 14/14 `ALL_PASS=true` | `tests/test_ota_slots.py` + `test_update_package.py` — 24 passed | Yes | Earlier harness cleanup error documented and corrected |
| 6 — Authentication | `docs/test-results/authentication-test-report.md` | 10/10 `ALL_PASS=true` | `tests/test_authentication.py` — 11 passed | Yes | Earlier harness assertion errors documented and corrected |
| 7 — Integration | `docs/test-results/integration-test-report.md` | **24/24** `ALL_PASS=true` | `tests/test_security_orchestrator.py` + `test_boot_workflow.py` — 20 passed | Yes | Report states 23/23; actual re-run produced 24 checks (see MED-3) |

Total focused checks re-executed: **79** (12+6+7+10+14+10+24), all passing.

## 3. Verified requirements

| Requirement | Evidence | Status |
| --- | --- | --- |
| PUF simulation does not falsely claim physical hardware security | `app/modules/puf/simulation.py` docstring explicitly says no physical SRAM measurement, no unclonability, no hardware guarantee; `app/config.py` seed labelled `SOFTWARE-SIMULATION-NOT-A-REAL-PUF`; docs repeat this | **Verified** |
| Bootloader signature verified from actual bytes before boot decision | `verify_bootloader_signature()` re-reads image, recomputes SHA-256 payload, calls `public_key.verify()`; no digest parameter; boot workflow calls this before allowing later stages | **Verified (simulated decision)** |
| Kernel signature verified with a separate identity | `app/modules/kernel_verification/keys.py` refuses key reuse; `verify_kernel_signature()` re-reads bytes and calls `public_key.verify()`; workflow stops at kernel | **Verified** |
| Real pre-execution hardware enforcement | There is no execution stage or ROM; the workflow returns a decision object only | **Not Verified** |
| Filesystem integrity detects modification, deletion and unexpected files | Focused FS-02…FS-07 and 14 pytest cases; manifest stored outside rootfs and never rewritten by verification | **Verified** |
| Trusted manifest authenticity against a determined attacker | Checksum is self-consistency only; an attacker able to write the manifest can recompute it | **Not Verified** (documented limitation) |
| OTA rejects invalid signatures and downgrades | `public_key.verify()` over canonical package bytes; `parse_version()` comparison rejects `<=` active version; focused OTA-08/12 and pytest cases | **Verified** |
| Failed OTA triggers rollback and preserves working slot | Focused OTA-10/11, integration F1–F3; active slot B / v1.1.0 retained and healthy | **Verified** |
| Authentication prevents replay and rejects invalid credentials | `secrets.token_bytes` nonce, `ChallengeStore.mark_used()` on first attempt, expiry check, `hmac.compare_digest()` in verifier; focused AUTH-06/07/08 | **Verified** |
| Private keys/secrets not exposed via API, logs or database | API responses scanned (no PEM/credential/response); HTTP requests to `/keys/*.pem`, `/static/../keys/*.pem`, `/app/config.py` returned **404**; DB schema has only public metadata; log capture found no secrets | **Verified for tested paths** |
| All six mechanisms work together in intended workflow | Integration scenarios A–G through `DeviceSecurityOrchestrator`; 24/24 re-run | **Verified** |
| API input validation / traversal | Pattern-validated `device_id` and `package_id`, `extra="forbid"`, invalid body returned 422 without PEM; no client-supplied paths | **Verified** |
| Concurrent request safety | Locks present in registry, challenge store, OTA state and dashboard service; no concurrency test was executed | **Not Verified** |
| Physical hardware / TPM / mTLS / attestation | Explicitly out of scope | **Not Verified** |

## 4. Security weaknesses and missing protections

1. **Filesystem manifest is not cryptographically authenticated.** Its checksum
   detects accidental or unsophisticated edits but is recomputable by anyone
   who can write `trust_manifest/rootfs_manifest.json`. Verification correctly
   refuses to regenerate it, but the trust anchor is a file, not a signature.
2. **No API authentication, authorization or rate limiting.** The dashboard and
   controlled `/api/test/*` endpoints are unauthenticated. They are safe only
   because the documented bind address is `127.0.0.1`. Exposing the service on
   a LAN/WAN would let any caller tamper with simulation artefacts and read
   status data.
3. **Development private keys are unencrypted PEM files on disk** with
   best-effort permissions. They are outside `app/` and not served over HTTP,
   but are not hardware-protected and rely on filesystem access control.
4. **Lifecycle gating exists only in the orchestrator.** `OTAUpdater.install_update()`
   can be called directly without trusted boot or authentication. The HTTP API
   always goes through `DashboardService` → orchestrator, so this is not an API
   bypass, but it is a design-level separation weakness.
5. **Challenge and event state are in-memory.** Nonces, used-challenge tracking
   and central events are lost on server restart; there is no persistent,
   tamper-evident audit trail.
6. **Health check is a caller-controlled boolean.** A failed check demonstrates
   rollback logic, but it is not a real device diagnostic.
7. **Version policy is simple.** `major.minor.patch` comparison is not an
   anti-rollback fuse or secure version counter.
8. **Test coverage gaps:** no HTTP test for secret access to key files (verified
   manually in this review), no concurrency test, no process-level restart
   test, no fuzzing/dependency CVE scan, and invalid HMAC via the orchestrator
   was exercised through the lower-level auth service (integration G2).
9. **Generated artefacts remain in the working tree** (demo DBs, packages, and
   `simulated_device/ota_test_backups/DASH-001.json.bak`). They are gitignored
   but can make a manual demo show stale/tampered state until Reset is used.
10. **Documentation count mismatch:** the integration report says 23/23 while
    the re-executed script has 24 checks. README per-module counts were also
    noted as stale in the initial test report.

## 5. Integration issues

- **No bypass found in the HTTP path:** routes invoke `DashboardService`, which
  invokes `DeviceSecurityOrchestrator`; update installation is gated by trusted
  status and a prior successful authentication event.
- **Module-level bypass possibility:** direct Python use of `OTAUpdater` skips
  orchestration gating (weakness 4).
- **State residue:** the shipped `data/ota_state.json` currently has active slot
  `A`, and a controlled-test package backup exists. This is test residue, not a
  functional defect; `POST /api/test/reset` restores a clean baseline.
- **Process restart semantics:** "restart" was simulated by re-instantiating a
  service against the same SQLite file, not by terminating a process. The
  persisted identity mechanism is the same, but process-level behaviour is
  **Not Verified**.
- **No cross-module race testing:** locks exist, but concurrent boot/auth/update
  requests were not exercised.

## 6. Findings by severity

### Critical

None identified in this review.

### High

| ID | Finding | Rationale |
| --- | --- | --- |
| HIGH-1 | Manifest integrity is not authenticated (weakness 1) | An attacker with write access can forge both hashes and checksum; this is not dm-verity or a signed root hash. It is documented but materially limits the filesystem guarantee. |
| HIGH-2 | Unauthenticated API with tampering endpoints (weakness 2) | Safe on loopback only; any network exposure permits unauthorised state changes and status disclosure. |

### Medium

| ID | Finding | Rationale |
| --- | --- | --- |
| MED-1 | Private keys are unencrypted disk files (weakness 3) | No hardware or encrypted-at-rest protection; acceptable for a demo, unsuitable for production. |
| MED-2 | Orchestration gating bypassable at module level (weakness 4) | API is safe, but library callers can skip trusted-boot/auth checks. |
| MED-3 | Integration report count mismatch (23 vs 24) and stale README counts | Documentation accuracy issue; re-execution showed 24 integration checks. |
| MED-4 | In-memory challenge/event state (weakness 5) | Replay protection and audit history do not survive restart. |
| MED-5 | Caller-controlled health check and simple version policy (weaknesses 6–7) | Demonstrates mechanics only; not a real safety mechanism. |

### Low

| ID | Finding | Rationale |
| --- | --- | --- |
| LOW-1 | Benign `DeprecationWarning` from Starlette/anyio test client | No functional impact; upstream dependency noise. |
| LOW-2 | No concurrency, fuzzing or CVE scanning | Coverage gaps, not observed defects. |
| LOW-3 | Generated artefacts/backups in working tree | May confuse manual demo; gitignored and resettable. |
| LOW-4 | "Restart" tested at service level, not process level | Persistence mechanism verified; process behaviour Not Verified. |

## 7. Recommended fixes (priority order)

1. **Keep the dashboard bound to `127.0.0.1`; before any non-local exposure add
   authentication, authorization and rate limiting, and disable/protect the
   `/api/test/*` endpoints.** (HIGH-2)
2. **If filesystem authenticity matters, replace or augment the manifest
   checksum with an Ed25519 signature over the manifest, anchored in the boot
   trust chain.** (HIGH-1)
3. **Move lifecycle gating into the OTA module or make `OTAUpdater` require an
   explicit trusted context**, so direct library calls cannot bypass boot/auth
   checks. (MED-2)
4. **Persist challenge/used-nonce state and audit events with integrity
   protection, or clearly scope them to a single session.** (MED-4)
5. **Correct the integration report count to 24 and refresh README test-count
   breakdown** (documentation-only changes, require owner approval). (MED-3)
6. **Remove generated demo artefacts/backups from the deliverable** after
   owner approval; they are reproducible and gitignored. (LOW-3)
7. **Add tests for concurrent requests, HTTP secret-path access (already
   manually verified here), process-level restart, and dependency scanning.**
   (LOW-2, LOW-4)
8. **For real deployments only:** hardware-backed keys, TPM/secure element,
   signed manifests/dm-verity, mTLS and attestation. These remain outside the
   academic simulation.

## 8. Final assessment

**Pass with Issues.**

The simulated project passes all defined functional tests and the six mechanisms
demonstrate the intended detection and rejection behaviour together. No
critical defect or false-positive pass was found: every reported pass was
re-executed successfully. However, the prototype is a software simulation with
documented and observed gaps — unauthenticated local API, non-authenticated
manifest checksum, in-memory security state, and documentation count errors —
so it must not be represented as production-grade, penetration-tested,
hardware-backed, or formally certified.

## 9. Priority answer for the owner

**Fix first:** item 1 — keep the app on loopback and add authentication/rate
limiting (or disable the controlled test endpoints) before showing it anywhere
other than a local machine. Then, if the academic claims include filesystem
authenticity, address item 2 (signed manifest). The documentation count fix
(item 5) is trivial but should follow owner approval.

**Readiness:** Yes for a **local dashboard demonstration and final academic
presentation**, provided the presentation states that this is an educational
software simulation and explicitly lists the limitations in
`docs/known-limitations.md`. No for production deployment, hardware security
claims, or formal security certification.
