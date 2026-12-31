# Initial Test Report — Complete Project Inspection

**Date:** 2026-11-28
**Role:** Senior Python QA / cybersecurity testing engineer
**Scope:** Read-only inspection and execution of the existing automated test suite.
**Constraint honoured:** No implementation code was changed. This report is the only file created during this task.

## 1. Inspection summary

### 1.1 Project structure

The project root contains `app/` (source), `tests/`, `scripts/`, `docs/`,
`data/`, `keys/`, `simulated_device/`, `trust_manifest/`, `requirements.txt`,
`README.md`, `.env.example` and `.gitignore`. Two original specification PDFs
are also present and were left untouched.

Source layout:

- `app/main.py` — FastAPI entry point and static dashboard hosting.
- `app/api/` — routes, request schemas and controlled service layer.
- `app/core/` — boot workflow, orchestrator, status constants, central event log.
- `app/database/` — SQLite connection/schema helper.
- `app/modules/` — six mechanism packages (`puf`, `secure_boot`,
  `kernel_verification`, `filesystem_integrity`, `ota`, `authentication`).
- `app/static/` — `index.html`, `style.css`, `app.js`.

### 1.2 Dependency check

`requirements.txt` pins: `cryptography==44.0.3`, `fastapi==0.115.6`,
`uvicorn==0.34.0`, `httpx==0.28.1`, `pytest==8.3.5`.

Installed environment (verified with `python -m pip list`): Python 3.12.10,
pip 25.0.1, cryptography 44.0.3, fastapi 0.115.6, uvicorn 0.34.0,
httpx 0.28.1, pytest 8.3.5, pydantic 2.14.4, starlette 0.41.3, cffi 2.1.1.
All required packages are present. Earlier in the project,
`python -m pip install -r requirements.txt` completed successfully.

### 1.3 Application entry point

`app.main:app` is a module-level FastAPI instance created by `create_app()`.
It mounts `/static`, serves the dashboard at `/`, exposes `/health`, and
includes 25 API routes under `/api` (prefixed by `create_router`). The app uses
a lifespan hook that calls `DashboardService.initialize()` on startup and
`close()` on shutdown.

### 1.4 Database configuration

- Primary store: SQLite at `data/phase1_devices.db`, overridable with the
  `PUF_DB_PATH` environment variable (`app/config.py:get_database_path`).
- Schema (`app/database/connection.py`): one table `simulated_devices` with
  `device_id`, `created_at`, `response_commitment`. No raw secrets are stored.
- Connections use `check_same_thread=False` because sync endpoints run in a
  worker pool; `DeviceRegistry` serialises access with an `RLock`.
- Additional stores: `data/ota_state.json` (A/B slots/history),
  `trust_manifest/rootfs_manifest.json` (trusted hashes), PEM files in `keys/`.
- Paths for images, keys, rootfs and updates are configurable through
  environment variables in `app/config.py`.

### 1.5 How to start backend and frontend

The frontend is **not** a separate application: it is static HTML/CSS/JS served
by the same FastAPI process. One command starts both:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000/` (API docs: `/docs`, liveness: `/health`).

## 2. Implemented features — six security mechanisms

All six mechanisms exist as source modules, are wired into the orchestrator and
have automated tests. They are **software simulations**, not hardware or
production implementations.

| # | Mechanism | Evidence in code | What was verified by tests |
| --- | --- | --- | --- |
| 1 | Simulated PUF + device identity | `app/modules/puf/` (simulation, registry, HKDF, service) | Reproducibility across service restarts, different devices, HKDF-SHA256 credential, invalid IDs, missing/corrupt metadata, no secret in SQLite/logs |
| 2 | Bootloader signature verification | `app/modules/secure_boot/` | Ed25519 accept/reject, modified/invalid/missing signature, wrong key, digest recomputed from real bytes |
| 3 | Kernel signature verification | `app/modules/kernel_verification/` | Separate kernel identity, valid/modified/unsigned/missing kernel, wrong key, domain separation |
| 4 | Root filesystem integrity | `app/modules/filesystem_integrity/` | Trusted manifest, modified/deleted/unexpected files, policy modes, empty filesystem, manifest tampering detection |
| 5 | Secure OTA + A/B rollback | `app/modules/ota/` | Signed package format, unsigned/modified/incompatible/downgrade rejection, active slot, health check, rollback, history |
| 6 | Device authentication | `app/modules/authentication/` | Fresh CSPRNG nonce, HMAC-SHA256 response, constant-time verify, replay/expiry/invalid response/unregistered device |

Integration and delivery features also present:

- `app/core/` fail-closed sequential boot (bootloader → kernel → filesystem)
  with central `SecurityEventLog` containing timestamps and device IDs.
- Lifecycle gating: authentication requires trusted boot; updates require
  trusted boot plus successful authentication.
- FastAPI REST API with Pydantic validation (no client-supplied file paths),
  a responsive dashboard with seven sections and six controlled test buttons.
- Documentation set: architecture, data flow, API, security test plan/report,
  known limitations, demonstration guide and dashboard screenshots.
- Demo scripts for each phase plus `scripts/demo_full_lifecycle.py`.

## 3. Incomplete or missing features

These are **not defects** in the delivered simulation; they are explicitly out
of scope and documented in `docs/known-limitations.md`:

- No physical SRAM PUF, TPM, secure element or hardware key protection.
- No real ROM-based secure boot, measured boot, dm-verity or signed filesystem.
- No real network OTA transport, package manager, hardware health checks or
  anti-rollback fuses.
- No mTLS, X.509 certificates, device attestation quotes or remote verifier.
- No user accounts, TLS hardening, rate limiting or persistent event storage.
- No production key provisioning, rotation or revocation.
- No fuzzing, dependency CVE scanning, load testing or third-party audit.
- The frontend has no separate dev server or build step (by design).

Documentation accuracy observation (not an implementation error): the README's
test-count breakdown differs slightly from the collected test counts; see
section 5.

## 4. Existing automated tests

11 test modules under `tests/` use `pytest` and FastAPI `TestClient`. No skip,
`skipif` or `xfail` markers were found. Tests use isolated temporary paths via
`tests/conftest.py` and `tests/helpers.py`, so they do not modify the project's
real keys or trusted manifest.

## 5. Test results

Command executed from the project root:

```powershell
python -m pytest -v -ra --tb=short
```

Result:

- **Collected: 146**
- **Passed: 146**
- **Failed: 0**
- **Skipped: 0**
- **Errors: 0**
- **Warnings: 1** (see section 6)
- Duration: ~26.5 s

Counts by test module (from the verbose run):

| Module | Passed |
| --- | --- |
| `tests/test_api.py` | 12 |
| `tests/test_authentication.py` | 11 |
| `tests/test_boot_workflow.py` | 9 |
| `tests/test_filesystem_integrity.py` | 14 |
| `tests/test_kernel_verification.py` | 13 |
| `tests/test_ota_slots.py` | 12 |
| `tests/test_puf.py` | 23 |
| `tests/test_secure_boot.py` | 11 |
| `tests/test_security_attacks.py` | 18 |
| `tests/test_security_orchestrator.py` | 11 |
| `tests/test_update_package.py` | 12 |
| **Total** | **146** |

The README currently states 10 workflow tests, 13 filesystem tests, 10 OTA slot
tests and 11 update-package tests; the collected counts above are 9, 14, 12 and
12 respectively. Total (146) is correct. This is a documentation mismatch only.

## 6. Errors, warnings and observations

- **No test failures or collection errors occurred.**
- **Warning:** `DeprecationWarning: The anyio.abc.BlockingPortal alias is
  deprecated` from `starlette/testclient.py`. Cause: an upstream dependency
  alias used by the installed Starlette 0.41.3 test client; it does not affect
  application behaviour or test outcomes.
- **Leftover generated state:** `simulated_device/updates/DASH-001.json`
  currently contains an intentionally tampered payload and a matching backup
  at `simulated_device/ota_test_backups/DASH-001.json.bak`. This came from the
  controlled security-test/demo runs (ST-05 / dashboard tests) and means a
  manual demo may show `SIGNATURE_INVALID` for DASH-001 until **Reset
  simulation** is clicked or a new package is created. This is expected test
  residue, not a code error; it was left untouched.
- Generated demo databases/state files exist under `data/` and are gitignored.
- No missing imports, import errors or dependency version conflicts were found.

## 7. Recommended next actions

1. **Before a manual demonstration**, click **Reset simulation** in the
   dashboard (or `POST /api/test/reset`) to clear the tampered DASH-001 state.
2. Correct the per-module test-count breakdown in `README.md` to match the
   collected counts in section 5 (documentation-only change).
3. Decide with the project owner whether to delete generated artefacts under
   `data/`, `simulated_device/updates/` and `simulated_device/ota_test_backups/`;
   they were not removed during this inspection.
4. If deeper assurance is required, add CI execution of pytest, dependency CVE
   scanning and JSON/API fuzzing. These were not part of this inspection.
5. No implementation bug fixes are indicated by the current test suite; any
   code changes should wait for approval as requested.

## 8. Conclusion

The automated suite passes completely (146/146). The six security mechanisms,
their integration, API and dashboard are present and exercised by tests. All
remaining gaps are documented scope limitations of a software simulation, not
failed tests. No implementation code was modified during this inspection.
