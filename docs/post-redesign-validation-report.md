# Post-Redesign Validation Report

**Date:** 2026-11-29
**Scope:** Dashboard redesign validation after restoring the original
"Hardware Root of Trust" identity.
**Constraints honoured:** No security logic, backend code, API, folder or test
report was modified. No existing report was overwritten. This is a new report.

## 1. Summary

All requested validation checks were executed against the live FastAPI
application at `http://127.0.0.1:8000` and the in-app browser. The full pytest
suite still passes (146 tests), every dashboard action completed, API
integration returned expected status codes, the browser console reported zero
errors, and no private key or credential material was found in API responses,
the browser DOM, or the SQLite database.

**Result: PASS.**

## 2. Complete pytest suite

Command:

```powershell
python -m pytest -q -ra --tb=short
```

Actual result:

- **146 passed**
- 0 failed
- 0 skipped
- 1 benign `DeprecationWarning` from Starlette/anyio in the test client
- Duration: ~18.5 s

This confirms the previously recorded 146 tests still pass after the dashboard
redesign.

## 3. API integration

A live HTTP sweep was performed against the running server.

| Endpoint | Method | Status |
| --- | --- | --- |
| `/` | GET | 200 |
| `/health` | GET | 200 |
| `/api/status` | GET | 200 |
| `/api/devices/identity` | GET | 200 |
| `/api/boot/status` | GET | 200 |
| `/api/boot/bootloader` | GET | 200 |
| `/api/boot/kernel` | GET | 200 |
| `/api/boot/filesystem` | GET | 200 |
| `/api/ota/packages` | GET | 200 |
| `/api/ota/status` | GET | 200 |
| `/api/events?limit=10` | GET | 200 |
| `/api/auth/history` | GET | 200 |
| `/api/devices/register` | POST | 201 |
| `/api/boot/run` | POST | 200 |
| `/api/ota/packages` | POST | 201 |
| `/api/auth/request` | POST | 200 |
| `/api/ota/verify` | POST | 200 |
| `/api/ota/install` | POST | 200 |
| `/api/ota/verify` (unknown ID) | POST | 404 (expected) |
| `/api/test/reset` | POST | 200 |

Result: `ALL_2XX_OR_EXPECTED=true`. All expected success and rejection codes
were returned; no 5xx responses occurred.

## 4. Dashboard actions

### Navigation

All nine sidebar destinations were clicked and verified:

| Page | Active section |
| --- | --- |
| Overview | `page-overview` |
| Root of Trust | `page-rot` |
| Secure Boot | `page-secure-boot` |
| Kernel Verification | `page-kernel` |
| Filesystem Integrity | `page-filesystem` |
| OTA Updates | `page-ota` |
| Device Authentication | `page-auth` |
| Security Events | `page-events` |
| Test Center | `page-test-center` |

### Lifecycle and operational actions

| Action | Endpoint used | Result |
| --- | --- | --- |
| Verify bootloader | `GET /api/boot/bootloader` | Completed |
| Verify kernel | `GET /api/boot/kernel` | Completed |
| Verify filesystem | `GET /api/boot/filesystem` | Completed |
| Run full boot | `POST /api/boot/run` | Completed |
| Create signed update | `POST /api/ota/packages` | Completed |
| Request authentication | `POST /api/auth/request` | Completed |
| Verify package | `POST /api/ota/verify` | Completed |
| Install update | `POST /api/ota/install` | Completed (with confirmation) |
| Refresh | `GET` refresh bundle | Completed |
| Events refresh | `GET /api/events` | Completed |

### Controlled security tests

All eight available controlled test buttons were clicked and confirmed:

- bootloader tampering
- kernel tampering
- filesystem tampering
- invalid update
- unsigned update
- incompatible update
- health-check failure
- unregistered device authentication

All completed with `complete=true`. The final `POST /api/test/reset` restored
the simulation to a clean baseline.

### Event filters

On the Security Events page:

- Unfiltered rows: 210
- Search `SIGNATURE_INVALID`: 15 rows
- Result filter `fail` combined with search: 15 rows

Filters are functional and driven by backend event data.

## 5. Browser console

Final console check: **0 errors**.

Earlier in validation, two defects were detected and corrected in the frontend
only:
1. Standalone verification buttons used POST against GET-only endpoints
   (405 errors) — changed to GET.
2. A stale `BOOT_ALLOWED` could remain after reset — the decision is now derived
   from live stage statuses.

No backend or cryptographic logic was changed.

## 6. Secret exposure checks

Checks performed against the live API, browser DOM and SQLite database:

| Check | Result |
| --- | --- |
| `PRIVATE KEY` / `-----BEGIN` in API responses | Not found |
| Derived authentication credential hex in API responses | Not found |
| HMAC response hex in API responses | Not found |
| PEM marker in SQLite bytes | Not found |
| Credential hex in SQLite bytes | Not found |
| Database tables | `simulated_devices` only |
| PEM/credential text in browser DOM | Not found |

Result: `NO_SECRET_EXPOSURE=true`.

The existing pytest suite also includes tests asserting no secrets in logs and
history records; those remain passing.

## 7. Local accessibility

The application is reachable only on loopback:

- Dashboard: `http://127.0.0.1:8000/` → 200
- Health probe: `http://127.0.0.1:8000/health` → 200

No network exposure was added. The documented start command remains:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

## 8. Limitations of this validation

- The browser tool does not provide device emulation, so a true phone-sized
  viewport was not exercised. Responsive CSS breakpoints were implemented and
  the medium/desktop layout was checked at 1000px.
- The long action harness initially checked confirmation dialogs too early;
  it was corrected and all actions were then re-run successfully.
- Live actions create audit events; the simulation was reset at the end.

## 9. Final assessment

**PASS.** The redesigned dashboard preserves all six security mechanisms and
their APIs, keeps the original project identity, and passes the full test suite
with no console errors or secret exposure.
