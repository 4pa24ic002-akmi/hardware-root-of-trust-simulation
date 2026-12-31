# Hardware Root of Trust — Final Demonstration Guide

This guide documents **only functionality that exists in the current project**.
It was prepared by inspecting the restored frontend (`app/static/`), the FastAPI
routes (`app/api/routes.py`), the dashboard service, the orchestrator and the
existing demo scripts. No new endpoints, buttons or behaviours are described.

> **Important:** This is an **educational software simulation**. No physical
> SRAM PUF, TPM, hardware secure boot, dm-verity, mTLS or real OTA deployment
> is implemented. Do not present it as production security.

---

## 1. Starting the application

From the project root:

```powershell
cd "C:\Users\AK\Documents\Mini Project"
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open:

- Dashboard: **http://127.0.0.1:8000**
- Interactive API docs: **http://127.0.0.1:8000/docs**

The dashboard is served from the root route `/`; there is no separate frontend
server and no other dashboard URL.

---

## 2. Dashboard pages and navigation items

The restored dashboard is a **single-page stacked layout**, not a multi-page SPA
and not a sidebar application. There are no navigation links or sidebar items.
Use the browser scroll bar to move between the following sections:

| # | Section (heading) | Purpose |
| --- | --- | --- |
| 1 | Overview | Device counters, trust badge, latest alert |
| 2 | Device Identity | PUF simulation status, credential derivation, registration, fingerprint |
| 3 | Trusted Boot | Three stage cards and overall boot decision |
| 4 | OTA Management | Active slot, versions, signature/install/rollback status, update history |
| 5 | Device Authentication | Latest authentication result and history |
| 6 | Security Testing | Six controlled attack-simulation buttons |
| 7 | Event Logs | Central timestamped security event table |

The header contains only the trust badge and the **Reset simulation** button.

On page load, `app/static/app.js` fetches:
`GET /api/status`, `GET /api/devices/identity`, `GET /api/boot/status`,
`GET /api/ota/status`, `GET /api/ota/packages`,
`GET /api/events?limit=200`, `GET /api/auth/history`.

---

## 3. All available dashboard buttons and their API endpoints

| Button label | Button ID | Action | Endpoint |
| --- | --- | --- | --- |
| Reset simulation | `reset-btn` | Restore controlled artefacts and reset OTA state | `POST /api/test/reset` |
| Refresh (Device Identity) | `identity-refresh` | Reload identity status | `GET /api/devices/identity` |
| Run full boot | `boot-btn` | Execute bootloader → kernel → filesystem workflow | `POST /api/boot/run` |
| Verify bootloader | `verify-bootloader` | Standalone bootloader signature check | `GET /api/boot/bootloader` |
| Verify kernel | `verify-kernel` | Standalone kernel signature check | `GET /api/boot/kernel` |
| Verify filesystem | `verify-filesystem` | Standalone filesystem integrity check | `GET /api/boot/filesystem` |
| Create signed update | `create-package` | Generate and sign a new update package | `POST /api/ota/packages` |
| Verify package | `verify-package` | Verify selected package without installing | `POST /api/ota/verify` |
| Install update | `install-package` | Verify and install selected package | `POST /api/ota/install` |
| Request authentication | `auth-btn` | Fresh challenge-response authentication | `POST /api/auth/request` |
| Simulate bootloader tampering | `test-bootloader` | Controlled bootloader modification | `POST /api/test/bootloader-tamper` |
| Simulate kernel tampering | `test-kernel` | Controlled kernel modification | `POST /api/test/kernel-tamper` |
| Simulate filesystem tampering | `test-filesystem` | Controlled rootfs file modification | `POST /api/test/filesystem-tamper` |
| Test an invalid update | `test-invalid-update` | Tamper a signed package and attempt install | `POST /api/test/invalid-update` |
| Simulate update health failure | `test-health-failure` | Install with failed health check → rollback | `POST /api/test/health-failure` |
| Unregistered device auth | `test-unregistered-auth` | Authenticate with an unregistered ID | `POST /api/test/unregistered-auth` |
| Refresh (Event Logs) | `events-refresh` | Reload event log | `GET /api/events?limit=200` |

The `Available update` dropdown (`package-select`) is populated by
`GET /api/ota/packages`; its `change` event re-reads that endpoint.

There is **no dashboard button** for device registration, unsigned-update tests,
incompatible-update tests or event history with a custom limit. Those are API-only
operations documented below.

---

## 4. API endpoint inventory

All routes are under `/api`.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/status` | Overview counters and latest events |
| POST | `/devices/register` | Register simulated device (201) |
| GET | `/devices/identity` | Public identity status |
| GET | `/boot/status` | Last known stage statuses |
| GET | `/boot/bootloader` | Verify bootloader |
| GET | `/boot/kernel` | Verify kernel |
| GET | `/boot/filesystem` | Verify filesystem |
| POST | `/boot/run` | Full boot workflow |
| GET | `/ota/packages` | List generated packages |
| POST | `/ota/packages` | Create and sign package (201) |
| POST | `/ota/verify` | Verify package |
| POST | `/ota/install` | Install package (optional `health_check_ok`) |
| GET | `/ota/status` | Slots, versions, history, rollback status |
| POST | `/auth/request` | Challenge-response authentication |
| GET | `/auth/history` | Authentication events |
| GET | `/events` | Central events (`limit` 1–500) |
| POST | `/test/bootloader-tamper` | Controlled bootloader attack |
| POST | `/test/kernel-tamper` | Controlled kernel attack |
| POST | `/test/filesystem-tamper` | Controlled filesystem attack |
| POST | `/test/unsigned-update` | API-only unsigned update test |
| POST | `/test/incompatible-update` | API-only wrong-platform test |
| POST | `/test/invalid-update` | Tampered update test |
| POST | `/test/health-failure` | Failed health check / rollback test |
| POST | `/test/unregistered-auth` | Unregistered device test |
| POST | `/test/reset` | Safe simulation reset |

---

## 5. Generate a simulated device identity

### Dashboard
There is no dedicated register button. Click **Run full boot** (or call
`POST /api/boot/run`); the orchestrator creates or loads a device, verifies its
simulated PUF identity and registers it for authentication. Then view the
**Device Identity** section.

**Expected:** Device ID such as `SIM-DEV-a7e3bc894b4b0300`, PUF simulation
`PASS`, credential derivation `PASS`, registration `PASS`, and a one-way
credential fingerprint. No credential value is shown.

### Terminal (explicit registration)

```powershell
$base = "http://127.0.0.1:8000"
Invoke-RestMethod -Uri "$base/api/devices/register" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json
```

**Expected:** HTTP 201 and fields `device_id`, `registered=true`,
`puf_verified=true`, `credential_derived=true`, `credential_fingerprint`,
`created_at`.

**Explanation:** Identity is a public identifier stored in SQLite. The simulated
PUF response is derived deterministically from a labelled software seed and the
device ID; only a one-way commitment is stored.

### Full module demonstration
```powershell
python scripts/demo_phase1.py
```
Shows two devices, distinct simulated responses/credentials, restart
reproducibility and metadata checks — without printing secrets.

---

## 6. Perform a complete trusted boot

### Dashboard
Click **Run full boot** in the Trusted Boot section.

**Expected:** Overall boot decision `BOOT_ALLOWED`; bootloader, kernel and root
filesystem cards all show `PASS`; reason `ALL_CHECKS_PASSED`; trust badge
`TRUSTED`.

### Terminal
```powershell
Invoke-RestMethod -Uri "$base/api/boot/run" -Method Post | ConvertTo-Json
```

**Expected:** `success=true`, `trust_status="TRUSTED"`, `stopped_at=null`,
and `stages` with all three stages trusted.

### Explanation
`run_trusted_boot()` is fail-closed:
`Root of Trust → Bootloader → Kernel → Root Filesystem → Boot Decision`.
A failure at any stage stops the workflow and later stages are not executed.

### Related demonstrations
```powershell
python scripts/demo_phase2.py   # bootloader signature only
python scripts/demo_phase3.py   # bootloader + kernel sequence
python scripts/demo_phase4.py   # filesystem integrity in the workflow
python scripts/demo_full_lifecycle.py  # all stages and lifecycle
```

---

## 7. Execute each of the six security mechanisms

| Mechanism | Dashboard action | API | Expected result | Explanation |
| --- | --- | --- | --- | --- |
| Simulated PUF / identity | **Run full boot**, then view Device Identity | `GET /api/devices/identity` | Registered device, `puf_verified=true`, `credential_derived=true` | Deterministic simulated response and HKDF credential; no raw secret stored |
| Bootloader signature | **Verify bootloader** | `GET /api/boot/bootloader` | `trusted=true`, `reason=SIGNATURE_VALID` | Ed25519 over SHA-256 recomputed from actual image bytes |
| Kernel signature | **Verify kernel** | `GET /api/boot/kernel` | `trusted=true`, `reason=SIGNATURE_VALID` | Separate kernel signing identity; wrong key cannot verify |
| Filesystem integrity | **Verify filesystem** | `GET /api/boot/filesystem` | `trusted=true`, `reason=INTEGRITY_OK` | Per-file SHA-256 against a write-once manifest outside the rootfs |
| OTA verification / rollback | **Create signed update** → **Install update** | `POST /api/ota/packages`, `POST /api/ota/verify`, `POST /api/ota/install` | Valid package accepted; invalid rejected; failed health check rolls back | Signed canonical package, A/B slots, version policy, simulated health check |
| Device authentication | **Request authentication** | `POST /api/auth/request` | `success=true`, `reason=AUTHENTICATED` | Fresh CSPRNG nonce, HMAC-SHA256 response, constant-time verify, single-use challenge |

Module-level demonstrations:
```powershell
python scripts/demo_phase1.py
python scripts/demo_phase2.py
python scripts/demo_phase3.py
python scripts/demo_phase4.py
python scripts/demo_phase5.py
python scripts/demo_phase6.py
```

---

## 8. Perform an OTA update

### Dashboard sequence
1. Ensure a trusted boot has run and authentication succeeded; updates require both.
2. Click **Create signed update**.
3. Select the generated package in **Available update**.
4. Click **Verify package** (optional but recommended).
5. Click **Install update**.

**Expected:**
- Create: new `DASH-###` package with `signature_trusted=true`,
  `signature_status=SIGNATURE_VALID`.
- Verify: `trusted=true`, `reason=SIGNATURE_VALID`.
- Install: `success=true`, `reason=UPDATE_APPLIED`, `active_slot` flips from A
  to B and the installed version increases. Update history records
  `INSTALLED` and `ACTIVATED`.

### Terminal sequence
```powershell
$pkg = Invoke-RestMethod -Uri "$base/api/ota/packages" -Method Post
$pkg | ConvertTo-Json

Invoke-RestMethod -Uri "$base/api/ota/verify" -Method Post `
  -ContentType "application/json" `
  -Body (@{ package_id = $pkg.package_id } | ConvertTo-Json) | ConvertTo-Json

Invoke-RestMethod -Uri "$base/api/ota/install" -Method Post `
  -ContentType "application/json" `
  -Body (@{ package_id = $pkg.package_id; health_check_ok = $true } | ConvertTo-Json) | ConvertTo-Json

Invoke-RestMethod -Uri "$base/api/ota/status" | ConvertTo-Json
```

**Explanation:** The update package is signed with a dedicated update Ed25519
key. Verification happens before staging; the version policy rejects older or
equal versions; installation targets the inactive slot; a simulated health
check decides activation or rollback.

### Rollback demonstration
Use the dashboard button **Simulate update health failure**, or:

```powershell
Invoke-RestMethod -Uri "$base/api/test/health-failure" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json
```

**Expected:** `success=false`, `reason=HEALTH_CHECK_FAILED`, `rolled_back=true`,
active slot remains the previous healthy slot with its prior version.

---

## 9. Authenticate a device

### Dashboard
Click **Request authentication** in the Device Authentication section.

**Expected:** Result `ACCEPTED`, reason `AUTHENTICATED`; device identifier shown;
authentication history gains an entry.

### Terminal
```powershell
Invoke-RestMethod -Uri "$base/api/auth/request" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json
```

**Expected:** `success=true`, `reason=AUTHENTICATED`, `device_id` populated.
The nonce and HMAC response are not exposed to the dashboard.

### Explanation
The server issues a fresh 32-byte CSPRNG nonce, the device returns
HMAC-SHA256 over a domain-separated message, and the server verifies with
`hmac.compare_digest`. Challenges are single-use and expire.

### Module demonstration
```powershell
python scripts/demo_phase6.py
```
Shows success, unregistered device, invalid response, expired challenge and
replayed challenge — without printing credentials or responses.

---

## 10. Trigger available attack simulations

### Dashboard buttons (six)

| Button | Endpoint | Expected result | Next boot behaviour |
| --- | --- | --- | --- |
| Simulate bootloader tampering | `POST /api/test/bootloader-tamper` | `applied=true` | Stops at `bootloader`, reason `SIGNATURE_INVALID` |
| Simulate kernel tampering | `POST /api/test/kernel-tamper` | `applied=true` | Stops at `kernel` (after bootloader is trusted) |
| Simulate filesystem tampering | `POST /api/test/filesystem-tamper` | `applied=true` | Stops at `filesystem`, reason `FILE_MODIFIED` |
| Test an invalid update | `POST /api/test/invalid-update` | `success=false`, `reason=SIGNATURE_INVALID` | Active firmware unchanged |
| Simulate update health failure | `POST /api/test/health-failure` | `HEALTH_CHECK_FAILED`, `rolled_back=true` | Previous working slot retained |
| Unregistered device auth | `POST /api/test/unregistered-auth` | `reason=UNREGISTERED_DEVICE` | Authentication rejected |

Run **Reset simulation** between tampering demonstrations so each attack starts
from a clean state. Otherwise an earlier bootloader failure will prevent later
stages from being reached.

### API-only attack tests (no dashboard buttons)

```powershell
Invoke-RestMethod -Uri "$base/api/test/unsigned-update" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json
# Expected: success=false, reason=UNSIGNED_PACKAGE

Invoke-RestMethod -Uri "$base/api/test/incompatible-update" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json
# Expected: success=false, reason=INCOMPATIBLE_TARGET
```

These endpoints create server-owned packages only; the client cannot supply a
file path.

---

## 11. Reset the simulation safely

### Dashboard
Click **Reset simulation** in the header.

**Expected:** Reset completes and `test-result` shows something like
`Simulation reset: {"reset":true,"restored":[...]}`. Controlled artefacts are
restored from backups and OTA slots return to the baseline (active slot A,
version 1.0.0).

### Terminal
```powershell
Invoke-RestMethod -Uri "$base/api/test/reset" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json
```

**Explanation:** Reset restores only controlled simulation artefacts
(bootloader/kernel images, the configured rootfs file and tampered update
packages) and resets OTA state. It does not delete the device registry, signing
keys or test reports. If the dashboard shows stale values, click the two
**Refresh** buttons or reload the page.

---

## 12. View events and reports

- Dashboard **Event Logs** section shows timestamp, device identifier, mechanism,
  description and result; its **Refresh** button calls
  `GET /api/events?limit=200`.
- `GET /api/auth/history` returns authentication-specific events.
- `GET /api/ota/status` returns update history and rollback status.
- Existing executed-test documentation is in `docs/test-results/` and
  `docs/security-test-report.md`. These are static evidence, not live API data.

---

## 13. Suggested 5-minute demonstration sequence

1. Start the server and open `http://127.0.0.1:8000`.
2. Run **Reset simulation**, then **Run full boot** → show `TRUSTED` and three `PASS` cards.
3. View **Device Identity** → show public ID, PUF/credential/registration `PASS`, fingerprint.
4. Click **Verify bootloader**, **Verify kernel**, **Verify filesystem** individually.
5. Click **Simulate bootloader tampering**, then **Run full boot** → boot stops at bootloader.
6. **Reset simulation**, click **Simulate kernel tampering**, boot → stops at kernel.
7. **Reset simulation**, click **Simulate filesystem tampering**, boot → stops at filesystem.
8. **Reset simulation**, boot and authenticate, then **Create signed update** → **Install update** → slot B active.
9. **Test an invalid update** → `SIGNATURE_INVALID`, slot unchanged.
10. **Simulate update health failure** → rollback, previous version retained.
11. **Request authentication** → `AUTHENTICATED`; **Unregistered device auth** → rejected.
12. Scroll to **Event Logs** and show the recorded successes and failures.

Finish with **Reset simulation** so the dashboard is clean for the next viewer.
