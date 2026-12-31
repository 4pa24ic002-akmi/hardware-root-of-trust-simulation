# Device Count Investigation — Hardware Root of Trust Dashboard

**Date:** 2026-11-29
**Type:** Read-only investigation. No devices, database records, simulation state or source files were changed.
**Database inspected:** `data/phase1_devices.db` (default path from `app/config.py:get_database_path()`).
**Method:** SQLite opened in read-only URI mode; live backend state read with HTTP GET; source code inspected for creation paths and trust accounting.

---

## 1. Observed dashboard counts

The user-reported snapshot was:

- Simulated devices: **3**
- Trusted: **1**
- Untrusted: **2**

A live read during this investigation returned:

```json
{"total_devices":3,"trusted_devices":0,"untrusted_devices":3,
 "trust_status":"UNKNOWN","device_id":null,"latest_events":[]}
```

`GET /api/devices/identity` also returned `registered:false`, `device_id:null`.
This difference is expected: the trust badge and active device are **in-memory**
and reset when the FastAPI process restarts. The registry rows persist. The
earlier 3/1/2 snapshot came from a session in which a boot had run and selected
an active device; the current process has not run a boot since restart.

---

## 2. Exact device records (all three)

Queried with:

```powershell
python -c "import sqlite3,json; p=r'C:\Users\AK\Documents\Mini Project\data\phase1_devices.db'; c=sqlite3.connect('file:'+p.replace('\\','/')+'?mode=ro',uri=True); c.row_factory=sqlite3.Row; print(json.dumps([dict(r) for r in c.execute('SELECT device_id,created_at,response_commitment FROM simulated_devices ORDER BY created_at')],indent=2))"
```

| # | Device ID | `created_at` (stored) | Response commitment (SHA-256 hex) |
| --- | --- | --- | --- |
| 1 | `SIM-DEV-a7e3bc894b4b0300` | `2026-11-28T12:52:49.553115+05:30` | `d7b540df44473408c802a74b0dc0572d77bac15cd47ec7e7f5faa78b849348a0` |
| 2 | `SIM-DEV-f1f75e2a8ac0234c` | `2026-11-28T12:52:49.562798+05:30` | `54c3a2960bc7b1732410ce3940c5f9f789dd1133fb7377dbb6f88e9f9f14cc70` |
| 3 | `SIM-DEV-628b64b5b9dedcf1` | `2026-11-29T12:20:00.534488+00:00` | `99e99f125153b155487c4b31439492e3e7c5f99de4cef4f0ff2551bc2c83f4f0` |

Total rows: **3**. The SQLite file was last written on 2026-11-29 at 17:50 local time, matching row 3's timestamp (12:20 UTC = 17:50 IST).

Only public metadata is stored. There is **no** stored credential, raw PUF response, or per-device trust flag in this table.

---

## 3. Which device was trusted / untrusted in the 3/1/2 snapshot

The dashboard does **not** store a permanent per-device trust flag. Trust is
computed by `DashboardService.overview()`:

```python
trusted = 1 if total and self.orchestrator.trust_status == TRUSTED else 0
untrusted = total - trusted
```

So `Trusted: 1 / Untrusted: 2` means: **one active device is currently trusted**,
and the other two registry entries are counted as untrusted by subtraction. It
does not mean two devices failed verification.

From earlier verified screenshots and backend responses in this project, the
active device in the 3/1/2 session was:

- **Trusted (active):** `SIM-DEV-a7e3bc894b4b0300` (row 1)
- **Counted as untrusted:** `SIM-DEV-f1f75e2a8ac0234c` (row 2) and `SIM-DEV-628b64b5b9dedcf1` (row 3)

Caveat: because no per-device trust flag is persisted, the exact active-device
assignment for a past browser session cannot be re-derived from SQLite alone;
this identification is based on corroborating recorded UI/API evidence.

---

## 4. How each device was created

The database has no `origin` column, so creation source is inferred from
timestamps and code paths.

| Device | Likely origin | Evidence |
| --- | --- | --- |
| `SIM-DEV-a7e3bc894b4b0300` | **`scripts/demo_phase1.py` — Device A** | Rows 1 and 2 were written 9.7 ms apart with identical timestamp format (`+05:30`), matching `demo_phase1.py`, which calls `create_device()` twice in succession against the default `get_database_path()`. The earlier demo output displayed exactly these two IDs as Device A and Device B. |
| `SIM-DEV-f1f75e2a8ac0234c` | **`scripts/demo_phase1.py` — Device B** | Same evidence as above; second consecutive insertion. |
| `SIM-DEV-628b64b5b9dedcf1` | **Explicit device creation against the default DB, most likely `POST /api/devices/register` with no `device_id`** (or an equivalent direct `create_device()` call) | Single insertion later, with UTC timestamp format matching the updated registry code. `DeviceSecurityOrchestrator.boot()` reuses `existing[0]` when devices already exist, so a full boot would **not** have created a third row. `demo_phase1.py` creates two rows per run, not one. `demo_phase6.py` and `demo_full_lifecycle.py` write to separate demo databases. This origin is an inference, not a recorded fact. |

**Not the source:** `Reset simulation`. The guide and implementation confirm
reset restores controlled artefacts and OTA state but deliberately preserves
the device registry.

---

## 5. Are the two untrusted devices useful for attack demonstrations?

**Limited usefulness.** The controlled attack endpoints act on **configured
bootloader/kernel/rootfs files and update packages**, not on device IDs:

- `/api/test/bootloader-tamper`
- `/api/test/kernel-tamper`
- `/api/test/filesystem-tamper`
- `/api/test/invalid-update`
- `/api/test/health-failure`
- `/api/test/unregistered-auth`

The last one uses a hard-coded unregistered ID (`SIM-DEV-ffffffffffffffff`),
not these two registry entries. The other two registered devices therefore do
not participate in any available attack simulation.

They are useful only for demonstrating:
- persistence of the registry across restarts and resets;
- multi-device identity separation (distinct commitments);
- the accounting convention that only the active device is trusted.

They are **not** useful as "unregistered device" examples because they *are*
registered in the PUF registry (though they are not registered with the
authentication service unless they are the active device).

---

## 6. What the top-level TRUSTED badge represents

`TRUSTED` is the orchestrator's `trust_status` from the **most recent boot**
(`boot()` sets it from the boot workflow decision). It means all three required
stages passed for the currently active simulated device:

```text
Root of Trust → Bootloader → Kernel → Root Filesystem → Boot Decision
```

It is:
- **per active device**, not per registry row;
- **in-memory**, so it returns to `UNKNOWN` after a server restart;
- independent of the two other registered devices.

It does **not** assert that all three registered devices are trusted, and it
does not indicate any hardware-backed trust.

---

## 7. Should these records be retained for the final demonstration?

**Recommendation: retain them.** No deletion was performed and none is
recommended as part of this investigation.

Reasons:
- They are harmless public metadata; no secrets are stored.
- They demonstrate that device identity persists across restarts and across
  `Reset simulation`, which is a documented property.
- Deleting user/registration records would be destructive and outside this
  read-only task.

If a clean single-device narrative is desired for a final presentation, start
the server with a fresh registry path without deleting existing data:

```powershell
$env:PUF_DB_PATH = "C:\Users\AK\Documents\Mini Project\data\demo_final_devices.db"
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

This leaves the existing three-device database intact while showing one device
after the first boot. Explain the count convention during the presentation:
`Trusted = 1` means the active device passed boot; the remaining registered
devices are not "failed", just not active.

---

## 8. Limitations of this investigation

- SQLite contains no origin or trust columns; creation sources and the exact
  past active-device assignment are inferred from timestamps, code paths and
  previously recorded UI/API evidence — **Not Verified** as hard database facts.
- Central security events are in-memory and were empty after the latest server
  restart, so no persistent audit trail was available for the 3/1/2 session.
- No files, records or simulation state were modified during this investigation.
