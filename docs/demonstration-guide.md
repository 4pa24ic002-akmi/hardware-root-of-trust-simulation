# Final Demonstration Guide

**Duration:** approximately 8 minutes.
**Audience:** academic evaluators familiar with basic security concepts.
**Important:** every result shown comes from the running simulation; no value on
the dashboard is a hardcoded success indicator.

## Before starting

```powershell
cd "C:\Users\AK\Documents\Mini Project"
python -m pip install -r requirements.txt
python -m pytest -q        # optional: confirm 146 tests pass
```

## 1. Start the application (≈30 s)

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000/**. Point out the simulation notice at the top and
the neutral `UNKNOWN` trust badge on first load.

## 2. Register a simulated device (≈30 s)

Click **Reset simulation** first for a clean baseline. The orchestrator creates
or loads a device during boot. To register explicitly from the API:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/devices/register" -Method Post -ContentType "application/json" -Body '{}'
```

Show the returned `device_id` and `credential_fingerprint`; explain that no
credential is returned.

## 3. Display simulated PUF identity (≈30 s)

In the **Device Identity** card point out:

- Device ID (`SIM-DEV-…`)
- PUF simulation: `PASS` (reproducibility check)
- Credential derivation: `PASS`
- Registration: `PASS`
- Public credential fingerprint

Explain that the seed is public and labelled, so this is a simulation, not a
physical PUF.

## 4–7. Run trusted boot and show each stage (≈2 min)

Click **Run full boot**. Read the **Trusted Boot** section:

| Step | What to point at | Expected |
| --- | --- | --- |
| 4 | Overall boot decision | `BOOT_ALLOWED`, reason `ALL_CHECKS_PASSED` |
| 5 | Bootloader card | `PASS`, `SIGNATURE_VALID`, SHA-256 digest |
| 6 | Kernel card | `PASS`, `SIGNATURE_VALID`, different digest |
| 7 | Root filesystem card | `PASS`, `INTEGRITY_OK`, file counts |

Explain the order: bootloader → kernel → filesystem, and that a failure stops
later stages.

## 8–9. Tamper and restore the bootloader (≈1 min)

8. Click **Simulate bootloader tampering**, then **Run full boot**. Show:
   bootloader `FAIL`, kernel/filesystem `NOT CHECKED`, overall `BOOT_STOPPED`
   at `bootloader`. Open **Event Logs** to show the `SIGNATURE_INVALID` failure.
9. Click **Reset simulation**, then **Run full boot** again to show recovery to
   `BOOT_ALLOWED`.

Stress that the trusted manifest/hashes were not regenerated to make the test
pass.

## 10. Valid OTA update (≈1 min)

Click **Request authentication** (updates require it), then **Create signed
update**, then **Install update**. Show:

- Package signature status `SIGNATURE_VALID`
- Active slot changes from A to B
- Installed version increases
- Update history records `INSTALLED` and `ACTIVATED`

## 11. Reject an invalid OTA update (≈45 s)

Click **Test an invalid update**. Show `SIGNATURE_INVALID`, active slot still B,
and a `REJECTED`/failure event in the log. Explain that verification happens
before any slot change.

## 12. Rollback after failed health check (≈45 s)

Click **Simulate update health failure**. Show:

- reason `HEALTH_CHECK_FAILED`
- `rolled_back = true`
- active slot remains B (previous working slot)
- `ROLLED_BACK` in update history and central events

## 13–14. Authentication success and rejection (≈1 min)

13. Click **Request authentication** → `ACCEPTED` / `AUTHENTICATED`. Mention the
    fresh nonce and single-use HMAC response.
14. Click **Unregistered device auth** → `REJECTED` / `UNREGISTERED_DEVICE`.
    Show both entries in **Authentication history**.

## 15. Event history (≈45 s)

Scroll to **Event Logs**. Highlight the columns: timestamp, device identifier,
mechanism, description and result. Point out successful and failed events from
every stage, including the controlled attacks.

## Cleanup

Click **Reset simulation** at the end. Stop the server with `Ctrl+C` in the
terminal.

## Screenshots

Captured screenshots are stored in `docs/screenshots/`:

- `dashboard-full.jpeg` — entire dashboard after a successful lifecycle.
- `dashboard-overview.jpeg` — overview and device identity cards.
- `dashboard-boot-ota.jpeg` — trusted boot and OTA sections.
- `dashboard-events.jpeg` — authentication and central event log entries.

These were captured from the running FastAPI dashboard in this environment.

These images illustrate the layout only; live values depend on the current
simulation state.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| Port 8000 in use | Use `--port 8001` and open that port. |
| Boot stopped after a previous attack | Click **Reset simulation**. |
| `DOWNGRADE_REJECTED` on install | Expected: the version policy requires a newer version; create a new package. |
| Update rejected as unauthorized | Click **Request authentication** first. |
| Empty event table | Run a boot or an authentication request. |
