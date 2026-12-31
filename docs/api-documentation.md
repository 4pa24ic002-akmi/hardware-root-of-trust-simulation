# API Documentation

## 1. Base information

- **Base URL:** `http://127.0.0.1:8000`
- **Interactive docs:** `http://127.0.0.1:8000/docs`
- **Liveness:** `GET /health` → `{"status":"ok","simulation":true}`
- **Content type:** `application/json` for all `/api` endpoints.
- **Authentication:** none. This is a local educational dashboard; bind to
  `127.0.0.1` and do not expose it to an untrusted network.

Start the server:

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

## 2. Status codes and error handling

| Code | Meaning |
| --- | --- |
| 200 | Request handled; inspect `success`/`trusted` for the security decision. |
| 201 | Resource created (device registration, update package). |
| 422 | Request validation failed (bad ID format, extra field, invalid limit). |
| 404 | Unknown update package ID. |

Expected security failures (invalid signature, failed health check, replayed
challenge, unregistered device) are returned as **200** with `success: false`
and an explicit `reason`, so the dashboard can display them without treating a
defensive rejection as an HTTP transport error.

## 3. Endpoints

### Dashboard and status

| Method | Path | Description | Response |
| --- | --- | --- | --- |
| GET | `/` | Dashboard HTML page | HTML |
| GET | `/health` | Liveness probe | `{"status","simulation"}` |
| GET | `/api/status` | Overview counters, trust status, latest 5 events, simulation notice | object |

### Device identity

| Method | Path | Request | Response |
| --- | --- | --- | --- |
| POST | `/api/devices/register` | optional `{"device_id":"SIM-DEV-<16 hex>"}` (201) | `device_id`, `registered`, `puf_verified`, `credential_derived`, `credential_fingerprint`, `created_at` |
| GET | `/api/devices/identity` | — | Same public fields for the current device |

The credential fingerprint is a one-way SHA-256 value. No credential bytes are
returned.

### Trusted boot

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/boot/status` | Last known `{trusted, reason, detail, digest}` for bootloader, kernel, filesystem |
| GET | `/api/boot/bootloader` | Recompute bootloader signature status |
| GET | `/api/boot/kernel` | Recompute kernel signature status |
| GET | `/api/boot/filesystem` | Recompute filesystem integrity report |
| POST | `/api/boot/run` | Run full fail-closed boot workflow |

`POST /api/boot/run` response:

```json
{
  "success": true,
  "trust_status": "TRUSTED",
  "device_id": "SIM-DEV-a7e3bc894b4b0300",
  "stopped_at": null,
  "reason": "ALL_CHECKS_PASSED",
  "stages": {
    "bootloader": {"trusted": true, "reason": "SIGNATURE_VALID", "detail": "...", "digest": "..."},
    "kernel": {"trusted": true, "reason": "SIGNATURE_VALID", "detail": "...", "digest": "..."},
    "filesystem": {"trusted": true, "reason": "INTEGRITY_OK", "detail": "...", "digest": null}
  }
}
```

### OTA management

| Method | Path | Request | Description |
| --- | --- | --- | --- |
| GET | `/api/ota/packages` | — | List server-generated packages with signature status |
| POST | `/api/ota/packages` | — | Create and sign a new package (201) |
| POST | `/api/ota/verify` | `{"package_id":"DASH-001"}` | Verify without installing |
| POST | `/api/ota/install` | `{"package_id":"DASH-001","health_check_ok":true}` | Verify then install |
| GET | `/api/ota/status` | — | Active slot, versions, history, rollback status |

`GET /api/ota/status` response shape:

```json
{
  "active_slot": "A",
  "slots": {"A": {"version": "1.0.0", "status": "healthy", "package_id": "BASELINE", "installed_at": "..."},
            "B": {"version": null, "status": "empty", "package_id": null, "installed_at": null}},
  "installed_version": "1.0.0",
  "history": [{"package_id":"...","version":"...","action":"...","detail":"...","timestamp":"..."}],
  "last_rollback": false,
  "last_update": {"success": true, "reason": "UPDATE_APPLIED", "...": "..."}
}
```

### Device authentication

| Method | Path | Request | Response |
| --- | --- | --- | --- |
| POST | `/api/auth/request` | optional `{"device_id":"SIM-DEV-<16 hex>"}` | `success`, `reason`, `device_id`, `nonce_hex`, `message` |
| GET | `/api/auth/history` | — | List of central authentication events |

A fresh nonce is generated per request; the response HMAC is never returned.
A second verification with the same nonce returns `CHALLENGE_REPLAYED`.

### Events

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/events?limit=100` | Central security events; `limit` must be 1–500 |

Each event: `timestamp`, `device_id`, `category`, `action`, `success`,
`reason`, `detail`, `reference`.

### Controlled security tests

All are `POST` with an empty JSON body and operate only on fixed, server-owned
artefacts.

| Path | Effect |
| --- | --- |
| `/api/test/bootloader-tamper` | Modify the bootloader image; next boot must stop. |
| `/api/test/kernel-tamper` | Modify the kernel image; next boot must stop. |
| `/api/test/filesystem-tamper` | Modify `system_config.txt`; next boot must stop. |
| `/api/test/unsigned-update` | Create an unsigned package and attempt installation. |
| `/api/test/incompatible-update` | Create a signed package for another platform and attempt installation. |
| `/api/test/invalid-update` | Tamper a signed package payload and attempt installation. |
| `/api/test/health-failure` | Install a valid package with a failed health check; triggers rollback. |
| `/api/test/unregistered-auth` | Attempt authentication with an unregistered device ID. |
| `/api/test/reset` | Restore controlled artefacts and reset OTA state to baseline. |

## 4. Request validation

- `device_id`: must match `^SIM-DEV-[0-9a-f]{16}$`.
- `package_id`: must match `^[A-Za-z0-9_-]+$` (1–64 characters), preventing
  traversal such as `../secret`.
- Unknown JSON fields are rejected (`extra="forbid"`).
- `limit` must be an integer between 1 and 500.
- No endpoint accepts a filesystem path from a client.

## 5. Example requests (PowerShell)

```powershell
$base = "http://127.0.0.1:8000"

Invoke-RestMethod -Uri "$base/api/devices/register" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json

Invoke-RestMethod -Uri "$base/api/boot/run" -Method Post | ConvertTo-Json

Invoke-RestMethod -Uri "$base/api/auth/request" -Method Post `
  -ContentType "application/json" -Body '{}' | ConvertTo-Json

$pkg = Invoke-RestMethod -Uri "$base/api/ota/packages" -Method Post
Invoke-RestMethod -Uri "$base/api/ota/install" -Method Post `
  -ContentType "application/json" `
  -Body (@{ package_id = $pkg.package_id; health_check_ok = $true } | ConvertTo-Json) |
  ConvertTo-Json

Invoke-RestMethod -Uri "$base/api/events?limit=20" | ConvertTo-Json
```

## 6. Security notes

- Responses contain only public status data; no private keys, credentials or
  HMAC responses.
- Verification always recomputes digests from actual file bytes, never from a
  caller-supplied digest.
- Updates are gated on trusted boot and prior successful authentication.
- The event log records every attempt, including failures.
