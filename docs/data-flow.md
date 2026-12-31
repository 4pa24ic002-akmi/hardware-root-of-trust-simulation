# Data Flow

## 1. Overview

This document traces what data is created, where it is stored, and how it moves
between the simulated device, the server-side verification modules, the API and
the dashboard. No secret value is persisted or returned to the browser.

## 2. Data stores

| Store | Format | Written by | Read by | Contents |
| --- | --- | --- | --- | --- |
| Device registry | SQLite (`data/phase1_devices.db`) | Phase 1 registry | PUF service, auth service, API | `device_id`, `created_at`, `response_commitment` |
| Trusted manifest | JSON (`trust_manifest/rootfs_manifest.json`) | Explicit setup only | Filesystem verification | Per-file SHA-256 map + self checksum |
| OTA state | JSON (`data/ota_state.json`) | OTA updater | OTA status, orchestrator | Active slot, slot versions/statuses, history |
| Signing keys | PEM (`keys/`) | Key generation | Signing/verification modules | Three separate Ed25519 identities |
| In-memory state | Python objects | Services | API | Challenges, used nonces, trust status, latest results, central events |

## 3. Device identity and credential flow

```text
[Setup] public simulation seed (constant in app/config.py)
              +
      device_id (public, generated once, stored in SQLite)
              │
              ▼
   HMAC-SHA256 → simulated PUF response (memory only)
              │
              ▼
      SHA-256 commitment ──────► SQLite (non-secret)
              │
              ▼
   HKDF-SHA256(purpose=device-authentication, device_id)
              │
              ▼
   authentication credential (memory only, never persisted/logged)
```

The credential is **re-derived** from the registered device ID and the public
seed when needed. It is never read from the database.

## 4. Boot verification flow

```text
Browser ──POST /api/boot/run──► DashboardService ──► Orchestrator
                                                  │
      ┌───────────────────────────────────────────┼────────────────────┐
      ▼                                           ▼                    ▼
 bootloader.bin + .sig                    kernel.bin + .sig      rootfs files
      │ recompute SHA-256                  │ recompute SHA-256     │ compare manifest
      │ verify with public key             │ verify with pub key   │ detect modified/
      ▼                                    ▼                       ▼ missing/unexpected
 BOOT_ALLOWED / BOOT_STOPPED (fail-closed, later stages skipped on failure)
      │
      ▼
 SecurityEventLog (timestamp + device ID + reason)
      │
      ▼
 GET /api/events → dashboard Event Logs table
```

## 5. OTA update flow

```text
POST /api/ota/packages
    → server creates package JSON (id, version, target, payload)
    → signs canonical content with update private key
    → registers package ID → server-owned path (client never sends a path)

POST /api/ota/verify {package_id}
    → lookup path by ID → verify signature and target → result to dashboard

POST /api/ota/install {package_id, health_check_ok}
    → trusted-boot + authentication gate (orchestrator)
    → verify package again (no bypass)
    → version policy check
    → stage in inactive A/B slot
    → simulated health check
    → activate or roll back
    → persist slot state to JSON + record event
```

## 6. Authentication flow

```text
POST /api/auth/request
    → orchestrator checks TRUSTED status
    → server creates CSPRNG nonce (32 bytes) bound to device ID
    → device computes HMAC-SHA256(credential, domain|device_id|nonce)
    → server recomputes expected HMAC with its derived credential
    → hmac.compare_digest (constant-time)
    → consume nonce (single use), check expiry, record event
    → success/rejection returned (no credential or response in body)
```

## 7. Dashboard data flow

On page load and after every action, `app/static/app.js` fetches:

- `/api/status` — counters and latest events
- `/api/devices/identity` — identity fields
- `/api/boot/status` — stage status cache
- `/api/ota/status` and `/api/ota/packages` — slot state and package list
- `/api/events` and `/api/auth/history` — event tables

All rendered values originate from backend state. Empty states are shown until
data arrives; no success indicator is hardcoded.

## 8. Secret-handling rules

1. Private keys stay in `keys/` and are loaded only transiently for signing.
2. Raw PUF responses and derived credentials exist only in process memory.
3. The database stores a one-way commitment, never a secret.
4. API models expose only public fields and fingerprints.
5. Log messages contain statuses, reasons, IDs and digests — never key bytes,
   credentials or HMAC responses.
6. Controlled tampering backups are written outside the protected directory
   and are never used to refresh trusted reference values.

## 9. Persistence boundary

| Data | Survives server restart? |
| --- | --- |
| Device registry, signing keys, signed images, manifest, OTA slots | Yes (files on disk) |
| Challenge store / used nonces | No (in memory) |
| Central security events | No (in memory) |
| Dashboard last-result cache | No (in memory) |

`POST /api/test/reset` restores controlled artefacts and resets OTA state to
the baseline, but does not delete the device registry or trusted keys.
