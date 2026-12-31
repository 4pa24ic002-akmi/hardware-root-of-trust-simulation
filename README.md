# Hardware Root of Trust Simulation — Phases 1–10

**Unified Simulated Device Security Lifecycle with FastAPI Backend, Web Security Dashboard and Academic Delivery Documentation**

> **Important:** This project is an **educational software simulation**. It does
> not implement a physical SRAM PUF, a TPM, secure boot in hardware, or any
> hardware-backed protection. The "simulated PUF response" is a deterministic
> pattern produced by software from a **public, clearly labelled simulation
> seed**. Bootloader/kernel checks are **simulated boot decisions**, the
> filesystem check is a simple SHA-256 manifest (not dm-verity), OTA updates are
> simulated files/slots — **no real device is updated** — and device
> authentication is an in-memory challenge-response simulation, **not mutual
> TLS**. None of this must be treated as a real hardware root of trust.

## Current status

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Simulated SRAM PUF and device identity | ✅ Complete |
| 2 | Ed25519 signatures and secure bootloader verification | ✅ Complete |
| 3 | Kernel signature verification + sequential trusted boot | ✅ Complete |
| 4 | Root filesystem integrity verification | ✅ Complete |
| 5 | Signed OTA packages, A/B slots, health check and rollback | ✅ Complete |
| 6 | Device challenge-response authentication | ✅ Complete |
| 7 | Complete security workflow integration + central event log | ✅ Complete |
| 8 | FastAPI backend + responsive web security dashboard | ✅ Complete |
| 9 | Structured security attack simulation and validation | ✅ Complete |
| 10 | Final documentation and academic project delivery | ✅ Complete (latest phase) |

All ten phases are implemented and tested. The web dashboard is live at
`http://127.0.0.1:8000/`. Delivery documentation is in `docs/`.
No further phase was started.

---

## Six security mechanisms at a glance

| # | Mechanism | What it proves/checks | Primitive | Failure behaviour |
| --- | --- | --- | --- | --- |
| 1 | Simulated PUF + identity | A device can reproduce its simulated response and derive a stable credential | HMAC-SHA256 + HKDF-SHA256 | Invalid/corrupt metadata is rejected |
| 2 | Bootloader verification | The bootloader image is authentic | Ed25519 over SHA-256 digest | Boot stops at `bootloader` |
| 3 | Kernel verification | The kernel image is authentic with a separate key | Ed25519 over SHA-256 digest | Boot stops at `kernel` |
| 4 | Filesystem integrity | Rootfs files match a trusted manifest | SHA-256 manifest + checksum | Boot stops, device UNTRUSTED |
| 5 | OTA verification + rollback | Updates are signed, compatible and newer; failed updates recover | Ed25519, version policy, A/B slots | Reject package or roll back |
| 6 | Device authentication | A registered device possesses its credential | HMAC-SHA256 + `compare_digest` | Reject invalid/replayed/expired |

Detailed distinctions between these concepts and production mechanisms are in
`docs/known-limitations.md`.

---

## 1. What Phase 1 implements

- A **simulated device registry** persisted in SQLite.
- A **unique public identifier** per simulated device (for example,
  `SIM-DEV-a7e3bc894b4b0300`).
- A **deterministic simulated PUF response** derived from the device identifier
  and a labelled simulation seed.
- **Reproducibility across application restarts** for the same simulated device.
- **Different responses for different simulated devices**.
- A **256-bit credential** derived with **HKDF-SHA256** from the simulated
  response, with domain separation by purpose and device identifier.
- Strict separation between **public device identity** and **secret credential**.
- **No raw secret** stored in SQLite and **no secret printed in logs**.
- Automated tests and a runnable demonstration script.

### Functions provided

| Function | Purpose |
| --- | --- |
| `create_device(device_id=None)` | Create and register a simulated device; returns its metadata plus an in-memory credential. |
| `reproduce_response(device_id)` | Reproduce the deterministic simulated PUF response. Fails if metadata is missing/corrupted. |
| `derive_credential(device_id, purpose=...)` | Derive the 256-bit HKDF-SHA256 credential. |
| `get_metadata(device_id)` | Retrieve public, non-secret device metadata. |
| `is_registered(device_id)` | Check whether a device identifier is registered. |
| `verify_device(device_id)` | Check that a device is registered **and** its response matches the stored commitment. |
| `list_devices()` | List public metadata for all simulated devices. |

---

## 2. Environment setup (Windows 11, PowerShell)

The target environment does not assume Python is installed. Python 3.12 was
installed for this phase using `winget`. If you need to install it yourself:

```powershell
winget install --id Python.Python.3.12 --exact `
  --accept-source-agreements --accept-package-agreements
```

Close and reopen PowerShell so the new `python` command is on `PATH`, then
verify:

```powershell
python --version
python -m pip --version
```

From the project folder, install the pinned dependencies:

```powershell
python -m pip install -r requirements.txt
```

Pinned versions used and tested here: Python 3.12.10, `cryptography` 44.0.3,
`fastapi` 0.115.6, `uvicorn` 0.34.0, `httpx` 0.28.1, `pytest` 8.3.5.
Installation from `requirements.txt` was verified on this environment. All
dependencies are public packages; no custom cryptographic code is written.

---

## 3. Project structure (Phases 1–10)

```text
Mini Project/
├── app/
│   ├── __init__.py
│   ├── config.py                     # simulation seed, HKDF parameters, key/image paths, DB path
│   ├── main.py                       # FastAPI app factory + static dashboard
│   ├── api/                          # Phase 8
│   │   ├── __init__.py
│   │   ├── schemas.py                # validated request models
│   │   ├── services.py               # controlled dashboard service layer
│   │   ├── routes.py                 # REST endpoints
│   │   └── (no raw file paths accepted from clients)
│   ├── static/                       # dashboard frontend
│   │   ├── index.html
│   │   ├── style.css
│   │   └── app.js
│   ├── core/
│   │   ├── __init__.py
│   │   ├── boot_workflow.py          # sequential bootloader -> kernel -> filesystem + events
│   │   ├── security_status.py        # consistent trust status and event categories
│   │   ├── security_events.py        # central security event log
│   │   └── security_orchestrator.py  # Phase 7: unified device lifecycle
│   ├── database/
│   │   ├── __init__.py
│   │   └── connection.py             # SQLite connection + minimal schema
│   └── modules/
│       ├── __init__.py
│       ├── puf/                      # Phase 1
│       │   ├── __init__.py           # public API re-exports
│       │   ├── errors.py
│       │   ├── simulation.py         # device IDs + deterministic simulated response
│       │   ├── derivation.py         # HKDF-SHA256 credential derivation
│       │   ├── registry.py           # SQLite metadata registry + dataclasses
│       │   └── service.py            # high-level facade / orchestration
│       ├── secure_boot/              # Phase 2
│       │   ├── __init__.py
│       │   ├── errors.py
│       │   ├── keys.py               # Ed25519 dev key pair; private key outside app/
│       │   └── bootloader.py         # image, SHA-256, signing, verification, tampering
│       ├── kernel_verification/      # Phase 3
│       │   ├── __init__.py
│       │   ├── errors.py
│       │   ├── keys.py               # separate kernel identity; refuses bootloader reuse
│       │   └── kernel.py             # image, SHA-256, signing, verification, status
│       ├── filesystem_integrity/     # Phase 4
│       │   ├── __init__.py
│       │   ├── errors.py
│       │   ├── manifest.py           # write-once trusted SHA-256 manifest + checksum
│       │   └── verification.py       # sample rootfs, per-file report, tamper helpers
│       └── ota/                      # Phase 5 (lifecycle operation)
│           ├── __init__.py
│           ├── errors.py
│           ├── keys.py               # separate update signing identity
│           ├── package.py            # package format, sign, verify, tamper helpers
│           ├── slots.py              # A/B slot state + history persistence
│           └── updater.py            # install, health check, activate, rollback
│       └── authentication/           # Phase 6
│           ├── __init__.py
│           ├── errors.py
│           ├── challenges.py         # CSPRNG nonces, TTL, single-use store
│           └── service.py            # register, challenge, response, verify, history
├── tests/
│   ├── __init__.py
│   ├── conftest.py                   # shared isolated path fixture
│   ├── helpers.py                    # shared boot/OTA asset setup
│   ├── test_puf.py                   # 23 tests
│   ├── test_secure_boot.py           # 11 tests
│   ├── test_kernel_verification.py   # 13 tests
│   ├── test_filesystem_integrity.py  # 13 tests
│   ├── test_boot_workflow.py         # 10 tests
│   ├── test_update_package.py        # 11 tests
│   ├── test_ota_slots.py             # 10 tests
│   ├── test_authentication.py        # 11 tests
│   ├── test_security_orchestrator.py # 11 end-to-end tests
│   ├── test_api.py                   # 12 API/dashboard tests
│   └── test_security_attacks.py      # 18 structured security tests
├── docs/
│   ├── system-architecture.md
│   ├── data-flow.md
│   ├── api-documentation.md
│   ├── security-test-plan.md
│   ├── security-test-report.md
│   ├── known-limitations.md
│   ├── demonstration-guide.md
│   └── screenshots/                # dashboard captures (JPEG)
├── scripts/
│   ├── demo_phase1.py
│   ├── demo_phase2.py
│   ├── demo_phase3.py
│   ├── demo_phase4.py
│   ├── demo_phase5.py
│   ├── demo_phase6.py
│   ├── demo_full_lifecycle.py        # single complete lifecycle demo
│   └── (dashboard served by app/main.py)
├── keys/                             # private/public DEV keys (gitignored, outside app/)
├── trust_manifest/                   # trusted rootfs manifest (outside the rootfs)
├── simulated_device/
│   ├── bootloader/                   # sample image + .sig sidecar (generated at runtime)
│   ├── kernel/                       # sample kernel + .sig sidecar (generated at runtime)
│   ├── rootfs/                       # four sample files (generated at runtime)
│   └── updates/                      # signed OTA packages (generated at runtime)
├── data/                             # generated at runtime, DB/state files gitignored
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

The proposed structure from the master instruction uses a `hardware-root-of-trust/`
wrapper directory. This project uses the existing working folder (`Mini Project`)
as the project root instead, because it was already created for this purpose. No
existing files were deleted. This is a documentation-only structural choice; the
`app/modules/<mechanism>/` modular layout is preserved exactly.

---

## 4. How it works

### 4.1 Device identity (public)

`create_device()` generates an identifier of the form `SIM-DEV-<16 hex>` once,
using `secrets.token_hex(8)`, and stores it in SQLite. Randomness is used only
to *choose a public label at registration time*. It is never regenerated on
startup: every later operation reads the stored identifier. This satisfies the
requirement that the identity must not change on every restart.

If you prefer, you can supply your own well-formed identifier:

```python
service.create_device("SIM-DEV-0123456789abcdef")
```

### 4.2 Simulated PUF response (sensitive simulation output)

```text
response = HMAC-SHA256(
    key   = PUF_SIMULATION_SEED_LABEL,     # public, labelled constant
    msg   = "phase1|simulated-sram-puf-response|v1|" + device_id
)
```

The seed is a clearly labelled constant in `app/config.py`:

```python
PUF_SIMULATION_SEED_LABEL = (
    b"PHASE1-SIMULATED-SRAM-PUF-SEED-v1|SOFTWARE-SIMULATION-NOT-A-REAL-PUF"
)
```

Because the seed and the device identifier are stable, the same simulated
device always reproduces the same response after a restart. Different device
identifiers produce different responses. The simulation seed is public by
design — **this is precisely why the result is not a real secret or a real
PUF**. HMAC is used here only as a deterministic pseudo-random pattern
generator for demonstration purposes.

### 4.3 Credential derivation (secret, never stored)

The 256-bit credential is derived using standard HKDF-SHA256 (RFC 5869) from
the `cryptography` library:

```text
IKM   = simulated PUF response
salt  = HKDF_SALT                       # non-secret, labelled
info  = "phase1|device-credential|" + purpose + "|" + device_id
length = 32 bytes (256 bits)
```

The `info` binding gives **key separation**: a credential for one purpose or
one device cannot be reused as a credential for another purpose or device.

### 4.4 What SQLite stores

```sql
CREATE TABLE simulated_devices (
    device_id           TEXT PRIMARY KEY,  -- public ID
    created_at          TEXT NOT NULL,     -- ISO-8601 UTC timestamp
    response_commitment TEXT NOT NULL      -- SHA-256 commitment, not a secret
);
```

That is the minimum needed to register a device and to verify that it still
reproduces the same response. The commitment is a one-way hash: the raw
response and the derived credential are **never** written to the database.

### 4.5 Logging

The module logs only event status (registration, reproduction, derivation,
verification) and public identifiers — never responses, credentials or
commitments. `DeviceIdentity` also redacts the credential in its `repr`.

---

## 5. Run the demonstration

From the project root:

```powershell
python scripts/demo_phase1.py
```

Optional: use a separate database file:

```powershell
python scripts/demo_phase1.py --db .\data\demo_phase1.db
```

The demo creates two simulated devices, shows **only public information**
(identifier, timestamp, a truncated one-way commitment), prints that their
responses and credentials differ as booleans, simulates an application restart
and confirms the response and credential are reproduced. It never prints raw
secret values.

Example output:

```text
[2/4] Comparing simulated identities (no secret values shown)...
    Different device identifiers : True
    Different simulated responses: True
    Different 256-bit credentials: True

[3/4] Simulating an application restart...
    Response reproduced after restart : True
    Credential reproduced after restart: True
```

---

## 6. Run the tests

```powershell
python -m pytest -v
```

Result in this environment: **146 passed** (23 PUF + 11 bootloader + 13 kernel + 13 filesystem + 10 workflow + 11 package + 10 OTA + 11 authentication + 11 end-to-end + 12 API/dashboard + 18 security attack tests).

Phase 1 coverage:

- Device creation (generated and explicit IDs); duplicate registration.
- Reproducibility of the same device with a **new service instance** (restart).
- Different IDs, responses, commitments and credentials for different devices.
- Credential derivation equals an independently constructed HKDF-SHA256 result;
  32-byte length; key separation by purpose.
- Invalid identifiers: empty, `None`, wrong type, uppercase, wrong length,
  wrong separator, whitespace, path-like input.
- Unknown/unregistered device IDs.
- Missing metadata (empty timestamp) and corrupted metadata (wrong or malformed
  commitment).
- No raw response/credential bytes in the SQLite file.
- Minimal database schema (exactly three columns).
- No secrets or commitments in captured DEBUG/INFO logs.

Phase 2 coverage is in 8.6, Phase 3 in 9.6, Phase 4 in 10.6, Phase 5 in 11.6, Phase 6 in 12.6, Phase 7 in 13.6.

---

## 7. Security limitations — read this carefully

This phase is **only a simulation**. In particular:

1. **No physical measurements.** A real SRAM PUF relies on manufacturing
   variation in the power-up state of SRAM cells. This code does not measure
   any hardware and does not reproduce physical PUF properties.
2. **No physical unclonability or tamper resistance.** Anyone with the source
   code and a device identifier can recompute the "response", because the
   simulation seed is public.
3. **Real PUFs need reliability engineering.** Physical responses are noisy
   across temperature, voltage, aging and repeated reads. A real implementation
   requires repeated measurements, reliability handling, and suitable error
   correction or **fuzzy extraction** (for example a helper-data / secure-sketch
   scheme) to reconstruct the same key from slightly different readings. None
   of that is implemented here.
4. **No hardware key protection.** The derived credential exists only as bytes
   in process memory during the simulation. There is no secure element, TPM or
   hardware-backed storage.
5. **Not for production.** No part of this phase should be used to protect real
   devices, real keys or real communications.

What *is* genuine here is the use of established primitives (HMAC-SHA256 for
the deterministic simulation pattern, SHA-256 for commitments, HKDF-SHA256 for
key derivation) and sound engineering practices (input validation, key
separation, no secret persistence, no secret logging, safe failure).

---

## 8. Phase 2 — Ed25519 secure bootloader verification

### 8.1 What was implemented

- A separate `app/modules/secure_boot/` module using **Ed25519** signatures from
  the `cryptography` library (no custom cryptography).
- A **development key pair**: private key for signing, public key for
  verification. The private key lives in `keys/` at the project root — a
  sibling of the public application package `app/`, never inside it.
- A small, deterministic **sample simulated bootloader image** at
  `simulated_device/bootloader/bootloader.bin`.
- SHA-256 digest calculation, signing of the **actual image bytes**, and
  verification with the trusted public key.
- An explicit boot decision: valid signature → `BOOT_ALLOWED`; any failure →
  `BOOT_STOPPED`.
- **Controlled tampering** for tests, with an automatic `.bak` backup and a
  restore helper.
- Security event logging that includes status and digests but **never** private
  key material.

### 8.2 What is actually signed and verified

```text
payload   = b"phase2|ed25519-bootloader-signature|v1|" + SHA256(image_bytes)
signature = Ed25519_sign(development_private_key, payload)
```

Verification **always re-reads the image file** and recomputes the SHA-256
digest from those bytes. There is deliberately no function parameter for a
caller-supplied digest, so a verifier cannot be tricked into checking a digest
that does not correspond to the file on disk. The domain prefix prevents a
signature from being reused for a different purpose.

### 8.3 Key storage and secret handling

| Property | Implementation |
| --- | --- |
| Location | `keys/` (outside `app/`), overridable with `SECURE_BOOT_PRIVATE_KEY_PATH`. |
| Format | PKCS#8 PEM; best-effort owner-only file permissions. |
| Version control | `keys/`, `*.pem`, `.sig` and `.bak` files are gitignored. |
| Exposure | `SigningKeyPairInfo` holds only paths, a public key fingerprint and a boolean. No key object or key bytes are returned or logged. |
| Lifetime | The private key is loaded only during signing and released immediately afterwards. |

### 8.4 Required functions

| Function | Purpose |
| --- | --- |
| `generate_signing_key_pair()` | Create (or reuse) the development Ed25519 key pair; never returns secret material. |
| `sign_bootloader()` | Hash the real image bytes and sign the domain-separated digest. |
| `verify_bootloader_signature()` | Re-read the image, recompute the digest, verify with the trusted public key; returns a `VerificationResult`. |
| `tamper_bootloader_for_test()` | Controlled modification (`flip-bit`, `append`, `truncate`) with a backup; leaves the signature unchanged. |
| `get_bootloader_status()` | Public status summary including `BOOT_ALLOWED`/`BOOT_STOPPED`. |

Helpers: `create_sample_bootloader()`, `restore_bootloader_from_backup()`,
`run_simulated_boot()`, `load_public_key()`, `sha256_hex()`.

### 8.5 Run the demonstration

```powershell
python scripts/demo_phase2.py
```

The demo shows a trusted bootloader being accepted, then tampering with the
image while leaving the signature unchanged:

```text
Trusted bootloader result
    decision         : BOOT_ALLOWED
    reason           : SIGNATURE_VALID
    => Simulated boot allowed: True

Tampered bootloader result
    decision         : BOOT_STOPPED
    reason           : SIGNATURE_INVALID
    => Simulated boot stopped: True
```

The image is restored from its backup in a `finally` block, so repeated runs
are reliable. Only public data (digests, fingerprints, status) is printed.

### 8.6 Phase 2 test coverage

- Original signed bootloader accepted (result, status and boot decision).
- Modified bootloader rejected; restore makes it trusted again.
- Fabricated/invalid signature rejected.
- Missing signature rejected.
- Incorrect public key rejected.
- Missing bootloader file handled safely (stopped decision, no exception from
  verification; safe exceptions from signing/tampering).
- Same-length byte substitution rejected — proves verification uses real file
  bytes, not a caller-supplied digest or file size.
- Malformed signature and missing public key produce explicit reason codes.
- Key generation is idempotent and returns no secret material; logs contain no
  private key.
- All three tamper modes work, backups are protected from overwrite.
- Existing bootloader images are not silently overwritten.

### 8.7 Phase 2 limitations

- This is a **simulated boot decision**, not hardware secure boot. There is no
  ROM verification, no chain of trust, no measured boot and no TPM.
- The development private key is an **unencrypted PEM file on disk** with
  best-effort permissions. It is suitable only for education; production needs
  hardware-backed keys, rotation and revocation.
- The sample "bootloader" is a text placeholder, not executable firmware.
- Filesystem verification was added in Phase 4 (section 10); OTA in Phase 5
  (section 11). Device authentication remains future work.

---

## 9. Phase 3 — kernel signature verification and sequential trusted boot

### 9.1 What was implemented

- A separate `app/modules/kernel_verification/` module using the same Ed25519
  library from `cryptography`, with a **separate kernel signing identity**:
  - separate key files in `keys/` (`dev_kernel_ed25519*.pem`), configured by
    `KERNEL_SIGNING_PRIVATE_KEY_PATH` / `KERNEL_SIGNING_PUBLIC_KEY_PATH`;
  - a separate signature domain prefix `phase3|ed25519-kernel-signature|v1|`;
  - key generation that refuses an identity matching the bootloader's.
- A deterministic sample kernel image at `simulated_device/kernel/kernel.bin`
  with its SHA-256 digest reported for status.
- Signing, verification (recomputing the digest from the real file bytes),
  kernel status, controlled tampering and restore helpers.
- A **sequential boot workflow** in `app/core/boot_workflow.py` with structured
  `BootEvent` records in `BootEventLog` in addition to normal logging.

### 9.2 Boot sequence (fail-closed)

```text
1. Verify bootloader signature.
2. If it fails -> BOOT_STOPPED at "bootloader"; kernel is NEVER verified.
3. Verify kernel signature with the separate kernel public key.
4. If it fails -> BOOT_STOPPED at "kernel".
5. If both pass -> kernel stage = KERNEL_STAGE_TRUSTED, overall BOOT_ALLOWED.
```

`run_trusted_boot()` returns a `BootReport` with each stage's status, the
stopping stage, `kernel_stage_trusted`, `all_checks_passed` and the recorded
events. No stage is skipped to make a test pass.

### 9.3 Kernel API

| Function | Purpose |
| --- | --- |
| `generate_kernel_signing_key_pair()` | Create/reuse a kernel identity distinct from the bootloader's. |
| `create_sample_kernel()` | Create a deterministic sample kernel image (no silent overwrite). |
| `sign_kernel()` | Sign the domain-separated SHA-256 digest of the real kernel bytes. |
| `verify_kernel_signature()` | Verify with the kernel public key; returns `BOOT_ALLOWED`/`BOOT_STOPPED`. |
| `get_kernel_status()` | Public kernel-stage status including `stage_status`. |
| `tamper_kernel_for_test()` / `restore_kernel_from_backup()` | Controlled testing with a `.bak` backup. |

Helpers in `app.core`: `run_trusted_boot()`, `BootEventLog`, `BootEvent`,
`BootReport`.

### 9.4 Run the demonstration

```powershell
python scripts/demo_phase3.py
```

It prints a result table for each stage:

```text
Stage        Decision       Reason                       SHA-256 (first 16)
bootloader   BOOT_ALLOWED   SIGNATURE_VALID              5ca59b9613129102
kernel       BOOT_ALLOWED   SIGNATURE_VALID              3793cdcdd3de6329
OVERALL: BOOT_ALLOWED | stopped_at=none | kernel_stage_trusted=True
```

Then it shows a tampered kernel (bootloader allowed, kernel stopped) and a
tampered bootloader (kernel shown as `NOT EXECUTED`). All images are restored
from backups in `finally` blocks, and the recorded events are printed.

### 9.5 Signing format and key separation

```text
bootloader payload = b"phase2|ed25519-bootloader-signature|v1|" + SHA256(bootloader_bytes)
kernel payload     = b"phase3|ed25519-kernel-signature|v1|"     + SHA256(kernel_bytes)
```

Both digests are recomputed from file bytes at verification time. A bootloader
signature (or the bootloader public key) cannot validate the kernel stage —
this is covered by tests.

### 9.6 Phase 3 test coverage

- Valid kernel accepted; digest and `KERNEL_STAGE_TRUSTED` reported.
- Modified kernel rejected; restore makes it trusted again.
- Wrong signature (fabricated and copied bootloader signature) rejected.
- Missing kernel handled safely; unsigned kernel and malformed signature rejected.
- Missing kernel public key fails closed.
- Bootloader key cannot verify the kernel; kernel identity cannot match the
  bootloader identity; missing kernel key raises a specific error.
- Backup protection and no-silent-overwrite behaviour.
- Workflow: both stages valid; bootloader failure short-circuits before the
  kernel stage; kernel failure stops at kernel; missing kernel/bootloader stops
  safely; events recorded with timestamps; no private keys in logs.

### 9.7 Limitations

- This is a simulated sequence of file checks, not real kernel verification,
  measured boot or hardware-enforced chain of trust.
- The kernel image is a text placeholder, not executable code.
- Verification events are in-memory only in this phase; the dashboard was
  added later in Phase 8 (section 14).
- Filesystem integrity verification was added in Phase 4 (section 10).

---

## 10. Phase 4 — root filesystem integrity verification

### 10.1 What was implemented

- `app/modules/filesystem_integrity/` with a simulated root filesystem
  containing `system_config.txt`, `startup_service.py`,
  `security_policy.json` and `device_settings.ini`.
- A **write-once trusted manifest** of SHA-256 hashes stored in
  `trust_manifest/rootfs_manifest.json` — **outside** the root filesystem, so
  ordinary test operations on rootfs files cannot silently refresh reference
  values. Configuration: `ROOTFS_PATH` and `ROOTFS_MANIFEST_PATH`.
- Per-file status (`PASS`, `MODIFIED`, `MISSING`, `UNEXPECTED`) and an overall
  `FilesystemReport` with totals, decision and reason.
- A configurable unexpected-file policy: `ignore`, `report` (default) or
  `reject`.
- Controlled tampering/restore helpers whose backups are also kept outside the
  root filesystem.
- Structured verification events in the boot workflow plus normal logging.

### 10.2 Manifest protection rules

1. The manifest is created only by an explicit `create_trusted_manifest()` call.
   It refuses to replace an existing file unless `overwrite=True` is passed.
2. Verification **never writes** to the manifest and never recomputes trusted
   hashes, even after detecting tampering.
3. The manifest carries a checksum over its canonical file-hash mapping, so an
   edited entry is detected as `MANIFEST_CHECKSUM_MISMATCH`.
4. Missing, malformed or checksum-mismatched manifests fail closed
   (`BOOT_STOPPED`).

A checksum is only a self-consistency check: someone who can write the manifest
could also recompute it. A production design needs a **digitally signed
manifest** or a **dm-verity root hash** anchored in the verified boot chain.

### 10.3 Integrity report

`verify_filesystem_integrity()` returns a `FilesystemReport` with:

- `total_files_checked`, `files_passed`, `files_failed`
- `trusted`, `decision` (`BOOT_ALLOWED` / `BOOT_STOPPED`), `reason`
- `files` (one `FileStatus` per checked file) and `unexpected_files`
- `unexpected_policy` and `manifest_present`

```text
Total files checked: 4 | passed: 4 | failed: 0 | trusted: True | reason: INTEGRITY_OK
```

### 10.4 Workflow integration

`run_trusted_boot()` now executes three ordered stages:

```text
bootloader -> kernel -> filesystem
```

A failure at any stage stops immediately; later stages are `NOT EXECUTED` and
appear as `None` in `BootReport`. Structured events are recorded for every stage
that runs.

### 10.5 Run the demonstration

```powershell
python scripts/demo_phase4.py
```

It prints the per-file table, a three-stage boot summary, modified/missing file
detection, unexpected-file policy behaviour, manifest tampering detection, and
confirms everything is restored afterwards.

### 10.6 Phase 4 test coverage

- Untouched filesystem passes with four PASS entries.
- Modified file fails (`MODIFIED`) and restore fixes it.
- Deleted file fails (`MISSING`) and restore fixes it.
- Unexpected file: `ignore` (not listed, trusted), `report` (listed, still
  trusted), `reject` (listed and untrusted).
- Empty filesystem verifies safely; missing manifest fails closed.
- Manifest hash edit is detected via checksum mismatch; verification does not
  rewrite it; overwrite without `overwrite=True` is refused.
- Manifest stored outside the rootfs; missing rootfs fails closed.
- Tamper backup protection, invalid policy rejection.
- Workflow: filesystem failure stops boot; reject policy propagates; earlier
  failures short-circuit before the filesystem stage.

### 10.7 Limitations

- This is a **simple SHA-256 manifest**, not equivalent to production-grade
  **dm-verity**, a signed filesystem, or a hardware-anchored measured boot.
- The manifest checksum is not a signature; it protects against ordinary
  accidental/unsophisticated changes, not an attacker who can rewrite it.
- The sample files are placeholders, not an operating system.
- Events remain in-memory; the dashboard was added in Phase 8 (section 14).
- OTA was added in Phase 5 (11), authentication in Phase 6 (12), the
  orchestrator in Phase 7 (13), and the dashboard in Phase 8 (14).

---

## 11. Phase 5 — secure OTA update verification and rollback

### 11.1 What was implemented

`app/modules/ota/` contains:

- **Update packages** in JSON with `package_id`, `version`, `target_device`,
  `payload`, `created_at` and `signature_hex`, created by
  `create_update_package()` and signed by `sign_update_package()`.
- A **dedicated update Ed25519 identity** in `keys/`, distinct from the
  bootloader and kernel signing keys. The signature covers the complete
  canonical package content (all fields except the signature itself) with the
  domain prefix `phase5|ota-package-signature|v1|`.
- `verify_update_package()`, which re-reads the file and re-serialises the
  content before verifying. Unsigned, malformed, corrupted, wrongly signed and
  incompatible-target packages are all rejected with distinct reason codes.
- **Simulated A/B slots** with active-slot and installed-version tracking,
  persisted to `data/ota_state.json` (override: `OTA_STATE_PATH`).
- `OTAUpdater.install_update()` with staged installation into the inactive
  slot, a simulated health check, activation on success, and rollback on
  failure. Every outcome is written to an **update history**.
- Explicit `activate_slot()`, `rollback()`, `reset_state()` and
  `display_update_history()` operations.

OTA is a **lifecycle operation** and is deliberately *not* added to the boot
workflow: boot verification uses the currently active slot's files.

### 11.2 Version policy

A candidate must be **strictly newer** than the active version
(`major.minor.patch` comparison). Older or equal versions are rejected with
`DOWNGRADE_REJECTED` before any slot is touched. Automatic rollback after a
failed health check is a separate recovery path and is recorded as
`ROLLED_BACK`; it is not an unauthorized downgrade.

### 11.3 Verification and install flow

```text
create package (unsigned) -> sign with update key -> verify signature + target
    -> reject downgrade -> stage in inactive slot -> simulated health check
    -> healthy: activate new slot | failed: roll back to previous working slot
```

`InstallResult` reports `success`, `reason`, `active_slot`,
`previous_active_slot`, `installed_slot`, `installed_version`, `rolled_back`
and the updated history.

### 11.4 Run the demonstration

```powershell
python scripts/demo_phase5.py
```

The demo shows:

```text
After successful update  : active slot B, version 1.1.0
Tampered update          : success=False, reason=SIGNATURE_INVALID, slot unchanged
Failed health check      : reason=HEALTH_CHECK_FAILED, rolled_back=True, slot B active
Older version            : reason=DOWNGRADE_REJECTED
```

It also prints the A/B slot tables and the full update history with timestamps.

### 11.5 Phase 5 test coverage

- Valid signed update accepted; payload SHA-256 and canonical hash reported.
- Modified payload rejected; restore makes it valid again.
- Unsigned, malformed JSON, malformed signature and removed signature rejected.
- Wrong target rejected; the same package is accepted when that target is
  explicitly expected.
- Missing package handled safely for both verification and installation.
- Wrong signing key rejected (separate identity from bootloader keys).
- Successful update stages in B, activates B and records INSTALLED/ACTIVATED.
- Failed health check keeps the previous slot active, marks the failed slot and
  records ROLLED_BACK; a later good update still works.
- Older version rejected; unsigned/incompatible packages never touch a slot.
- State persists across service restarts; explicit activation and rollback work.
- Health-check pass/fail scenarios and history display; corrupt state fails
  safely; no private key material in logs.

### 11.6 Limitations

- This is a **software simulation**. It does not perform real OTA deployment,
  does not write firmware to a physical device and does not emulate a real
  bootloader or network transport.
- Packages and slots are JSON files on disk; there is no secure storage,
  anti-rollback fuse, signed metadata chain or device-specific key provisioning.
- The version policy is deliberately simple (strict monotonic patch/major/minor
  comparison), not a production anti-rollback design.
- The health check is a caller-controlled boolean, not a real device diagnostic.
- Device authentication was added in Phase 6 (section 12); the dashboard is
  still future work.

---

## 12. Phase 6 — device authentication by challenge-response

### 12.1 What was implemented

`app/modules/authentication/` provides:

- `register_device_for_authentication()` — use a device already registered in
  the Phase 1 PUF registry (or create a new one). Returns only public data:
  device ID, a credential fingerprint and a registered flag.
- `create_challenge()` — a fresh 32-byte nonce from `secrets.token_bytes`,
  bound to a device ID with a configurable TTL (default 300 seconds).
- `generate_device_response()` — HMAC-SHA256 over a domain-separated message
  containing the device ID and nonce, keyed by the device authentication
  credential.
- `verify_device_response()` — server-side verification using
  `hmac.compare_digest`, consuming the nonce on the first attempt.
- `reject_replayed_challenge()` — explicit replay predicate used by the
  verifier.
- `get_authentication_history()` — timestamped success/failure event records.

All six operations are methods of `AuthenticationService`; helper functions
`compute_response()`, `is_valid_nonce()` and `format_authentication_history()`
are also exported.

### 12.2 Credential separation

The authentication credential is derived from the Phase 1 simulated PUF
response with HKDF purpose **`device-authentication`** (section 4.3). It is
therefore distinct from the generic `device-credential` purpose and from every
Ed25519 signing key. Credential bytes are never stored in SQLite, returned in
API objects, printed in logs or included in history events.

### 12.3 Protocol and rejection rules

```text
device registers -> server issues fresh nonce -> device returns HMAC-SHA256
-> server recomputes expected HMAC with the registered credential
-> constant-time compare -> consume nonce -> record outcome
```

Rejected with a recorded reason: malformed device ID (`INVALID_DEVICE_ID`),
unregistered device (`UNREGISTERED_DEVICE`), unknown nonce
(`CHALLENGE_UNKNOWN`), challenge issued to another device
(`CHALLENGE_DEVICE_MISMATCH`), consumed nonce (`CHALLENGE_REPLAYED`), elapsed
TTL (`CHALLENGE_EXPIRED`) and bad HMAC (`INVALID_RESPONSE`).

### 12.4 Run the demonstration

```powershell
python scripts/demo_phase6.py
```

It prints the public registration data, a successful authentication and the
four rejection cases, followed by the full history:

```text
Result: success=True,  reason=AUTHENTICATED
Result: success=False, reason=UNREGISTERED_DEVICE
Result: success=False, reason=INVALID_RESPONSE
Result: success=False, reason=CHALLENGE_EXPIRED
Result: success=False, reason=CHALLENGE_REPLAYED
```

### 12.5 Phase 6 test coverage

- Registered device authenticates successfully.
- Unregistered device rejected; unknown/malformed device ID rejected.
- Invalid HMAC response rejected; wrong device/challenge pair rejected.
- Expired challenge rejected even with a correct response.
- Replayed challenge rejected; single-use predicate verified.
- Fresh nonces for every challenge; purpose-separated credential required.
- Unknown nonce rejected; all outcomes recorded and displayable.
- No credential or response appears in logs or history records.

### 12.6 How this differs from production

- **Not mutual TLS.** There are no X.509 certificates, no TLS session and no
  server-to-device authentication. A real mTLS design authenticates both ends
  and encrypts the channel; this simulation does neither.
- **Not hardware-backed.** The credential is derived in software from the
  public simulation seed, not measured from physical SRAM or protected by a
  TPM/secure element. Anyone with the seed and device ID can recompute it.
- **In-memory replay state.** Challenges and used-nonce tracking are kept in
  process memory. Production needs persistent, atomic replay protection,
  synchronised clocks, rate limiting and secure nonce generation/storage.
- **No provisioning or rotation.** Real deployments need per-device key
  provisioning, revocation and rotation, none of which is implemented here.
- The web dashboard is not implemented in this phase (see section 13).

---

## 13. Phase 7 — complete security workflow integration

### 13.1 Central orchestrator

`app/core/security_orchestrator.py` provides `DeviceSecurityOrchestrator` and
`OrchestratorConfig`. It **reuses** existing modules instead of duplicating
cryptography:

| Module | Reused through |
| --- | --- |
| PUF / device identity | `SimulatedPUFService` (shared with authentication) |
| Bootloader + kernel + filesystem | `run_trusted_boot()` |
| Device authentication | `AuthenticationService` |
| OTA updates | `OTAUpdater` |

`OrchestratorConfig` accepts explicit paths for every artefact, so the whole
lifecycle can run against isolated test directories or the default project
paths. No module can bypass another's verification: the orchestrator calls only
the existing verification APIs.

### 13.2 Boot sequence (fail-closed)

```text
1. Load simulated device information (existing device or create one).
2. Establish identity: PUF reproducibility check + auth registration.
3. Verify bootloader signature -> stop on failure.
4. Verify kernel signature -> stop on failure.
5. Verify root filesystem integrity -> mark UNTRUSTED and stop on failure.
6. All checks passed -> device status TRUSTED.
```

`boot()` returns `BootOutcome` with `success`, `trust_status`, `device_id`,
`stopped_at`, `reason` and the underlying `BootReport`.

### 13.3 Lifecycle after trusted boot

- `authenticate_device(device_id=None)` — requires `TRUSTED`; runs a fresh
  challenge-response and returns the module's `AuthResult`.
- `apply_update(package_path, health_check_ok=True, require_authentication=True)`
  — requires `TRUSTED` and a successful authentication; delegates verification
  and installation to `OTAUpdater`, including health check and rollback.
  Returns `UpdateOutcome` with `active_slot` and `rolled_back`.

Consistent status values (`TRUSTED`, `UNTRUSTED`, `UNKNOWN`) and event
categories (`identity`, `boot`, `authentication`, `update`, `lifecycle`) are
defined in `app/core/security_status.py`.

### 13.4 Central security event log

`SecurityEventLog` records every event with a UTC timestamp, device identifier,
category, action, success flag, reason and detail. `format_security_events()`
produces the printable table. Events never contain credentials, HMAC responses
or private keys.

### 13.5 Run the complete demonstration

```powershell
python scripts/demo_full_lifecycle.py
```

It shows one device going through all stages:

```text
Boot              : TRUSTED, reason=ALL_CHECKS_PASSED
Authentication    : success=True, reason=AUTHENTICATED
Valid update      : UPDATE_APPLIED, active_slot=B
Tampered update   : SIGNATURE_INVALID, active_slot unchanged
Failed health     : HEALTH_CHECK_FAILED, rolled_back=True
Central event log : identity / boot / authentication / update events with device IDs
```

### 13.6 End-to-end test coverage

- Completely trusted device (identity + three stages + consistent events).
- Bootloader, kernel and filesystem tampering each stop boot at the right stage
  and mark the device UNTRUSTED.
- Valid OTA update activates the new slot after authentication.
- Invalid OTA update is rejected without changing slots.
- Failed health check rolls back to the previous working slot.
- Successful and unauthorized device authentication.
- Update gating (trusted boot and prior authentication required).
- No secrets in central events; timestamps and device IDs on every event.

### 13.7 Limitations

- This is an integration of **software simulations**, not a real hardware root
  of trust, secure boot, TPM, mTLS or OTA deployment.
- The central event log is in-memory; persistence is future work.
- Lifecycle gating is a teaching model, not a production authorization system.
- The web dashboard was added in Phase 8 (section 14).

---

## 14. Phase 8 — FastAPI backend and web security dashboard

### 14.1 Start the application

From the project root (PowerShell):

```powershell
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000/** in a browser. Interactive API documentation is
available at **http://127.0.0.1:8000/docs**, and `GET /health` is a liveness
probe. Press `Ctrl+C` in the terminal to stop the server.

### 14.2 Backend architecture

| File | Purpose |
| --- | --- |
| `app/main.py` | FastAPI app factory and module-level `app`; serves the static dashboard. |
| `app/api/routes.py` | REST endpoints with validated request models and HTTP status codes. |
| `app/api/schemas.py` | Pydantic models rejecting malformed/extra fields (HTTP 422). |
| `app/api/services.py` | Controlled service layer; maps package IDs to server-owned files. |
| `app/static/` | HTML, CSS and JavaScript frontend. |

The service layer wraps the Phase 7 `DeviceSecurityOrchestrator`. No
cryptographic logic is duplicated, and no endpoint accepts an arbitrary file
path: verification uses configured artefacts, and update packages are addressed
only by server-generated IDs (`DASH-001`, etc.).

### 14.3 API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` / `/health` | Dashboard page / liveness probe. |
| POST | `/api/devices/register` | Register a simulated device (201). |
| GET | `/api/devices/identity` | Public identity status. |
| GET | `/api/boot/status` | Last known status of each boot stage. |
| GET | `/api/boot/bootloader` | Verify bootloader signature. |
| GET | `/api/boot/kernel` | Verify kernel signature. |
| GET | `/api/boot/filesystem` | Verify filesystem integrity. |
| POST | `/api/boot/run` | Run the full fail-closed boot workflow. |
| GET/POST | `/api/ota/packages` | List / create signed update packages (201 on create). |
| POST | `/api/ota/verify` | Verify a package without installing. |
| POST | `/api/ota/install` | Verify and install a package; optional `health_check_ok`. |
| GET | `/api/ota/status` | Active slot, installed version, history, rollback status. |
| POST | `/api/auth/request` | Run a fresh challenge-response authentication. |
| GET | `/api/auth/history` | Recorded authentication events. |
| GET | `/api/events` | Central security event history (limit 1–500). |
| POST | `/api/test/*` | Fixed, controlled security demonstrations and reset. |

Invalid device IDs, malformed package IDs, extra fields and invalid query
parameters return HTTP 422; unknown package IDs return HTTP 404. Expected
security failures (bad signature, failed health check, unregistered device)
are returned as normal results with `success: false` and a clear reason, so the
dashboard can display them accurately.

### 14.4 Dashboard sections

- **Overview** — device totals, trust state and latest event (from `/api/status`).
- **Device Identity** — device ID, PUF status, credential derivation status,
  registration status and public credential fingerprint.
- **Trusted Boot** — three separate verification cards plus the overall boot
  decision; standalone verification buttons are connected to the API.
- **OTA Management** — active slot, installed version, selected package
  signature status, installation/rollback status and update history.
- **Device Authentication** — request status, accepted/rejected result and
  authentication history.
- **Security Testing** — six controlled buttons: bootloader tampering, kernel
  tampering, filesystem tampering, invalid update, health-check failure and
  unregistered-device authentication. A reset button restores artefacts.
- **Event Logs** — timestamp, device identifier, mechanism, description and
  result, rendered from the central event log.

All displayed values come from backend responses. Initial states are neutral
("Not checked yet", "—"); there are no hardcoded success indicators.

### 14.5 Secret handling

Pydantic responses expose only public fields. Credential fingerprints are
one-way hashes; private keys, raw credentials, HMAC responses and nonces are
never returned by an endpoint or written to the dashboard log tables.

### 14.6 Tests

`tests/test_api.py` covers dashboard loading, static assets, registration,
identity, invalid requests (422/404), full boot and stage endpoints, OTA
verification/installation, invalid-update rejection, rollback, authentication,
unauthorized authentication, event timestamps/device IDs, no secrets in
responses, controlled tampering/reset, and confirmation that frontend controls
reference live endpoints. The full suite reports **128 passed**.

A live server was also checked manually: `GET /` and `GET /api/status` returned
200, and `POST /api/boot/run` returned `BOOT_ALLOWED`.

### 14.7 Limitations

- This remains a software simulation: no physical PUF, TPM, mTLS, secure boot
  ROM, real OTA deployment or encrypted device channel.
- Authentication and event state are in-memory; restarting the server resets
  challenge history and dashboard session state (persisted simulation artefacts
  such as the device registry and OTA slots remain).
- The dashboard has no user accounts or authorization; it is intended for a
  local demonstration, not deployment on an untrusted network. Bind to
  `127.0.0.1` as shown.
- Security-testing buttons modify only fixed, server-owned simulation artefacts.

---

## 15. Phase 9 — security attack simulation and validation

### 15.1 Deliverables

- `docs/security-test-plan.md` — scope, environment, methodology and the
  ST-01…ST-18 test matrix.
- `tests/test_security_attacks.py` — automated tests for all 12 required attack
  scenarios plus malformed inputs, missing files, invalid states, repeated
  requests, path traversal and secret-handling checks.
- `docs/security-test-report.md` — per-test expected/actual results, pass/fail
  status, fixes made during review, and limitations.

### 15.2 Validation results

All 18 structured security tests pass, as part of **146 passing tests** overall.
Examples of verified defensive behaviour:

- Bootloader/kernel/filesystem tampering stops boot at the correct stage and
  records a failure event.
- Unsigned, modified and incompatible packages are rejected without changing
  the active firmware slot.
- Failed health checks roll back to the working slot.
- Unregistered devices, invalid HMAC responses, replayed nonces and expired
  challenges are rejected.
- No private keys, derived credentials or HMAC responses appear in API responses
  or logs.
- Malformed input returns HTTP 422; unknown packages return HTTP 404; traversal
  attempts are blocked.
- After resets, a trusted boot and a valid update still succeed.

### 15.3 Issues fixed during review

- SQLite, challenge-store, OTA-state and dashboard state are now thread-safe for
  FastAPI's worker pool.
- Restore logic no longer assumes fixed `.bin`/`.json` extensions.
- Added the missing filesystem-tamper import and two extra controlled API tests
  (unsigned and incompatible packages).

### 15.4 Limitations

Passing these tests **does not mean the prototype is penetration-tested or
production-secure**. The tests cover a limited scripted attacker model only;
there was no fuzzing, CVE scanning, TLS review, load testing or hardware testing.
This remains an educational software simulation.

---

## 16. Phase 10 — final documentation and delivery

### 16.1 Documentation index

| Document | Contents |
| --- | --- |
| `README.md` | Installation, architecture summary, phase history, API/demo commands. |
| `docs/system-architecture.md` | Layered design, module map, trust boundaries, boot/lifecycle flows. |
| `docs/data-flow.md` | Artefacts, secret-handling rules, persistence boundaries. |
| `docs/api-documentation.md` | Every endpoint, status code, validation rule and example request. |
| `docs/security-test-plan.md` | Scope, methodology and ST-01…ST-18 matrix. |
| `docs/security-test-report.md` | Expected/actual results, pass/fail, fixes and limitations. |
| `docs/known-limitations.md` | Six conceptual distinctions and all simulation limitations. |
| `docs/demonstration-guide.md` | 15-step, ~8-minute academic demonstration script. |
| `docs/screenshots/` | Dashboard captures from the running application. |

### 16.2 Cleanup and reproducibility

- Verified `python -m pip install -r requirements.txt` installs all pinned
  dependencies successfully.
- Verified the README installation commands on Windows 11 / PowerShell.
- Removed two empty generated backup directories; all other generated artefacts
  (keys, demo databases, sample images, packages) are reproducible via the
  scripts and dashboard, and were left intact.
- Ran the complete test suite: **146 passed**.

### 16.3 Final review

**Implemented features**

- Six security mechanisms: simulated PUF identity, bootloader Ed25519
  verification, kernel Ed25519 verification with a separate key, filesystem
  SHA-256 manifest verification, signed OTA with A/B slots/rollback, and
  HMAC challenge-response authentication.
- Fail-closed boot orchestration with central, timestamped security events.
- FastAPI backend with validated endpoints and a responsive HTML/CSS/JS
  dashboard driven entirely by backend state.
- Controlled attack simulations and a reset operation.
- Automated tests, security test plan/report and architecture/flow/API docs.

**Features not implemented**

- Physical PUF, TPM/secure element, hardware secure boot, measured boot,
  dm-verity, mTLS, signed attestation, real OTA transport or deployment,
  device provisioning/rotation, persistent event storage, and a web dashboard
  with user accounts.

**Test results**

- `python -m pytest -q` → **146 passed** (one benign Starlette/anyio
  deprecation warning). Security tests ST-01…ST-18 all passed.

**Known bugs**

- No unresolved functional bugs were found during final review. The only
  warning is an upstream deprecation notice in the test client.
- The UI shows `NOT RUN` for the overall boot decision until a boot is executed,
  even when individual stage cards were populated by standalone verification;
  this is intentional (no overall decision exists before a full boot).

**Security limitations**

- Educational software simulation only. No production readiness, no physical
  hardware integration, no formal security certification. See
  `docs/known-limitations.md`.

**How to run**

```powershell
cd "C:\Users\AK\Documents\Mini Project"
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/`. Run `python -m pytest -q` for all tests.

**How to demonstrate each mechanism**

Follow the 15-step sequence in `docs/demonstration-guide.md`: register/identity,
full boot with the three stage cards, bootloader tamper/restore, valid and
invalid OTA, health-check rollback, successful and unauthorized authentication,
then the event log.

---

## 17. Final status

All ten phases are complete. Work stops here for final approval; no claim of
production readiness, physical hardware integration or formal security
certification is made.
