# Known Limitations and Conceptual Distinctions

## 1. Statement of position

This project is an **educational software simulation**. It demonstrates how
security mechanisms fit together, not how to build or certify a production
device. Passing its automated tests does **not** mean it is penetration-tested,
production-secure, or formally certified.

## 2. Conceptual distinctions

### 2.1 Physical PUF vs simulated PUF

| Physical SRAM PUF | This simulation |
| --- | --- |
| Response arises from manufacturing variation in SRAM power-up states. | Response is `HMAC-SHA256(public labelled seed, device_id)`. |
| Each silicon instance is physically unclonable. | Anyone with the source and device ID can recompute the response. |
| Noisy across temperature, voltage and aging; needs reliability handling. | Perfectly deterministic; no noise, no error correction. |
| Requires hardware measurements and fuzzy extraction/helper data. | Pure software; no physical measurement. |

The simulated PUF is a **teaching model of reproducibility and key derivation**,
not a claim of physical unclonability.

### 2.2 Hardware Root of Trust vs software simulation

A hardware root of trust anchors identity in tamper-resistant silicon (secure
element, TPM, ROM) so that secrets are hard to extract and boot code is
verified before execution. This project uses PEM files on disk, Python objects
and JSON state. There is no hardware-protected storage, no measured boot, no
secure element and no physical attack resistance.

### 2.3 Secure boot vs ordinary file integrity checking

- **Secure boot** verifies the bootloader/kernel **before execution** using
  signatures chained to a trust anchor, and prevents untrusted code from
  running. It is a startup control with a hardware-backed root.
- **Ordinary file integrity checking** computes hashes of files and compares
  them with a reference list after the fact.

This simulation checks signatures before allowing the simulated boot to
continue, but the images are files, the "execution" is a decision object, and
the trust anchor is a development key file. The filesystem stage is a simple
manifest, not dm-verity or a signed, read-only filesystem.

### 2.4 Digital signatures vs hashing

- A **hash** (SHA-256) produces a fixed-size digest. It detects accidental or
  deliberate changes but says nothing about who created the data.
- A **digital signature** (Ed25519) uses a private key to sign a digest and a
  public key to verify authenticity and integrity.

Here, SHA-256 digests are signed with Ed25519 for bootloader, kernel and OTA
packages. The filesystem stage uses only hashes plus a self-checksum on the
manifest — it does **not** authenticate the origin of the manifest.

### 2.5 OTA verification vs update rollback

- **Verification** rejects unsigned, modified, incompatible or downgraded
  packages before installation.
- **Rollback** is recovery after an installed update fails a health check: the
  device returns to the previously working A/B slot.

Verification is preventive; rollback is corrective. The simulated health check
is a caller-controlled boolean, not a real diagnostic, and there is no anti-
rollback fuse or secure version counter.

### 2.6 Device authentication vs device attestation

- **Authentication** answers "are you the device you claim to be?" The device
  proves possession of a credential via HMAC challenge-response.
- **Attestation** answers "what software/state is this device running?" It
  typically provides signed measurements (PCRs, boot logs) to a relying party.

This project implements authentication only. Boot and filesystem results are
shown on a local dashboard, but there is no signed attestation quote, no remote
verifier and no privacy-preserving attestation protocol.

## 3. Implementation limitations

- No physical PUF, TPM, secure element, hardware key storage or real entropy
  source for device identity.
- No real bootloader/kernel execution; images are text placeholders.
- No dm-verity, signed filesystem or block-level integrity.
- No real OTA transport, package manager, delta updates or secure boot chain
  integration.
- Version policy is a simple `major.minor.patch` comparison.
- Authentication state (challenges, used nonces) and the central event log are
  in-memory and reset on restart.
- No TLS, X.509 certificates, mTLS, user accounts or rate limiting.
- The dashboard is a local demonstration tool, not a hardened web service.
- Controlled test buttons modify only fixed simulation artefacts.

## 4. Testing limitations

- Structured attack tests cover a limited scripted attacker model.
- No fuzzing, dependency CVE scanning, TLS/config review, load testing,
  physical testing or third-party audit was performed.
- Automated tests do not prove absence of vulnerabilities.

## 5. What *is* genuinely used

Established primitives from the `cryptography` library and the standard
library: Ed25519, HKDF-SHA256, HMAC-SHA256, SHA-256 and `hmac.compare_digest`.
Input validation, key separation, safe failure and no-secret-logging practices
are applied. The engineering is real; the hardware and production guarantees
are not.
