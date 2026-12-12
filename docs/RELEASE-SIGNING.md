# COCOON v4 — Release Authenticity & Offline Signing Ceremony

This document defines the minimal, maintainer-controlled workflow for establishing **release authenticity** for COCOON portable distributions using **ML-DSA-87 (NIST FIPS 204)** detached signed manifests (`RELEASE-MANIFEST.sig.json`).

---

## 1. Integrity Checking vs. Publisher Authenticity

| Mode | Command | What it proves | What it does **NOT** prove |
|---|---|---|---|
| **Checksum integrity only** | `cocoon-relay --verify` (default when no `--verify-key` is supplied) | Detects download corruption, missing files, symlinks, path traversal, and unexpected executable/active files outside `SHA256SUMS.txt`. | **Does NOT protect against a compromised download host** that replaces both the binary/client and `SHA256SUMS.txt`. |
| **Signed release authenticity** | `trusted-cocoon-relay --verify-only --bundle-dir <dir> --verify-key <out-of-band-pub.key> --expect-version <ver> --min-build-time <ms>` | Proves every required asset matches a manifest signed by the holder of the offline ML-DSA-87 signing key, matches the expected version & target, is not rolled back below `<ms>`, and contains zero symlinks or unexpected active files. | Does **NOT** prove the binary is bug-free, and cannot be trusted if the verifier executable itself was downloaded from the same compromised host without independent verification. |

> **Trust-root rule:** A compromised executable cannot establish its own authenticity, and a public key bundled inside the same untrusted archive is not an independent trust root. Always obtain the maintainer's ML-DSA-87 public key (`release-pub.key`) and fingerprint out-of-band (e.g., signed git tag, independent mirror, website, and secondary channel) and run verification using a **previously verified** or **independently source-built** `cocoon-relay` binary.

---

## 2. Maintainer Offline Release Ceremony

> **Never** generate, store, or transmit the production private signing seed (`release-seed.key`) on GitHub Actions, web servers, relay servers, cloud storage, or inside this repository.

### Step 1 — Generate the offline ML-DSA-87 signing keypair (air-gapped / offline workstation)

```bash
cocoon-relay --keygen-release release-seed.key release-pub.key
```

### Step 2 — Securely back up the private seed

- Store `release-seed.key` (32-byte base64 ML-DSA-87 seed) on encrypted, offline removable media (plus a physically separated backup).
- Never commit `release-seed.key` or expose it to CI/hosting environments.

### Step 3 — Publish the public verification key and fingerprint out-of-band

Print the canonical `key_id` and full SHA-384 digest of `release-pub.key`:

```bash
cocoon-relay --print-release-key-id release-pub.key
```

Publish `release-pub.key` and its `key_id` / `sha384` fingerprint across multiple independent channels (for example: repository release notes, signed git tag message, personal domain / social profile).

### Step 4 — Build or inspect the target portable bundles

Obtain the platform archives built cleanly from pinned lockfiles (`Cargo.lock`, `app/package-lock.json`) for:
- `x86_64-windows` (`cocoon-v4-windows-x86_64.zip`)
- `x86_64-linux` (`cocoon-v4-linux-x86_64.tar.gz`)
- `aarch64-macos` (`cocoon-v4-macos-arm64.tar.gz`)

Verify the bundle contents match the audited build before signing.

### Step 5 — Sign each portable bundle offline

On the offline signing machine:

```bash
# Windows x86_64 bundle
cocoon-relay --sign-release ./dist-windows-x86_64 ./release-seed.key x86_64-windows

# Linux x86_64 bundle
cocoon-relay --sign-release ./dist-linux-x86_64 ./release-seed.key x86_64-linux

# macOS arm64 bundle
cocoon-relay --sign-release ./dist-macos-arm64 ./release-seed.key aarch64-macos
```

This writes `RELEASE-MANIFEST.sig.json` inside each bundle directory, binding:
- `format` (`cocoon-release-manifest-v4`), `v` (`4`)
- `version` (e.g., `4.0.0`), `target` (e.g., `x86_64-windows`), `built_at_ms`
- `signing_key_id`
- Every packaged file's normalized relative path (case-insensitive collision-checked), exact byte length, SHA-256 hash, and executable flag.

### Step 6 — Independently verify before publishing

Using an independently built or previously trusted `cocoon-relay` binary:

```bash
trusted-cocoon-relay --verify-only \
  --bundle-dir ./dist-linux-x86_64 \
  --verify-key ./release-pub.key \
  --expect-version 4.0.0 \
  --expect-target x86_64-linux \
  --min-build-time <previous_release_built_at_ms>
```

Expected output (exit code `0`):

```text
[cocoon] AUTHENTIC RELEASE VERIFIED (ML-DSA-87 key_id=..., version=4.0.0, target=x86_64-linux, built_at_ms=..., N files checked, zero unexpected executables).
```

Any signature mismatch, missing core asset (`cocoon-relay` / `client/index.html`), modified file, symlink, path traversal, target/version mismatch, rollback below `--min-build-time`, or unexpected unsigned executable/script/WASM file fails closed with **exit code 2** and **never** silently falls back to checksum-only verification.

---

## 3. End-User Verification & Launch

### One-time verification of a new release archive

```bash
# 1. Confirm your out-of-band release-pub.key fingerprint matches independent channels:
trusted-cocoon-relay --print-release-key-id release-pub.key

# 2. Verify the downloaded, extracted bundle against that key and anti-rollback floor:
trusted-cocoon-relay --verify-only \
  --bundle-dir ./cocoon-v4-linux-x86_64 \
  --verify-key ./release-pub.key \
  --expect-version 4.0.0 \
  --min-build-time 1765000000000
```

### Enforcing signature verification on every launch

Set `COCOON_RELEASE_PUBKEY_FILE` (or `COCOON_RELEASE_PUBKEY_B64`) and optionally `COCOON_MIN_BUILD_TIME_MS` in your environment before launching `start-cocoon.bat` or `./start-cocoon.sh`:

```bash
export COCOON_RELEASE_PUBKEY_FILE=/path/to/out-of-band/release-pub.key
export COCOON_MIN_BUILD_TIME_MS=1765000000000
./start-cocoon.sh
```

When either variable is set, the launcher invokes `--verify-key` and refuses to start if `RELEASE-MANIFEST.sig.json` is absent or invalid (no fallback to `SHA256SUMS.txt`).

---

## 4. Source-to-Binary Independent Verification

Anyone can build the exact verifier and portable bundle directly from source using pinned lockfiles:

```bash
cargo test --workspace --locked
cargo build -p cocoon-wasm --target wasm32-unknown-unknown --release --locked
wasm-bindgen --target web --out-dir app/src/wasm target/wasm32-unknown-unknown/release/cocoon_wasm.wasm
cargo build -p cocoon-relay --release --locked
npm --prefix app ci
npm --prefix app run build
npm --prefix app run test
node scripts/package-portable.mjs
```
