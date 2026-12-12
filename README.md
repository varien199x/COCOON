# COCOON v4

[![CI](https://github.com/varien199x/COCOON/actions/workflows/ci.yml/badge.svg)](https://github.com/varien199x/COCOON/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Browser%20Demo-Rust%20%2B%20WASM-22c55e)](https://varien199x.github.io/COCOON/)
![Post-Quantum](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20%7C%20ML--DSA--87-blue)
![Rust + WASM](https://img.shields.io/badge/Core-Rust%20%2B%20WebAssembly-orange)
![License](https://img.shields.io/badge/license-MIT-green)

**Disposable post-quantum encrypted rooms — written in Rust & WebAssembly.**

Open COCOON, create an encrypted room, share a compact link or QR code, talk, and leave. No accounts, phone numbers, email addresses, databases, third-party STUN servers, or persistent browser storage.

- **Pure-Rust cryptographic core compiled to WebAssembly** (`crates/cocoon-core` + `crates/cocoon-wasm`, `#![forbid(unsafe_code)]`): private keys, Triple Ratchet chains, and group epoch secrets stay strictly inside WASM linear memory with deterministic `zeroize` cleanup on leave or expiration.
- **Single-executable zero-knowledge Rust relay** (`crates/cocoon-relay`): `< 1 MiB` binary, `~6.8 MiB` idle RAM, opaque 32-byte room routing tokens, zero global peer directory or presence, active background room expiration sweeper, per-IP/global DoS caps, zero PII logging, and strict HTTP CSP/security headers.
- **Standardized post-quantum cryptography**: `X25519 + ML-KEM-1024` (NIST FIPS 203), `ML-DSA-87` (NIST FIPS 204 with native `ctx` domain separation), `XChaCha20-Poly1305`, `HKDF-SHA-384`, power-of-two bucket traffic padding, Triple Ratchet (Symmetric + DH + Sparse PQ), MLS-inspired per-epoch group rekeying with cryptographic removal exclusion, honest AMD SEV-SNP vs. software relay attestation, and binary 230-byte LoRa/Meshtastic framing with Selective ACK.

---

## Quick Start

### Option 1 — Live in Browser (Zero Install, Zero Server)
1. Open **[https://varien199x.github.io/COCOON/](https://varien199x.github.io/COCOON/)** (defaults to zero-server local browser mesh on static hosts).
2. Click **Create Encrypted Room** (or **Try Offline Multi-Tab Demo**).
3. Click **Invite → Open Paired 2nd Tab** to join via a compact `#room=...` URL-fragment capability and test live Rust/WASM post-quantum group encryption immediately.

### Option 2 — Portable Flash-Drive Distribution (Zero Install, ~1.94 MiB Total)
Build `dist-portable/` and copy it onto a USB drive:
```bash
npm run build
npm run package:portable
```
- **Windows**: Double-click `dist-portable/start-cocoon.bat`
- **Linux / macOS**: `./dist-portable/start-cocoon.sh`
- Open **`http://127.0.0.1:8787`** in any modern browser.
- Verify offline integrity before launch against `dist-portable/SHA256SUMS.txt` and inspect `dist-portable/SBOM.json`.

### Option 3 — 1-Command Self-Host From Source (Rust + Node.js)
```bash
git clone https://github.com/varien199x/COCOON.git
cd COCOON
npm run build   # Compiles Rust WASM core, native Rust relay, and static web client
npm start       # Launches single-port Rust relay + hardened static app on http://127.0.0.1:8787
```

### Option 4 — Hardened Docker (Read-Only Rootfs, Non-Root)
```bash
docker compose up --build
```

---

## Repository Architecture

```text
Cargo.toml                    # Rust workspace root (edition 2024, opt-level="z", LTO)
crates/
  cocoon-core/                # Shared pure-Rust crypto & protocol engine (native + wasm32)
    src/primitives.rs         # X25519, ML-KEM-1024, ML-DSA-87, XChaCha20-Poly1305, HKDF-SHA-384
    src/identity.rs           # Separated ML-DSA-87 identity vs. rotating ephemeral PQ prekeys
    src/padding.rs            # Power-of-two bucket padding (256 B .. 512 KiB)
    src/ratchet.rs            # Triple Ratchet (Symmetric + DH + Sparse ML-KEM-1024 PQ ratchet)
    src/room.rs               # Disposable Encrypted Rooms, compact #room= invites, epoch commits
    src/attestation.rs        # Honest software vs. AMD SEV-SNP hardware attestation verifier
    src/lora.rs               # Binary 230 B LoRa/Meshtastic MTU + CRC-16 + SLIP + Selective ACK
    src/mesh.rs               # Sealed-sender epidemic gossip router with LRU loop prevention
    src/vault.rs              # Optional PBKDF2-HMAC-SHA-384 + XChaCha20-Poly1305 identity backup
  cocoon-wasm/                # wasm-bindgen interface keeping all secret keys inside WASM memory
  cocoon-relay/               # Single-executable Axum/Tokio zero-knowledge relay & CSP static server
app/                          # Minimal CSP-hardened React/TypeScript UI (zero JS crypto deps)
scripts/package-portable.mjs  # Flash-drive release packager (launchers, SHA256SUMS, SBOM)
docs/PROTOCOL.md              # Cryptographic specification, v3 audit fixes, and threat model
```

---

## Measured Performance & Portability

Actual measurements from the release build on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`):

| Metric | Target | Measured (v4 Rust + WASM) |
| :--- | :--- | :--- |
| Compressed static client (`client/` gzip) | `< 2 MiB` | **496.7 KiB (`0.49 MiB`)** |
| Complete portable distribution (`dist-portable/`) | `< 50 MiB` | **1.94 MiB** |
| Single-executable Rust relay binary | Minimal | **950 KiB (`0.93 MiB`)** |
| Relay idle memory (WorkingSet / Private) | `< 64 MiB` | **6.8 MiB / 2.13 MiB** |
| WASM module initialization | Fast | **14.39 ms** |
| Local room creation (`ML-DSA-87` + `X25519` + `ML-KEM-1024`) | `< 1,000 ms` | **7.00 ms avg (18.08 ms max)** |
| Padded `XChaCha20-Poly1305` message encryption | Fast | **0.05 ms** |
| Mandatory external accounts / APIs / telemetry | `0` | **0** |
| Default persistent browser storage | `0` | **0** (RAM-only) |
| Production JS dependency vulnerabilities (`npm audit --omit=dev`) | `0` | **0** |

---

## Reproducible Verification

```bash
# 1. Pure-Rust KATs, Triple Ratchet, Disposable Room exclusion/expiration,
#    Honest SEV-SNP attestation, LoRa 230B SACK, and 250-case parser fuzzing:
cargo test -p cocoon-core

# 2. Live WebSocket E2E + adversarial relay tests (single-use invite replay,
#    zero plaintext on wire, per-IP caps, malformed frames, active TTL sweeper, CSP headers):
cargo test -p cocoon-relay

# 3. Browser JS <-> compiled Rust WASM interop tests:
npm --prefix app run test

# 4. Production TypeScript + Vite + WASM build & portable release with SHA-256 + SBOM:
npm --prefix app run build
npm run package:portable
```

---

## Security Architecture & Limitations

See **[docs/PROTOCOL.md](docs/PROTOCOL.md)** for the full cryptographic specification, COCOON v3 → v4 audit findings and fixes, honest relay attestation model, threat model, and explicitly documented limitations (compromised endpoints, malicious browser extensions, OS swap/DOM memory, global timing/volume traffic correlation, and lack of independent third-party audit or formal proof).

## License

MIT
