# COCOON v4

[![CI](https://github.com/varien199x/COCOON/actions/workflows/ci.yml/badge.svg)](https://github.com/varien199x/COCOON/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Browser%20Demo-Rust%20%2B%20WASM-22c55e)](https://varien199x.github.io/COCOON/)
![Post-Quantum](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20%7C%20ML--DSA--87-blue)
![Rust + WASM](https://img.shields.io/badge/Core-Rust%20%2B%20WebAssembly-orange)
![License](https://img.shields.io/badge/license-MIT-green)

**Open. Invite. Talk. Leave.**

A lightweight, portable, disposable encrypted communications utility written in **Rust & WebAssembly**.

Create a private room in one click, share an invitation link or QR code, talk, optionally save an encrypted `.cocoon` archive, and leave. No accounts, phone numbers, email addresses, databases, third-party STUN servers, or permanent server history.

- **Pure-Rust cryptographic core in WebAssembly** (`crates/cocoon-core` + `crates/cocoon-wasm`, `#![forbid(unsafe_code)]`): private keys, Triple Ratchet chains, group epoch secrets, and archive keys stay inside WASM linear memory with deterministic `zeroize` cleanup on leave or expiration.
- **Single-executable zero-knowledge Rust relay** (`crates/cocoon-relay`): `1.0 MiB` binary, `~6.1 MiB` idle RAM, opaque 32-byte room routing tokens, zero global peer directory, active background room expiration, per-IP/global DoS caps, zero PII logging, and strict CSP/security headers.
- **Standardized hybrid post-quantum cryptography**: `X25519 + ML-KEM-1024` (NIST FIPS 203), `ML-DSA-87` (NIST FIPS 204 with native `ctx` domain separation), `XChaCha20-Poly1305`, `HKDF-SHA-384`, `Argon2id`, power-of-two bucket traffic padding, Triple Ratchet (Symmetric + DH + Sparse PQ), MLS-inspired per-epoch group rekeying with cryptographic removal exclusion, honest AMD SEV-SNP vs. software relay attestation, and binary 230-byte LoRa/Meshtastic framing with Selective ACK.
- **Disposable by default, portable when retained**: Save encrypted `.cocoon` conversation archives protected by bounded `Argon2id` passphrase or a generated 256-bit recovery secret, and reopen them offline with zero cleartext metadata and zero live session keys exported.

---

## Quick Start

### Option 1 — Portable Flash-Drive Distribution (`2.10 MiB` Total, Zero Install)
Download a release bundle (or build `dist-portable/` locally with `npm run build && npm run package:portable`):
- **Windows**: Double-click `dist-portable/start-cocoon.bat`
- **Linux / macOS**: `./dist-portable/start-cocoon.sh`

The launcher verifies all packaged files against `SHA256SUMS.txt` (`--verify`), binds loopback `127.0.0.1` on an available port (`8787..8807`), opens your system browser automatically (`--open`), and wipes ephemeral memory cleanly on exit (`Ctrl+C`). Pass `--network` only when intentionally hosting on a LAN behind HTTPS.

### Option 2 — Live in Browser (Zero Install, Zero Server)
1. Open **[https://varien199x.github.io/COCOON/](https://varien199x.github.io/COCOON/)**.
2. Click **Try COCOON** to open a paired local tab exercising the real Rust/WASM post-quantum encryption protocol offline, or **Create room** against a configured relay.

### Option 3 — 1-Command Self-Host From Source (Rust + Node.js)
```bash
git clone https://github.com/varien199x/COCOON.git
cd COCOON
npm run build   # Compiles Rust WASM core, native Rust relay, and static web client
npm start       # Launches loopback Rust relay + hardened static app and opens browser
```

### Option 4 — Minimal Production VPS (Caddy + Zero-Database Relay)
Deploy on any small Linux VPS with automatic HTTPS and discarded access logs:
```bash
# Docker Compose (read-only rootfs, non-root, 128 MiB RAM limit):
COCOON_DOMAIN=chat.example.com docker compose -f deploy/docker-compose.vps.yml up -d --build
```
Or run standalone without Docker using [`deploy/Caddyfile`](deploy/Caddyfile) and [`deploy/cocoon-relay.service`](deploy/cocoon-relay.service).

---

## Repository Architecture

```text
Cargo.toml                       # Rust workspace root (edition 2024, opt-level="z", LTO)
crates/
  cocoon-core/                   # Shared pure-Rust crypto & protocol engine (native + wasm32)
    src/primitives.rs            # X25519, ML-KEM-1024, ML-DSA-87, XChaCha20-Poly1305, HKDF-SHA-384
    src/identity.rs              # Separated ML-DSA-87 identity vs. rotating ephemeral PQ prekeys
    src/padding.rs               # Power-of-two bucket padding (256 B .. 512 KiB)
    src/ratchet.rs               # Triple Ratchet (Symmetric + DH + Sparse ML-KEM-1024 PQ ratchet)
    src/room.rs                  # Disposable Encrypted Rooms, compact #room= invites, epoch commits
    src/archive.rs               # Encrypted .cocoon archives (Argon2id / 256-bit recovery secret)
    src/attestation.rs           # Honest software vs. AMD SEV-SNP hardware attestation verifier
    src/lora.rs                  # Binary 230 B LoRa/Meshtastic MTU + CRC-16 + SLIP + Selective ACK
    src/mesh.rs                  # Sealed-sender epidemic gossip router with LRU loop prevention
    src/vault.rs                 # Optional PBKDF2-HMAC-SHA-384 + XChaCha20-Poly1305 identity backup
  cocoon-wasm/                   # wasm-bindgen interface keeping all secret keys inside WASM memory
  cocoon-relay/                  # Single-executable Axum/Tokio relay, CSP server & --verify launcher
app/                             # Simplified CSP-hardened React/TypeScript UI (zero JS crypto deps)
  src/engine/                    # RoomSessionController, unified privacy-aware transport, WASM bridge
  src/components/                # LandingView, RoomView, InviteModal, lazy ArchiveModal & SecurityDrawer
deploy/                          # Minimal VPS hosting (Caddyfile, docker-compose.vps.yml, systemd unit)
scripts/                         # Portable packager (SHA256SUMS, SBOM), launcher, and benchmark suite
docs/PROTOCOL.md                 # Cryptographic specification, audit resolutions, and threat model
docs/BEFORE-AFTER.md             # Measured Before/After comparison and explicit remaining limitations
```

---

## Measured Performance & Portability

Measured directly on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`, `node scripts/benchmark.mjs`):

| Metric | Target | Measured (Current) |
| :--- | :--- | :--- |
| Initial landing JS (`index.js`, gzip) | Minimal | **64.91 KiB** (`SecurityDrawer`, `ArchiveModal`, `qrcode` lazy-loaded) |
| Compressed static client (`client/` gzip) | `< 2 MiB` | **523.2 KiB (`0.51 MiB`)** |
| Complete portable distribution (`dist-portable/`) | `< 50 MiB` | **2.10 MiB** |
| Single-executable Rust relay binary | Minimal | **1.00 MiB (`1,045,504 B`)** |
| Relay idle memory (WorkingSet / Private) | `< 64 MiB` | **6.08 MiB / 2.09 MiB (`0.00 s` CPU)** |
| Relay cold start to `/health` HTTP 200 | Fast | **35.34 ms** |
| WASM module initialization | Fast | **14.84 ms** |
| Local room creation (`ML-DSA-87` + `X25519` + `ML-KEM-1024`) | `< 1,000 ms` | **5.36 ms avg** |
| Triple Ratchet handshake | Fast | **18.07 ms avg** |
| Live WebSocket E2EE message delivery | Fast | **0.19 ms avg** |
| Mandatory external accounts / APIs / telemetry | `0` | **0** |
| Production JS dependency vulnerabilities (`npm audit --omit=dev`) | `0` | **0** |

See **[docs/BEFORE-AFTER.md](docs/BEFORE-AFTER.md)** for full baseline comparisons, what was removed/simplified, and packaging notes.

---

## Reproducible Verification

```bash
# 1. Pure-Rust KATs, Triple Ratchet, Disposable Room exclusion/expiration,
#    Argon2id/recovery .cocoon archives, Honest SEV-SNP attestation, LoRa SACK, and parser fuzzing:
cargo test -p cocoon-core

# 2. Live WebSocket E2E + adversarial relay tests (single-use invite replay,
#    zero plaintext on wire, per-IP caps, malformed frames, active TTL sweeper, CSP headers):
cargo test -p cocoon-relay

# 3. Browser JS <-> compiled Rust WASM interop & archive tests:
npm --prefix app run test

# 4. Production build, portable bundle with SHA-256 + SBOM, and benchmark suite:
npm --prefix app run build
npm run package:portable
node scripts/benchmark.mjs
```

---

## Security Architecture & Limitations

See **[docs/PROTOCOL.md](docs/PROTOCOL.md)** for the full cryptographic specification, encrypted `.cocoon` archive format, audit fixes, threat model, and explicit limitations (compromised endpoints, malicious browser extensions, OS swap/DOM memory, global timing/volume traffic correlation, remote JS delivery trust, and lack of independent third-party audit or formal proof).

## License

MIT
