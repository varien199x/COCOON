# COCOON v4

[![CI](https://github.com/varien199x/COCOON/actions/workflows/ci.yml/badge.svg)](https://github.com/varien199x/COCOON/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Browser%20Demo-Rust%20%2B%20WASM-22c55e)](https://varien199x.github.io/COCOON/)
![Post-Quantum](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20%7C%20ML--DSA--87-blue)
![Rust + WASM](https://img.shields.io/badge/Core-Rust%20%2B%20WebAssembly-orange)
![License](https://img.shields.io/badge/license-MIT-green)

**Open. Invite. Talk. Share. Leave.**

A lightweight, portable, disposable encrypted communications and file-exchange utility written in **Rust & WebAssembly**.

Create a private room in one click, share an invitation link or QR code, talk, stream encrypted files (**COCOON Drop**), optionally save or continue from an encrypted `.cocoon` archive, lock your local session instantly, and leave. No accounts, phone numbers, email addresses, databases, persistent file hosting, or third-party STUN servers.

- **Pure-Rust cryptographic core in WebAssembly** (`crates/cocoon-core` + `crates/cocoon-wasm`, `#![forbid(unsafe_code)]`): private keys, sender chains, transfer keys, and archive keys stay inside WASM linear memory with deterministic `zeroize` cleanup on leave, expiration, or session lock.
- **Authenticated disposable group rooms**: Hybrid `X25519 + ML-KEM-1024` (NIST FIPS 203) per-epoch key wraps, immediate `epoch_secret` zeroization, sealed-sender headers hiding sender IDs and sequence numbers from the relay, per-message `ML-DSA-87` (NIST FIPS 204) individual sender authentication, `welcome_auth` inviter confirmation, automatic joiner prekey rotation, and cryptographic removal exclusion.
- **COCOON Drop private file exchange**: Drag-and-drop or paperclip attachment with explicit recipient acceptance, independent random 256-bit transfer keys wrapped via Hybrid KEM only to accepting members, `64 KiB` streaming `XChaCha20-Poly1305` chunks with incremental `SHA-384` verification (`46.4 MiB/s`, flat `15.7 MiB` heap at `1 GiB`), zero relay file accumulation, safe filename sanitization, and deliberate-confirmation external `https://` / `magnet:` reference sharing.
- **Encrypted `.cocoon` archives & fresh-session continuation**: Export selected messages/attachments with bounded `Argon2id` or a generated 256-bit recovery secret (zero cleartext metadata, zero live session keys exported), view offline, or start a brand-new encrypted room with archived messages kept strictly as local context.
- **Signed portable releases & zero-knowledge relay** (`crates/cocoon-relay`): `1.06 MiB` binary, `6.13 MiB` idle RAM, offline `ML-DSA-87` release signing (`--keygen-release`, `--sign-release`, `--verify-key`) with symlink/path containment and unexpected-executable detection, loopback-only default, and minimal Caddy VPS deployment (`deploy/`).

---

## Quick Start

### Option 1 — Portable Flash-Drive Distribution (`2.26 MiB` Total, Zero Install)
Build `dist-portable/` locally with `npm run build && npm run package:portable` (or download a signed release):
- **Windows**: Double-click `dist-portable/start-cocoon.bat`
- **Linux / macOS**: `./dist-portable/start-cocoon.sh`

Verify cryptographic release authenticity against an independently obtained ML-DSA-87 public key:
```bash
cocoon-relay --verify-only --verify-key release-pub.key
```
Offline maintainers sign a portable directory without exposing keys to build/hosting servers:
```bash
cocoon-relay --keygen-release release-seed.key release-pub.key
cocoon-relay --sign-release dist-portable release-seed.key
```

### Option 2 — 1-Command Self-Host From Source (Rust + Node.js)
```bash
git clone https://github.com/varien199x/COCOON.git
cd COCOON
npm run build   # Compiles Rust WASM core, native Rust relay, and static web client
npm start       # Launches loopback Rust relay + hardened static app and opens browser
```

### Option 3 — Minimal Production VPS (Caddy + Zero-Database Relay)
```bash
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
    src/room.rs                  # Disposable Rooms, sealed-sender ML-DSA-87 auth, welcome_auth, epoch commits
    src/transfer.rs              # COCOON Drop bounded streaming AEAD file exchange + filename sanitization
    src/signing.rs               # Offline ML-DSA-87 release manifest signing & strict path validation
    src/archive.rs               # Encrypted .cocoon archives (Argon2id / 256-bit recovery secret)
    src/ratchet.rs               # Standalone 1:1 Triple Ratchet (Symmetric + DH + Sparse ML-KEM-1024)
    src/attestation.rs           # Honest software vs. AMD SEV-SNP hardware attestation verifier
    src/padding.rs               # Power-of-two bucket padding (256 B .. 512 KiB)
    src/lora.rs / src/mesh.rs    # Binary 230 B LoRa/Meshtastic SACK + sealed-sender gossip router
  cocoon-wasm/                   # wasm-bindgen interface keeping all secret keys inside WASM memory
  cocoon-relay/                  # Single-executable Axum/Tokio relay, CSP server & signed release verifier
app/                             # Simplified CSP-hardened React/TypeScript UI (3 runtime deps)
  src/engine/                    # RoomSessionController, unified privacy-aware transport, WASM bridge
  src/components/                # LandingView, RoomView (Drop + Lock session), Invite/Archive/Inspector
deploy/                          # Minimal VPS hosting (Caddyfile, docker-compose.vps.yml, systemd unit)
docs/
  PROTOCOL.md                    # Cryptographic specification, P0 audit resolutions, and threat model
  BEFORE-AFTER.md                # Measured Before/After report, 1 GiB streaming results & limitations
  formal/cocoon_v4.pv            # ProVerif applied pi-calculus model of the implemented room protocol
scripts/                         # Portable packager (SHA256SUMS, SBOM), launcher, and benchmarks
```

---

## Measured Performance & Portability

Measured directly on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`) and Linux x86_64 (WSL2 Ubuntu):

| Metric | Target | Measured (RC) |
| :--- | :--- | :--- |
| Complete portable distribution (`dist-portable/`, Windows) | `< 3 MiB` | **2.10 MiB (`2,197,221 B`)** |
| Compressed static client (`client/` gzip) | `< 750 KiB` | **426.6 KiB (`436,797 B`)** |
| Initial landing JS (`index.js`, gzip) | Minimal | **65.59 KiB** (lazy `RoomView`, `InviteModal`, `SecurityDrawer`, `ArchiveModal`, `qrcode`) |
| Relay idle memory (WorkingSet / Private) | `< 10 MiB` | **6.08 MiB / 2.14 MiB** |
| Relay startup (Cold / Warm) | Fast | **40.62 ms / 16.90 ms** |
| Local room creation (`avg / p50 / p95`) | `< 10 ms` | **5.95 / 3.74 / 11.00 ms** |
| Sealed-sender ML-DSA-87 group message (`avg / p50 / p95`) | — | **4.36 / 3.90 / 6.14 ms** |
| Live WS `100 MiB` COCOON Drop stream (loopback) | Flat relay RAM | **10.45 MiB/s**, peak relay RAM **7.12 MiB**, concurrent chat **10.37 ms** |
| WASM `1 GiB` streaming AEAD + SHA-384 crypto | Bounded RAM | **46.36 MiB/s** (`15.71 MiB` peak JS heap) |
| ProVerif 2.05 adversarial formal verification | All pass | **5/5 queries TRUE** (`docs/formal/proverif-output.txt`) |
| Mandatory runtime JS dependencies / vulnerabilities / external requests | `3` / `0` / `0` | **`3`** / **`0`** / **`0`** |

See **[docs/BEFORE-AFTER.md](docs/BEFORE-AFTER.md)** and **[SECURITY.md](SECURITY.md)** for full distributions, wire metadata exposure tables, cross-platform results, and reproducible verification commands.

---

## Reproducible Verification

```bash
# 1. Pure-Rust KATs, P0 malicious-member/relay-fork regressions, COCOON Drop,
#    Argon2id archives, ML-DSA-87 manifest signing, LoRa SACK, and parser fuzzing (13 tests):
cargo test -p cocoon-core

# 2. Live WebSocket E2E, adversarial relay limits/CSP/TTL, and signed portable bundle tests (3 tests):
cargo test -p cocoon-relay

# 3. Browser JS <-> compiled Rust WASM interop, Drop streaming & archive tests (6 tests):
npm --prefix app run test

# 4. Production build, portable bundle, main benchmark, and 1 MiB / 100 MiB / 1 GiB Drop benchmark:
npm --prefix app run build
npm run package:portable
node scripts/benchmark.mjs
node scripts/benchmark-drop.mjs
```

---

## Security Architecture & Limitations

See **[docs/PROTOCOL.md](docs/PROTOCOL.md)**, **[docs/BEFORE-AFTER.md](docs/BEFORE-AFTER.md)**, and **[SECURITY.md](SECURITY.md)** for the full threat model, P0 audit fixes, deniability trade-offs, machine-checked ProVerif 2.05 results (`docs/formal/proverif-output.txt`), wire metadata exposure matrix, and explicit remaining limitations (compromised endpoints, malicious browser extensions, OS swap/DOM memory, global timing/volume traffic correlation, untested Firefox/Safari/macOS/mobile hardware, and lack of independent third-party audit).

## License

MIT
