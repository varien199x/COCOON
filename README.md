# COCOON

[![CI](https://github.com/varien199x/COCOON/actions/workflows/ci.yml/badge.svg)](https://github.com/varien199x/COCOON/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Browser%20Demo-Same--Device-22d3a6)](https://varien199x.github.io/COCOON/)
![Post-Quantum](https://img.shields.io/badge/Crypto-X25519%20%2B%20ML--KEM--1024%20%7C%20ML--DSA--87-38bdf8)
![Rust + WASM](https://img.shields.io/badge/Core-Rust%20%2B%20WebAssembly-orange)
![License](https://img.shields.io/badge/license-MIT-green)

**A private place to talk.** No accounts. No permanent conversations. **Open. Invite. Talk. Share. Leave.**

![COCOON — Disposable post-quantum encrypted rooms](docs/screenshots/cocoon-landing.png)

COCOON is a **2.13 MiB** portable, open-source, post-quantum encrypted chatroom and file-transfer utility built in **Rust & WebAssembly**. Open it, create a room, share a link or QR code, exchange messages and files, and leave — keys and messages live only in memory and vanish when you leave or the room expires. If you deliberately want to keep a conversation, save an offline `.cocoon` archive encrypted with `Argon2id` + `XChaCha20-Poly1305` (or a local 256-bit recovery secret).

> **Privacy Statement:** COCOON encrypts conversations, room metadata, and files on participants' devices. Relays forward opaque ciphertext without receiving conversation decryption keys or plaintext rosters. No accounts, databases, or central service are required. Network infrastructure can still observe connection metadata such as IP addresses, timing, and traffic volume.

---

## Highlights

- **Hybrid post-quantum crypto in pure Rust/WASM** (`crates/cocoon-core`, `#![forbid(unsafe_code)]`): `X25519` + NIST FIPS 203 `ML-KEM-1024` + NIST FIPS 204 `ML-DSA-87` + `XChaCha20-Poly1305` + `HKDF-SHA-384` + `Argon2id`. Private keys, sender chains, transfer keys, and archive keys stay inside WASM linear memory and are wiped with `zeroize` on leave, expiration, or **Lock session**.
- **Metadata-minimized group rooms (`SealedRoomCommit`)**: Room names, raw room IDs, display names, member IDs, rosters, public keys, and membership changes are encrypted inside `SealedRoomCommit` using anonymous per-epoch hybrid-KEM tags. Individual `ML-DSA-87` sender signatures sit inside `metadata_key`-encrypted headers, paired with `EpochConfirm` transcript agreement and fail-closed equivocation detection.
- **COCOON Drop encrypted file transfers**: Explicit recipient acceptance, independent random 256-bit transfer keys wrapped only to accepting members, `64 KiB` streaming `XChaCha20-Poly1305` chunks with incremental `SHA-384` integrity checks, flat relay RAM (no server file queueing), and immediate transfer abort if a participant is removed.
- **Offline encrypted `.cocoon` archives**: Client-side `Argon2id` or 256-bit recovery-secret export with zero cleartext metadata and zero exported live session keys. Reopen completely offline, or start a fresh encrypted room with selected messages as local-only context.
- **Content-blind single-binary relay (`crates/cocoon-relay`)**: `1.05 MiB` Windows / `1.19 MiB` Linux binary, `6.02 MiB` idle RAM, strict `style-src 'self'` CSP, loopback-only default, offline `ML-DSA-87` release signature + anti-rollback verification, and zero-database Caddy VPS deployment (`deploy/`).

![COCOON active encrypted room and live opaque wire frame inspector](docs/screenshots/cocoon-room-wire.png)

> **Experimental Release Notice:** COCOON combines standardized cryptographic primitives into a custom room protocol whose symbolic model is machine-checked in CI with ProVerif 2.05 (`8/8` security queries TRUE + `5/5` non-vacuous reachability checks). Neither the assembled protocol nor the Rust/WASM implementation has undergone an independent third-party cryptographic audit.

---

## Quick Start

### 1. Portable Flash-Drive Bundle (`2.13 MiB`, Zero Install)

Build locally (`npm run build && npm run package:portable`) or download a signed release:

- **Windows**: Double-click `dist-portable/start-cocoon.bat`
- **Linux / macOS**: `./dist-portable/start-cocoon.sh`

By default (`--verify`), the launcher checks `SHA256SUMS.txt` for local corruption. To authenticate a release against a compromised download host, verify with an independently trusted binary and out-of-band `ML-DSA-87` public key ([docs/RELEASE-SIGNING.md](docs/RELEASE-SIGNING.md)):

```bash
trusted-cocoon-relay --verify-only \
  --bundle-dir ./dist-portable \
  --verify-key ./release-pub.key \
  --expect-version 4.0.0 \
  --min-build-time <previous_built_at_ms>
```

### 2. Run From Source (Rust + Node.js)

```bash
git clone https://github.com/varien199x/COCOON.git
cd COCOON
npm run build   # Compiles Rust WASM core, native Rust relay, and static web client
npm start       # Starts loopback Rust relay + hardened static UI and opens your browser
```

> **GitHub Pages Preview:** [varien199x.github.io/COCOON/](https://varien199x.github.io/COCOON/) runs in same-device demo mode (`BroadcastChannel` between tabs). For cross-device chat, self-host a relay below or set any reachable `wss://` relay under **Advanced**.

### 3. Self-Host on a Minimal VPS (Caddy + Zero-Database Relay)

```bash
COCOON_DOMAIN=chat.example.com docker compose -f deploy/docker-compose.vps.yml up -d --build
```

Standalone systemd + Caddy configs are also included in [`deploy/Caddyfile`](deploy/Caddyfile) and [`deploy/cocoon-relay.service`](deploy/cocoon-relay.service).

---

## Measured Footprint & Performance

Measured on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`) and Linux x86_64 (WSL2 Ubuntu):

| Metric | Measured |
| :--- | :--- |
| Portable distribution (`dist-portable/`, Windows) | **2.13 MiB (`2,232,294 B`)** |
| Compressed static client (`client/`, gzip) | **414.6 KiB (`424,518 B`)** |
| Initial landing JS / CSS (gzip) | **65.90 KiB** / **4.66 KiB** (lazy room, modals & QR) |
| Relay binary (Windows / Linux x86_64) | **1,080.0 KiB** / **1,215.4 KiB** |
| Relay idle RAM (WorkingSet / Private) | **6.02 MiB** / **2.12 MiB** (`0.0 s` idle CPU) |
| Local room creation (`p50 / p95`) | **3.82 ms / 9.69 ms** |
| Signed group message crypto (`p50 / p95`) | **4.38 ms / 6.67 ms** |
| Loopback WS `100 MiB` Drop stream | **9.55 MiB/s**, peak relay RAM **7.12 MiB** |
| Wire metadata canary audit (`200` live frames) | **`0` leaks** (`11/11` sensitive canary classes concealed) |
| ProVerif 2.05 formal model (CI-checked) | **8/8 security TRUE + 5/5 reachability non-vacuous** |
| Automated tests / runtime JS deps / vulns / local external requests | **`23/23`** / **`3`** / **`0`** / **`0`** |

---

## Repository Layout

```text
crates/
  cocoon-core/     # Pure-Rust crypto & protocol engine (X25519, ML-KEM-1024, ML-DSA-87, Drop, archives, signing)
  cocoon-wasm/     # wasm-bindgen bridge keeping secret keys inside WASM linear memory
  cocoon-relay/    # Single-binary content-blind Axum/Tokio relay, CSP static server & release verifier
app/               # Minimal React/TypeScript UI (3 runtime deps, 5 self-hosted .woff2 fonts, zero inline styles)
deploy/            # Minimal zero-database VPS configs (Caddyfile, docker-compose.vps.yml, systemd unit)
docs/              # PROTOCOL.md, RELEASE-SIGNING.md, BEFORE-AFTER.md, formal/cocoon_v4.pv + ProVerif output
scripts/           # Portable packager, ProVerif CI verifier, benchmarks & live 200-frame wire canary audit
```

## Reproducible Verification

```bash
cargo test -p cocoon-core --locked                                   # 14 crypto, SealedRoomCommit, Drop & archive tests
cargo test -p cocoon-relay --locked                                  # 3 live WS relay, CSP, TTL & signed release tests
npm --prefix app run test                                            # 6 browser <-> compiled Rust WASM interop tests
proverif docs/formal/cocoon_v4.pv > /tmp/pv.txt && \
  node scripts/check-proverif-output.mjs /tmp/pv.txt docs/formal/proverif-output.txt
npm --prefix app run build && npm run package:portable
```

## Documentation

- **[docs/PROTOCOL.md](docs/PROTOCOL.md)** — Open protocol specification, interoperability vectors, audit log, and threat model.
- **[docs/RELEASE-SIGNING.md](docs/RELEASE-SIGNING.md)** — Maintainer offline `ML-DSA-87` release signing and verification guide.
- **[docs/BEFORE-AFTER.md](docs/BEFORE-AFTER.md)** — Full measurements, wire metadata exposure matrix, ProVerif 2.05 results, and known limitations.
- **[SECURITY.md](SECURITY.md)** — Vulnerability reporting and independent verification commands.

## License

MIT
