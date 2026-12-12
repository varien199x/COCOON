# COCOON v4 — Before / After Engineering Report

Comparison of baseline commit `2da239f6aabe58964f9cd97476a9b86070f61d43` (**Before**) against the simplified, portable, archive-capable release (**After**). All numbers were measured directly on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`, Node `v22`) using `scripts/benchmark.mjs` and `scripts/package-portable.mjs`.

## 1. Measured Before vs. After

| Metric | Before (`2da239f`) | After (Current) | Delta / Notes |
| :--- | :---: | :---: | :--- |
| Initial landing JS (`index.js`, gzip) | `73.22 KiB` (`233.33 kB` raw) | **`64.91 KiB`** (`214.87 kB` raw) | **-11.3%** initial JS via lazy-loading `SecurityDrawer`, `ArchiveModal`, and `qrcode` |
| Compressed static client (`client/`, gzip) | `496.7 KiB` (`508,624 B`) | **`523.2 KiB`** (`535,712 B`) | `+26.5 KiB` gzip (adds pure-Rust `Argon2id` `.cocoon` archive engine in WASM + archive viewer); still `< 2 MiB` target (`26%`) |
| Complete portable distribution (`dist-portable/`) | `1.94 MiB` (`2,032,258 B`) | **`2.10 MiB`** (`2,201,141 B`) | `+169 KiB` (adds `--verify` SHA-256 startup check + Argon2id WASM); `4.2%` of `< 50 MiB` target |
| Single-executable Rust relay binary | `950.0 KiB` (`972,800 B`) | **`1,021.0 KiB`** (`1,045,504 B`) | Adds `--verify`, `--open`, `--network`, auto-port fallback |
| Production JS runtime dependencies | `3` (`react`, `react-dom`, `qrcode`) | **`3`** (`react`, `react-dom`, `qrcode`) | Zero added JS dependencies; `0` `npm audit --omit=dev` vulnerabilities |
| Relay idle memory (Working Set / Private) | `5.97 MiB` / `2.05 MiB` | **`6.08 MiB` / `2.09 MiB`** | Well under `< 64 MiB` target (`0.00 s` idle CPU) |
| Relay cold startup (to `/health` HTTP 200) | `34.57 ms` | **`35.34 ms`** | `< 40 ms` cold start |
| WASM module initialization | `16.19 ms` | **`14.84 ms`** | `-8.3%` |
| Local room creation (`ML-DSA-87` + `X25519` + `ML-KEM-1024`) | `7.34 ms` avg | **`5.36 ms` avg** | Well under `< 1,000 ms` target |
| Room join + epoch wrap | `15.30 ms` avg | **`11.32 ms` avg** | `-26.0%` |
| Triple Ratchet handshake (init + ack + commit) | `20.60 ms` avg | **`18.07 ms` avg** | `-12.3%` |
| Padded message encrypt + decrypt roundtrip | `0.23 ms` avg | **`0.24 ms` avg** | Parity |
| Live WebSocket E2EE message delivery | **FAILED** (P0 `key_id` bug) | **`0.19 ms` avg** | Fixed 64-bit `key_id` JS JSON rounding bug that broke `ML-DSA-87` commit verification |
| `App.tsx` size | `1,589 lines` | **`178 lines`** | **-88.8%**; crypto/transport state extracted to `RoomSessionController` |
| Frontend TS/TSX source (excl. generated `wasm/`) | `8 files` / `2,903 lines` | `14 files` / `4,071 lines` | Separated engine (`session.ts`, `transport.ts`, `wasm.ts`) and lazy modals (`ArchiveModal`, `SecurityDrawer`, `InviteModal`, `TourTooltip`) |
| Automated tests passing | `14 / 14` | **`16 / 16`** | `9` Rust core + `2` live Rust relay + `5` WASM Vitest (incl. Argon2id archive & `key_id` regression) |
| External network requests at runtime | `0` | **`0`** | Verified in live browser E2E (`10/10` requests local to `127.0.0.1:8787`, `0` console/CSP errors) |

## 2. What Was Removed or Simplified

- **Consolidated state & UI (`App.tsx`: `1,589 -> 178 lines`)**: Moved all WASM session handles, group commits, reconnection, and transport dispatch into a single authoritative `RoomSessionController` (`app/src/engine/session.ts`) and unified delivery layer (`app/src/engine/transport.ts`).
- **Removed unused UI chrome & icons**: Pruned 6 unused icon components from `Icons.tsx`; moved all technical telemetry, relay URL, attestation evidence, wire tap, and USB Serial LoRa TNC controls behind **Advanced** (`SecurityDrawer`, lazy-loaded).
- **Zero unencrypted public messaging**: No public plaintext broadcast path exists in the default experience.
- **Landing page pared down**: `"A private place to talk."` / `"No accounts. No permanent conversations."` with **Create room**, **Join room**, **Try COCOON** (paired-tab real-encryption demo), and subtle **Open archive** / **Help** / **Advanced** controls.
- **Minimal 3-step first-use tour (`TourTooltip.tsx`)**: Plain React + CSS anchored tooltips (`Create`, `Invite`, `Leave`), zero external dependencies, no full-screen overlay, Escape-dismissible, replayable from **Help**, reduced-motion aware, and storing only one non-identifying `cocoon_tour_v4=done` flag.
- **Two plain-language connection preferences**: `Hide my IP from other participants` (default, relay-only, zero WebRTC dialing, zero third-party STUN) vs. `Automatic connection` (optional direct WebRTC DataChannel, still zero third-party STUN).

## 3. What Became More Secure

1. **Fixed P0 Browser Interop Crypto Bug (`crates/cocoon-core/src/identity.rs`)**: `EphemeralPrekey::key_id` was an unbounded `u64` exceeding JavaScript `Number.MAX_SAFE_INTEGER` ($2^{53}-1$). Browser JSON serialization rounded low bits and broke `ML-DSA-87` commit signature verification over live WebSockets. Masked `key_id` to 52 bits and added automated regression coverage.
2. **Encrypted `.cocoon` Conversation Archives (`crates/cocoon-core/src/archive.rs`)**: Independent random 256-bit `archive_key` wrapped with bounded `Argon2id` (`32 MiB / t=3 / p=1`, strict parse bounds `16..128 MiB`) or a generated 256-bit recovery secret, `XChaCha20-Poly1305` padded payload with zero cleartext conversation metadata, zero live session/ratchet key export, and an offline read-only viewer (`ArchiveModal.tsx`).
3. **Portable Integrity Check & Safe Local Launcher (`crates/cocoon-relay/src/main.rs`)**: `--verify` validates all 31 packaged files against `SHA256SUMS.txt` before startup (exiting `2` on tamper), binds `127.0.0.1` loopback by default (distinguishing local-only vs. `--network`), auto-selects free ports (`8787..8807`), opens the system browser (`--open`), and shuts down cleanly on `SIGINT`/`SIGTERM`.
4. **Minimal Zero-Database VPS Deployment (`deploy/`)**: Added `deploy/Caddyfile` (auto-HTTPS, discarded access logs, HSTS), `deploy/docker-compose.vps.yml` (non-root read-only container, `128 MiB` memory limit), and `deploy/cocoon-relay.service` (`DynamicUser=yes`, `ProtectSystem=strict`).

## 4. Packaging Status & Explicit Remaining Limitations

- **Cross-platform portable binaries**: This workstation is Windows x86_64 without macOS or Linux cross-linking SDKs, so `dist-portable/` locally contains the verified Windows x86_64 binary (`cocoon-relay.exe`, `2.10 MiB` total). Prebuilt macOS (`aarch64-apple-darwin`) and Linux (`x86_64-unknown-linux-gnu`) portable archives are defined in `.github/workflows/release.yml` and have not yet been executed on GitHub Actions runners.
- **No independent audit or formal proof**: Cryptographic primitives come from audited RustCrypto crates (`ml-kem`, `ml-dsa`, `x25519-dalek`, `chacha20poly1305`, `argon2`), and protocol logic is tested by KATs, adversarial tests, and parser fuzzing (`16/16` passing), but COCOON's protocol state machine has **not** undergone an independent third-party cryptographic audit or machine-checked Tamarin/ProVerif verification.
- **No detached release signing key in repo**: `SHA256SUMS.txt` + `--verify` detect local corruption/tampering, but supply-chain authenticity for remote downloads still requires distributing detached signatures (e.g., minisign/Cosign) verified against an independently obtained public key.
- **Browser compatibility tested**: Verified live in Chromium desktop and `375x812` mobile viewport; physical Android, iOS Safari, and Firefox manual tests were not run in this environment.
- **LAN HTTPS / Browser Secure Context**: Browsers restrict `crypto.getRandomValues` and WebSerial on non-loopback plain HTTP origins; cross-device LAN hosting requires HTTPS (e.g., Caddy or a local TLS reverse proxy) rather than disabling browser TLS checks.
- **Endpoint & traffic-analysis limits**: Protocol encryption cannot protect against compromised endpoints, malicious browser extensions, OS swap/DOM memory retention, participant screenshots, or a global passive adversary correlating timing/volume across both endpoints and the relay.
