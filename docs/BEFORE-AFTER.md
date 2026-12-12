# COCOON v4 — Release Candidate Engineering Report

Comparison of pre-RC baseline (`2.26 MiB` portable / `549.1 KiB` compressed client) against the hardened, radically reduced Release Candidate (**RC**). All measurements were reproduced directly on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`, Node `v22`) and Linux x86_64 (WSL2 Ubuntu, `rustc 1.100.1`, ProVerif `2.05`).

## 1. Before vs. After Size, Memory & Latency Distributions

| Metric | Pre-RC Baseline | Release Candidate (Current) | Target | Notes |
| :--- | :---: | :---: | :---: | :--- |
| Portable distribution (`dist-portable/`, Windows) | `2.26 MiB` (`2,369,627 B`) | **`2.10 MiB`** (`2,197,221 B`) | `<= 2.26 MiB` | **-172 KiB** (-7.3%) via WASM & font reduction |
| Compressed static client (`client/`, gzip) | `549.1 KiB` (`562,324 B`) | **`426.6 KiB`** (`436,797 B`) | `<= 549.1 KiB` | **-122.5 KiB** (-22.3%) |
| Compiled WASM binary (`cocoon_wasm_bg.wasm`) | `723.53 kB` raw | **`654.62 kB`** raw | Reduced | **-68.9 kB** after stripping dead mesh/LoRa/TripleRatchet/`pbkdf2` from WASM |
| Initial landing JS (`index.js`, gzip) | `69.86 KiB` | **`65.59 KiB`** | `< 65 KiB` target | Lazy-loaded `RoomView` (`4.24 KiB`), `InviteModal` (`1.04 KiB`), `SecurityDrawer` (`2.42 KiB`), `ArchiveModal` (`2.92 KiB`), `qrcode` (`9.66 KiB`) |
| Relay binary (Windows / Linux x86_64) | `1,083.5 KiB` / — | **`1,085.5 KiB`** / **`1,221.6 KiB`** | Minimal | Both built & verified live |
| Relay idle RAM (WorkingSet / Private) | `6.42 / 2.15 MiB` | **`6.08 / 2.14 MiB`** | `<= 6.13 MiB` | `0.0156 s` idle CPU |
| Relay startup (Cold / Warm to `/health` 200) | `67.71 ms` / — | **`40.62 ms`** / **`16.90 ms`** | Fast | Measured separately |
| Local room creation (`avg / p50 / p95 / max`) | `7.17 ms` avg | **`5.95 / 3.74 / 11.00 / 15.23 ms`** | `< 10 ms` avg | `ML-DSA-87` + `X25519` + `ML-KEM-1024` |
| Room join + `welcome_auth` (`avg / p50 / p95 / max`) | `13.84 ms` avg | **`13.48 / 13.05 / 15.74 / 24.65 ms`** | Fast | Constant-time inviter HMAC verified |
| Signed group message crypto (`avg / p50 / p95 / max`) | `5.62 ms` avg | **`4.36 / 3.90 / 6.14 / 7.55 ms`** | `<= 4.46 ms` | Sealed-sender AEAD + `ML-DSA-87` sign & verify |
| Localhost loopback WS delivery* (`avg / p50 / p95 / max`) | `4.58 ms` avg | **`4.15 / 4.07 / 5.53 / 6.49 ms`** | — | *Loopback TCP only; NOT WAN internet latency |
| Mandatory runtime JS deps / vulnerabilities | `3` / `0` | **`3`** / **`0`** | `<= 3` / `0` | `npm audit --omit=dev`: `0` vulnerabilities |
| External requests in local mode | `0` | **`0`** | `0` | Verified live in Chromium (`13/13` local HTTP 200) |
| Automated tests passing | `22 / 22` | **`22 / 22`** | All pass | `13` Rust core + `3` Rust relay + `6` WASM Vitest |

## 2. Radical Reduction: What Was Removed

- **11 unreferenced `.woff2` font files deleted from `app/public/fonts/`** (`jost-latin-200`, `jost-latin-300`, and all 9 `*-latin-ext-*.woff2` files = **`105.5 KiB`** dead weight; packaged file count dropped from `31` → `22`).
- **Unexercised cryptography & simulated transports removed from production WASM (`cocoon-wasm`)**:
  - Feature-gated `ratchet.rs` (`TripleRatchetSession`), `lora.rs`, `mesh.rs`, `vault.rs`, and `pbkdf2` behind `cocoon-core` `extras` feature (`default-features = false` in `cocoon-wasm`), and removed `js-sys` from `cocoon-wasm/Cargo.toml`.
  - Removed dead `WasmMeshRouter`, misleading `run_wasm_crypto_selftest_json` ("Triple Ratchet KAT" button), and simulated LoRa (`simulate_lora_hop_json` / `"Simulate 230B Hop"` / half-wired WebSerial TNC) from `SecurityDrawer.tsx`, `session.ts`, and `wasm.ts`.
  - Research/optional modules (`ratchet`, `lora`, `mesh`, `vault`) remain fully tested in `crates/cocoon-core`.
- **Route-level UI lazy loading**: `RoomView.tsx` and `InviteModal.tsx` are now code-split alongside `SecurityDrawer.tsx`, `ArchiveModal.tsx`, and `qrcode`.
- **4 outdated v3 screenshots removed** from `docs/screenshots/` (`invite-qr.png`, `mesh-inspector.png`, `messenger.png`, `tee-attestation.png`), replaced with current RC verification capture.

## 3. P0 Security & Reliability Fixes Verified

1. **Host-Serialized `PrekeyUpdate` + Equivocation Fork Detection (`room.rs`, `session.ts`)**: Replaced racing joiner `rekey_room` calls with encrypted, `ML-DSA-87` signed `RoomAppPayload::PrekeyUpdate` envelopes sequenced cleanly by the Host (`pending_prekey` promoted and spent prekey immediately zeroized upon commit). Added `epoch_transcripts` equivocation tracking returning `CocoonError::ForkDetected` (triggering fail-closed `Lock session`) if conflicting signed commits for the same epoch are ever observed.
2. **Host-Side Mid-Transfer Abort on Member Removal (`session.ts`)**: Fixed `removeMember()` to immediately abort active `outboundTransfers`/`inboundTransfers` on the host in lockstep with WASM transfer key zeroization (`postRemovalTransferAborted: true`).
3. **Async `sessionGen` Race Guards After `Lock session` / `Leave` (`session.ts`)**: Guarded `acceptFileOffer`, `streamOutboundFile`, `handleRoomChunk`, `finalizeInboundTransfer`, and `prekeyRotateTimer` with a monotonic `sessionGen` counter incremented in `cleanupHandles()` so late async continuations cannot resurrect cleared state.
4. **Bounded Envelope & Commit Verification (`room.rs`)**: Rejects oversized envelopes (`sealed_header_b64 > 16 KiB`, `ct_b64 > 1 MiB`) and commits (`> 64` members/wraps) before decoding or running `ML-DSA-87` verification.
5. **Proxy-Aware Relay IP Limiting (`cocoon-relay`)**: Added opt-in `COCOON_TRUST_LOOPBACK_PROXY=1` (enabled in `deploy/`, disabled by default) resolving `X-Real-IP` / `X-Forwarded-For` strictly when the peer socket is loopback.
6. **Manifest Cross-Platform Path Collision & Anti-Rollback Floor (`signing.rs`)**: Rejects case-insensitive duplicate manifest paths (`Client/a.js` vs `client/a.js`) and adds `verify_release_manifest_with_floor(..., min_built_at_ms)`.

## 4. Machine-Checked ProVerif 2.05 Verification Results

Executed directly via `proverif docs/formal/cocoon_v4.pv` in WSL2 Ubuntu (verbatim output preserved in `docs/formal/proverif-output.txt`). Models full Dolev-Yao network/relay adversary + malicious authorized insider `Eve` (possessing `epoch_secret2`, `meta_k2`, `next_chain2`, `room_id`) + `phase 1` mid-epoch RAM compromise of retained state:

- `Query not attacker_p1(msg_epoch2_fs[])` → **`true`** (within-epoch forward secrecy after `epoch_secret2` zeroization)
- `Query not attacker_p1(msg_after_eve_removal[])` → **`true`** (post-removal confidentiality against evicted insider `Eve`)
- `Query not attacker_p1(drop_file_for_bob[])` → **`true`** (COCOON Drop `FileKeyGrant` secrecy even while insider `Eve` is in the room)
- `Query inj-event(JoinerAccepted(hpk,jpk,rid,th)) ==> inj-event(HostAdmitted(jpk,rid,th))` → **`true`** (injective Welcome agreement)
- `Query event(RecvAuthMsg(spk,th,m)) ==> event(SenderSentMsg(spk,th,m))` → **`true`** (individual sender authentication against malicious insider `Eve`)

## 5. Live End-to-End Network File Transfer & Metadata Leakage Audit

Executed via `node scripts/e2e-network-drop-and-metadata.mjs` over live `cocoon-relay.exe` WebSockets (localhost loopback TCP — NOT WAN internet throughput):

| Live WS Transfer | Chunks (`64 KiB`) | Elapsed | Loopback WS Throughput | Peak Relay WorkingSet | Peak Client RSS | Concurrent Chat Avg | SHA-384 Verified |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`1 MiB`** | `16` | `0.043 s` | `23.36 MiB/s` | **`7.11 MiB`** | `65.05 MiB` | — | `true` |
| **`100 MiB`** | `1,600` | `9.573 s` | **`10.45 MiB/s`** | **`7.12 MiB`** | `132.94 MiB` | **`10.37 ms`** | `true` |

WASM crypto-only streaming (`scripts/benchmark-drop.mjs`): `1 GiB` (`16,384` chunks) in `22.09 s` (`46.36 MiB/s`, flat `15.71 MiB` peak JS heap / `87.16 MiB` RSS).

**Wire Metadata Exposure Matrix** (verified across `200` live captured frames; `0` canary leaks):

| Observer | Hidden / Protected | Observable Residual Metadata |
| :--- | :--- | :--- |
| **Relay / Reverse Proxy / VPS Host** | Message plaintext, file plaintext, filenames, MIME types, display names, invite secrets, private keys, `sender_member_id` (in `room_msg`), `seq` (in `room_msg`) | Client IP addresses, opaque 32B `routing_token`, `epoch`, `expires_at_ms`, slot count, traffic timing, padded message bucket sizes (`256 B..512 KiB`), total file transfer byte volume |
| **Network Observer (TLS/WSS)** | All WebSocket frame contents | TLS SNI/destination IP, connection timing, encrypted traffic volume |
| **Other Room Participants** | Your IP address (in default `Hide my IP` relay-only mode), unaccepted file keys | Messages & accepted files in shared epochs, display names, room roster public keys, peer IP (ONLY if `Automatic connection` direct WebRTC is explicitly selected) |
| **External Website (clicked link)** | Room state & invite secrets (`Referrer-Policy: no-referrer`, `rel="noopener noreferrer"`) | Target URL request & client IP once user deliberately clicks **Confirm open** |

## 6. Cross-Platform & Compatibility Results

| Platform / Browser | Status | Evidence |
| :--- | :--- | :--- |
| **Windows x86_64** (`dist-portable/`) | **Verified** | Built (`2.10 MiB`), tested in path with spaces & Unicode (`cocoon portable café test`), `--verify-key` & rogue-executable rejection verified |
| **Linux x86_64** (WSL2 Ubuntu) | **Verified** | Built (`1.19 MiB` binary), signed offline, verified with `--verify-key` from `/tmp/cocoon portable café test`, `/health` 200 OK, clean `SIGTERM` shutdown |
| **Chromium Desktop** | **Verified** | Live E2E (`13/13` local HTTP 200, `0` console/CSP/external errors, lazy chunks, QR invite, external-link confirmation, Lock session) |
| **macOS `arm64`** | **Not executed locally** | Defined in `.github/workflows/release.yml`; no macOS host locally available |
| **Firefox / Safari / Physical Mobile** | **Not executed locally** | Not installed/available on this workstation; responsive viewport emulation is NOT counted as mobile browser compatibility |

## 7. Remaining Limitations & Release-Blocking Notes

- **No independent third-party cryptographic audit**: RustCrypto primitives are independently reviewed and ProVerif proved 5 symbolic properties, but the assembled protocol & Rust/WASM implementation have not been externally audited.
- **Per-message ML-DSA-87 deniability trade-off**: Retained as the simplest, strongest defense against malicious authorized group members; sacrifices cryptographic deniability against participants who archive signed transcripts.
- **No out-of-band release root key published yet**: Maintainer must generate an offline ML-DSA-87 signing keypair (`--keygen-release`), publish the public key out-of-band, and sign release artifacts offline (`--sign-release`) before public release.
- **Initial landing JS (`65.59 KiB` gzip)**: Within `0.6 KiB` of the desired `< 65 KiB` stretch target (`-4.27 KiB` from `69.86 KiB` baseline); remaining weight is React/ReactDOM (`~44 KiB`) + WASM JS glue + session/transport controller.
- **Unverified browsers & macOS hardware**: Firefox, Safari, physical Android/iOS devices, and macOS `arm64` portable binaries require testing before declaring broad consumer GA.
