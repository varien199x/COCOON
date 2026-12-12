# COCOON v4 — Final Release Hardening Engineering Report

Baseline: commit `8d54e8cb95503b038c55dd0decf16fe2dae5ecf1` (`2.10 MiB` portable / `426.6 KiB` compressed client).
All measurements below were reproduced directly on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`, Node `v22`) and Linux x86_64 (WSL2 Ubuntu, `rustc 1.100.1`, ProVerif `2.05`).

---

## 1. Before vs. After Measurements & Budgets

| Metric | Baseline (`8d54e8c`) | Final Hardened RC | Release Target | Notes |
| :--- | :---: | :---: | :---: | :--- |
| Portable distribution (`dist-portable/`, Windows) | `2.10 MiB` (`2,197,221 B`) | **`2.14 MiB`** (`2,249,316 B`) | `~2.10 MiB` | `+50.9 KiB` net from `SealedRoomCommit` + `EpochConfirm` + release policy verifier |
| Compressed static client (`client/`, gzip) | `426.6 KiB` (`436,797 B`) | **`440.9 KiB`** (`451,433 B`) | `< 500 KiB` | Well under `500 KiB` target |
| Initial landing JS (`index.js`, gzip) | `65.59 KiB` | **`66.09 KiB`** | No material regression | `+0.50 KiB` (`+0.76%`) for `EpochConfirm` + sync warnings + debounced host rekey |
| Relay binary (Windows / Linux x86_64) | `1,085.5 KiB` / `1,221.6 KiB` | **`1,080.0 KiB`** / **`1,215.4 KiB`** | Smaller | **-5.5 KiB Win / -6.2 KiB Linux** after pruning dead `Mesh` + `pbkdf2` from `cocoon-relay` |
| Relay idle RAM (WorkingSet / Private) | `6.08 / 2.14 MiB` | **`6.02 / 2.12 MiB`** | `< 10 MiB` | `0.0 s` idle CPU |
| Relay startup (Cold / Warm to `/health` 200) | `40.62 ms` / `16.90 ms` | **`32.59 ms`** / **`17.53 ms`** | Fast | Measured separately |
| Local room creation (`avg / p50 / p95 / max`) | `5.95 / 3.74 / 11.00 / 15.23 ms` | **`5.38 / 3.82 / 9.69 / 18.09 ms`** | `< 10 ms` p50 | Meets budget |
| Room join + `SealedRoomCommit` (`avg / p50 / p95 / max`) | `13.48 / 13.05 / 15.74 / 24.65 ms` | **`14.39 / 12.83 / 19.78 / 30.46 ms`** | — | Includes full encrypted `SealedRoomCommit` + `welcome_auth` |
| Signed group message crypto (`avg / p50 / p95 / max`) | `4.36 / 3.90 / 6.14 / 7.55 ms` | **`4.56 / 4.38 / 6.67 / 7.04 ms`** | No regression | Sealed-sender AEAD + `ML-DSA-87` sign & verify |
| Loopback WS delivery* (`avg / p50 / p95 / max`) | `4.15 / 4.07 / 5.53 / 6.49 ms` | **`3.96 / 3.56 / 5.27 / 7.03 ms`** | — | *Loopback TCP only; NOT WAN internet latency |
| Loopback WS `100 MiB` Drop stream | `10.45 MiB/s`, `7.12 MiB` relay RAM | **`9.55 MiB/s`**, **`7.12 MiB`** relay RAM | Flat relay RAM | Concurrent chat `16.17 ms`, `verifiedSha384: true` |
| Mandatory runtime JS deps / vulnerabilities / local external reqs | `3` / `0` / `0` | **`3`** / **`0`** / **`0`** | `<= 3` / `0` / `0` | `npm audit --omit=dev`: `0` vulnerabilities |
| Automated tests passing | `22 / 22` | **`23 / 23`** | All pass | `14` Rust core + `3` Rust relay + `6` WASM Vitest |
| ProVerif 2.05 formal verification | `5/5` queries | **`13/13`** (`8/8` security TRUE + `5/5` reachability) | CI-enforced | Automated in `.github/workflows/ci.yml` |

---

## 2. Confirmed Vulnerabilities & Resolutions in Final Hardening Pass

1. **Plaintext Membership Metadata Exposure in `RoomCommit` (P0)**:
   - *Before (`8d54e8c`)*: `RoomCommit` transmitted `room_name`, raw `room_id_hex`, `host_member_id`, `committer_member_id`, full `roster` (display names, member IDs, ML-DSA-87 / X25519 / ML-KEM-1024 public keys), `key_wraps` (`recipient_member_id`, `recipient_key_id`), and `action` in cleartext JSON to the relay.
   - *Fix*: Replaced wire commits with encrypted **`SealedRoomCommit`** (`crates/cocoon-core/src/room.rs`). Outer envelope contains only opaque `room_routing_token`, `epoch`, `expires_at_ms`, anonymous per-epoch `SealedKeyWrap`s (`recipient_tag_b64` derived from secret `room_id`), padded `sealed_commit_ct_b64`, and `sealed_notice_b64`. Non-circular decryption uses `new_epoch_secret` for active transitions and `prev_metadata_key` for `Terminate` + Host-signed `MemberRemoved` anti-DoS notices.
2. **2-Party Removal Empty-Wrap Edge Case (Caught Live During Canary Audit)**:
   - *Finding*: Removing the sole non-host member in a 2-party room produced `key_wraps = []`, which initially entered the `Terminate` decryption path before checking the Host-signed `MemberRemoved` notice.
   - *Fix*: `apply_commit` falls through to `verify_removal_notice_for_self` when a zero-wrap commit is not a `Terminate` commit; verified by both Rust unit test and live WebSocket audit (`removedMemberVerifiedExclusion: true`).
3. **Concurrent Joiner Pending-Handle Consumption**:
   - *Finding*: `WasmPendingJoin::complete_join` called `self.inner.take()` unconditionally, destroying a waiting joiner's handle if another joiner's commit arrived first.
   - *Fix*: Added `PendingRoomJoin::matches_commit` check before taking `self.inner`; verified by concurrent-joiner Vitest regression.
4. **Unused Anti-Rollback Helper & Integrity vs. Authenticity Ambiguity (P0)**:
   - *Before*: `verify_release_manifest_with_floor` was never called by `cocoon-relay`, and `--verify` checksum output did not warn when a signed manifest was present without `--verify-key`.
   - *Fix*: Implemented `ReleaseVerifyPolicy` (`--verify-key`, `--expect-version`, `--expect-target`, `--min-build-time`, `--print-release-key-id`, required-asset checks, zero fallback to checksums), updated launchers (`start-cocoon.bat` / `start-cocoon.sh`) to honor `COCOON_RELEASE_PUBKEY_FILE` / `COCOON_RELEASE_PUBKEY_B64`, and authored **[docs/RELEASE-SIGNING.md](RELEASE-SIGNING.md)**.
5. **Group Consistency & Non-Host Transfer Exclusion (P0)**:
   - Added sealed-sender, ML-DSA-87 signed `RoomAppPayload::EpochConfirm` tracking `confirmed_member_ids`, surfacing `epochSyncWarning` on missed-epoch gaps, and triggering fail-closed `Lock session` on conflicting transcript/roster confirmations.
   - Added 300 ms Host debounce coalescing simultaneous `PrekeyUpdate`s into one PCS rekey commit and scheduled post-commit prekey rotation for existing non-host members.
   - Ensured `WasmRoom::apply_commit_json` and `RoomSessionController::handleRoomCommit` immediately wipe active outbound & inbound file transfers for non-host participants on any `RemoveMember`, `Leave`, or `Terminate`.

---

## 3. Wire Metadata Exposure Matrix (Verified Across `200` Live Frames)

Executed via `node scripts/e2e-network-drop-and-metadata.mjs` capturing ALL frames across create, join, chat, `EpochConfirm`, rename, `PrekeyUpdate`, rekey, `1 MiB` + `100 MiB` COCOON Drop transfers, removal, reconnect (`subscribe_room`), and termination (`4` `SealedRoomCommit` frames inspected; **`0` leaks** across all `11` canary classes):

| Observer | Verified Concealed (`0` Canary Leaks) | Externally Observable Residual Metadata (and Why Required) |
| :--- | :--- | :--- |
| **Relay / Reverse Proxy / VPS Host** | Message plaintext, file plaintext, filenames, MIME types, **room names**, **raw `room_id`**, **display names**, **cryptographic `member_id`s**, **rosters & public keys**, **membership actions**, invite secrets, private keys, `sender_member_id`, `seq` | Client IP addresses (TCP/HTTP transport), ephemeral `conn_id`, opaque 32B `routing_token` & `invite_auth_token` (routing & single-use caps), `epoch` & `expires_at_ms` (TTL enforcement), `key_wraps.len()` & `online_slots` (fanout/member cap), `terminate` boolean (immediate RAM purge), `transfer_id` & `chunk_index` (non-queued streaming), timing, padded bucket sizes, total transfer volume |
| **Passive Network Observer (TLS/WSS)** | All WebSocket frame contents | TLS SNI / destination IP, connection timing, encrypted volume |
| **Other Room Participants** | Your IP address (in default `Hide my IP` relay-only mode), unaccepted file keys, post-removal epochs & rosters | Messages & accepted files in shared epochs, room roster & display names, peer IP **only** if `Automatic connection` direct WebRTC is explicitly enabled |
| **External Website (clicked link)** | Room state & invite secrets (`Referrer-Policy: no-referrer`, `rel="noopener noreferrer"`) | Target URL request & client IP once user deliberately clicks **Confirm open** |

---

## 4. Machine-Checked ProVerif 2.05 Results (Reproducible in CI)

Executed via `proverif docs/formal/cocoon_v4.pv` in WSL2 Ubuntu (verbatim log in `docs/formal/proverif-output.txt`; enforced in `.github/workflows/ci.yml` with pinned ProVerif 2.05 tarball SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4` and `scripts/check-proverif-output.mjs`):

- **8/8 Security Queries PROVED `TRUE`** (under full `phase 1` retained-state compromise of BOTH Host and Bob + malicious authorized insider `Eve`):
  - `not attacker_p1(msg_epoch2_fs[])` → `true`
  - `not attacker_p1(msg_pcs_recovered[])` → `true`
  - `not attacker_p1(room_name_secret[])` → `true`
  - `not attacker_p1(msg_after_eve_removal[])` → `true`
  - `not attacker_p1(epoch3_roster_secret[])` → `true`
  - `not attacker_p1(drop_file_for_bob[])` → `true`
  - `inj-event(JoinerAccepted(...)) ==> inj-event(HostAdmitted(...))` → `true`
  - `event(RecvAuthMsg(...)) ==> event(SenderSentMsg(...))` → `true`
- **5/5 Reachability Sanity Checks PROVED `FALSE` (= reachable, non-vacuous)**:
  - `SanityReachedWelcome`, `SanityReachedAuthMsg`, `SanityReachedPcsRecovered`, `SanityReachedDropChunk`, `SanityReachedPostRemoval`.

---

## 5. Radical Reduction Summary (Final Pass)

- Removed dead `ClientFrame::Mesh` / `ServerFrame::Mesh` / `seen_mesh_ids` / `relayed_mesh_packets` from `crates/cocoon-relay/src/state.rs`.
- Switched `crates/cocoon-relay/Cargo.toml` to `cocoon-core = { path = "../cocoon-core", default-features = false }`, stripping `pbkdf2`, `ratchet`, `lora`, `mesh`, and `vault` from the native relay executable (`-5.5 KiB` Win / `-6.2 KiB` Linux).
- Removed unused `initial_commit_json` / `commit` field from `WasmRoom` creation bundles (`crates/cocoon-wasm/src/lib.rs`).

---

## 6. Cross-Platform & Environment Verification Matrix

| Platform / Browser / Network | Status | Evidence |
| :--- | :--- | :--- |
| **Windows x86_64** (`dist-portable/`) | **Verified** | Built (`2.14 MiB`), tested in Unicode/space path (`cocoon portable café verify`), offline ML-DSA-87 sign/verify (`rc=0`), anti-rollback rejection (`rc=2`), rogue-JS rejection (`rc=2`) |
| **Linux x86_64** (WSL2 Ubuntu) | **Verified** | Built (`1,215.4 KiB` binary), offline ML-DSA-87 sign/verify, anti-rollback & target-mismatch rejection, executed from `/tmp/cocoon linux café test`, `/health` 200 OK, clean `SIGTERM` shutdown |
| **Chromium Desktop** | **Verified** | Live UI + asset + session-lock + invite + archive + Drop verification |
| **Real WAN Internet Tunnel (manual)** | **User-verified** | Manually verified live chat across two remote devices via `cloudflared` HTTPS/WSS quick tunnel (`worked perfect`; automated WAN throughput/latency benchmarks were not run against a dedicated VPS) |
| **macOS `arm64`** | **Not executed locally** | Defined in pinned `.github/workflows/release.yml`; no local macOS host available |
| **Firefox / Safari / Physical Android & iOS** | **Not executed locally** | Not available on this workstation; viewport emulation is NOT counted as mobile compatibility |

---

## 7. Remaining Release Blockers & Limitations

1. **No independent third-party cryptographic audit**: Required before making high-assurance production claims beyond an experimental public release.
2. **Maintainer offline signing key ceremony pending**: No production private signing key was generated or committed in this environment; the maintainer must run `docs/RELEASE-SIGNING.md` offline before publishing signed release binaries.
3. **Unverified platforms & browsers**: `macOS arm64` binary execution, Firefox, Safari, physical Android/iOS browsers, and automated WAN multi-device `100 MiB`/`1 GiB` relay benchmarks remain unexecuted locally.
4. **Documented protocol trade-offs**: Pre-rotation recipient prekey FS window (~250–700 ms until `PrekeyUpdate` + Host rekey completes), per-message `ML-DSA-87` non-repudiation (loss of deniability), and inherent relay/network timing & volume observability.
