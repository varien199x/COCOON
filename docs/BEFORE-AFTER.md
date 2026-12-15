# COCOON v4.1 — Trust Closure & Production Hardening Report

Baseline: commit `43b8d3b` (v4.0 Final RC) + external hardening PR #3 (`pnaaberi`, integrated as v4.0.1) -> **v4.1.0-rc1**.
All measurements below were reproduced directly on Windows x86_64 (`rustc 1.100.1`, `wasm-bindgen 0.2.130`, Node `v22`) and Linux x86_64 (WSL2 Ubuntu, ProVerif `2.05`).

---

## 1. Before vs. After Measurements & Budgets

| Metric | v4.0 Final RC (`43b8d3b`) | v4.1.0-rc1 Hardened | Budget / Target | Notes |
| :--- | :---: | :---: | :---: | :--- |
| Portable distribution (`dist-portable/`, Windows) | `2.14 MiB` (`2,249,316 B`) | **`2.22 MiB`** (`2,323,731 B`) | `< 2.5 MiB` | Includes v4.1 host-bound invites, `EpochConfirmV41`, client-challenge attestation, CIDR proxy walker, structured errors |
| Compressed static client (`client/`, gzip) | `440.9 KiB` (`451,433 B`) | **`442.0 KiB`** (`452,580 B`) | `< 500 KiB` | `+1.1 KiB` gzip total |
| Initial landing JS (`index.js`, gzip) | `66.09 KiB` | **`68.18 KiB`** | No material regression | Structured `CocoonError` module + v4.1 handshake + legacy banner |
| Relay binary (Windows x86_64) | `1,080.0 KiB` | **`1,079.5 KiB`** (`1,105,408 B`) | Compact | Includes pure-Rust IPv4/IPv6 CIDR parser + priority ctrl/data queues |
| Relay idle RAM (WorkingSet / Private) | `6.02 / 2.12 MiB` | **`6.11 / 2.12 MiB`** | `< 10 MiB` | `0.0156 s` idle CPU |
| Relay startup (Cold / Warm to `/health` 200) | `32.59 ms` / `17.53 ms` | **`34.23 ms`** / **`17.11 ms`** | Fast | Measured separately |
| Local room creation (`avg / p50 / p95 / max`) | `5.38 / 3.82 / 9.69 / 18.09 ms` | **`9.46 / 8.31 / 15.44 / 26.81 ms`** | `< 10 ms` p50 | Now includes `ML-DSA-87` signed `InviteCapabilityV41` |
| Room join + host-bound `SealedRoomCommit` (`avg / p50 / p95 / max`) | `14.39 / 12.83 / 19.78 / 30.46 ms` | **`16.30 / 15.32 / 19.30 / 32.73 ms`** | — | Includes host fingerprint + `ML-DSA-87` invite sig + `welcome_auth` verification |
| Signed group message crypto (`avg / p50 / p95 / max`) | `4.56 / 4.38 / 6.67 / 7.04 ms` | **`4.25 / 4.25 / 6.09 / 6.21 ms`** | No regression | Sealed-sender AEAD + `ML-DSA-87` sign & verify |
| Loopback WS delivery* (`avg / p50 / p95 / max`) | `3.96 / 3.56 / 5.27 / 7.03 ms` | **`4.29 / 4.06 / 5.17 / 8.41 ms`** | — | *Loopback TCP only; NOT WAN internet latency |
| Loopback WS `100 MiB` Drop stream | `9.55 MiB/s`, `7.12 MiB` RAM, `16.17 ms` chat | **`16.39 MiB/s`**, **`7.66 MiB`** RAM, **`10.63 ms`** chat | Flat relay RAM | Priority ctrl/data channels + `Arc<str>` fan-out; `verifiedSha384: true` |
| Mandatory runtime JS deps / vulnerabilities / local external reqs | `3` / `0` / `0` | **`3`** / **`0`** / **`0`** | `<= 3` / `0` / `0` | `npm --prefix app audit --omit=dev`: `0` vulnerabilities |
| Automated tests passing | `23 / 23` | **`42 / 42`** | All pass | `22` Rust core (incl. 10,000-seq model test) + `11` Rust relay + `9` WASM Vitest |
| ProVerif 2.05 formal verification | `13/13` (`8` sec + `5` sanity) | **`21/21`** (`12/12` sec `TRUE` + `9/9` sanity `FALSE`) | CI-enforced | `0 cannot be proved`; enforced in `.github/workflows/ci.yml` |

---

## 2. Finding-to-Fix Accountability Matrix (`C-01` – `C-18`)

Every item below is backed by code changes and executable regression tests (none marked closed from source inspection alone):

| ID | Finding | Fix Implementation | Executable Regression Evidence | Status |
| :--- | :--- | :--- | :--- | :--- |
| **C-01** | Browser error-type mismatch disables fail-closed behavior | Structured `COCOON_ERR:{json}` wire prefix in `crates/cocoon-core/src/lib.rs` & `crates/cocoon-wasm/src/lib.rs`; typed `CocoonError` parser in `app/src/engine/errors.ts` & `app/src/engine/session.ts` | `cocoon_core::tests::v41_structured_error_codes_and_secret_wiping_lifecycle`, Vitest `v4.1 structured error codes, fail-closed EpochConfirmV41 fork locking, and complete secret wiping` | **Closed** |
| **C-02** | `EpochConfirm` unreachable during actual forks | Stable room confirmation channel `EpochConfirmV41` (`HKDF-SHA-384(room_id, "cocoon/v4.1/epoch-confirm", sender)`) with normative sig-before-decrypt in `crates/cocoon-core/src/room.rs`, relayed via `room_epoch_confirm` | `cocoon_core::tests::v41_fork_readable_epoch_confirm_locks_divergent_peers`, `cocoon_relay::tests::v41_three_socket_fanout_control_priority_epoch_confirm_and_binary_rejection`, ProVerif `Q9` | **Closed** |
| **C-03** | Multi-use invite & unpinned host permit re-entry/MITM | `InviteCapabilityV41` (139B, default `single_use = true`, `remaining_uses = 1`, `host_member_id`, `host_dsa_key_fingerprint`, host `ML-DSA-87` sig); atomic relay slot decrement + `INVITE_CONSUMED`/`INVITE_REVOKED` | `cocoon_core::tests::v41_host_bound_single_use_invites_and_adversarial_rejection`, `cocoon_relay::tests::e2e_disposable_room_single_use_invite_removal_and_active_expiration`, ProVerif `Q7` (leaked invite under `!`) | **Closed** |
| **C-04** | Self-committed `Leave` retains next-epoch keys | PR #3 zeroization on `Leave` + `wipe_secrets()` in `crates/cocoon-core/src/room.rs` | `cocoon_core::tests::audit_hardening_regressions`, `cocoon_core::tests::v41_structured_error_codes_and_secret_wiping_lifecycle`, `v41_model_based_10000_operation_sequences_deterministic` | **Closed** |
| **C-05** | Padding overflow aborts WASM | Overflow-checked bucket calculation in `crates/cocoon-core/src/padding.rs` (PR #3) + randomized boundary fuzzing | `cocoon_core::tests::audit_hardening_regressions`, `cocoon_core::tests::v41_randomized_padding_and_malformed_hybrid_key_fuzzing` | **Closed** |
| **C-06** | Incomplete secret wiping | Complete `wipe_secrets()` & `secrets_wiped()` covering room, metadata, chain, skipped, prekey, identity, and transfer secrets on `Leave`/`Lock`/`Expire`/`Remove`/`Fork`/`Terminate`/`pagehide` | `cocoon_core::tests::v41_structured_error_codes_and_secret_wiping_lifecycle`, Vitest `v4.1 structured error codes...` | **Closed** |
| **C-07** | Retransmit uses zeroized transfer key | Cancelled/finished/zeroized transfers return `CocoonError::TransferExpired` in `crates/cocoon-core/src/transfer.rs` | `cocoon_core::tests::audit_hardening_regressions`, `cocoon_core::tests::cocoon_drop_streaming_file_transfer_adversarial_and_filename_sanitization` | **Closed** |
| **C-08** | Malformed hybrid keys poison commits | Strict `X25519` RFC 7748 low-order point checks + `ML-KEM-1024` modulus validation before encapsulation/commit | `cocoon_core::tests::audit_hardening_regressions`, `cocoon_core::tests::v41_randomized_padding_and_malformed_hybrid_key_fuzzing` | **Closed** |
| **C-09** | Unauthenticated terminate / P2P control injection | Host `ML-DSA-87` signature required on `Terminate`; `isAllowedP2pFrameType` allowlist in `app/src/engine/transport.ts` drops control frames on WebRTC DataChannel | `cocoon_core::tests::audit_hardening_regressions`, Vitest `v4.1 P2P control-frame injection rejection & client-challenge relay attestation`, ProVerif `Q10` | **Closed** |
| **C-10** | Relay attestation replay (server-chosen nonce) | Mandatory v4.1 3-step `ChallengeReady` -> `AttestChallenge` (128-bit client nonce) -> `Hello` with `ML-DSA-87` quote bound to `conn_id`/`instance_id`/`nonce`/`ts` + single-use replay cache | `cocoon_core::tests::v41_client_challenge_relay_attestation_and_replay_rejection`, `cocoon_relay::tests::v41_attestation_challenge_replay_expiry_and_skip_rejected`, ProVerif `Q11` | **Closed** |
| **C-11** | Proxy-IP spoofing / trusted Docker networking | Pure-Rust IPv4/IPv6 `IpCidr` allowlist (`COCOON_TRUSTED_PROXY_CIDRS`), right-to-left `X-Forwarded-For` walk, untrusted `X-Real-IP` ignored (`crates/cocoon-relay/src/{lib,state}.rs`, `deploy/docker-compose.vps.yml`) | `cocoon_relay::tests::v41_trusted_proxy_cidr_walk_and_spoof_resistance` | **Closed** |
| **C-12** | Pre-cap ML-DSA CPU DoS | `try_register_conn` executes before attestation quote signing or frame parsing (`crates/cocoon-relay/src/lib.rs`) | `cocoon_relay::tests::adversarial_relay_enforces_ip_limits_malformed_frames_active_ttl_and_csp_headers`, `v41_attestation_challenge_replay_expiry_and_skip_rejected` | **Closed** |
| **C-13** | Fan-out OOM & control starvation | Split bounded control vs. data writer channels, biased `select!`, shared `Arc<str>` fan-out payloads (`crates/cocoon-relay/src/{lib,state}.rs`) | `cocoon_relay::tests::audit_relay_ipv6_slash64_caps_and_ctrl_chunk_isolation`, `v41_three_socket_fanout_control_priority_epoch_confirm_and_binary_rejection`, `100 MiB` live WS stream (`7.66 MiB` peak RAM) | **Closed** |
| **C-14** | Official VPS deployment broken | Hardened `Dockerfile` (`rust:1.94.1-slim-bookworm` matching `ml-kem`/`ml-dsa` MSRV 1.87 and `bookworm-slim` runtime `glibc`) + `deploy/docker-compose.vps.yml` healthcheck & `COCOON_TRUSTED_PROXY_CIDRS`, plus new `docker-vps-integration` job in `.github/workflows/ci.yml` | Automated in `.github/workflows/ci.yml` (`docker-vps-integration` builds `deploy/docker-compose.vps.yml`, boots hardened container, verifies `/health` `version:41`, CSP headers, and live v4.1 WS client-challenge attestation) | **Closed (CI-verified)** |
| **C-15** | Archive cap inconsistency | Consistent multi-MiB encrypted archive framing in `crates/cocoon-core/src/archive.rs` | `cocoon_core::tests::audit_hardening_regressions`, Vitest `v4.1 multi-MiB encrypted archive round-trip (1.5 MiB payload)` | **Closed** |
| **C-16** | Reconnect-token growth & IPv6 bypass | Bounded reconnect-token map + IPv6 `/64` prefix normalization for connection/rate-limit buckets | `cocoon_relay::tests::audit_relay_ipv6_slash64_caps_and_ctrl_chunk_isolation` | **Closed** |
| **C-17** | Release-seed permissions & unlisted files | `0600` key permission enforcement + strict unexpected/unlisted active asset rejection in `crates/cocoon-relay/src/verify.rs` | `cocoon_relay::tests::signed_portable_release_verification_detects_tampering_rollback_and_unexpected_executables` | **Closed** |
| **C-18** | ProVerif model omissions | Expanded `docs/formal/cocoon_v4.pv` with `!` replication, leaked invites, insider Eve, evicted replay, `EpochConfirmV41`, `Terminate`, client-challenge attestation, downgrade resistance, 9 sanity checks; exact query-identity CI validator | `proverif docs/formal/cocoon_v4.pv` (`12/12` security `TRUE`, `9/9` sanity `FALSE`, `0` unproved) + `scripts/check-proverif-output.mjs` | **Closed** |

---

## 3. Wire Metadata Exposure Audit (`200` Live Frames)

Executed via `node scripts/e2e-network-drop-and-metadata.mjs` against the rebuilt v4.1 portable relay (`dist-portable/cocoon-relay.exe`), capturing frames across v4.1 client-challenge attestation, create, join, chat, rename, `PrekeyUpdate`, rekey, `1 MiB` + `100 MiB` Drop transfers, removal, reconnect, and termination (`4` `SealedRoomCommit` frames inspected; **`0` leaks** across all `11` canary classes, `postRemovalTransferAborted: true`, `removedMemberVerifiedExclusion: true`).

---

## 4. Machine-Checked ProVerif 2.05 Results (`docs/formal/proverif-output.txt`)

- **12/12 Security Queries PROVED `TRUE`** (`0 cannot be proved`):
  1. `not attacker_p1(msg_epoch2_fs[])`
  2. `not attacker_p1(msg_pcs_recovered[])`
  3. `not attacker_p1(room_name_secret[])`
  4. `not attacker_p1(msg_after_eve_removal[])`
  5. `not attacker_p1(epoch3_roster_secret[])`
  6. `not attacker_p1(drop_file_for_bob[])`
  7. `inj-event(JoinerAcceptedV41(hpk,jpk,rid,inv,th)) ==> inj-event(HostAdmittedV41(hpk,jpk,rid,inv,th))` *(even with leaked invite secret under `!` replication)*
  8. `event(RecvAuthMsg(spk,th,m)) ==> event(SenderSentMsg(spk,th,m))`
  9. `event(PeerConfirmedEpochV41(spk,rid,th,rh)) ==> event(SenderEmittedConfirmV41(spk,rid,th,rh))`
  10. `event(MemberAcceptedTerminate(hpk,rid,pth)) ==> event(HostIssuedTerminate(hpk,rid,pth))`
  11. `inj-event(ClientVerifiedAttestV41(rpk_1,cnonce,cid,inst)) ==> inj-event(RelaySignedAttestV41(rpk_1,cnonce,cid,inst))` *(under `!` replication)*
  12. `not event(DowngradeAccepted)`
- **9/9 Reachability Sanity Checks PROVED `FALSE` (= reachable, non-vacuous)**:
  `SanityReachedWelcomeV41`, `SanityReachedLeakedInviteWelcome`, `SanityReachedAuthMsg`, `SanityReachedPcsRecovered`, `SanityReachedDropChunk`, `SanityReachedPostRemoval`, `SanityReachedEpochConfirmV41`, `SanityReachedTerminate`, `SanityReachedRelayAttestV41`.

---

## 5. Remaining Release Gates & Explicit Limitations

1. **RustSec advisory audit (`cargo audit --deny warnings`)**: Executed locally via `cargo-audit 0.23.0` (`0` vulnerabilities, `0` warnings across `145` crates / `1,650` advisories) and pinned at `0.23.0` in `.github/workflows/ci.yml`.
2. **Maintainer offline signing key ceremony**: No production signing private key was generated or committed in this environment; run `docs/RELEASE-SIGNING.md` offline before publishing signed v4.1.0 release binaries.
3. **Unverified external environments**: Firefox, Safari, and physical Android/iOS browsers were not executed locally (desktop + `390x844` mobile-viewport Chromium E2E is verified against the loopback relay; viewport emulation is not counted as physical mobile device validation; `macos-14` arm64, `ubuntu-latest`, and `windows-latest` portable builds are built and verified in `.github/workflows/release.yml`).
4. **Independent external cryptographic audit**: Required before making high-assurance production claims beyond an experimental public release.
