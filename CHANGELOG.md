# Changelog

All notable security and protocol changes to COCOON are documented in this file.

## [4.1.0-rc1] — Trust Closure & Production Hardening

### Protocol v4.1 (`PROTOCOL_VERSION_V41 = 41`)
- **Host-bound, default-single-use invitations (`InviteCapabilityV41`)** (`C-03`): Invitations now carry `version = 41`, `host_member_id`, `host_dsa_key_fingerprint`, `issued_at_ms`, `expires_at_ms`, `single_use` (default `true`), `remaining_uses` (default `1`, max `8` for explicit group links), `random_nonce`, and an `ML-DSA-87` host signature verified during `complete_join`. Relays enforce atomic consumption and return explicit `INVITE_CONSUMED` / `INVITE_REVOKED` errors. Removal, expiration, and termination revoke active invitations.
- **Fork-readable authenticated `EpochConfirmV41`** (`C-02`): Replaced epoch-key-dependent `EpochConfirm` payloads with an independent stable room confirmation channel derived via `HKDF-SHA-384(room_id, "cocoon/v4.1/epoch-confirm", sender_member_id)`. Receive order normatively validates framing and verifies `ML-DSA-87` against the pinned roster before decryption, allowing forked peers on diverging epochs or transcripts to decrypt, detect conflict, lock fail-closed (`ROOM_FORK`), and wipe secrets immediately.
- **Client-challenge relay attestation v4.1** (`C-10`): Replaced relay-chosen attestation nonces with a mandatory 3-step handshake (`ChallengeReady` -> `AttestChallenge` carrying a client-generated 128-bit nonce + timestamp -> `Hello` with `ML-DSA-87` quote bound to `conn_id`, `relay_protocol_version`, `relay_instance_id`, `relay_public_identity`, `client_nonce`, and `challenge_timestamp_ms`). Relays enforce single-use challenge caching and reject unattested room frames with `UNAUTHENTICATED`.
- **Explicit version negotiation & downgrade resistance**: Sessions default to v4.1, never silently downgrade to v4.0, reject unknown protocol versions with `UPGRADE_REQUIRED`, and display a persistent **Legacy room protocol** banner when joining a legacy v4.0 invitation.

### Structured Cross-Runtime Errors & Complete Secret Wiping
- **Structured `CocoonError` wire envelope** (`C-01`): `crates/cocoon-wasm` emits deterministic `COCOON_ERR:{json}` payloads parsed into typed `CocoonError` instances in `app/src/engine/errors.ts` covering all 10 normative codes (`ROOM_FORK`, `STALE_EPOCH`, `MEMBER_REMOVED`, `INVITE_CONSUMED`, `INVITE_REVOKED`, `INVALID_INVITE_HOST`, `ATTESTATION_FAILED`, `UNAUTHENTICATED`, `TRANSFER_EXPIRED`, `UPGRADE_REQUIRED`).
- **Complete secret-lifecycle wiping** (`C-06`): Added `RoomEngine::wipe_secrets()` and `secrets_wiped()`, invoked on `Leave`, `Lock`, `Expire`, `Remove`, `Fork`, `Terminate`, and `pagehide` to zeroize room secrets, metadata keys, chaining secrets, sender chains, skipped keys, ephemeral prekeys, and active transfer keys.

### Relay, Deployment & Formal Assurance
- **Trusted-proxy CIDR allowlisting** (`C-11`): Replaced simplistic loopback-only proxy header trust with a pure-Rust IPv4/IPv6 CIDR parser (`COCOON_TRUSTED_PROXY_CIDRS`, defaulting to loopback + RFC 1918 private ranges when `COCOON_TRUST_LOOPBACK_PROXY=1`), walking `X-Forwarded-For` right-to-left and ignoring untrusted `X-Real-IP` headers. Updated `deploy/docker-compose.vps.yml` accordingly.
- **Adversarial & model-based test coverage** (`C-01`–`C-18`): Added deterministic 10,000-operation sequence model-based room test, randomized padding and hybrid-key fuzzing, live P2P `wireDataChannel` control-frame injection regression, 3-socket relay fan-out & control-priority stress test, and 1.5 MiB archive round-trip test.
- **Expanded ProVerif 2.05 model** (`C-18`): Expanded `docs/formal/cocoon_v4.pv` to 12 security queries (all proved `TRUE`) and 9 reachability sanity checks (all proved `FALSE` / reachable), adding `!`-replicated sessions, leaked v4.1 invites, `EpochConfirmV41`, authenticated `Terminate`, client-challenge attestation freshness, and v4.1 downgrade resistance.
- **CI supply-chain hardening & deployment gating**: Pinned all GitHub Actions in `.github/workflows/{ci,pages,release}.yml` to immutable commit SHAs, added a live Docker VPS integration job in `ci.yml`, and gated GitHub Pages deployment behind full Rust/WASM/Vitest/ProVerif verification.

---

## [4.0.1] — External Security Hardening Integration (PR #3)

Special thanks to **[@pnaaberi](https://github.com/pnaaberi)** for the security audit (Issue #2) and hardening patch (PR #3) integrated into this release:

- Propagated JavaScript `Error` objects cleanly across WASM boundaries (`C-01` foundation).
- Validated hybrid public keys (`X25519` low-order points and `ML-KEM-1024` modulus bounds) before commit/wrap operations (`C-08`).
- Fixed bucket-padding overflow panics and raised archive payload caps consistently for multi-MiB `.cocoon` archives (`C-05`, `C-15`).
- Enforced authenticated `Leave` key zeroization (`C-04`), rejected unauthenticated termination and WebRTC P2P control-frame injection (`C-09`), and added invite revocation support (`C-03` foundation).
- Fixed COCOON Drop retransmit behavior against zeroized transfer keys (`C-07`) and strengthened secret zeroization (`C-06` foundation).
- Ordered pre-cap connection checks before expensive `ML-DSA-87` verification (`C-12`), split relay control/data channels to prevent fan-out OOM and control starvation (`C-13`), bounded reconnect-token maps and IPv6 `/64` rate-limiting (`C-16`), hardened Dockerfile/Compose healthchecks (`C-14`), and enforced strict release-seed file permissions (`0600`) and unlisted-file rejection (`C-17`).
