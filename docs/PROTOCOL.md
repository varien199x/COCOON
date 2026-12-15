# COCOON v4.1 — Open Protocol Specification, Interoperability & Threat Model

> **Privacy Statement:** COCOON encrypts conversations and files on participants' devices. Compatible relays forward ciphertext without receiving conversation decryption keys. COCOON requires no accounts or centrally operated service. Network infrastructure can still observe connection metadata, including IP addresses, timing, and traffic volume.

---

## 1. Architecture & Trust Boundaries

COCOON v4.1 is an open communications protocol and reference implementation split into three focused crates:

- **`crates/cocoon-core`** (`#![forbid(unsafe_code)]`): Pure-Rust protocol & cryptography built on RustCrypto primitives (`ml-kem 0.3.7`, `ml-dsa 0.1.3`, `x25519-dalek 3.0.0`, `chacha20poly1305 0.11.0`, `argon2 0.6.0`, `hkdf 0.13.0`, `sha2 0.11.3`, `sha3 0.12.0`, `zeroize 1.9.2`, `subtle 2.6.1`). Research modules (`ratchet`, `lora`, `mesh`, `vault`) are gated behind the optional `extras` Cargo feature and excluded from both `cocoon-wasm` and `cocoon-relay`.
- **`crates/cocoon-wasm`**: `wasm-bindgen` wrapper compiled to `wasm32-unknown-unknown`. All private keys, sender chains, transfer keys, and archive keys stay inside WASM linear memory behind opaque handles implementing `Drop` + `Zeroize`. All errors cross the boundary using structured `COCOON_ERR:{json}` payloads (`CocoonError`).
- **`crates/cocoon-relay`**: Single-executable content-blind WebSocket relay and static asset server (Axum + Tokio) enforcing client-challenge v4.1 attestation, opaque 32-byte routing tokens, atomic single-use invite consumption, prioritized control/data fan-out queues, trusted-proxy CIDR IP resolution, active background room expiration, zero conversation logging, and strict HTTP security headers.

**Status distinction:** Individual primitives (`X25519`, `ML-KEM-1024`, `ML-DSA-87`, `XChaCha20-Poly1305`, `HKDF-SHA-384`, `Argon2id`) are standardized and independently reviewed; the assembled COCOON v4.1 group room protocol is **experimental**, symbolically checked with ProVerif 2.05 (`docs/formal/cocoon_v4.pv`), and has **not** undergone an independent third-party cryptographic audit.

---

## 2. Cryptographic Suite, Versioning & Canonical Encoding

- **Protocol Version (`v`)**: `41` (`PROTOCOL_VERSION_V41`, default) with explicit read-only interop support for legacy `4` (`PROTOCOL_VERSION_V40`). Sessions never silently downgrade from v4.1 to v4.0; unknown versions fail closed with `UPGRADE_REQUIRED`. Rooms running legacy v4.0 display a persistent **Legacy room protocol** banner in the UI.
- **Suite Identifier (`suite`)**: `cocoon-v4/X25519+ML-KEM-1024/ML-DSA-87/XChaCha20-Poly1305/HKDF-SHA-384`
- **Canonical Transcript Encoding (`TranscriptBuilder`)**:
  All signatures, AADs, and hashes use deterministic length-prefixed binary encoding:
  `[u32_be(domain.len()) || domain] || field_1 || field_2 || ...`
  where `u16` is 2-byte big-endian, `u32` is 4-byte big-endian, `u64` is 8-byte big-endian, and variable-length byte slices / UTF-8 strings are encoded as `[u32_be(len) || bytes]`. Every v4.1 transcript and AEAD associated data binds `protocol_version` explicitly.
- **Hybrid KEM Combiner (`X25519 + ML-KEM-1024`)**:
  Rejects all-zero / low-order X25519 points (`CocoonError::LowOrderPoint`) and validates ML-KEM-1024 public-key modulus bounds before encapsulation. Combines classical DH `ss_cl` (32 B) and `ML-KEM-1024` `ss_pq` (32 B) following an X-Wing-style IND-CCA2 combiner: `SHA3-256("cocoon/v4/hybrid-kem/x25519-mlkem1024" || ss_pq || ss_cl || ct_cl || pk_cl || SHA3-256(ct_pq) || SHA3-256(pk_pq))`.
- **Bucket Padding (`padding.rs`)**:
  `[u32_be(pt.len()) || pt || csprng_pad]` rounded safely (overflow-checked) to the smallest power of two in `256 B .. 512 KiB` before AEAD encryption.

| Role | Primitive | Domain / Context |
| :--- | :--- | :--- |
| Identity, Invite & Commit Signing | `ML-DSA-87` (FIPS 204) | `cocoon/v4.1/invite-capability`, `cocoon/v4/room-commit`, `cocoon/v4/commit-removal-notice`, `cocoon/v4/room-msg-sig`, `cocoon/v4.1/epoch-confirm-sig`, `cocoon/v4.1/relay-attestation`, `cocoon/v4/release-manifest` |
| Hybrid KEM | `X25519 + ML-KEM-1024` | `cocoon/v4/room-member-wrap`, `cocoon/v4/drop-transfer-key-wrap` |
| AEAD | `XChaCha20-Poly1305` | 24-byte CSPRNG nonces; domain-separated canonical AAD |
| KDF & MAC | `HKDF-SHA-384` / `HMAC-SHA-384` | Constant-time comparisons (`subtle`) |
| Archive KDF | `Argon2id` | Default `m=32768 KiB`, `t=3`, `p=1`; strict parse bounds `16..128 MiB`, `t=2..10`, `p=1..4` |

---

## 3. Disposable Encrypted Room Protocol v4.1 (`crates/cocoon-core/src/room.rs`)

### 3.1 Host-Bound URL-Fragment Invite Capabilities (`InviteCapabilityV41`)
Encoded strictly in the URL fragment (`#room=<base64url>`), never sent in HTTP requests, and scrubbed from `window.history` immediately upon load.

**v4.1 binary format (`139 B` raw / `186 chars` base64url; default `single_use = true`, `remaining_uses = 1`):**
```text
[0]       version = 41 (u8)
[1]       single_use flag (1 = single-use default, 0 = bounded multi-use)
[2..4]    remaining_uses (u16 big-endian; 1 for single-use, 2..=8 for explicit group link)
[4..20]   room_id (16 random bytes; NEVER sent in cleartext to relay)
[20..28]  invite_id (8 random bytes)
[28..60]  invite_secret (32 random bytes)
[60..76]  host_member_id_bytes (16 bytes)
[76..108] host_dsa_key_fingerprint (32 bytes = SHA-384(host_ml_dsa_pub)[..32])
[108..116] issued_at_ms (u64 big-endian)
[116..124] expires_at_ms (u64 big-endian)
[124..139] random_nonce (15 random bytes)
```

Host signs the canonical `InviteCapabilityV41` structure with its room-scoped `ML-DSA-87` key (`cocoon/v4.1/invite-capability`) and embeds `invite_host_sig_b64` inside the encrypted `Welcome` commit. When joining:
1. Relay consumes the invite atomically (`remaining_uses` decremented before join fan-out); repeat or revoked attempts fail closed with `INVITE_CONSUMED` or `INVITE_REVOKED`.
2. Joiner verifies `host_member_id`, `SHA-384(host_ml_dsa_pub)[..32] == host_dsa_key_fingerprint`, the `ML-DSA-87` invite signature, and the `welcome_auth` HMAC. Any mismatch fails closed with `INVALID_INVITE_HOST`.
3. Member removal, room expiration, and termination revoke all outstanding invitations on both host and relay.
4. Legacy v4.0 (`66 B` / `88 chars`) invites remain readable for backward compatibility with explicit UI indication (**Legacy room protocol**); unknown version bytes fail closed with `UPGRADE_REQUIRED`.

Derived opaque relay tokens:
- `room_routing_token = hex(SHA-384(TB("cocoon/v4/room-routing-token", room_id))[..32])` (64 hex chars)
- `invite_auth_token = hex(SHA-384(TB("cocoon/v4/invite-auth-token", room_id, invite_id, invite_secret))[..32])` (64 hex chars)
- `invite_aead_key = HKDF-SHA-384(ikm = invite_secret, salt = room_id || invite_id, info = "cocoon/v4/invite-aead-key")`

### 3.2 Encrypted Room-Control Envelope (`SealedRoomCommit`)
To eliminate plaintext membership metadata exposure on relays, `RoomCommit` is **never** transmitted in cleartext. Every transition (`AddMember`, `RemoveMember`, `Leave`, `Rekey`, `Terminate`) is transmitted as a `SealedRoomCommit` containing only opaque `room_routing_token`, `v`, `epoch`, `expires_at_ms`, anonymous per-epoch `SealedKeyWrap`s (`recipient_tag_b64`), padded `sealed_commit_ct_b64`, and `sealed_notice_b64`.
- **Self-committed `Leave`** immediately zeroizes next-epoch keys (`C-04`).
- **Removed participants** receive no `SealedKeyWrap`, verify the Host-signed `MemberRemoved` notice, wipe local secrets, and receive `CocoonError::MemberRemoved` (`MEMBER_REMOVED`).
- **Explicit termination** requires a valid Host `ML-DSA-87` signature inside `sealed_commit_ct_b64` encrypted under `prev_metadata_key`; unauthenticated terminate frames are rejected (`C-09`).

### 3.3 Fork-Readable Authenticated Epoch Confirmation (`EpochConfirmV41`)
To ensure peers on diverging forks can always decrypt and compare each other's epoch state even when their epoch keys differ (`C-02`), `EpochConfirmV41` uses a stable room confirmation channel:
```text
confirmation_key = HKDF-SHA-384(
  ikm  = room_id,
  salt = "cocoon/v4.1/epoch-confirm",
  info = sender_member_id
)
sender_tag = b64(SHA-384(TB("cocoon/v4.1/epoch-confirm-tag", v, room_id, sender_member_id))[..16])
```
Encrypted payload contains `{ room_id, epoch, transcript_hash, roster_hash, sender_member_id, sender_sequence, random_nonce }` with AEAD AAD binding `(v, room_routing_token, sender_tag)`.

**Normative receive order (`apply_epoch_confirm_v41`):**
1. Validate outer framing and deduplicate exact frames.
2. Match `sender_tag` against the currently pinned roster and verify the sender's `ML-DSA-87` signature **before** decrypting.
3. Decrypt using `confirmation_key`.
4. Verify inner `room_id`, `sender_member_id`, and monotonic `sender_sequence`, then compare `(epoch, transcript_hash, roster_hash)` against local state.
5. On any conflict for the same epoch (or conflicting history), **immediately lock the session (`locked_for_fork = true`), wipe secrets, and return `CocoonError::ForkDetected` (`ROOM_FORK`)**.
6. On valid agreement, record `sender_member_id` in `confirmed_member_ids`.

### 3.4 Sealed-Sender Messages, Individual Auth, Secret Wiping & Structured Errors
- **Immediate `epoch_secret` zeroization**: `install_epoch` derives one-way `next_epoch_chaining_secret`, `metadata_key`, and per-member `SenderChain`s (`MAX_GROUP_SKIP = 64`, `MAX_GROUP_TOTAL_SKIPPED = 256`), then immediately zeroizes raw `epoch_secret`.
- **Sealed-sender `RoomMessageEnvelope`**: Outer JSON exposes only `{ v, room_routing_token, epoch, expires_at_ms, header_nonce_b64, sealed_header_b64, nonce_b64, ct_b64 }`. `sender_sig_b64` is verified by `ML-DSA-87` against the pinned roster key **before** advancing `SenderChain`.
- **Complete secret wiping (`wipe_secrets`)**: Zeroizes `room_id`, `metadata_key`, `next_epoch_chaining_secret`, all `SenderChain` keys & skipped message keys, current/pending `EphemeralPrekey` secrets, `identity` signing seed, and all active `transfer_key`s on `Leave`, `Lock`, `Expire`, `Remove`, `Fork`, `Terminate`, and browser `pagehide`.
- **Structured error codes (`CocoonError`)**: `ROOM_FORK`, `STALE_EPOCH`, `MEMBER_REMOVED`, `INVITE_CONSUMED`, `INVITE_REVOKED`, `INVALID_INVITE_HOST`, `ATTESTATION_FAILED`, `UNAUTHENTICATED`, `TRANSFER_EXPIRED`, `UPGRADE_REQUIRED`.

### 3.5 COCOON Drop & Encrypted `.cocoon` Archives
- **COCOON Drop (`transfer.rs`)**: Signed `FileOffer` -> explicit `FileAccept` -> `FileKeyGrant` wrapped strictly to accepting recipient's hybrid prekey -> `64 KiB` streaming chunks (`4..256 KiB` bounds) with per-chunk `HKDF-SHA-384` keys and incremental `SHA-384` check. Cancelled/finished/zeroized transfers fail closed with `TRANSFER_EXPIRED` (`C-07`). Any `RemoveMember`/`Leave`/`Terminate` wipes all active transfer keys immediately.
- **Encrypted `.cocoon` archives (`archive.rs`)**: `format: "cocoon-archive-v4"`, supports multi-MiB encrypted payloads (`C-15`), independent random 256-bit `archive_key` wrapped via bounded `Argon2id` or recovery secret. Never exports live session/identity/ratchet keys.

---

## 4. Relay Wire Contract, Client-Challenge Attestation & Trusted Proxies

### 4.1 Mandatory Client-Challenge Relay Attestation v4.1 (`C-10`)
Every WebSocket `/ws` connection enforces pre-cap admission **before** any cryptographic work (`C-12`) and then completes a 3-step freshness handshake before any room frame is accepted:
1. **Relay -> Client (`challenge_ready`)**: `{ type: "challenge_ready", connId, protocolVersion: 41, relayInstanceId, relayPublicIdentityB64 }`.
2. **Client -> Relay (`attest_challenge`)**: `{ type: "attest_challenge", protocolVersion: 41, clientNonceB64: <16B CSPRNG>, challengeTimestampMs }`.
3. **Relay -> Client (`hello`)**: Signs `TB("cocoon/v4.1/relay-attestation", 41, conn_id, relay_instance_id, relay_public_identity, client_nonce, challenge_timestamp_ms)` with the relay's `ML-DSA-87` key and returns `attestationV41`.
- Relays cache `(conn_id, client_nonce)` as single-use and reject replayed or stale (>60 s skew) challenges with `ATTESTATION_FAILED`, and reject any room frame prior to handshake completion with `UNAUTHENTICATED`.
- Clients verify the `ML-DSA-87` signature, exact `clientNonceB64` echo, `connId`, `relayInstanceId`, and timestamp freshness before using the connection.

### 4.2 Wire Frames, Queues & Trusted-Proxy CIDR Resolution
- `ClientFrame`: `attest_challenge`, `create_room`, `register_invite`, `revoke_invite`, `join_request`, `subscribe_room`, `room_commit`, `room_epoch_confirm`, `room_msg`, `room_chunk`, `room_signal`, `leave_room`.
- `ServerFrame`: `challenge_ready`, `hello`, `room_ready`, `invite_registered`, `invite_revoked`, `join_request`, `room_commit`, `room_epoch_confirm`, `room_msg`, `room_chunk`, `room_signal`, `room_expired`, `slot_count`, `err`.
- **Priority control vs. data lanes (`C-13`)**: Per-connection writers use biased `select!` prioritizing bounded control channels (`room_commit`, `room_epoch_confirm`, `room_msg`, `err`) over bulk `room_chunk` streams, with shared `Arc<str>` fan-out payloads so slow readers cannot starve control traffic or trigger OOM.
- **Trusted-proxy CIDR allowlisting (`C-11`)**: Configured via `COCOON_TRUSTED_PROXY_CIDRS` (default `127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` when `COCOON_TRUST_LOOPBACK_PROXY=1`; empty/disabled when `0`). `resolve_client_ip` walks `X-Forwarded-For` right-to-left skipping only trusted proxy CIDRs and ignores untrusted `X-Real-IP`. IPv6 addresses are normalized to `/64` buckets for rate limiting (`C-16`).
- **WebRTC P2P data-channel boundary (`C-09`)**: Direct P2P data channels strictly allow only `room_msg`, `room_chunk`, and `room_epoch_confirm` (all verified by `ML-DSA-87` in WASM); control frames (`room_commit`, `room_expired`, `slot_count`, `join_request`, `err`) arriving over P2P are dropped before reaching session logic.

---

## 5. Formal Verification Scope & Assumptions (`docs/formal/cocoon_v4.pv`)

Machine-checked with **ProVerif 2.05** (reproducibly executed in GitHub CI; verbatim output in `docs/formal/proverif-output.txt`):
- **12/12 security queries proved `TRUE`** (covering `!`-replicated sessions, leaked v4.1 invites, malicious authorized insider `Eve`, full Phase 1 retained-state compromise of Host + Bob, `EpochConfirmV41`, `Terminate`, client-challenge attestation freshness, and downgrade resistance):
  1. `msg_epoch2_fs` — within-epoch & post-rotation cross-epoch forward secrecy under full Phase 1 retained-state compromise.
  2. `msg_pcs_recovered` — post-compromise recovery after temporary compromise of all Epoch 2 secrets + Bob's spent prekey.
  3. `room_name_secret` — `SealedRoomCommit` metadata confidentiality against a malicious relay.
  4. `msg_after_eve_removal` — post-removal confidentiality against evicted malicious insider `Eve`.
  5. `epoch3_roster_secret` — post-removal `SealedRoomCommit` roster confidentiality against evicted `Eve`.
  6. `drop_file_for_bob` — COCOON Drop chunk confidentiality against active malicious insider `Eve`.
  7. `inj-event(JoinerAcceptedV41) ==> inj-event(HostAdmittedV41)` — injective host-bound Welcome agreement **even when `invite_secret` is leaked to the adversary under `!` replication**.
  8. `event(RecvAuthMsg) ==> event(SenderSentMsg)` — individual `ML-DSA-87` sender authentication against malicious insider `Eve`.
  9. `event(PeerConfirmedEpochV41) ==> event(SenderEmittedConfirmV41)` — authenticated fork-readable `EpochConfirmV41` agreement.
  10. `event(MemberAcceptedTerminate) ==> event(HostIssuedTerminate)` — authenticated Host `Terminate` (prevents relay/member forged termination).
  11. `inj-event(ClientVerifiedAttestV41) ==> inj-event(RelaySignedAttestV41)` — injective client-challenge relay attestation freshness under `!` replication.
  12. `not event(DowngradeAccepted)` — strict v4.1 protocol downgrade resistance.
- **9/9 reachability sanity checks proved `FALSE` (= reachable, non-vacuous)**.

**Explicit Formal Model Boundaries:**
- Assumes idealized symbolic cryptography (Dolev-Yao). Does **not** prove Rust/WASM memory safety, side-channel resistance, or endpoint integrity.
- **Pre-rotation recipient prekey window**: Before a recipient's automatic `PrekeyUpdate` + Host rekey (~250–700 ms) promotes `pending_prekey` and zeroizes the spent prekey, compromising that recipient's RAM alongside recorded epoch wraps permits recovering that epoch.
- **Long-lived signing key compromise**: Compromising a participant's room-scoped `ML-DSA-87` signing key allows impersonation inside that room until a new room/identity is created.
- **Relay partition / denial of delivery**: A malicious relay can always drop packets or permanently isolate two subsets of participants; `EpochConfirmV41` detects conflicting views as soon as any cross-confirmation arrives, but cannot guarantee availability under total network isolation.

---

## 6. Explicit Threat Model Limitations

- **Compromised endpoints, malware, & malicious browser extensions**: Out of protocol scope.
- **Participant screenshots / manual copying**: Authorized recipients can record messages they can read.
- **OS & browser memory retention**: Rust `zeroize` overwrites WASM linear memory on wipe, but browser DOM/JS GC buffers and OS swap files cannot be guaranteed erased by a web app.
- **Traffic analysis**: Relays and network observers still see IP addresses, connection identifiers, opaque `routing_token`, `epoch`, `expires_at_ms`, `key_wraps.len()`, `terminate` flag, timing, padded message bucket sizes, and file transfer volume. COCOON is not an onion-routing anonymity network.
- **Code delivery trust**: Loading COCOON from a remote website trusts that host's served JS/WASM for that load; use an independently verified portable distribution (`docs/RELEASE-SIGNING.md`) for higher assurance.
- **No independent external audit**: Independent third-party cryptographic and implementation review remains a prerequisite for high-assurance production claims.
