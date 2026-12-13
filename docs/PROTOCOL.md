# COCOON v4 — Open Protocol Specification, Interoperability & Threat Model

> **Privacy Statement:** COCOON encrypts conversations and files on participants' devices. Compatible relays forward ciphertext without receiving conversation decryption keys. COCOON requires no accounts or centrally operated service. Network infrastructure can still observe connection metadata, including IP addresses, timing, and traffic volume.

---

## 1. Architecture & Trust Boundaries

COCOON v4 is an open communications protocol and reference implementation split into three focused crates:

- **`crates/cocoon-core`** (`#![forbid(unsafe_code)]`): Pure-Rust protocol & cryptography built on RustCrypto primitives (`ml-kem 0.3.7`, `ml-dsa 0.1.3`, `x25519-dalek 3.0.0`, `chacha20poly1305 0.11.0`, `argon2 0.6.0`, `hkdf 0.13.0`, `sha2 0.11.3`, `sha3 0.12.0`, `zeroize 1.9.2`, `subtle 2.6.1`). Research modules (`ratchet`, `lora`, `mesh`, `vault`) are gated behind the optional `extras` Cargo feature and excluded from both `cocoon-wasm` and `cocoon-relay`.
- **`crates/cocoon-wasm`**: `wasm-bindgen` wrapper compiled to `wasm32-unknown-unknown`. All private keys, sender chains, transfer keys, and archive keys stay inside WASM linear memory behind opaque handles implementing `Drop` + `Zeroize`.
- **`crates/cocoon-relay`**: Single-executable content-blind WebSocket relay and static asset server (Axum + Tokio) enforcing opaque 32-byte routing tokens, active background room expiration, global/per-IP connection and memory caps, zero conversation logging, and strict HTTP security headers.

**Status distinction:** Individual primitives (`X25519`, `ML-KEM-1024`, `ML-DSA-87`, `XChaCha20-Poly1305`, `HKDF-SHA-384`, `Argon2id`) are standardized and independently reviewed; the assembled COCOON v4 group room protocol is **experimental**, symbolically checked with ProVerif 2.05 (`docs/formal/cocoon_v4.pv`), and has **not** undergone an independent third-party cryptographic audit.

---

## 2. Cryptographic Suite & Canonical Encoding

- **Protocol Version (`v`)**: `4` (`u16`)
- **Suite Identifier (`suite`)**: `cocoon-v4/X25519+ML-KEM-1024/ML-DSA-87/XChaCha20-Poly1305/HKDF-SHA-384`
- **Canonical Transcript Encoding (`TranscriptBuilder`)**:
  All signatures, AADs, and hashes use deterministic length-prefixed binary encoding:
  `[u32_be(domain.len()) || domain] || field_1 || field_2 || ...`
  where `u16` is 2-byte big-endian, `u32` is 4-byte big-endian, `u64` is 8-byte big-endian, and variable-length byte slices / UTF-8 strings are encoded as `[u32_be(len) || bytes]`.
- **Hybrid KEM Combiner (`X25519 + ML-KEM-1024`)**:
  Rejects all-zero / low-order X25519 points (`CocoonError::LowOrderPoint`). Combines classical DH `ss_cl` (32 B) and `ML-KEM-1024` `ss_pq` (32 B) following an X-Wing-style IND-CCA2 combiner: `SHA3-256("cocoon/v4/hybrid-kem/x25519-mlkem1024" || ss_pq || ss_cl || ct_cl || pk_cl || SHA3-256(ct_pq) || SHA3-256(pk_pq))`.
- **Bucket Padding (`padding.rs`)**:
  `[u32_be(pt.len()) || pt || csprng_pad]` rounded to the smallest power of two in `256 B .. 512 KiB` before AEAD encryption.

| Role | Primitive | Domain / Context |
| :--- | :--- | :--- |
| Identity & Commit Signing | `ML-DSA-87` (FIPS 204) | `cocoon/v4/room-commit`, `cocoon/v4/commit-removal-notice`, `cocoon/v4/room-msg-sig`, `cocoon/v4/release-manifest` |
| Hybrid KEM | `X25519 + ML-KEM-1024` | `cocoon/v4/room-member-wrap`, `cocoon/v4/drop-transfer-key-wrap` |
| AEAD | `XChaCha20-Poly1305` | 24-byte CSPRNG nonces; domain-separated canonical AAD |
| KDF & MAC | `HKDF-SHA-384` / `HMAC-SHA-384` | Constant-time comparisons (`subtle`) |
| Archive KDF | `Argon2id` | Default `m=32768 KiB`, `t=3`, `p=1`; strict parse bounds `16..128 MiB`, `t=2..10`, `p=1..4` |

---

## 3. Disposable Encrypted Room Protocol (`crates/cocoon-core/src/room.rs`)

### 3.1 Compact URL-Fragment Invite Capabilities (`66 B` raw / `88 chars` base64url)
Encoded strictly in the URL fragment (`#room=<base64url>`), never sent in HTTP requests, and scrubbed from `window.history` immediately upon load:

```text
[0]      version = 4 (u8)
[1]      single_use flag (0 = multi-use, 1 = single-use)
[2..18]  room_id (16 random bytes; NEVER sent in cleartext to relay)
[18..26] invite_id (8 random bytes)
[26..58] invite_secret (32 random bytes)
[58..66] expires_at_ms (u64 big-endian)
```

Derived opaque relay tokens:
- `room_routing_token = hex(SHA-384(TB("cocoon/v4/room-routing-token", room_id))[..32])` (64 hex chars)
- `invite_auth_token = hex(SHA-384(TB("cocoon/v4/invite-auth-token", room_id, invite_id, invite_secret))[..32])` (64 hex chars)
- `invite_aead_key = HKDF-SHA-384(ikm = invite_secret, salt = room_id || invite_id, info = "cocoon/v4/invite-aead-key")`

Joiners generate fresh room-scoped `(ML-DSA-87 identity, 52-bit key_id X25519+ML-KEM-1024 EphemeralPrekey)`, sign `SignedKeyPackage`, and encrypt it into `SealedInviteBlob` under `invite_aead_key` (`purpose = "join_request"`).

### 3.2 Encrypted Room-Control Envelope (`SealedRoomCommit`)
To eliminate plaintext membership metadata exposure on relays, `RoomCommit` is **never** transmitted in cleartext. Every transition (`AddMember`, `RemoveMember`, `Rekey`, `Terminate`) is transmitted as a `SealedRoomCommit`:

```json
{
  "v": 4,
  "room_routing_token": "<64 hex>",
  "epoch": 2,
  "expires_at_ms": 1800000000000,
  "key_wraps": [
    {
      "recipient_tag_b64": "<16B opaque per-epoch tag>",
      "ephemeral_x25519_pub_b64": "<32B>",
      "ml_kem_ct_b64": "<1568B>",
      "nonce_b64": "<24B>",
      "wrapped_epoch_secret_b64": "<48B>"
    }
  ],
  "commit_nonce_b64": "<24B>",
  "sealed_commit_ct_b64": "<padded AEAD ciphertext of signed inner RoomCommit>",
  "notice_nonce_b64": "<24B>",
  "sealed_notice_b64": "<padded AEAD ciphertext under prev epoch metadata_key>"
}
```

Key design properties (zero circular key dependency):
1. **Anonymous Recipient Tags**: `recipient_tag = b64(SHA-384(TB("cocoon/v4/wrap-recipient-tag", v, room_id, epoch, member_id, key_id))[..16])`. Rotates every epoch and requires secret `room_id`; the relay never learns `member_id` or `key_id`.
2. **Non-Circular Sealing**:
   - For `AddMember` / `RemoveMember` / `Rekey`: each authorized member in `next_members` (both remaining members and new joiners) matches their `recipient_tag`, hybrid-decapsulates `new_epoch_secret`, derives `commit_seal_key = HKDF-SHA-384(new_epoch_secret, room_id || epoch, "cocoon/v4/commit-seal-key")`, and AEAD-decrypts `sealed_commit_ct_b64` (AAD binds `v, suite, room_id, routing_token, epoch, expires_at_ms, hash(key_wraps)`).
   - Inside the decrypted `RoomCommit`, `key_wrap_bindings` binds every outer `SealedKeyWrap`'s `recipient_tag` and `SHA-384` digest into `canonical_commit_transcript` and Host's `ML-DSA-87` signature — preventing any relay wrap substitution without duplicating 1.6 KiB ML-KEM ciphertexts.
   - Welcome commits additionally carry `welcome_auth_b64 = HMAC-SHA-384(invite_aead_key, TB("cocoon/v4/welcome-auth", v, room_id, invite_id, transcript_hash))`, proving the committer holds `invite_secret`.
3. **Removed Participants & Anti-DoS**:
   - Removed members receive **no** `SealedKeyWrap` and cannot decrypt `new_epoch_secret` or `sealed_commit_ct_b64` (cannot see the new roster, new prekeys, or future messages).
   - `sealed_notice_b64` (encrypted under `prev_epoch`'s `metadata_key`) carries a Host `ML-DSA-87`-signed `MemberRemoved` notice (`cocoon/v4/commit-removal-notice`). A removed member wipes local state **only** after verifying Host's pinned signature, so a malicious relay or insider cannot DoS honest members with bogus wraps.
4. **Explicit Termination**: `key_wraps` is empty and `sealed_commit_ct_b64` is encrypted under `HKDF-SHA-384(prev_metadata_key, room_id || next_epoch, "cocoon/v4/commit-terminate-seal-key")`.

### 3.3 Sealed-Sender Messages, Individual Auth, Consistency & Forward Secrecy
- **Immediate `epoch_secret` zeroization**: `install_epoch` derives one-way `next_epoch_chaining_secret`, `metadata_key`, and per-member `SenderChain`s (`MAX_GROUP_SKIP = 64`, `MAX_GROUP_TOTAL_SKIPPED = 256`), then immediately zeroizes raw `epoch_secret`.
- **Sealed-sender `RoomMessageEnvelope`**: Outer JSON exposes only `{ v, room_routing_token, epoch, expires_at_ms, header_nonce_b64, sealed_header_b64, nonce_b64, ct_b64 }`. `sealed_header` encrypts `{ sender_member_id, seq, sender_sig_b64 }` under `metadata_key`. `sender_sig_b64` is verified by `ML-DSA-87` against the pinned roster key **before** advancing `SenderChain`.
- **Deniability trade-off**: Per-message `ML-DSA-87` signatures provide `O(1)` unforgeability against authorized malicious insiders at the cost of sacrificing cryptographic deniability against participants who archive signed transcripts.
- **Host-Serialized Prekey Rotation & Fork Detection**: Non-host members rotate spent prekeys via signed `PrekeyUpdate` envelopes; Host coalesces concurrent updates into a single PCS `rekey_room` commit. Participants exchange signed `EpochConfirm { epoch, transcript_hash_hex, roster_fingerprint }`; observing conflicting signed commits for the same epoch or a conflicting `EpochConfirm` triggers `CocoonError::ForkDetected` and fail-closed `Lock session`. Missing commits (`got > current`) surface an explicit out-of-sync warning.

### 3.4 COCOON Drop Streaming File Exchange (`crates/cocoon-core/src/transfer.rs`)
- Signed `FileOffer` (filename sanitized via `sanitize_filename`) -> explicit recipient `FileAccept` -> sender wraps independent 256-bit `transfer_key` strictly to accepting recipient's `(X25519, ML-KEM-1024)` prekey (`FileKeyGrant`).
- `64 KiB` chunks (`4..256 KiB` bounds), per-chunk `HKDF-SHA-384(transfer_key, transfer_id || chunk_index)` key, `XChaCha20-Poly1305` AAD binding room/epoch/sender/transfer/index/totals/finality, incremental `SHA-384` checked before `Transfer complete`.
- **Membership removal exclusion**: Any `RemoveMember`, `Leave`, or `Terminate` commit immediately wipes active `senders` and `receivers` in WASM and aborts JS streaming runtimes for both host and non-host participants. Previously downloaded bytes/keys cannot be remotely recalled.

### 3.5 Encrypted `.cocoon` Archives (`crates/cocoon-core/src/archive.rs`)
`format: "cocoon-archive-v4"`, `v: 4`. Generates an independent random 256-bit `archive_key`, wrapped via bounded `Argon2id` or a 256-bit recovery secret. Never exports live session/identity/ratchet keys. `"Start a new room from this conversation"` creates a brand-new room with fresh keys and keeps selected archived messages strictly local.

---

## 4. Relay Wire Contract & Independent Interoperability

A compatible relay implements WebSocket `/ws` JSON frames (`ClientFrame` / `ServerFrame` in `crates/cocoon-relay/src/state.rs`):
- `ClientFrame`: `create_room`, `register_invite`, `join_request`, `subscribe_room`, `room_commit`, `room_msg`, `room_chunk`, `room_signal`, `leave_room`.
- `ServerFrame`: `hello`, `room_ready`, `invite_registered`, `join_request`, `room_commit`, `room_msg`, `room_chunk`, `room_signal`, `room_expired`, `slot_count`, `err`.
- **Mandatory Relay Limits (reference defaults)**: `max_frame_bytes = 512 KiB`, `max_connections = 2048`, `max_conns_per_ip = 32`, `max_rooms = 512`, `max_room_members = 64`, `max_room_queue_bytes = 2 MiB`, `max_global_queue_bytes = 32 MiB`, `max_room_ttl_ms = 7 days`, chat rate `30/s` (burst `60`), chunk rate `400/s` (burst `128`, **never queued in RAM**), active expiration sweeper, zero conversation logging, and `trust_loopback_proxy = false` by default.

### Deterministic Interoperability Test Vectors (`cargo test deterministic_interoperability_kat_vectors`)
Using fixed test inputs:
- `room_id = 0123456789abcdef1032547698badcfe`
- `invite_id = aabbccdd11223344`
- `invite_secret = 5a * 32`
- `single_use = true`, `expires_at_ms = 1800000000000`
- `encode_fragment_token()` produces an exact 88-character base64url string decoding identically back to `InviteCapability`.
- `derive_room_routing_token(&room_id)` produces a deterministic 64-char hex string matching `cap.room_routing_token()`.
- `derive_wrap_recipient_tag(&room_id, 2, "member-kat-1", 42)` produces a 16-byte base64 tag strictly distinct from epoch `3`.
- Primitive KATs (`kat_deterministic_primitives_and_crc`): CRC-16/CCITT-FALSE(`"123456789"`) = `0x29B1`, deterministic FIPS 204 `ML-DSA-87` (`seed = 0x11*32`), deterministic FIPS 203 `ML-KEM-1024` (`seed = 0x22*64`, `rand = 0x33*32`).

---

## 5. Formal Verification Scope & Assumptions (`docs/formal/cocoon_v4.pv`)

Machine-checked with **ProVerif 2.05** (reproducibly executed in GitHub CI; verbatim output in `docs/formal/proverif-output.txt`):
- **8/8 security queries proved `TRUE`** (`attacker_p1` full Phase 1 compromise):
  1. `msg_epoch2_fs` — within-epoch & post-rotation cross-epoch forward secrecy even when ALL currently retained secrets of BOTH Host and Bob (`host_sk`, `bob_sk`, `host_kem_sk`, `bob_kem_sk2`, current chains, distinct skipped key, `meta_k2`, `next_chain2`, `meta_k3`, `next_chain3`, `drop_key`) are leaked in Phase 1 while recorded Phase 0 ciphertexts & wraps exist.
  2. `msg_pcs_recovered` — post-compromise recovery after temporary compromise of all Epoch 2 secrets + Bob's spent `bob_kem_sk1`.
  3. `room_name_secret` — `SealedRoomCommit` metadata confidentiality against a malicious relay.
  4. `msg_after_eve_removal` — post-removal confidentiality against evicted malicious insider `Eve`.
  5. `epoch3_roster_secret` — post-removal `SealedRoomCommit` roster confidentiality against evicted `Eve` (who held `meta_k2` & `next_chain2`).
  6. `drop_file_for_bob` — COCOON Drop chunk confidentiality against active malicious insider `Eve`.
  7. `inj-event(JoinerAccepted) ==> inj-event(HostAdmitted)` — injective inviter-authenticated Welcome agreement.
  8. `event(RecvAuthMsg) ==> event(SenderSentMsg)` — individual sender authentication against malicious insider `Eve`.
- **5/5 reachability sanity checks proved `FALSE` (= reachable, non-vacuous)**.

**Explicit Formal Model Boundaries:**
- Assumes idealized symbolic cryptography (Dolev-Yao). Does **not** prove Rust/WASM memory safety, side-channel resistance, or endpoint integrity.
- **Pre-rotation recipient prekey window**: Before a recipient's automatic `PrekeyUpdate` + Host rekey (~250–700 ms) promotes `pending_prekey` and zeroizes spent `bob_kem_sk1`, compromising that recipient's RAM alongside recorded `wrapped_e2` permits recovering that epoch.
- **Long-lived signing key compromise**: Compromising a participant's room-scoped `ML-DSA-87` signing key allows impersonation inside that room until a new room/identity is created.
- **Relay partition / denial of delivery**: A malicious relay can always drop packets or permanently isolate two subsets of participants; `EpochConfirm` detects conflicting views once any cross-message is observed and surfaces epoch-gap warnings on missed commits, but cannot guarantee availability or universal partition detection under total network isolation.

---

## 6. Verified Security Findings Resolved (v3 -> v4 -> Final RC)

| Finding | Severity | Resolution |
| :--- | :--- | :--- |
| Static `X25519`/`ML-KEM` identity keys reused in v3 (no handshake FS / PCS) | Critical | Separated `ML-DSA-87` identity from rotating `EphemeralPrekey` + per-epoch Hybrid KEM wraps |
| `RoomCommit` exposed `room_name`, raw `room_id`, `roster`, display names, member IDs & public keys to relay (`8d54e8c`) | Critical | Encrypted `SealedRoomCommit` with anonymous per-epoch `recipient_tag`, non-circular sealing, and signed `MemberRemoved` notice; verified `0` leaks across `200` live frames |
| Shared-epoch group messages lacked individual sender auth (`c22b101`) | Critical | Per-message `ML-DSA-87` signatures inside `metadata_key`-encrypted sealed headers verified before advancing `SenderChain` |
| Unauthenticated Welcome commits & unconstrained `Rekey` mutations (`c22b101`) | Critical | Constant-time `welcome_auth_b64` HMAC + Host-serialized commits + exact per-action roster diffs + `EpochConfirm` & `ForkDetected` |
| 2-party `RemoveMember` with empty `key_wraps` misrouted to `Terminate` decrypt path | High | `apply_commit` falls through to Host-signed `CommitNotice::MemberRemoved` check when zero-wrap commit is not `Terminate` |
| Concurrent joiners lost `WasmPendingJoin` if another joiner's commit arrived first | Medium | Added `PendingRoomJoin::matches_commit` check before consuming `self.inner` in `WasmPendingJoin::complete_join` |
| `verify_release_manifest_with_floor` unused by CLI (`8d54e8c`) | High | Wired `--verify-key`, `--expect-version`, `--expect-target`, `--min-build-time`, required-asset checks, and explicit integrity vs. authenticity messaging |
| Unexercised research crypto/mesh code in production WASM & relay binaries | Medium | Gated `ratchet`/`lora`/`mesh`/`vault`/`pbkdf2` behind `extras` (`default-features = false` in both `cocoon-wasm` and `cocoon-relay`) |

---

## 7. Explicit Threat Model Limitations

- **Compromised endpoints, malware, & malicious browser extensions**: Out of protocol scope.
- **Participant screenshots / manual copying**: Authorized recipients can record messages they can read.
- **OS & browser memory retention**: Rust `zeroize` overwrites WASM linear memory on wipe, but browser DOM/JS GC buffers and OS swap files cannot be guaranteed erased by a web app.
- **Traffic analysis**: Relays and network observers still see IP addresses, connection identifiers, opaque `routing_token`, `epoch`, `expires_at_ms`, `key_wraps.len()`, `terminate` flag, timing, padded message bucket sizes, and file transfer volume. COCOON is not an onion-routing anonymity network.
- **Code delivery trust**: Loading COCOON from a remote website trusts that host's served JS/WASM for that load; use an independently verified portable distribution (`docs/RELEASE-SIGNING.md`) for higher assurance.
- **No independent external audit**: Independent third-party cryptographic and implementation review remains a prerequisite for high-assurance production claims.
