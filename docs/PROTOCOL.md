# COCOON v4 — Cryptographic Specification, Audit Resolution & Threat Model

## 1. Architecture Summary

COCOON v4 replaces the legacy JavaScript cryptographic implementation and Node.js relay with a unified **Rust + WebAssembly** architecture:

- **`crates/cocoon-core`**: Pure-Rust (`#![forbid(unsafe_code)]`) protocol and cryptographic engine built on audited RustCrypto FIPS 203/204 crates (`ml-kem 0.3.7`, `ml-dsa 0.1.3`, `x25519-dalek 3.0.0`, `chacha20poly1305 0.11.0`, `argon2 0.6.0`, `hkdf 0.13.0`, `sha2 0.11.3`, `sha3 0.12.0`, `zeroize 1.9.2`, `subtle 2.6.1`).
- **`crates/cocoon-wasm`**: `wasm-bindgen` wrapper compiled to `wasm32-unknown-unknown`. All secret keys, ratchet states, and group epoch secrets live exclusively inside WASM linear memory behind opaque handles implementing `Drop` + `Zeroize`; raw secret key material never enters the JavaScript heap.
- **`crates/cocoon-relay`**: Single-executable zero-knowledge Rust relay (Axum + Tokio) enforcing opaque routing tokens, active background room expiration, global/per-IP connection and memory caps, zero PII logging, and strict HTTP security headers.

---

## 2. Cryptographic Primitives & Protocol Construction

Suite identifier: `cocoon-v4/X25519+ML-KEM-1024/ML-DSA-87/XChaCha20-Poly1305/HKDF-SHA-384`.

| Role | Primitive | Standard / Notes |
| :--- | :--- | :--- |
| Identity & Commit Signing | `ML-DSA-87` | NIST FIPS 204, hedged signing, native FIPS 204 `ctx` domain separation |
| Hybrid Key Encapsulation | `X25519 + ML-KEM-1024` | RFC 7748 + NIST FIPS 203, combined via X-Wing-style `SHA3-256` combiner with contributory low-order rejection |
| Message AEAD | `XChaCha20-Poly1305` | 192-bit random nonces, canonical length-prefixed binary AAD |
| Key Derivation & MAC | `HKDF-SHA-384` / `HMAC-SHA-384` | Domain-separated info labels; constant-time MAC verification (`subtle`) |
| Archive Passphrase KDF | `Argon2id` (`argon2 0.6.0`) | Default `32 MiB`, `t=3`, `p=1`; strict parse bounds (`16..128 MiB`, `t=2..10`, `p=1..4`) |
| Traffic Size Padding | Bucket Padding | `[u32_be len][plaintext][csprng_pad]` rounded to `256 B .. 512 KiB` powers of two before AEAD |

### 2.1 Production Protocol Boundary: Group Rooms vs. 1:1 Triple Ratchet
COCOON strictly distinguishes which cryptographic construction runs in production browser sessions:
- **Production Browser Group Rooms (`crates/cocoon-core/src/room.rs`)**: Uses Authenticated Group Epoch KEM (`X25519 + ML-KEM-1024` per-member wraps) + immediate `epoch_secret` zeroization + per-sender forward-secret `HKDF-SHA-384` chains + sealed-sender `metadata_key` headers + **per-message individual `ML-DSA-87` sender signatures** + automatic joiner prekey rotation (`needs_prekey_rotation` → `rekey_room`).
- **Direct 1:1 `TripleRatchetSession` (`crates/cocoon-core/src/ratchet.rs`)**: Implemented in `cocoon-core` (Symmetric `HKDF-SHA-384` + per-turn `X25519` DH + Sparse `ML-KEM-1024` PQ ratchet every 6 turns) and verified by Rust KATs and the Advanced Inspector WASM self-test; **not** advertised as the group-room wire transport.

### 2.2 Disposable Encrypted Group Rooms (`crates/cocoon-core/src/room.rs`)
- **Compact URL-Fragment Invite Capabilities (`66 B` binary / `88 chars` base64url)**: Encodes `(v, single_use_flag, room_id[16], invite_id[8], invite_secret[32], expires_at_ms)` strictly inside `#room=<token>`. The client scrubs the fragment from `window.history` immediately on load.
  - Relay routing uses opaque `room_routing_token = SHA-384("cocoon/v4/room-routing-token" || room_id)[..32]`.
  - Relay invite enforcement uses opaque `invite_auth_token = SHA-384("cocoon/v4/invite-auth-token" || room_id || invite_id || invite_secret)[..32]` so the relay can enforce single-use and expiration without learning `invite_secret`.
  - Join requests (`SignedKeyPackage`) are AEAD-encrypted under `HKDF-SHA-384(invite_secret, room_id || invite_id)`.
  - **Inviter-Authenticated Welcome (`welcome_auth_b64`)**: Host binds `HMAC-SHA-384(invite_aead_key, "cocoon/v4/welcome-auth" || room_id || invite_id || transcript_hash)` to every `AddMember` Welcome commit; joiners verify it in constant time in `PendingRoomJoin::complete_join`, preventing a malicious relay or outsider without `invite_secret` from spoofing a room welcome.
- **Individual Group Sender Authentication & Sealed-Sender Headers**:
  - `RoomMessageEnvelope` carries only `{ v, room_routing_token, epoch, expires_at_ms, header_nonce_b64, sealed_header_b64, nonce_b64, ct_b64 }` — hiding `sender_member_id` and `seq` from the relay.
  - `sealed_header` (`{ sender_member_id, seq, sender_sig_b64 }`) is AEAD-encrypted under epoch `metadata_key` (`HKDF-SHA-384(epoch_secret, th, "cocoon/v4/room-meta-key")`).
  - `sender_sig_b64` is an **individual `ML-DSA-87` signature** (context `cocoon/v4/room-msg-sig`) over `(v, suite, room_id, th, epoch, sender_member_id, seq, expires_at_ms, nonce, ct)`, verified against the pinned roster `dsa_pub` **before** advancing `SenderChain`. Malicious authorized members cannot impersonate other members, forge renames, or corrupt receive chains.
  - **Explicit trade-off**: Per-message `ML-DSA-87` signatures provide `O(1)` post-quantum unforgeability against malicious group members (~4.5 ms roundtrip, ~6.2 KiB b64 signature) while sacrificing cryptographic deniability against participants who retain transcripts; pairwise deniable MACs would require `O(N^2)` pairwise rekeying.
- **Within-Epoch Forward Secrecy & Recipient Prekey Rotation**:
  - Raw `epoch_secret` is **immediately zeroized** inside `install_epoch` after deriving `metadata_key`, `next_epoch_chaining_secret` (one-way), and initial `SenderChain`s — mid-epoch RAM compromise cannot re-derive spent `seq < next_seq` keys.
  - Non-committing members set `needs_prekey_rotation = true` whenever their `local_prekey` unwraps an epoch commit and automatically rotate & zeroize their spent prekey via `rekey_room`, protecting historical epoch wraps and restoring PCS.
- **Strict Commit Invariants**: `apply_commit` enforces single-step `epoch == self.epoch + 1`, immutable `host_member_id`, non-increasing `expires_at_ms`, exact per-action roster diffs (preventing non-host `Rekey` commits from adding/removing members or mutating other members' prekeys), cryptographic removal exclusion, and protocol-level expiration.

### 2.3 COCOON Drop — Bounded-Memory Streaming File Exchange (`crates/cocoon-core/src/transfer.rs`)
- **Explicit Approval & Independent Transfer Keys**: Senders transmit a signed `FileOffer` (filename sanitized via `sanitize_filename` against path traversal, NUL/control chars, Unicode BiDi overrides, and Windows reserved device names). Only after a recipient sends signed `FileAccept`, the sender wraps an independent random 256-bit `transfer_key` specifically to that recipient's `(X25519, ML-KEM-1024)` prekey (`FileKeyGrant`). Removed or non-accepting members never receive `transfer_key`.
- **Streaming Chunk AEAD (`64 KiB` default, `4..256 KiB` bounds)**: Each chunk derives a unique `HKDF-SHA-384(transfer_key, transfer_id || chunk_index)` key, encrypts with `XChaCha20-Poly1305` (AAD binding version, room ID, epoch, sender ID, transfer ID, chunk index, total chunks, total bytes, finality flag, and chunk length), and updates an incremental `SHA-384` digest. Receivers verify sequential order, replay, truncation, and constant-time full-file `SHA-384` before showing `Transfer complete`.
- **Relay Zero-Accumulation & Separate Budget**: `cocoon-relay` forwards `room_chunk` frames under an independent token bucket (`400/s`, burst `128`) without ever queueing chunks in room memory or writing to disk; filenames, MIME types, contents, and digests never appear on the relay wire (volume and timing remain observable).
- **External References**: `https://`, `http://`, and `magnet:?` URIs stay ordinary encrypted chat text, are never auto-fetched or auto-invoked, and require explicit user confirmation noting external resources/BitTorrent sit outside COCOON's privacy boundary.

### 2.4 Honest Relay Attestation (`crates/cocoon-core/src/attestation.rs`)
COCOON strictly separates three attestation states and never displays a verified hardware TEE badge unless every check succeeds:
1. `SOFTWARE_SELF_SIGNED`: Relay signed the live challenge + binary SHA-384 with its ephemeral `ML-DSA-87` key. Supports TOFU key pinning only.
2. `HARDWARE_REPORT_UNVERIFIED_CHAIN`: Relay supplied a structurally valid AMD SEV-SNP v2+ binary report (`>=1184 B`, `DEBUG=0`, `report_data == SHA-384(challenge || dsa_pub || kem_pub)`), but no manufacturer VCEK/ARK root-of-trust verifier or pinned measurement was configured.
3. `HARDWARE_TEE_VERIFIED`: Returned **only** when report structure, `DEBUG=0`, challenge-bound `report_data`, expected workload measurement, AND manufacturer-rooted certificate/signature verification all succeed.

### 2.4 Encrypted `.cocoon` Conversation Archives (`crates/cocoon-core/src/archive.rs`)
Conversations remain disposable by default, with optional client-side encrypted export (`format: "cocoon-archive-v4"`, `v: 4`):
- **Independent Archive Key**: Each export generates a fresh random 256-bit `archive_key` inside WASM linear memory. Live room keys, identity keys, and ratchet state are **never** exported.
- **Key Wrapping Modes**:
  1. `argon2id`: Wraps `archive_key` with `XChaCha20-Poly1305` under a key derived by `Argon2id` (`32 MiB`, `t=3`, `p=1`, random 16-byte salt). Untrusted archive headers are bounded (`16 MiB <= m <= 128 MiB`, `2 <= t <= 10`, `1 <= p <= 4`, archive `<= 16 MiB`) to prevent KDF memory-bomb DoS.
  2. `recovery-secret`: Wraps `archive_key` under `HKDF-SHA-384(secret_256bit, salt, "cocoon/v4/archive-recovery-wrap")` using a randomly generated 256-bit secret formatted in 8-hex-char groups.
- **Zero Cleartext Conversation Metadata**: Room name, participant names, timestamps, messages, and attachments are serialized, bucket-padded, and encrypted inside `payload_ct` with canonical AAD binding `(format, v, mode, kdf_params, salt, wrap_nonce, wrapped_key, payload_nonce)`. Only cryptographic framing parameters appear outside the ciphertext.
- **Offline Read-Only Viewer**: Archives decrypt entirely locally inside WASM without network requests, automatic media/link fetches, or developer key-recovery paths.

### 2.5 Transport Privacy Policy & Minimal VPS Hosting
- **Two Connection Modes**:
  - `Hide my IP from other participants` (default): WebSocket relay only; zero direct WebRTC dialing and zero third-party STUN requests.
  - `Automatic connection`: Relay rendezvous plus optional direct WebRTC DataChannel (still zero hardcoded third-party STUN servers; direct peers see each other's network address).
- **Minimal Hosting (`deploy/`)**: Caddy (automatic HTTPS, `log { output discard }`, HSTS) reverse-proxying to a non-root, read-only `cocoon-relay` process (`deploy/docker-compose.vps.yml` and `deploy/cocoon-relay.service`). Zero database, zero conversation logs, and zero privileged decryption path.
- **Signed Release Authenticity (`crates/cocoon-core/src/signing.rs`, `crates/cocoon-relay/src/verify.rs`)**:
  - Offline key generation (`--keygen-release <seed.key> <pub.key>`) and offline manifest signing (`--sign-release <dir> <seed.key>`) produce `RELEASE-MANIFEST.sig.json` signed with NIST FIPS 204 `ML-DSA-87` (`cocoon/v4/release-manifest`). Production hosting servers never hold the signing seed.
  - Launching with `--verify-key <pub.key>` (an independently obtained public verification key) verifies the `ML-DSA-87` signature, rejects any symlink inside the bundle (`symlink_metadata`), enforces canonical path containment, checks exact file sizes and SHA-256 digests, and **fails closed** if any unexpected executable, script, or web asset (`.exe`, `.dll`, `.js`, `.wasm`, `.html`, `.sh`, `.bat`, etc.) exists outside the signed manifest.
- **Local Session Lock**: Room-level `Lock session` (and automatic fail-closed trigger on verified relay pin mismatch or identity substitution/downgrade) immediately disconnects transports, stops reconnect timers, cancels active file transfers, revokes active object URLs, clears conversation state, and frees/zeroizes WASM handles. No remote developer kill switch exists.
- **Host-Serialized Commits, `PrekeyUpdate`, & Equivocation Fork Detection**: Non-host members rotate ephemeral prekeys via encrypted, ML-DSA-87 signed `RoomAppPayload::PrekeyUpdate` messages rather than racing the Host on epoch numbers, eliminating concurrent rekey storms. The Host sequences all epoch commits (`AddMember`, `RemoveMember`, `Rekey`, `Terminate`); `apply_commit` tracks observed `(epoch -> transcript_hash)` pairs and returns `CocoonError::ForkDetected` (triggering fail-closed local session lock) if two validly signed commits with different transcript hashes are ever observed for the same epoch.
- **Formal Protocol Model (`docs/formal/cocoon_v4.pv`, output in `docs/formal/proverif-output.txt`)**: Machine-executed with **ProVerif 2.05** in WSL2 Ubuntu under a full Dolev-Yao network/relay adversary, a malicious authorized 3rd participant (`Eve` holding `epoch_secret2`, `meta_k2`, `next_chain2`), and `phase 1` mid-epoch RAM compromise of retained state. **All 5 queries proved TRUE**:
  1. `not attacker_p1(msg_epoch2_fs[])` — within-epoch forward secrecy after `epoch_secret2` zeroization.
  2. `not attacker_p1(msg_after_eve_removal[])` — post-removal confidentiality against evicted insider `Eve`.
  3. `not attacker_p1(drop_file_for_bob[])` — COCOON Drop `FileKeyGrant` secrecy against authorized insider `Eve`.
  4. `inj-event(JoinerAccepted(...)) ==> inj-event(HostAdmitted(...))` — injective inviter-authenticated Welcome agreement.
  5. `event(RecvAuthMsg(...)) ==> event(SenderSentMsg(...))` — individual sender authentication against malicious insider `Eve`.
  *Scope boundary*: ProVerif assumes idealized symbolic cryptography and does not prove Rust/WASM implementation memory safety, side-channel resistance, or endpoint security.
- **Reverse-Proxy-Aware Relay Rate Limiting**: `cocoon-relay` defaults to `trust_loopback_proxy = false` (ignoring arbitrary `X-Forwarded-For`/`X-Real-IP` headers). Behind a trusted loopback reverse proxy (e.g., Caddy in `deploy/`), setting `COCOON_TRUST_LOOPBACK_PROXY=1` resolves client IPs only when the peer socket is loopback.

---

## 3. Verified Security Audit Findings from COCOON v3 & Resolutions

| Finding in COCOON v3 | Severity | Resolution in COCOON v4 |
| :--- | :--- | :--- |
| Static `X25519` + `ML-KEM-1024` identity keys reused for all handshakes & rekeys (zero handshake FS, no real PCS) | Critical | Separated `ML-DSA-87` identity from rotating `EphemeralPrekey` + Triple Ratchet (DH + Sparse PQ) and per-epoch Group KEM wraps |
| `HARDWARE_TEE` badge trusted arbitrary bytes + relay's own self-signed signature | High | Strict AMD SEV-SNP binary parser + `DEBUG=0` + `report_data` challenge binding + explicit trust-level separation (never fakes TEE) |
| Global `peers` directory, `lookup` by username, plaintext `from`/`to` headers, unbounded relay maps (OOM DoS) | High | Removed global presence/lookup; opaque 32B room routing tokens; strict global/per-IP connection & queue caps; active TTL sweeper |
| Hardcoded Google STUN servers (`stun.l.google.com`) + silent automatic WebRTC dialing leaking user IP | Medium | Default **Relay-Only Privacy Mode**; zero hardcoded third-party STUN servers |
| Missing CSP, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, and path-traversal prefix check | High | Strict CSP (`'wasm-unsafe-eval'`, zero inline scripts/styles), full security headers, `std::fs::canonicalize` containment |
| Invite QR code encoded non-functional stub URI instead of working invite | Medium | 88-char compact `#room=` fragment capability fits in a scannable QR code and joins in 1 click |
| Duplicated JS crypto across client & server; secrets lived in JS GC heap | Medium | Single shared Rust core (`cocoon-core`) compiled to WASM (linear memory + `ZeroizeOnDrop`) and native relay |
| `EphemeralPrekey::key_id` (`u64`) exceeded JS `Number.MAX_SAFE_INTEGER` in `2da239f`, silently rounding low bits across JSON and breaking `ML-DSA-87` commit verification in browsers | Critical | Masked `key_id` to 52 bits (`& 0x000F_FFFF_FFFF_FFFF`) in `crates/cocoon-core/src/identity.rs`; covered by WASM Vitest regression and live WS delivery benchmark |
| Shared-epoch group messages in `c22b101` lacked individual sender signatures (malicious authorized member could forge messages/renames or corrupt receive chains) | Critical | Added per-message `ML-DSA-87` sender signatures verified BEFORE advancing `SenderChain`, wrapped inside epoch-encrypted sealed-sender headers (`room.rs`) |
| Retained `epoch_secret` in `RoomSession` allowed mid-epoch RAM compromise to re-derive earlier `seq=0..n` sender chains; non-committing members never rotated `local_prekey` | High | Immediately zeroize raw `epoch_secret` after deriving one-way `next_epoch_chaining_secret`, `metadata_key`, and `SenderChain`s; track `needs_prekey_rotation` and auto-rotate joiner prekeys |
| `apply_commit` did not enforce roster/host/TTL invariants on `Rekey` commits; `complete_join` did not authenticate Welcome commit against `invite_secret` | Critical | Enforced strict `epoch == prev + 1`, immutable `host_member_id`, non-increasing `expires_at_ms`, exact per-action roster diffs, and constant-time `welcome_auth_b64` HMAC verification |

---

## 4. Threat Model & Explicit Limitations

### Protected Against
- **Passive & active network adversaries / Harvest-Now-Decrypt-Later**: Hybrid `X25519 + ML-KEM-1024` key exchange, `ML-DSA-87` authentication, bucket padding, and forward-secret per-message ratchets.
- **Honest-but-curious or malicious relay operators**: Relay cannot decrypt messages, join requests, display names, or group keys, and cannot forge commits or substitute identities without breaking `ML-DSA-87` verification or key pinning.
- **Replay, downgrade, key-substitution, and removed-member eavesdropping**: Strict version/suite checks, canonical transcripts, sequence/epoch replay rejection, and cryptographic rekeying on removal.
- **Unintended browser persistence**: RAM-only by default (zero `sessionStorage` or `IndexedDB` writes; `localStorage` stores at most a single non-identifying `cocoon_tour_v4=done` boolean flag when the first-use tour is dismissed); URL fragments scrubbed immediately.

### Explicit Limitations (Not Solved by Protocol Alone)
- **Compromised endpoints & malicious browser extensions**: Malware, keyloggers, OS screen capture, or privileged browser extensions with DOM/memory read access can observe plaintext on an endpoint.
- **Participant screenshots or manual forwarding**: Authorized participants can copy or photograph messages they can read.
- **Operating-system & browser memory management**: Although Rust `zeroize` deterministically overwrites WASM linear memory on drop/leave/expiration, browser JS/DOM rendering buffers, GPU textures, or OS swap/hibernation files cannot be guaranteed wiped by a web application.
- **Global traffic-analysis adversary**: Bucket padding and opaque room tokens reduce message-size and identity correlation, but a global passive observer monitoring both endpoints and the relay can still perform timing and volume correlation. COCOON does not provide Tor-style onion routing.
- **Browser-delivered JavaScript trust**: Users loading COCOON from a remote website must trust that host's served assets for that load; use the verified offline portable bundle (`dist-portable/` + `SHA256SUMS.txt`) when higher assurance is required.
- **Formal verification & independent audit**: The symbolic protocol model in `docs/formal/cocoon_v4.pv` has been machine-checked with ProVerif 2.05 (`5/5` queries TRUE; see `docs/formal/proverif-output.txt`), and core state-machine invariants are backed by 22 automated Rust/WASM adversarial tests. However, symbolic formal verification is **not** proof that the Rust/WASM implementation is vulnerability-free, and COCOON has **not** undergone an independent third-party cryptographic audit.
