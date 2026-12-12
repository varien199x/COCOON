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

### 2.1 Separated Keys & Triple Ratchet (`crates/cocoon-core/src/ratchet.rs`)
- **Authentication vs. Encryption Separation**: `IdentityKeypair` holds only `ML-DSA-87`. Encryption uses fresh `EphemeralPrekey` (`X25519 + ML-KEM-1024`) signed with explicit `v`, `suite`, `scope_id`, `member_id`, `key_id`, `created_at_ms`, and `expires_at_ms`.
- **Authenticated Key Confirmation & Tie-Breaking**: Both `HandshakeInit` and `HandshakeAck` carry `ML-DSA-87` signatures over canonical transcripts and constant-time `HMAC-SHA-384` confirmation tags verified before state commit. Simultaneous handshakes use deterministic lexicographical `member_id` priority.
- **Triple Ratchet**:
  1. Per-message symmetric `HKDF-SHA-384` chain ratchet with bounded skipped keys (`MAX_SKIP_PER_CHAIN = 64`, `MAX_TOTAL_SKIPPED_KEYS = 256`) and speculative AEAD verification (tampered frames never mutate state).
  2. Per-turn classical `X25519` DH ratchet (lazy send-ratchet advancement keeps both peers in exact root-key lockstep).
  3. Automatic **Sparse Post-Quantum `ML-KEM-1024` Ratchet** (inspired by Signal SPQR): every `PQ_REKEY_TURN_INTERVAL` (6) turns or on manual trigger, a peer advertises a fresh ephemeral `ML-KEM-1024` encapsulation key in the authenticated header; the partner encapsulates on reply and both mix the fresh PQ secret into `root_key`, zeroizing spent decapsulation keys.

### 2.2 Disposable Encrypted Group Rooms (`crates/cocoon-core/src/room.rs`)
- **Compact URL-Fragment Invite Capabilities (`66 B` binary / `88 chars` base64url)**: Encodes `(v, single_use_flag, room_id[16], invite_id[8], invite_secret[32], expires_at_ms)` strictly inside `#room=<token>`. The client scrubs the fragment from `window.history` immediately on load.
  - Relay routing uses opaque `room_routing_token = SHA-384("cocoon/v4/room-routing-token" || room_id)[..32]`.
  - Relay invite enforcement uses opaque `invite_auth_token = SHA-384("cocoon/v4/invite-auth-token" || room_id || invite_id || invite_secret)[..32]` so the relay can enforce single-use and expiration without learning `invite_secret`.
  - Join requests (`SignedKeyPackage`) are AEAD-encrypted under `HKDF-SHA-384(invite_secret, room_id || invite_id)` so the relay never sees joiner public keys or display names.
- **Authenticated Group Epoch Commits (MLS-inspired)**:
  - No permanent shared room key. Every join, removal, or PCS rekey advances `epoch -> epoch + 1`, derives `new_epoch_secret = HKDF-SHA-384(prev_epoch_secret || fresh_32B_entropy, prev_transcript_hash)`, wraps `new_epoch_secret` individually to each remaining active member via `X25519 + ML-KEM-1024` + `XChaCha20-Poly1305`, and signs the full roster + wraps + `expires_at_ms` with `ML-DSA-87`.
  - **No history for new joiners**: Joiners only receive `epoch_secret` for their join epoch onward.
  - **Cryptographic exclusion**: Removed members receive no wrap in the new epoch; remaining members rotate keys and reject all frames from removed members or stale epochs.
  - **Protocol-level expiration & explicit termination**: `expires_at_ms` is bound in every commit and message AAD. Both WASM clients and the relay's background sweeper independently enforce expiration and wipe state.

### 2.3 Honest Relay Attestation (`crates/cocoon-core/src/attestation.rs`)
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
- **Portable Integrity Verification**: Launching `cocoon-relay --verify` verifies every file in `SHA256SUMS.txt` before binding loopback `127.0.0.1` and fails closed (exit code `2`) on any mismatch. Note: verifying against a local `SHA256SUMS.txt` detects accidental corruption or partial tampering; stronger supply-chain assurance requires checking release signatures/checksums against an independently obtained trust root.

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
- **Formal verification**: Core state-machine invariants are backed by deterministic KATs, adversarial simulations, and parser fuzzing, but have **not** undergone independent third-party audit or machine-checked Tamarin/ProVerif formal proof.
