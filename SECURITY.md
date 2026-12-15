# Security Policy & Independent Reproducibility

## Reporting a Vulnerability

Do not open a public GitHub issue for unpatched cryptographic, authentication, or relay DoS vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories at:
**https://github.com/varien199x/COCOON/security/advisories/new**

Include reproduction steps, affected commit hash, and (where possible) a failing Rust unit test or ProVerif counterexample.

## Architectural Security Invariant

COCOON encrypts conversations and files on participants' devices. Compatible relays forward ciphertext without receiving conversation decryption keys. COCOON requires no accounts or centrally operated service. Network infrastructure can still observe connection metadata, including IP addresses, timing, and traffic volume.

Any behavior that requires trusting a relay operator with plaintext confidentiality or room decryption keys is a security bug.

## v4.1 Hardening Highlights

- **Host-bound, default-single-use invitations (`InviteCapabilityV41`)**: Every v4.1 invite commits `host_member_id`, `host_dsa_key_fingerprint`, `remaining_uses` (default `1`), and an `ML-DSA-87` host signature; relays consume invites atomically before join fan-out and return structured `INVITE_CONSUMED` / `INVITE_REVOKED` errors.
- **Fork-readable authenticated `EpochConfirmV41`**: Uses a stable room confirmation channel (`HKDF-SHA-384(room_id, "cocoon/v4.1/epoch-confirm", sender_member_id)`) with normative signature-before-decrypt verification so forked peers can always detect conflicting transcripts/rosters and fail closed (`ROOM_FORK` + secret wipe).
- **Client-challenge relay attestation v4.1**: Every WebSocket connection runs `ChallengeReady` -> `AttestChallenge` (client-generated 128-bit nonce) -> `Hello` with an `ML-DSA-87` quote bound to `conn_id`, `relay_protocol_version`, `relay_instance_id`, `relay_public_identity`, `client_nonce`, and timestamp. Relays enforce single-use challenge caching and never accept unattested room frames.
- **Trusted-proxy CIDR allowlisting**: Relays behind reverse proxies or Docker networks evaluate `X-Forwarded-For` right-to-left skipping only explicitly configured `COCOON_TRUSTED_PROXY_CIDRS` (default loopback + RFC 1918 private ranges when `COCOON_TRUST_LOOPBACK_PROXY=1`), ignoring untrusted `X-Real-IP` headers.
- **Structured cross-runtime errors & complete secret wiping**: All Rust/WASM errors cross the boundary with deterministic `CocoonError` codes (`ROOM_FORK`, `STALE_EPOCH`, `MEMBER_REMOVED`, `INVITE_CONSUMED`, `INVITE_REVOKED`, `INVALID_INVITE_HOST`, `ATTESTATION_FAILED`, `UNAUTHENTICATED`, `TRANSFER_EXPIRED`, `UPGRADE_REQUIRED`), and `wipe_secrets()` zeroizes all room, chain, skipped, prekey, and transfer secrets on `Leave`, `Lock`, `Expire`, `Remove`, `Fork`, `Terminate`, and `pagehide`.

## Independent Verification Commands

An external researcher can reproduce all build, cryptographic, formal, wire-metadata, and release-authenticity checks without contacting the maintainer:

```bash
# 1. Pure-Rust cryptographic core, v4.1 protocol, adversarial & 10,000-sequence model tests (22 tests)
cargo test -p cocoon-core --locked

# 2. Live WebSocket relay E2E, client-challenge attestation, CIDR proxy, 3-socket fanout & release tests (11 tests)
cargo test -p cocoon-relay --locked -- --test-threads=1

# 3. RustSec dependency advisory audit (run in CI; install cargo-audit locally if desired)
cargo audit --deny warnings

# 4. Browser JS <-> compiled Rust/WASM engine, structured error & P2P injection tests (9 tests)
npm --prefix app run test
npm --prefix app audit --omit=dev

# 5. Machine-checked ProVerif 2.05 formal verification (Linux / WSL2, enforced in GitHub CI)
proverif docs/formal/cocoon_v4.pv > /tmp/proverif.txt
node scripts/check-proverif-output.mjs /tmp/proverif.txt docs/formal/proverif-output.txt

# 6. Production build, portable bundle (SHA256SUMS + SBOM), benchmarks & wire canary audit
npm --prefix app run build
npm run package:portable
(cd dist-portable && sha256sum -c SHA256SUMS.txt)
./dist-portable/cocoon-relay --verify-only --bundle-dir dist-portable
node scripts/benchmark.mjs
node scripts/e2e-network-drop-and-metadata.mjs

# 7. Offline ML-DSA-87 release signing & out-of-band verification (see docs/RELEASE-SIGNING.md)
cocoon-relay --keygen-release release-seed.key release-pub.key
cocoon-relay --print-release-key-id release-pub.key
cocoon-relay --sign-release dist-portable release-seed.key x86_64-linux
trusted-cocoon-relay --verify-only --bundle-dir dist-portable --verify-key release-pub.key --expect-version 4.0.0
```

## Key Source Locations

- Production room state machine, `InviteCapabilityV41`, `SealedRoomCommit`, `EpochConfirmV41` & sealed-sender `ML-DSA-87` auth: `crates/cocoon-core/src/room.rs`
- Client-challenge relay attestation v4.1: `crates/cocoon-core/src/attestation.rs`, `crates/cocoon-relay/src/enclave.rs`
- Structured error taxonomy & wire serialization: `crates/cocoon-core/src/lib.rs`, `app/src/engine/errors.ts`
- COCOON Drop bounded streaming file exchange: `crates/cocoon-core/src/transfer.rs`
- Encrypted `.cocoon` archive container (`cocoon-archive-v4`): `crates/cocoon-core/src/archive.rs`
- Offline `ML-DSA-87` release manifest signing & policy verifier: `crates/cocoon-core/src/signing.rs`, `crates/cocoon-relay/src/verify.rs`
- Content-blind WebSocket relay, trusted-proxy CIDR walker & prioritized control channels: `crates/cocoon-relay/src/lib.rs`, `crates/cocoon-relay/src/state.rs`
- Browser WASM boundary (zero JS secrets): `crates/cocoon-wasm/src/lib.rs`
- Authoritative browser session, transport & fail-closed lock controller: `app/src/engine/session.ts`, `app/src/engine/transport.ts`
- ProVerif 2.05 formal model & verbatim output: `docs/formal/cocoon_v4.pv`, `docs/formal/proverif-output.txt`
