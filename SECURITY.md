# Security Policy & Independent Reproducibility

## Reporting a Vulnerability

Do not open a public GitHub issue for unpatched cryptographic, authentication, or relay DoS vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories at:
**https://github.com/varien199x/COCOON/security/advisories/new**

Include reproduction steps, affected commit hash, and (where possible) a failing Rust unit test or ProVerif counterexample.

## Architectural Security Invariant

COCOON encrypts conversations and files on participants' devices. Compatible relays forward ciphertext without receiving conversation decryption keys. COCOON requires no accounts or centrally operated service. Network infrastructure can still observe connection metadata, including IP addresses, timing, and traffic volume.

Any behavior that requires trusting a relay operator with plaintext confidentiality or room decryption keys is a security bug.

## Independent Verification Commands

An external researcher can reproduce all build, cryptographic, formal, wire-metadata, and release-authenticity checks without contacting the maintainer:

```bash
# 1. Pure-Rust cryptographic core, SealedRoomCommit, EpochConfirm, Drop, archive & KAT tests (14 tests)
cargo test -p cocoon-core --locked

# 2. Live WebSocket relay E2E, adversarial caps, CSP & signed release rollback tests (3 tests)
cargo test -p cocoon-relay --locked

# 3. Browser JS <-> compiled Rust/WASM engine tests (6 tests)
npm --prefix app run test

# 4. Machine-checked ProVerif 2.05 formal verification (Linux / WSL2, also enforced in GitHub CI)
proverif docs/formal/cocoon_v4.pv > /tmp/proverif.txt
node scripts/check-proverif-output.mjs /tmp/proverif.txt docs/formal/proverif-output.txt

# 5. Production build, portable bundle (SHA256SUMS + SBOM), benchmarks & 200-frame wire canary audit
npm --prefix app run build
npm run package:portable
node scripts/benchmark.mjs
node scripts/e2e-network-drop-and-metadata.mjs

# 6. Offline ML-DSA-87 release signing & out-of-band verification (see docs/RELEASE-SIGNING.md)
cocoon-relay --keygen-release release-seed.key release-pub.key
cocoon-relay --print-release-key-id release-pub.key
cocoon-relay --sign-release dist-portable release-seed.key x86_64-linux
trusted-cocoon-relay --verify-only --bundle-dir dist-portable --verify-key release-pub.key --expect-version 4.0.0
```

## Key Source Locations

- Production room state machine, `SealedRoomCommit`, `EpochConfirm` & sealed-sender `ML-DSA-87` auth: `crates/cocoon-core/src/room.rs`
- COCOON Drop bounded streaming file exchange: `crates/cocoon-core/src/transfer.rs`
- Encrypted `.cocoon` archive container (`cocoon-archive-v4`): `crates/cocoon-core/src/archive.rs`
- Offline `ML-DSA-87` release manifest signing & policy verifier: `crates/cocoon-core/src/signing.rs`, `crates/cocoon-relay/src/verify.rs`
- Content-blind WebSocket relay & proxy-aware IP limiter: `crates/cocoon-relay/src/lib.rs`, `crates/cocoon-relay/src/state.rs`
- Browser WASM boundary (zero JS secrets): `crates/cocoon-wasm/src/lib.rs`
- Authoritative browser session & lock controller: `app/src/engine/session.ts`
- ProVerif 2.05 formal model & verbatim output: `docs/formal/cocoon_v4.pv`, `docs/formal/proverif-output.txt`
