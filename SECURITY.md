# Security Policy & Independent Reproducibility

## Reporting a Vulnerability

Do not open a public GitHub issue for unpatched cryptographic, authentication, or relay DoS vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories at:
**https://github.com/varien199x/COCOON/security/advisories/new**

Include reproduction steps, affected commit hash, and (where possible) a failing Rust unit test or ProVerif counterexample.

## Architectural Security Invariant

COCOON has no server-side decryption keys, no account database, no persistent server message history, and no developer recovery backdoor. Any claim that requires trusting the relay operator with plaintext confidentiality is a bug.

## Independent Verification Commands

An external researcher can reproduce all build, cryptographic, formal, network, and release-authenticity results without contacting the maintainer:

```bash
# 1. Pure-Rust cryptographic core & adversarial tests (13 tests)
cargo test -p cocoon-core

# 2. Live WebSocket relay E2E, adversarial caps, CSP & signed release tests (3 tests)
cargo test -p cocoon-relay

# 3. Browser JS <-> compiled Rust/WASM engine tests (6 tests)
npm --prefix app run test

# 4. Machine-checked ProVerif 2.05 formal verification (Linux / WSL2)
proverif docs/formal/cocoon_v4.pv

# 5. Production build, portable bundle (SHA256SUMS + SBOM), and benchmarks
npm --prefix app run build
npm run package:portable
node scripts/benchmark.mjs
node scripts/benchmark-drop.mjs
node scripts/e2e-network-drop-and-metadata.mjs

# 6. Offline ML-DSA-87 release signing & out-of-band verification
cocoon-relay --keygen-release release-seed.key release-pub.key
cocoon-relay --sign-release dist-portable release-seed.key
cocoon-relay --verify-only --bundle-dir dist-portable --verify-key release-pub.key
```

## Key Source Locations

- Production room state machine & sealed-sender ML-DSA-87 auth: `crates/cocoon-core/src/room.rs`
- COCOON Drop bounded streaming file exchange: `crates/cocoon-core/src/transfer.rs`
- Encrypted `.cocoon` archive container: `crates/cocoon-core/src/archive.rs`
- Offline ML-DSA-87 release manifest signing & verification: `crates/cocoon-core/src/signing.rs`, `crates/cocoon-relay/src/verify.rs`
- Zero-knowledge WebSocket relay & proxy-aware IP limiter: `crates/cocoon-relay/src/lib.rs`, `crates/cocoon-relay/src/state.rs`
- Browser WASM boundary (zero JS secrets): `crates/cocoon-wasm/src/lib.rs`
- Authoritative browser session & lock controller: `app/src/engine/session.ts`
- ProVerif formal model & verbatim output: `docs/formal/cocoon_v4.pv`, `docs/formal/proverif-output.txt`
