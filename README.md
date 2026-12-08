# COCOON v2 — Post-Quantum Hybrid E2E Messenger

Auditable, zero-knowledge end-to-end encrypted messenger aligned with **2027 CNSA 2.0** post-quantum guidelines: **X25519 + ML-KEM-1024** (NIST FIPS 203) hybrid key encapsulation, **ML-DSA-87** (NIST FIPS 204) identity bundles and relay challenge-response authentication, **HKDF-SHA-384** forward-secret symmetric ratcheting, **XChaCha20-Poly1305** AEAD with bound canonical AAD, strict replay-window enforcement, out-of-band Safety Numbers with QR verification, and **zero secret keys in `localStorage`**.

## Architecture

```
+----------------------------------------------+          +----------------------------------------------+
|  Browser Client A (RAM-only CNSA 2.0 Keys)   |          |  Browser Client B (RAM-only CNSA 2.0 Keys)   |
|  - ML-DSA-87 Identity & Signed Bundle        |          |  - ML-DSA-87 Identity & Signed Bundle        |
|  - X25519 + ML-KEM-1024 Hybrid KEM           |          |  - X25519 + ML-KEM-1024 Hybrid KEM           |
|  - HKDF-SHA-384 Ratchet + Replay Window (64) |          |  - HKDF-SHA-384 Ratchet + Replay Window (64) |
|  - XChaCha20-Poly1305 + Bound Canonical AAD  |          |  - XChaCha20-Poly1305 + Bound Canonical AAD  |
+----------------------+-----------------------+          +-----------------------+----------------------+
                       |                                                          |
                       |   WSS/WS (ML-DSA-87 challenge-response auth +            |
                       |   opaque 64 KiB max frames, zero plaintext)              |
                       +----------------------------+-----------------------------+
                                                    |
                                  +-----------------v------------------+
                                  |  Authenticated Zero-Knowledge Relay |
                                  |  server/src/relay.ts                |
                                  |  - 32B random challenge per socket  |
                                  |  - ML-DSA-87 verify + key pinning   |
                                  |  - Signed bundle discovery          |
                                  |  - Rate limiter + 64 KiB frame cap  |
                                  +------------------------------------+
```

## 2027 CNSA 2.0 / PQC Security Model

| Layer | Primitive | Standard / Parameters | Role |
|---|---|---|---|
| **Hybrid KEM** | `X25519` + `ML-KEM-1024` | RFC 7748 + NIST FIPS 203 (32B + 1568B CT) | Protects against Harvest-Now-Decrypt-Later and classical or PQ breaks |
| **KEM Combiner** | X-Wing-style `SHA3-256` | `SHA3-256("cocoon/v2/hybrid-kem/x25519-mlkem1024" \|\| ss_pq \|\| ss_cl \|\| ct_cl \|\| pk_cl)` | Domain-separated IND-CCA2 hybrid root secret (32B) |
| **Identity & Auth** | `ML-DSA-87` | NIST FIPS 204 / CNSA 2.0 (2592B PK, 4627B Sig) | Signs identity bundles, handshakes, and relay challenges |
| **Symmetric Ratchet** | `HKDF-SHA-384` | Separate canonical send/recv chains, zeroized per message | Per-message forward secrecy + bounded out-of-order window (`MAX_SKIP = 64`) |
| **Post-Compromise Security** | Ephemeral Hybrid Rekey (`epoch + 1`) | Fresh `X25519 + ML-KEM-1024` encapsulation signed by `ML-DSA-87` | One-click epoch rotation invalidates stale epochs |
| **Message AEAD** | `XChaCha20-Poly1305` | 24-byte random nonce + bound canonical AAD | Encrypts plaintext and authenticates `from\|to\|epoch\|seq\|senderIdHash` |
| **Out-of-Band Verification** | Safety Number + QR | `SHA-384` over sorted `(dsaPubA, dsaPubB)` -> 12x5-digit blocks | Detects MITM identity key substitution |
| **Key Custody** | Volatile RAM + Optional Vault | PBKDF2-SHA-384 (200,000 iters) + AES-256-GCM (WebCrypto) | Zero raw private keys in `localStorage` |

## Threat Model

**Defended against:**
- **Harvest-Now-Decrypt-Later (HNDL):** Session root keys require breaking both `X25519` and `ML-KEM-1024`.
- **Relay Identity Spoofing / Takeover:** Every WebSocket connection must sign a fresh 32-byte server challenge with `ML-DSA-87`. The relay pins `userId -> ML-DSA-87 public key`, rejecting takeover attempts with a different key.
- **Relay Plaintext Inspection:** Relay only forwards opaque signed handshakes and `XChaCha20-Poly1305` ciphertexts. Use the built-in **Wire Inspector** to inspect raw frames, 24-byte nonces, 1568-byte ML-KEM ciphertexts, and bound AADs live.
- **Replay, Reordering & Header Tampering:** Strict epoch/sequence tracking rejects duplicate frames, stale epochs, and out-of-window skips (`> 64`). Mutating any header field (`from`, `to`, `epoch`, `seq`, `senderIdHash`) breaks Poly1305 authentication without corrupting ratchet state.
- **XSS Key Extraction via `localStorage`:** Private keys are never persisted to `localStorage`; they live in RAM and are zeroized on rotate/unmount, with opt-in passphrase-encrypted vault export/import.

**Out of scope / residual risks:**
- **Traffic Metadata:** The relay observes connection timing, IP addresses, frame sizes, and `userId` routing headers.
- **Compromised Endpoint / Browser Runtime:** Malware or malicious extensions with live DOM/JS heap access can read RAM-resident state.
- **Unverified First Contact:** Compare the 12x5-digit **Safety Number** (or QR code) out-of-band to prevent an active MITM during initial bundle exchange.

## Quickstart

Requirements: Node.js 20+ (verified on Node 24).

1. **Install dependencies:**
   ```bash
   npm --prefix server install
   npm --prefix app install
   ```

2. **Start the authenticated zero-knowledge relay:**
   ```bash
   npm run dev:relay
   # listens on ws://0.0.0.0:8787
   ```

3. **Start the web client (in a second terminal):**
   ```bash
   npm run dev:app
   # opens http://localhost:5173
   ```

4. **Test an encrypted session:**
   - Open two browser tabs at `http://localhost:5173`.
   - Set distinct User IDs (e.g. `alice` and `bob`) and click **Connect** in each tab.
   - In `alice`, lookup `bob` (or paste `bob`'s signed bundle JSON), click **Initiate Hybrid Handshake**, verify the matching 12x5-digit Safety Number, and exchange messages.
   - Click **Rekey Epoch** to rotate to a fresh `X25519 + ML-KEM-1024` epoch, and toggle **Wire Inspector** to inspect the raw ciphertext and AAD crossing the relay.

## Verification & Tests

Run all unit, cryptographic tamper/replay, and live WebSocket E2E tests plus production builds:

```bash
npm --prefix app run test      # Hybrid KEM, ML-DSA-87 bundle/handshake, ratchet, AAD tamper, vault tests
npm --prefix server run test   # Live WebSocket E2E: ML-DSA-87 auth, spoof rejection, hybrid handshake, rekey
npm --prefix server run build  # TypeScript compile -> server/dist/relay.js
npm --prefix app run build     # TypeScript strict check + Vite production bundle -> app/dist/
```

Or run everything from the repository root:

```bash
npm test
npm run build
```

## Project Layout

- `app/src/crypto/pqc.ts` — `ML-DSA-87`, `ML-KEM-1024`, `X25519`, X-Wing-style SHA3-256 combiner, signed bundles/handshakes, Safety Numbers.
- `app/src/crypto/ratchet.ts` — `HKDF-SHA-384` symmetric chain ratchet, atomic tamper-safe receive, `MAX_SKIP = 64` replay window, epoch rekeying.
- `app/src/crypto/envelope.ts` — `XChaCha20-Poly1305` AEAD with 24-byte nonces and bound canonical AAD.
- `app/src/crypto/vault.ts` — WebCrypto `PBKDF2-SHA-384` (200k iterations) + `AES-256-GCM` encrypted backup vault.
- `app/src/transport/ws.ts` — Managed WebSocket lifecycle with automatic `ML-DSA-87` challenge-response and wire-tap telemetry.
- `app/src/App.tsx` — Dark cipher console UI with PQC telemetry strip, QR identity/safety modals, vault export/import, and live Wire Inspector.
- `server/src/relay.ts` — Authenticated zero-knowledge WebSocket relay (`createRelayServer`), public-key pinning, rate limiting, and 64 KiB frame cap.

## License

MIT — see [LICENSE](LICENSE).
