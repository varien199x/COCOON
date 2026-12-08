# COCOON v3 — Meshtastic + TEE + Post-Quantum E2EE Messenger (No VPN)

A daily-usable, zero-VPN, post-quantum end-to-end encrypted mesh messenger aligned with **2027 CNSA 2.0** standards (**X25519 + ML-KEM-1024** hybrid KEM, **ML-DSA-87** signatures, **HKDF-SHA-384** symmetric ratcheting, **XChaCha20-Poly1305** bound AAD), combined with **ML-DSA-87 TEE Remote Attestation**, **Direct P2P WebRTC DataChannels**, **Multi-Hop Sealed-Sender Gossip**, **230-Byte LoRa / Meshtastic MTU Framing**, **Zero-Knowledge Offline Store-and-Forward Mailbox**, and **Hardware-Bound Key Custody** — styled in the **Chiral Library v2** architectural design system.

## Architecture

```
+---------------------------------------------------+       Direct P2P WebRTC DataChannel (ICE/STUN, 0-Hop, No VPN)       +---------------------------------------------------+
|  Browser Peer A (RAM-Only / IndexedDB PRF Vault)  | <=================================================================> |  Browser Peer B (RAM-Only / IndexedDB PRF Vault)  |
|  - ML-DSA-87 Identity, Bundles & #public-mesh     |                                                                     |  - ML-DSA-87 Identity, Bundles & #public-mesh     |
|  - X25519 + ML-KEM-1024 Hybrid KEM + Epoch Rekey  |       Optional Multi-Hop Sealed-Sender Gossip / LoRa 230B MTU       |  - X25519 + ML-KEM-1024 Hybrid KEM + Epoch Rekey  |
|  - HKDF-SHA-384 Ratchet + Replay Window (64)      | < - - - - - - - - - - - - [Intermediate Peer] - - - - - - - - - - > |  - HKDF-SHA-384 Ratchet + Replay Window (64)      |
|  - XChaCha20-Poly1305 Messages + File Attachments |                                                                     |  - XChaCha20-Poly1305 Messages + File Attachments |
+-------------------------+-------------------------+                                                                     +-------------------------+-------------------------+
                          |                                                                                                                         |
                          |   WSS/WS: TEE Remote Attestation Quote (ML-DSA-87 + PCR0/MRTD) -> ML-DSA-87 Challenge-Response                          |
                          +--------------------------------------------------------+----------------------------------------------------------------+
                                                                                   |
                                                                +------------------v------------------+
                                                                |  TEE-Attested Zero-Knowledge Relay  |
                                                                |  server/src/{relay,attestation}.ts  |
                                                                |  - ML-DSA-87 signed enclave quote   |
                                                                |    (HARDWARE_TEE / DEV_ATTESTATION) |
                                                                |  - ML-DSA-87 key pinning per userId |
                                                                |  - Offline Store-and-Forward (50/u) |
                                                                |  - WebRTC signaling & mesh gossip   |
                                                                |  - #public-mesh beacon verifier     |
                                                                +-------------------------------------+
```

## 2027 CNSA 2.0 & Transport Security Model

| Layer | Primitive / Protocol | Standard / Parameters | Role |
|---|---|---|---|
| **Hybrid KEM** | `X25519` + `ML-KEM-1024` | RFC 7748 + NIST FIPS 203 (32B + 1568B CT) | Protects against Harvest-Now-Decrypt-Later and classical or PQ compromise |
| **KEM Combiner** | X-Wing-style `SHA3-256` | `SHA3-256("cocoon/v2/hybrid-kem/x25519-mlkem1024" \|\| ss_pq \|\| ss_cl \|\| ct_cl \|\| pk_cl)` | Domain-separated IND-CCA2 32B hybrid root secret |
| **Identity & Auth** | `ML-DSA-87` | NIST FIPS 204 / CNSA 2.0 (2592B PK, 4627B Sig) | Signs identity bundles, handshakes, relay challenges, TEE quotes & `#public-mesh` beacons |
| **TEE Remote Attestation** | `RelayAttestationQuote` v3 | `ML-DSA-87` + `ML-KEM-1024` + `SHA-384` code/PCR0/MRTD | Honest `HARDWARE_TEE` (Linux TSM SEV-SNP/TDX via `COCOON_TEE_QUOTE_PATH`) or `DEV_ATTESTATION` (software-measured); pinned per relay URL |
| **Symmetric Ratchet** | `HKDF-SHA-384` | Separate send/recv chains, zeroized per message | Per-message forward secrecy + bounded out-of-order replay window (`MAX_SKIP = 64`) |
| **Message & File AEAD** | `XChaCha20-Poly1305` | 24B random nonce + bound canonical AAD | Encrypts text & file/image attachments (`<= 256 KiB`) while authenticating `from\|to\|epoch\|seq\|senderIdHash` |
| **Direct P2P & Mesh** | WebRTC DataChannel + Gossip + LoRa | ICE/STUN NAT traversal, 8B `SHA-384` `destHint`, LRU loop guard, `<= 230B` CRC-16 LoRa MTU + Web Serial SLIP | Zero-VPN peer-to-peer delivery, multi-hop sealed-sender forwarding, USB LoRa TNC & offline `.cocoon` drops |
| **Offline Mailbox** | Zero-Knowledge Store-and-Forward | Up to 50 opaque frames / 2 MiB / 24h TTL per `userId` | Queues encrypted handshakes & messages while recipient is offline; flushes FIFO upon `ML-DSA-87` auth |
| **Key Custody** | RAM-Only Default / Encrypted IndexedDB | WebAuthn Passkey PRF (`HKDF-SHA-384` + `AES-256-GCM`) or `PBKDF2-SHA-384` (200k) | Zero raw private keys in `localStorage` |

## Honest Attestation & Threat Model

- **Hardware TEE vs Local Dev Quote:** When deployed inside a Linux confidential VM with `/sys/kernel/config/tsm/report` or `COCOON_TEE_QUOTE_PATH` pointing to a hardware SEV-SNP / TDX quote, the relay emits `attestation_mode: "HARDWARE_TEE"` (green `TEE ATTESTED` badge). On local developer workstations without hardware enclave quotes, it honestly emits `attestation_mode: "DEV_ATTESTATION"` (`LOCAL DEV QUOTE` azure badge) with a real SHA-384 measurement of `relay.ts`/`relay.js` signed by the relay's `ML-DSA-87` key. Clients pin the relay's attestation key and PCR0 measurement and alert immediately on mismatch.
- **Zero-Knowledge Relay & Intermediate Mesh Peers:** Neither the relay nor intermediate gossip nodes can decrypt message payloads, attachments, or handshakes. Sealed-sender mesh packets expose only a truncated 8-byte `SHA-384` `destHint`, `ttl`, and `hopCount`.
- **Residual Risks:** Connection metadata (IP addresses, timing, packet sizes) is visible to the relay unless using direct P2P / LoRa / Sneakernet. Compare the 12x5-digit **Safety Number** (or QR code) out-of-band to verify initial contact identity keys.

## Quickstart

Requirements: Node.js 20+ (verified on Node 24).

1. **Install dependencies:**
   ```bash
   npm --prefix server install
   npm --prefix app install
   ```

2. **Start the TEE-attested zero-knowledge relay:**
   ```bash
   npm run dev:relay
   # listens on ws://0.0.0.0:8787
   ```

3. **Start the web messenger (in a second terminal):**
   ```bash
   npm run dev:app
   # opens http://localhost:5173
   ```

4. **One-click invite & encrypted chat:**
   - Tab 1: Enter handle `alice` -> click **Enter Messenger** -> click **Share Invite** -> copy the `#invite=...` URL.
   - Tab 2: Open that `#invite=...` URL -> enter handle `bob` -> click **Enter & Connect to @alice**.
   - COCOON automatically verifies Alice's `ML-DSA-87` bundle, completes the `X25519 + ML-KEM-1024` hybrid handshake, upgrades to a direct P2P WebRTC DataChannel, and opens the encrypted thread.
   - Drag-and-drop images/files into the chat to encrypt client-side, or click **Inspector** in the topbar to inspect the live Mesh Route Visualizer, simulate a **230-byte LoRa MTU hop**, compare Safety Numbers, rekey epochs, or view raw wire frames.

## Verification & Tests

```bash
npm --prefix app run test      # Hybrid KEM, ML-DSA-87, ratchet, AAD, vault/PRF, TEE attestation, invite links, 3-node mesh router & 230B LoRa MTU
npm --prefix server run test   # Live WS E2E: ML-DSA-87 auth, DEV & HARDWARE TEE quotes, offline mailbox flush, WebRTC signaling, mesh gossip, signed beacons
npm --prefix server run build  # TypeScript compile -> server/dist/relay.js
npm --prefix app run build     # TypeScript strict check + Vite production bundle -> app/dist/
```

## Project Layout

- `server/src/attestation.ts` — Relay enclave `ML-DSA-87` quote signer (`HARDWARE_TEE` / `DEV_ATTESTATION`), `ML-KEM-1024` ephemeral session key, `SHA-384` code measurement & PCR0/MRTD.
- `server/src/relay.ts` — Authenticated zero-knowledge WebSocket relay with TEE challenge quotes, offline store-and-forward mailbox, WebRTC signaling, sealed-sender mesh forwarding, and `#public-mesh` beacon verification.
- `app/src/crypto/pqc.ts` — `ML-DSA-87`, `ML-KEM-1024`, `X25519`, X-Wing-style `SHA3-256` combiner, signed bundles/handshakes, Safety Numbers.
- `app/src/crypto/tee.ts` — Client-side TEE attestation quote verification, PCR0/MRTD validation, and relay key/measurement pinning.
- `app/src/crypto/ratchet.ts` & `envelope.ts` — `HKDF-SHA-384` symmetric chain ratchet, `MAX_SKIP = 64` replay guard, `XChaCha20-Poly1305` bound AAD.
- `app/src/crypto/invite.ts` & `beacon.ts` — Compact `#invite=...` / `cocoon://invite/...` URLs, `.cocoon` sneakernet drops, E2EE attachment codec, `#public-mesh` signed beacons.
- `app/src/crypto/vault.ts` — IndexedDB encrypted store with WebAuthn Passkey PRF + `PBKDF2-SHA-384` / `AES-256-GCM` (zero raw secret keys in `localStorage`).
- `app/src/mesh/{webrtc,router,lora}.ts` — Direct P2P WebRTC DataChannels, multi-hop sealed-sender gossip router, 230B LoRa MTU chunker/reassembler with CRC-16 + Web Serial SLIP bridge.
- `app/src/{App.tsx,components/*}` — Chiral Library v2 3-column messenger UI, 1-click onboarding, collapsible Inspector drawer, and Attestation/Vault/Invite/Sneakernet modals.

## License

MIT — see [LICENSE](LICENSE).
