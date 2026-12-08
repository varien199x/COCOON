# COCOON v3 — Post-Quantum Mesh + TEE + E2EE Messenger

Zero-VPN, post-quantum end-to-end encrypted messaging for regular users — combining **NIST FIPS 203 (`ML-KEM-1024`) + X25519** hybrid key exchange, **NIST FIPS 204 (`ML-DSA-87`)** signed identities & TEE remote attestation, **direct P2P WebRTC DataChannels**, **multi-hop sealed-sender mesh routing**, and a **230-byte LoRa / Meshtastic MTU serial bridge**.

![COCOON v3 — Post-Quantum P2P & LoRa Mesh Messenger](docs/screenshots/messenger.png)

---

## Why COCOON v3

- **Zero accounts, zero phone numbers, zero VPN:** Pick a handle, copy your 1-click signed `#invite=` link (or scan QR), and chat directly peer-to-peer over WebRTC DataChannels with automatic fallback to a zero-knowledge encrypted store-and-forward relay or multi-hop mesh.
- **2027 CNSA 2.0 Cryptography:** Every conversation uses an X-Wing-style `X25519 + ML-KEM-1024` hybrid KEM combined with `SHA3-256`, `ML-DSA-87` signed identity bundles & relay auth, a forward-secret `HKDF-SHA-384` symmetric ratchet (with key zeroization and sliding replay window), and `XChaCha20-Poly1305` with strictly bound canonical AAD.
- **Honest Relay TEE Remote Attestation:** The relay signs a fresh attestation quote (bound to the live 32-byte WebSocket challenge nonce, `SHA-384` code measurement, PCR0/MRTD registers, and an ephemeral `ML-KEM-1024` key) with `ML-DSA-87`. Hardware quotes (`COCOON_TEE_QUOTE_PATH` / Linux TSM) are badged **`TEE ATTESTED`**; local software-measured relays are honestly badged **`LOCAL DEV QUOTE`**, and clients pin the relay's key & measurement.
- **Meshtastic-Inspired Multi-Transport Mesh:**
  - **WebRTC P2P DataChannels** (ICE/STUN NAT traversal without VPN)
  - **Multi-Hop Sealed-Sender Gossip Router** (8-byte `SHA-384` `destHint`, TTL, LRU loop prevention — intermediate peers forward opaque ciphertext without seeing plaintext or sender identity)
  - **230-Byte LoRa MTU Chunker + Web Serial TNC Bridge** (`magic 'CN'`, CRC-16/CCITT-FALSE, SLIP framing for USB Meshtastic/LoRa radios, plus an in-browser 230B LoRa hop simulator)
  - **Zero-Knowledge Offline Store-and-Forward Mailbox** (up to 50 opaque ciphertexts / 2 MiB queued while offline, flushed on `ML-DSA-87` auth) + **Offline `.cocoon` Sneakernet Drops**
- **RAM-Only Default Custody + Hardware-Bound Vault:** Zero raw secret keys are ever written to `localStorage`. Keys stay in volatile memory by default, with optional encrypted IndexedDB custody wrapped via **WebAuthn Passkey PRF** or `PBKDF2-SHA-384` (200k iterations) + `AES-256-GCM`.

---

## Walkthrough

### 1. One-Click Signed Invite & QR Pairing
Enter a display handle to spin up an in-memory `ML-DSA-87` + `ML-KEM-1024` + `X25519` identity and connect to the relay. Click **Share Invite** to generate a signed `#invite=` URL or scannable QR code. When a peer opens that link, COCOON verifies the `ML-DSA-87` signature, completes the `X25519 + ML-KEM-1024` hybrid handshake, and negotiates a direct `P2P WEBRTC` DataChannel automatically.

![COCOON v3 — Signed Invite Link & QR Code](docs/screenshots/invite-qr.png)

### 2. Inspecting the Mesh Route, 230B LoRa Framing & Wire Frames
Regular users stay in the clean two-pane messenger. Toggling **Inspector** reveals the live **Mesh Route Visualizer**, one-click **Sim LoRa 230B** chunking/CRC-16 test, Signal-style 12×5-digit Safety Number comparison, Epoch Rekey, and raw opaque ciphertext Wire Inspector.

![COCOON v3 — Live P2P WebRTC Chat & Mesh Inspector](docs/screenshots/mesh-inspector.png)

### 3. Verifying Relay TEE Attestation
Click the topbar attestation chip (`LOCAL DEV QUOTE` or `TEE ATTESTED`) at any time to inspect the verified `ML-DSA-87` quote, `CODE SHA-384`, `PCR0`, `MRTD`, and ephemeral `ML-KEM-1024` enclave key — or reset the pinned relay key.

![COCOON v3 — Relay TEE Attestation Inspector](docs/screenshots/tee-attestation.png)

---

## 2027 PQC / CNSA 2.0 Security Architecture

| Layer | Primitive | Standard / Role |
| :--- | :--- | :--- |
| **Hybrid KEM** | `X25519` + `ML-KEM-1024` + `SHA3-256` combiner | NIST FIPS 203 (CNSA 2.0) + X-Wing-style combiner |
| **Identity & Auth** | `ML-DSA-87` (`2,592 B` PK · `4,627 B` sig) | NIST FIPS 204 (CNSA 2.0) — bundles, challenge-response relay auth, `#public-mesh` beacons, TEE quotes |
| **Ratchet & KDF** | `HKDF-SHA-384` per-message chain + key zeroization | Forward secrecy + monotonic replay window (`MAX_SKIP = 64`) + Epoch Rekey |
| **Message AEAD** | `XChaCha20-Poly1305` (24 B random nonce) | Bound canonical AAD (`cocoon/v3|from|to|epoch|seq|senderIdHash`) |
| **Key Custody** | RAM-only default · WebAuthn PRF / `PBKDF2-SHA-384` + `AES-256-GCM` | Zero plaintext secrets in `localStorage` |

---

## Quickstart

Requires **Node.js 22+**.

```bash
# Install dependencies
npm --prefix server install
npm --prefix app install

# Terminal 1 — Start the zero-knowledge TEE-attested relay (ws://localhost:8787)
npm run dev:relay

# Terminal 2 — Start the messenger web app (http://localhost:5173)
npm run dev:app
```

Open two browser tabs, onboard as `alice`, copy the **1-Click Invite URL**, open it in tab 2 as `bob`, and chat live over P2P WebRTC.

---

## Verification

```bash
npm --prefix app run test      # 10 tests: Hybrid KEM, ML-DSA-87, ratchet, AAD tamper, vault, TEE pin, #invite, 3-node mesh, 230B LoRa CRC-16
npm --prefix server run test   # 3 live WS E2E suites: TEE quotes, spoof rejection, offline mailbox flush, WebRTC signal, mesh gossip, beacons
npm run build                  # TypeScript + Vite production build
```
