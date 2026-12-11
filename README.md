# COCOON

[![CI](https://github.com/varien199x/COCOON/actions/workflows/ci.yml/badge.svg)](https://github.com/varien199x/COCOON/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Browser%20Demo-Zero%20Install-22c55e)](https://varien199x.github.io/COCOON/)
![Post-Quantum](https://img.shields.io/badge/PQC-X25519%20%2B%20ML--KEM--1024%20%7C%20ML--DSA--87-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Private, quantum-safe, open-source messaging without accounts, phone numbers, or a VPN.**

Open it in your browser, pick a handle, click **Open Paired 2nd Tab** (or send a friend your signed invite link / QR code), and start talking. Every message is locked with **`X25519 + ML-KEM-1024`** (NIST FIPS 203), **`ML-DSA-87`** (NIST FIPS 204), **`HKDF-SHA-384`** per-message ratcheting, and **`XChaCha20-Poly1305`** — over direct WebRTC P2P, a blind TEE-attested relay, multi-hop sealed-sender gossip, a zero-server Browser Mesh, or 230-byte LoRa/Meshtastic USB radio packets.

![COCOON — Encrypted P2P & LoRa Mesh Messenger](docs/screenshots/messenger.png)

---

## Try It in 10 Seconds (Zero Friction)

### Option 1 — Live in Browser (Zero Install, Zero Server)
1. Open **[https://varien199x.github.io/COCOON/](https://varien199x.github.io/COCOON/)**.
2. Click **Enter Instant Browser Mesh**.
3. Click **Open Paired 2nd Tab** in the sidebar — Tab 2 verifies your `ML-DSA-87` invite, runs a real `X25519 + ML-KEM-1024` handshake, and opens an encrypted chat automatically.

### Option 2 — 1-Command Self-Host (Node.js 22+, Single Port)
```bash
git clone https://github.com/varien199x/COCOON.git
cd COCOON
npm start
```
Auto-installs dependencies, builds once, and serves **both** the web app and blind WebSocket relay on **`http://localhost:8787`**. (For hot-reload development in one terminal, run `npm run dev`.)

### Option 3 — 1-Command Docker
```bash
docker compose up
```
Open **`http://localhost:8787`** — ready for LAN, Tailscale, or public HTTPS reverse proxies with zero config.

---

## Why COCOON Exists

Most "private" messengers still require a phone number, a central account database, or a VPN — and still rely solely on classical key exchange vulnerable to *Harvest Now, Decrypt Later* quantum attacks.

COCOON strips that down to open, auditable browser cryptography anyone can run:
- **Zero accounts & zero `localStorage` keys.** Identities live in RAM by default and vanish when you close the tab (or lock into an encrypted IndexedDB vault via WebAuthn Passkey PRF / PBKDF2-SHA-384 + AES-256-GCM).
- **Zero VPN needed.** Signed invite links upgrade automatically to direct browser-to-browser **`WebRTC`** DataChannels.
- **Hybrid Post-Quantum (`X25519 + ML-KEM-1024`) + `ML-DSA-87`.** Every message derives a fresh `XChaCha20-Poly1305` key via `HKDF-SHA-384` and deletes the old key immediately.
- **Resilient off-grid transports.** Falls back seamlessly to a blind relay with 24h opaque offline mailbox, multi-hop sealed-sender gossip (`8-byte` hashed destination hints), **230-byte CRC-16 LoRa/Meshtastic USB Serial** chunking, or offline `.cocoon` sneakernet drops.
- **Honest TEE Relay Verification.** Click the top-bar badge (`LOCAL DEV QUOTE` or `TEE ATTESTED`) to inspect the relay's `ML-DSA-87` signed code measurement (`SHA-384` / `PCR0` / `MRTD`) and key pin.

---

## Walkthrough

### 1. Share a Signed Invite Link or QR Code
Click **Share Invite** to copy a 1-click link, show a QR code, or launch a paired second tab immediately. Invite links carry only your `ML-DSA-87` signed public identity — never private keys.

![COCOON — Share Signed Invite Link & QR Code](docs/screenshots/invite-qr.png)

### 2. Inspect Live Cryptography & 230B LoRa Hop Chunking
Normal chat stays clean and uncluttered. Click **Inspector** in the top bar anytime to compare safety numbers, view transport state (`P2P WEBRTC`, `RELAY TEE`, `MESH HOP`, `LORA 230B`), simulate a 230-byte LoRa radio hop, or inspect raw encrypted frames on the wire.

![COCOON — Live P2P Chat with Mesh & LoRa Inspector](docs/screenshots/mesh-inspector.png)

### 3. Verify the Relay Server's Signed Code Measurement
COCOON verifies the relay's live `ML-DSA-87` challenge quote and pins its identity key—flagging any unexpected key or code-measurement change immediately.

![COCOON — Relay TEE Attestation Inspector](docs/screenshots/tee-attestation.png)

---

## Cryptographic Specification & Tests

| Component | Implementation |
| :--- | :--- |
| **Key Exchange** | `X25519` + `ML-KEM-1024` (NIST FIPS 203) combined via `SHA3-256` |
| **Signatures & Attestation** | `ML-DSA-87` (NIST FIPS 204, `2,592 B` PK, `4,627 B` sig) |
| **Message Encryption & Ratchet** | `HKDF-SHA-384` chain ratchet + `XChaCha20-Poly1305` with bound AAD |
| **Transports** | WebRTC P2P, blind WS relay + offline mailbox, zero-server `BroadcastChannel` mesh, gossip router, 230B LoRa Web Serial, `.cocoon` sneakernet |
| **Key Custody** | RAM-only default; optional IndexedDB vault via WebAuthn PRF or `PBKDF2-SHA-384` (200k) + `AES-256-GCM` |

```bash
npm test      # App crypto/mesh/LoRa tests + live WebSocket relay E2E tests
npm run build # Full TypeScript typecheck + production bundle
```

## License

MIT
