# COCOON

**Private, quantum-safe messaging that works without accounts, phone numbers, or a VPN.**

Open it in your browser, pick a name, send someone a link (or let them scan a QR code), and start talking. Your browsers connect directly to each other with encryption built to resist both today's attackers and future quantum computers — and if direct connections or the internet aren't available, it can hop across peers, queue encrypted messages while someone is offline, or chunk messages down to 230-byte packets for a USB LoRa/Meshtastic radio.

![COCOON — Encrypted P2P & LoRa Mesh Messenger](docs/screenshots/messenger.png)

---

## What It Is (In Plain English)

Most "private" messengers still require a phone number, a central account database, or a VPN to hide where traffic goes — and almost all of them still rely on math that future quantum computers will eventually break (meaning anyone recording encrypted traffic today could decrypt it years from now).

COCOON strips all of that down to something anyone can run and use:
- **No sign-up or central accounts.** Your identity is generated right in your browser's memory.
- **No VPN needed.** Once you share an invite link, your browser establishes a direct peer-to-peer connection (`WebRTC`) with the other person.
- **Ready for 2027 post-quantum standards.** Every chat locks messages with a combination of proven classical encryption and NIST's post-quantum standards so recorded traffic stays unreadable even against future quantum attacks.
- **Works when the network gets weird.** If a direct connection is blocked, traffic automatically falls back to a blind relay that can hold encrypted messages until your friend comes back online, hop through other mesh peers, or break messages into tiny 230-byte packets for off-grid LoRa/Meshtastic USB radios.
- **Verifiable relay server.** Even when you use a relay, the server has to cryptographically prove what code it's running (`TEE Remote Attestation`) — and COCOON honestly tells you whether you're talking to real enclave hardware or a local development server.

---

## How to Use It (Walkthrough)

### 1. Pick a name and share an invite link
Type any handle (like `alice`) and click **Enter**. Click **Share Invite** to copy a one-click link or show a QR code. That link contains your signed public identity — never your private keys.

![COCOON — Share Signed Invite Link & QR Code](docs/screenshots/invite-qr.png)

### 2. One-click pairing and direct encrypted chat
When your friend opens your invite link, COCOON automatically checks your signature, exchanges quantum-safe keys in the background, and upgrades the chat to a direct peer-to-peer connection (`P2P WEBRTC`). You can send text and encrypted file/image attachments, or post signed announcements to `#public-mesh`.

### 3. Peek under the hood whenever you want
Normal day-to-day chat stays clean and uncluttered. Click **Inspector** in the top bar to see how your messages are actually traveling (`WebRTC P2P`, `Relay`, or `LoRa 230B`), compare safety numbers out-of-band, test a live 230-byte LoRa radio chunking hop, or inspect the raw encrypted bytes crossing the wire.

![COCOON — Live P2P Chat with Mesh & LoRa Inspector](docs/screenshots/mesh-inspector.png)

### 4. Check the relay server's proof
Click the top-bar badge (`LOCAL DEV QUOTE` or `TEE ATTESTED`) to verify the server's signed code measurement and hardware registers. If a relay ever changes its key or code unexpectedly, COCOON flags it immediately.

![COCOON — Relay TEE Attestation Inspector](docs/screenshots/tee-attestation.png)

---

## How It Works Under the Hood

1. **Two locks on every conversation (Hybrid Post-Quantum Key Exchange):** When two people connect, their browsers combine a classical key exchange (`X25519`) with a post-quantum key exchange (`ML-KEM-1024`). An attacker would have to break *both* to read the conversation.
2. **A fresh key for every single message (Ratcheting):** Rather than reusing one password for an entire chat, every message derives a brand-new encryption key and deletes the old one. Even if someone steals a key later, past messages stay locked.
3. **Unforgeable identities & tamper-proof messages:** Your identity is signed with `ML-DSA-87` (NIST FIPS 204). Messages are encrypted with `XChaCha20-Poly1305` and bound to the sender, recipient, epoch, and sequence number — replaying or altering a single byte causes decryption to fail cleanly.
4. **No secret keys left lying in `localStorage`:** By default, private keys live only in temporary RAM and vanish when you close the tab. If you want to keep your identity, you can lock it into an encrypted vault using a passkey (WebAuthn) or passphrase.
5. **Off-grid & mesh transport:** Messages can travel direct over WebRTC DataChannels, hop across mesh peers without revealing who sent them (`sealed-sender` routing with 8-byte hashed destination hints), wait encrypted in an offline mailbox until the recipient reconnects, or split into CRC-16 verified 230-byte chunks for a USB LoRa/Meshtastic radio (via Web Serial) or offline `.cocoon` file drops.

---

## Run It Yourself (2 Minutes)

You need **Node.js 22+**.

```bash
# 1. Install dependencies
npm --prefix server install
npm --prefix app install

# 2. Start the blind relay server (Terminal 1)
npm run dev:relay

# 3. Start the web app (Terminal 2)
npm run dev:app
```

Open `http://localhost:5173` in two browser tabs. Sign in as `alice` in Tab 1, click **Share Invite → Copy 1-Click Invite URL**, paste that URL into Tab 2 as `bob`, and watch the direct P2P quantum-safe chat connect automatically.

---

## Technical Summary & Tests

| Component | Implementation |
| :--- | :--- |
| **Key Exchange** | `X25519` + `ML-KEM-1024` (NIST FIPS 203) combined via `SHA3-256` |
| **Signatures & Attestation** | `ML-DSA-87` (NIST FIPS 204 / CNSA 2.0, `2,592 B` PK, `4,627 B` sig) |
| **Message Encryption & Ratchet** | `HKDF-SHA-384` chain ratchet + `XChaCha20-Poly1305` with bound AAD |
| **Transports** | WebRTC DataChannels, blind WS relay + offline mailbox, gossip mesh router, 230B LoRa/SLIP Web Serial, `.cocoon` sneakernet |
| **Key Custody** | RAM-only default; optional IndexedDB vault via WebAuthn PRF or `PBKDF2-SHA-384` (200k) + `AES-256-GCM` |

```bash
npm --prefix app run test      # Crypto, TEE pinning, invite URIs, 3-node mesh routing, 230B LoRa CRC-16
npm --prefix server run test   # Live WebSocket E2E: TEE quotes, spoof rejection, offline mailbox, beacons
npm run build                  # Typecheck + production bundle
```
