import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { afterEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import {
  buildAttestationTranscript,
  computePcr0,
  type RelayAttestationQuote,
} from './attestation.js';
import {
  createRelayServer,
  type RelayHandle,
  type SignedIdentityBundle,
  type SignedMeshBeacon,
} from './relay.js';

const enc = new TextEncoder();

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function u32be(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

function lpUtf8(value: string): Uint8Array {
  const bytes = enc.encode(value);
  return concat(u32be(bytes.length), bytes);
}

interface TestIdentity {
  userId: string;
  dsa: { publicKey: Uint8Array; secretKey: Uint8Array };
  kem: { publicKey: Uint8Array; secretKey: Uint8Array };
  x25519Pub: Uint8Array;
  x25519PrivDer: Buffer;
  bundle: SignedIdentityBundle;
}

function createTestIdentity(userId: string): TestIdentity {
  const dsa = ml_dsa87.keygen(randomBytes(32));
  const kem = ml_kem1024.keygen();
  const xkp = generateKeyPairSync('x25519');
  const spki = xkp.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const pkcs8 = xkp.privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
  const x25519Pub = new Uint8Array(spki.subarray(spki.length - 32));

  const userBytes = enc.encode(userId);
  const transcript = concat(
    enc.encode('cocoon/v2/identity-bundle'),
    u32be(userBytes.length),
    userBytes,
    x25519Pub,
    kem.publicKey,
  );
  const sig = ml_dsa87.sign(dsa.secretKey, transcript);

  return {
    userId,
    dsa,
    kem,
    x25519Pub,
    x25519PrivDer: pkcs8,
    bundle: {
      v: 2,
      userId,
      dsaPubB64: Buffer.from(dsa.publicKey).toString('base64'),
      x25519PubB64: Buffer.from(x25519Pub).toString('base64'),
      mlKem1024PubB64: Buffer.from(kem.publicKey).toString('base64'),
      createdAt: Date.now(),
      sigB64: Buffer.from(sig).toString('base64'),
    },
  };
}

function signTestBeacon(identity: TestIdentity, text: string): SignedMeshBeacon {
  const id = `bcn-${randomBytes(4).toString('hex')}`;
  const ts = Date.now();
  const transcript = concat(
    enc.encode('cocoon/v3/public-beacon'),
    lpUtf8(id),
    lpUtf8('#public-mesh'),
    lpUtf8(identity.userId),
    lpUtf8(text),
    lpUtf8(String(ts)),
  );
  const sig = ml_dsa87.sign(identity.dsa.secretKey, transcript);
  return {
    v: 3,
    id,
    channel: '#public-mesh',
    from: identity.userId,
    dsaPubB64: identity.bundle.dsaPubB64,
    text,
    ts,
    sigB64: Buffer.from(sig).toString('base64'),
  };
}

function verifyQuoteServerSide(quote: RelayAttestationQuote, expectedNonce: string): boolean {
  if (quote.v !== 3 || quote.nonce !== expectedNonce) return false;
  const expectedPcr0 = computePcr0(quote.codeMeasurementSha384, quote.platform, quote.attestation_mode);
  if (quote.pcr0Sha384 !== expectedPcr0) return false;
  const { sigB64, ...unsigned } = quote;
  const dsaPub = new Uint8Array(Buffer.from(quote.attestationDsaPubB64, 'base64'));
  const sig = new Uint8Array(Buffer.from(sigB64, 'base64'));
  return ml_dsa87.verify(dsaPub, buildAttestationTranscript(unsigned), sig);
}

function x25519Dh(privPkcs8: Buffer, peerPubRaw: Uint8Array): Uint8Array {
  const privKey = createPrivateKey({ key: privPkcs8, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, Buffer.from(peerPubRaw)]),
    format: 'der',
    type: 'spki',
  });
  return new Uint8Array(diffieHellman({ privateKey: privKey, publicKey: pubKey }));
}

function hybridEncapsulate(recipientX25519Pub: Uint8Array, recipientKemPub: Uint8Array) {
  const eph = generateKeyPairSync('x25519');
  const ephSpki = eph.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const ephPkcs8 = eph.privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer;
  const ephPub = new Uint8Array(ephSpki.subarray(ephSpki.length - 32));

  const ssCl = x25519Dh(ephPkcs8, recipientX25519Pub);
  const { cipherText, sharedSecret: ssPq } = ml_kem1024.encapsulate(recipientKemPub);
  const root = sha3_256(
    concat(enc.encode('cocoon/v2/hybrid-kem/x25519-mlkem1024'), ssPq, ssCl, ephPub, recipientX25519Pub),
  );
  return { root, ephPub, mlKemCt: cipherText };
}

function hybridDecapsulate(
  ephPub: Uint8Array,
  mlKemCt: Uint8Array,
  recipient: TestIdentity,
): Uint8Array {
  const ssCl = x25519Dh(recipient.x25519PrivDer, ephPub);
  const ssPq = ml_kem1024.decapsulate(mlKemCt, recipient.kem.secretKey);
  return sha3_256(
    concat(enc.encode('cocoon/v2/hybrid-kem/x25519-mlkem1024'), ssPq, ssCl, ephPub, recipient.x25519Pub),
  );
}

function makeMessageKey(root: Uint8Array, from: string, to: string, epoch: number, seq: number): Uint8Array {
  const salt = sha384(enc.encode(`cocoon/v2/epoch-salt|${epoch}`));
  let chain = hkdf(sha384, root, salt, enc.encode(`cocoon/v2/chain|${from}->${to}`), 32);
  let msgKey: Uint8Array = new Uint8Array(32);
  for (let i = 0; i <= seq; i++) {
    msgKey = hkdf(sha384, chain, undefined, enc.encode('cocoon/v2/ratchet/msg'), 32);
    chain = hkdf(sha384, chain, undefined, enc.encode('cocoon/v2/ratchet/chain'), 32);
  }
  return msgKey;
}

function sealAead(key: Uint8Array, plaintext: string, aad: string) {
  const nonce = randomBytes(12);
  const ptBuf = Buffer.from(plaintext, 'utf8');
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.from(aad, 'utf8'), { plaintextLength: ptBuf.length });
  const ct = Buffer.concat([cipher.update(ptBuf), cipher.final(), cipher.getAuthTag()]);
  return { nonceB64: nonce.toString('base64'), ctB64: ct.toString('base64') };
}

function openAead(key: Uint8Array, nonceB64: string, ctB64: string, aad: string): string {
  const nonce = Buffer.from(nonceB64, 'base64');
  const buf = Buffer.from(ctB64, 'base64');
  const ct = buf.subarray(0, buf.length - 16);
  const tag = buf.subarray(buf.length - 16);
  const decipher = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aad, 'utf8'), { plaintextLength: ct.length });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

class WsQueue {
  private queue: Record<string, unknown>[] = [];
  private waiters: Array<(msg: Record<string, unknown>) => void> = [];
  public rawFrames: string[] = [];

  constructor(public readonly ws: WebSocket) {
    ws.on('message', (raw) => {
      const str = raw.toString('utf8');
      this.rawFrames.push(str);
      const parsed = JSON.parse(str) as Record<string, unknown>;
      const waiter = this.waiters.shift();
      if (waiter) waiter(parsed);
      else this.queue.push(parsed);
    });
  }

  public next(timeoutMs = 5000): Promise<Record<string, unknown>> {
    const buffered = this.queue.shift();
    if (buffered) return Promise.resolve(buffered);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out waiting for WS frame')), timeoutMs);
      this.waiters.push((msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
    });
  }

  public send(obj: unknown): void {
    this.ws.send(JSON.stringify(obj));
  }

  public close(): void {
    this.ws.close();
  }
}

async function connectAndAuth(
  url: string,
  identity: TestIdentity,
): Promise<{ q: WsQueue; attestation: RelayAttestationQuote; ack: Record<string, unknown> }> {
  const ws = new WebSocket(url);
  const q = new WsQueue(ws);
  const challenge = await q.next();
  expect(challenge.t).toBe('challenge');
  expect(typeof challenge.nonce).toBe('string');

  const attestation = challenge.attestation as RelayAttestationQuote;
  expect(attestation).toBeDefined();
  expect(verifyQuoteServerSide(attestation, String(challenge.nonce))).toBe(true);

  const authMsg = enc.encode(`cocoon/v2/relay-auth|${identity.userId}|${String(challenge.nonce)}`);
  const sig = ml_dsa87.sign(identity.dsa.secretKey, authMsg);
  q.send({
    t: 'auth',
    userId: identity.userId,
    dsaPubB64: identity.bundle.dsaPubB64,
    bundle: identity.bundle,
    sigB64: Buffer.from(sig).toString('base64'),
  });

  const ack = await q.next();
  expect(ack.t).toBe('ack');
  expect(ack.userId).toBe(identity.userId);
  return { q, attestation, ack };
}

describe('COCOON v3 Authenticated TEE Zero-Knowledge Relay E2E', () => {
  let relay: RelayHandle | null = null;

  afterEach(async () => {
    if (relay) {
      await relay.close();
      relay = null;
    }
  });

  it('issues ML-DSA-87 signed DEV_ATTESTATION quotes, rejects spoofed key takeover, relays hybrid handshakes + encrypted messages without plaintext, and supports epoch rekey', async () => {
    relay = await createRelayServer(0, { quiet: true });
    const observedByRelay: string[] = [];
    relay.wss.on('connection', (sock) => {
      sock.on('message', (raw) => observedByRelay.push(raw.toString('utf8')));
    });

    const alice = createTestIdentity('alice');
    const bob = createTestIdentity('bob');
    const mallory = createTestIdentity('alice');

    const { q: aliceConn, attestation: aliceAtt } = await connectAndAuth(relay.url, alice);
    const { q: bobConn } = await connectAndAuth(relay.url, bob);

    expect(aliceAtt.attestation_mode).toBe('DEV_ATTESTATION');
    expect(aliceAtt.codeMeasurementSha384).toMatch(/^[a-f0-9]{96}$/);
    expect(aliceAtt.pcr0Sha384).toMatch(/^[a-f0-9]{96}$/);
    expect(Buffer.from(aliceAtt.ephemeralKemPubB64, 'base64').length).toBe(1568);

    // Spoofed key takeover rejected
    const malloryWs = new WebSocket(relay.url);
    const malloryQ = new WsQueue(malloryWs);
    const malChallenge = await malloryQ.next();
    const malSig = ml_dsa87.sign(
      mallory.dsa.secretKey,
      enc.encode(`cocoon/v2/relay-auth|alice|${String(malChallenge.nonce)}`),
    );
    malloryQ.send({
      t: 'auth',
      userId: 'alice',
      dsaPubB64: mallory.bundle.dsaPubB64,
      bundle: mallory.bundle,
      sigB64: Buffer.from(malSig).toString('base64'),
    });
    const malResp = await malloryQ.next();
    expect(malResp.t).toBe('err');
    expect(malResp.code).toBe('key_mismatch');

    // Invalid signature rejected
    const badSigWs = new WebSocket(relay.url);
    const badSigQ = new WsQueue(badSigWs);
    await badSigQ.next();
    const eve = createTestIdentity('eve');
    badSigQ.send({
      t: 'auth',
      userId: 'eve',
      dsaPubB64: eve.bundle.dsaPubB64,
      bundle: eve.bundle,
      sigB64: randomBytes(4627).toString('base64'),
    });
    const badSigResp = await badSigQ.next();
    expect(badSigResp.t).toBe('err');
    expect(badSigResp.code).toBe('invalid_signature');
    expect(relay.getStats().rejectedAuths).toBe(2);

    // Lookup Bob's signed bundle
    aliceConn.send({ t: 'lookup', userId: 'bob' });
    const bobLookup = await aliceConn.next();
    expect(bobLookup.t).toBe('bundle');
    expect(bobLookup.online).toBe(true);
    const fetchedBobBundle = bobLookup.bundle as SignedIdentityBundle;

    // Hybrid X25519 + ML-KEM-1024 Handshake + Message (Epoch 1)
    const hs1 = hybridEncapsulate(
      new Uint8Array(Buffer.from(fetchedBobBundle.x25519PubB64, 'base64')),
      new Uint8Array(Buffer.from(fetchedBobBundle.mlKem1024PubB64, 'base64')),
    );
    aliceConn.send({
      t: 'handshake',
      to: 'bob',
      handshake: {
        v: 2,
        from: 'alice',
        to: 'bob',
        epoch: 1,
        ephemeralX25519PubB64: Buffer.from(hs1.ephPub).toString('base64'),
        mlKemCiphertextB64: Buffer.from(hs1.mlKemCt).toString('base64'),
        senderBundle: alice.bundle,
      },
    });
    const bobRecvHs1 = await bobConn.next();
    expect(bobRecvHs1.t).toBe('handshake');
    const hs1Payload = bobRecvHs1.handshake as Record<string, string>;
    const bobRoot1 = hybridDecapsulate(
      new Uint8Array(Buffer.from(hs1Payload.ephemeralX25519PubB64, 'base64')),
      new Uint8Array(Buffer.from(hs1Payload.mlKemCiphertextB64, 'base64')),
      bob,
    );
    expect(bobRoot1).toEqual(hs1.root);

    const secretPlaintext = 'TOP-SECRET-CNSA20-PAYLOAD-2027';
    const aad1 = `cocoon/v2|alice|bob|1|0|${Buffer.from(sha384(alice.dsa.publicKey)).toString('hex')}`;
    const sealed1 = sealAead(makeMessageKey(hs1.root, 'alice', 'bob', 1, 0), secretPlaintext, aad1);
    aliceConn.send({
      t: 'msg',
      to: 'bob',
      envelope: {
        v: 2,
        from: 'alice',
        to: 'bob',
        epoch: 1,
        seq: 0,
        senderIdHash: Buffer.from(sha384(alice.dsa.publicKey)).toString('hex'),
        ...sealed1,
      },
    });
    const bobMsg1 = await bobConn.next();
    const env1 = bobMsg1.envelope as Record<string, string>;
    expect(openAead(makeMessageKey(bobRoot1, 'alice', 'bob', 1, 0), env1.nonceB64, env1.ctB64, aad1)).toBe(
      secretPlaintext,
    );
    expect(observedByRelay.join('\n')).not.toContain(secretPlaintext);

    // Epoch 2 rekey
    const hs2 = hybridEncapsulate(bob.x25519Pub, bob.kem.publicKey);
    aliceConn.send({
      t: 'handshake',
      to: 'bob',
      handshake: {
        v: 2,
        from: 'alice',
        to: 'bob',
        epoch: 2,
        ephemeralX25519PubB64: Buffer.from(hs2.ephPub).toString('base64'),
        mlKemCiphertextB64: Buffer.from(hs2.mlKemCt).toString('base64'),
        senderBundle: alice.bundle,
      },
    });
    const bobRecvHs2 = await bobConn.next();
    const hs2Payload = bobRecvHs2.handshake as Record<string, string>;
    const bobRoot2 = hybridDecapsulate(
      new Uint8Array(Buffer.from(hs2Payload.ephemeralX25519PubB64, 'base64')),
      new Uint8Array(Buffer.from(hs2Payload.mlKemCiphertextB64, 'base64')),
      bob,
    );
    expect(bobRoot2).toEqual(hs2.root);

    aliceConn.close();
    bobConn.close();
    malloryQ.close();
    badSigQ.close();
  });

  it('queues opaque encrypted handshake + message in zero-knowledge offline mailbox and flushes when Bob authenticates with ML-DSA-87', async () => {
    relay = await createRelayServer(0, { quiet: true });
    const alice = createTestIdentity('alice');
    const bob = createTestIdentity('bob');

    // Only Alice is online; Bob is completely offline!
    const { q: aliceConn } = await connectAndAuth(relay.url, alice);

    const hs = hybridEncapsulate(bob.x25519Pub, bob.kem.publicKey);
    aliceConn.send({
      t: 'handshake',
      to: 'bob',
      handshake: {
        v: 2,
        from: 'alice',
        to: 'bob',
        epoch: 1,
        ephemeralX25519PubB64: Buffer.from(hs.ephPub).toString('base64'),
        mlKemCiphertextB64: Buffer.from(hs.mlKemCt).toString('base64'),
        senderBundle: alice.bundle,
      },
    });
    const q1 = await aliceConn.next();
    expect(q1.t).toBe('queued');
    expect(q1.to).toBe('bob');
    expect(q1.frameType).toBe('handshake');
    expect(q1.queuedCount).toBe(1);

    const offlineSecret = 'OFFLINE-MAILBOX-E2EE-MESSAGE-V3';
    const aad = `cocoon/v2|alice|bob|1|0|${Buffer.from(sha384(alice.dsa.publicKey)).toString('hex')}`;
    const sealed = sealAead(makeMessageKey(hs.root, 'alice', 'bob', 1, 0), offlineSecret, aad);
    aliceConn.send({
      t: 'msg',
      to: 'bob',
      envelope: {
        v: 2,
        from: 'alice',
        to: 'bob',
        epoch: 1,
        seq: 0,
        senderIdHash: Buffer.from(sha384(alice.dsa.publicKey)).toString('hex'),
        ...sealed,
      },
    });
    const q2 = await aliceConn.next();
    expect(q2.t).toBe('queued');
    expect(q2.frameType).toBe('msg');
    expect(q2.queuedCount).toBe(2);
    expect(relay.getStats().queuedMailboxFrames).toBe(2);

    // Bob comes online later & authenticates with ML-DSA-87 -> immediately receives both queued frames!
    const { q: bobConn, ack: bobAck } = await connectAndAuth(relay.url, bob);
    expect(bobAck.queuedDelivered).toBe(2);
    expect(relay.getStats().queuedMailboxFrames).toBe(0);

    const flushedHs = await bobConn.next();
    expect(flushedHs.t).toBe('handshake');
    expect(flushedHs.queued).toBe(true);
    const hsPayload = flushedHs.handshake as Record<string, string>;
    const bobRoot = hybridDecapsulate(
      new Uint8Array(Buffer.from(hsPayload.ephemeralX25519PubB64, 'base64')),
      new Uint8Array(Buffer.from(hsPayload.mlKemCiphertextB64, 'base64')),
      bob,
    );
    expect(bobRoot).toEqual(hs.root);

    const flushedMsg = await bobConn.next();
    expect(flushedMsg.t).toBe('msg');
    expect(flushedMsg.queued).toBe(true);
    const env = flushedMsg.envelope as Record<string, string>;
    expect(openAead(makeMessageKey(bobRoot, 'alice', 'bob', 1, 0), env.nonceB64, env.ctB64, aad)).toBe(
      offlineSecret,
    );

    aliceConn.close();
    bobConn.close();
  });

  it('forwards WebRTC P2P signaling, sealed-sender mesh gossip packets, ML-DSA-87 #public-mesh beacons, and supports HARDWARE_TEE quote path', async () => {
    // Also verify real HARDWARE_TEE quote file path behavior
    const tempDir = mkdtempSync(join(tmpdir(), 'cocoon-tee-'));
    const quotePath = join(tempDir, 'snp-report.bin');
    writeFileSync(quotePath, Buffer.from('AMD-SEV-SNP-HARDWARE-ATTESTATION-REPORT-BLOB'));

    try {
      relay = await createRelayServer(0, { quiet: true, teeQuotePath: quotePath });
      const alice = createTestIdentity('alice');
      const bob = createTestIdentity('bob');

      const { q: aliceConn, attestation: hwAtt } = await connectAndAuth(relay.url, alice);
      const { q: bobConn } = await connectAndAuth(relay.url, bob);

      expect(hwAtt.attestation_mode).toBe('HARDWARE_TEE');
      expect(hwAtt.platform).toBe('linux-tsm-amd-sev-snp');
      expect(hwAtt.hardwareQuoteB64).toBeDefined();

      // 1. WebRTC P2P offer/answer signaling forwarding
      aliceConn.send({
        t: 'signal',
        to: 'bob',
        signal: { kind: 'offer', sdp: 'v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n' },
      });
      const bobSignal = await bobConn.next();
      expect(bobSignal.t).toBe('signal');
      expect(bobSignal.from).toBe('alice');
      expect((bobSignal.signal as { kind: string }).kind).toBe('offer');

      // 2. Sealed-sender multi-hop mesh packet forwarding (ttl--, hopCount++)
      aliceConn.send({
        t: 'mesh',
        packet: {
          v: 3,
          packetId: '11223344556677889900aabbccddeeff',
          destHint: '0123456789abcdef',
          kind: 'envelope',
          ttl: 4,
          hopCount: 0,
          maxHops: 4,
          routeTrace: ['node:alice1'],
          payloadB64: Buffer.from('opaque-ciphertext').toString('base64'),
          createdAt: Date.now(),
        },
      });
      const bobMesh = await bobConn.next();
      expect(bobMesh.t).toBe('mesh');
      const pkt = bobMesh.packet as { ttl: number; hopCount: number; routeTrace: string[] };
      expect(pkt.ttl).toBe(3);
      expect(pkt.hopCount).toBe(1);
      expect(pkt.routeTrace).toHaveLength(2);

      // 3. #public-mesh ML-DSA-87 signed beacon broadcast + tampered beacon rejection
      const validBeacon = signTestBeacon(alice, 'Hello #public-mesh from Alice');
      aliceConn.send({ t: 'beacon', beacon: validBeacon });
      const aliceEcho = await aliceConn.next();
      const bobBeacon = await bobConn.next();
      expect(aliceEcho.t).toBe('beacon');
      expect(bobBeacon.t).toBe('beacon');
      expect((bobBeacon.beacon as SignedMeshBeacon).text).toBe('Hello #public-mesh from Alice');

      // Tampered beacon MUST be rejected by relay
      aliceConn.send({
        t: 'beacon',
        beacon: { ...validBeacon, text: 'Forged beacon text' },
      });
      const forgedErr = await aliceConn.next();
      expect(forgedErr.t).toBe('err');
      expect(forgedErr.code).toBe('invalid_beacon');

      const stats = relay.getStats();
      expect(stats.relayedSignals).toBe(1);
      expect(stats.relayedMeshPackets).toBe(1);
      expect(stats.relayedBeacons).toBe(1);
      expect(stats.attestationMode).toBe('HARDWARE_TEE');

      aliceConn.close();
      bobConn.close();
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
