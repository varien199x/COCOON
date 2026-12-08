import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { afterEach, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { createRelayServer, type RelayHandle, type SignedIdentityBundle } from './relay';

const enc = new TextEncoder();
const dec = new TextDecoder();

// ASN.1 DER prefixes for raw 32-byte X25519 keys in Node crypto
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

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

async function connectAndAuth(url: string, identity: TestIdentity): Promise<WsQueue> {
  const ws = new WebSocket(url);
  const q = new WsQueue(ws);
  const challenge = await q.next();
  expect(challenge.t).toBe('challenge');
  expect(typeof challenge.nonce).toBe('string');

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
  return q;
}

describe('COCOON v2 Authenticated Zero-Knowledge Relay E2E', () => {
  let relay: RelayHandle | null = null;

  afterEach(async () => {
    if (relay) {
      await relay.close();
      relay = null;
    }
  });

  it('authenticates PQC clients via ML-DSA-87, rejects spoofed key takeover, completes hybrid handshake, relays encrypted messages without seeing plaintext, and supports epoch rekey', async () => {
    relay = await createRelayServer(0, { quiet: true });
    const observedByRelay: string[] = [];
    relay.wss.on('connection', (sock) => {
      sock.on('message', (raw) => observedByRelay.push(raw.toString('utf8')));
    });

    const alice = createTestIdentity('alice');
    const bob = createTestIdentity('bob');
    const mallory = createTestIdentity('alice'); // Different ML-DSA-87 key claiming userId "alice"!

    // 1. Alice and Bob authenticate with ML-DSA-87 challenge-response
    const aliceConn = await connectAndAuth(relay.url, alice);
    const bobConn = await connectAndAuth(relay.url, bob);

    // 2. Spoofed key takeover by Mallory claiming "alice" MUST be rejected
    const malloryWs = new WebSocket(relay.url);
    const malloryQ = new WsQueue(malloryWs);
    const malChallenge = await malloryQ.next();
    expect(malChallenge.t).toBe('challenge');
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
    expect(relay.getStats().rejectedAuths).toBe(1);

    // 3. Invalid signature auth attempt MUST also be rejected
    const badSigWs = new WebSocket(relay.url);
    const badSigQ = new WsQueue(badSigWs);
    await badSigQ.next(); // challenge
    const eve = createTestIdentity('eve');
    const bogusSig = randomBytes(4627);
    badSigQ.send({
      t: 'auth',
      userId: 'eve',
      dsaPubB64: eve.bundle.dsaPubB64,
      bundle: eve.bundle,
      sigB64: bogusSig.toString('base64'),
    });
    const badSigResp = await badSigQ.next();
    expect(badSigResp.t).toBe('err');
    expect(badSigResp.code).toBe('invalid_signature');
    expect(relay.getStats().rejectedAuths).toBe(2);

    // 4. Alice looks up Bob's signed bundle from relay
    aliceConn.send({ t: 'lookup', userId: 'bob' });
    const bobLookup = await aliceConn.next();
    expect(bobLookup.t).toBe('bundle');
    expect(bobLookup.online).toBe(true);
    const fetchedBobBundle = bobLookup.bundle as SignedIdentityBundle;
    expect(fetchedBobBundle.dsaPubB64).toBe(bob.bundle.dsaPubB64);

    // 5. Alice performs X25519 + ML-KEM-1024 hybrid encapsulation & sends signed handshake (Epoch 1)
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
    expect(bobRecvHs1.from).toBe('alice');
    const hs1Payload = bobRecvHs1.handshake as Record<string, string>;
    const bobRoot1 = hybridDecapsulate(
      new Uint8Array(Buffer.from(hs1Payload.ephemeralX25519PubB64, 'base64')),
      new Uint8Array(Buffer.from(hs1Payload.mlKemCiphertextB64, 'base64')),
      bob,
    );
    expect(bobRoot1).toEqual(hs1.root);

    // 6. Exchange ratcheted encrypted message over relay & verify relay NEVER sees plaintext
    const secretPlaintext = 'TOP-SECRET-CNSA20-PAYLOAD-2027';
    const aad1 = `cocoon/v2|alice|bob|1|0|${Buffer.from(sha384(alice.dsa.publicKey)).toString('hex')}`;
    const key1 = makeMessageKey(hs1.root, 'alice', 'bob', 1, 0);
    const sealed1 = sealAead(key1, secretPlaintext, aad1);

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
    expect(bobMsg1.t).toBe('msg');
    const env1 = bobMsg1.envelope as Record<string, string>;
    const bobKey1 = makeMessageKey(bobRoot1, 'alice', 'bob', 1, 0);
    expect(openAead(bobKey1, env1.nonceB64, env1.ctB64, aad1)).toBe(secretPlaintext);

    // Verify relay never saw plaintext anywhere across all wire frames
    expect(observedByRelay.join('\n')).not.toContain(secretPlaintext);

    // 7. Rekey to Epoch 2 with fresh hybrid X25519 + ML-KEM-1024 encapsulation
    const hs2 = hybridEncapsulate(bob.x25519Pub, bob.kem.publicKey);
    expect(hs2.root).not.toEqual(hs1.root);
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
    expect(bobRecvHs2.t).toBe('handshake');
    const hs2Payload = bobRecvHs2.handshake as Record<string, string>;
    const bobRoot2 = hybridDecapsulate(
      new Uint8Array(Buffer.from(hs2Payload.ephemeralX25519PubB64, 'base64')),
      new Uint8Array(Buffer.from(hs2Payload.mlKemCiphertextB64, 'base64')),
      bob,
    );
    expect(bobRoot2).toEqual(hs2.root);

    const epoch2Plaintext = 'EPOCH-2-POST-COMPROMISE-MESSAGE';
    const aad2 = `cocoon/v2|alice|bob|2|0|${Buffer.from(sha384(alice.dsa.publicKey)).toString('hex')}`;
    const key2 = makeMessageKey(hs2.root, 'alice', 'bob', 2, 0);
    const sealed2 = sealAead(key2, epoch2Plaintext, aad2);

    aliceConn.send({
      t: 'msg',
      to: 'bob',
      envelope: {
        v: 2,
        from: 'alice',
        to: 'bob',
        epoch: 2,
        seq: 0,
        senderIdHash: Buffer.from(sha384(alice.dsa.publicKey)).toString('hex'),
        ...sealed2,
      },
    });

    const bobMsg2 = await bobConn.next();
    const env2 = bobMsg2.envelope as Record<string, string>;
    const bobKey2 = makeMessageKey(bobRoot2, 'alice', 'bob', 2, 0);
    expect(openAead(bobKey2, env2.nonceB64, env2.ctB64, aad2)).toBe(epoch2Plaintext);
    expect(observedByRelay.join('\n')).not.toContain(epoch2Plaintext);

    // 8. Check stats & clean disconnect
    const stats = relay.getStats();
    expect(stats.relayedHandshakes).toBe(2);
    expect(stats.relayedMessages).toBe(2);
    expect(stats.onlineUsers).toBe(2);

    aliceConn.close();
    bobConn.close();
    malloryQ.close();
    badSigQ.close();
  });
});
