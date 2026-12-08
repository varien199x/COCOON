import { describe, expect, it } from 'vitest';
import {
  decryptRatchetedMessage,
  encryptRatchetedMessage,
  openEnvelope,
  sealEnvelope,
} from './envelope';
import {
  acceptSignedHandshake,
  computeSafetyNumber,
  createSignedBundle,
  createSignedHandshake,
  decapsulateHybrid,
  destroyIdentity,
  encapsulateHybrid,
  fromBase64,
  generateIdentity,
  hashIdentityKey,
  signRelayAuth,
  toBase64,
  utf8Decode,
  utf8Encode,
  verifyRelayAuth,
  verifySignedBundle,
} from './pqc';
import { MAX_SKIP, RatchetError, RatchetSession } from './ratchet';
import { exportEncryptedVault, importEncryptedVault } from './vault';

describe('COCOON v2 Post-Quantum Cryptography Core', () => {
  it('completes X25519 + ML-KEM-1024 hybrid KEM roundtrip and rejects low-order keys / tampered ciphertexts', () => {
    const bob = generateIdentity('bob');
    const enc = encapsulateHybrid(bob.x25519.publicKey, bob.kem.publicKey);
    expect(enc.sharedSecret.length).toBe(32);
    expect(enc.ephemeralX25519Pub.length).toBe(32);
    expect(enc.mlKemCiphertext.length).toBe(1568);

    const dec = decapsulateHybrid(
      enc.ephemeralX25519Pub,
      enc.mlKemCiphertext,
      bob.x25519.secretKey,
      bob.x25519.publicKey,
      bob.kem.secretKey,
    );
    expect(dec).toEqual(enc.sharedSecret);

    // Tampering with a single byte of ML-KEM-1024 ciphertext must yield a different shared secret (implicit rejection)
    const tamperedCt = new Uint8Array(enc.mlKemCiphertext);
    tamperedCt[0] ^= 0xff;
    const decTampered = decapsulateHybrid(
      enc.ephemeralX25519Pub,
      tamperedCt,
      bob.x25519.secretKey,
      bob.x25519.publicKey,
      bob.kem.secretKey,
    );
    expect(decTampered).not.toEqual(enc.sharedSecret);

    // Low-order all-zero X25519 public key must be rejected
    expect(() => encapsulateHybrid(new Uint8Array(32), bob.kem.publicKey)).toThrow(
      /low-order|invalid/i,
    );

    destroyIdentity(bob);
  });

  it('signs and verifies ML-DSA-87 identity bundles and rejects any tampering', () => {
    const alice = generateIdentity('alice');
    const bundle = createSignedBundle(alice);

    expect(verifySignedBundle(bundle, 'alice')).toBe(true);
    expect(verifySignedBundle(bundle, 'mallory')).toBe(false);

    // Tamper userId
    expect(verifySignedBundle({ ...bundle, userId: 'alice-spoof' })).toBe(false);

    // Tamper X25519 public key
    const badX25519 = fromBase64(bundle.x25519PubB64);
    badX25519[0] ^= 0x01;
    expect(verifySignedBundle({ ...bundle, x25519PubB64: toBase64(badX25519) })).toBe(false);

    // Tamper ML-KEM-1024 public key
    const badKem = fromBase64(bundle.mlKem1024PubB64);
    badKem[10] ^= 0x80;
    expect(verifySignedBundle({ ...bundle, mlKem1024PubB64: toBase64(badKem) })).toBe(false);

    // Tamper signature
    const badSig = fromBase64(bundle.sigB64);
    badSig[42] ^= 0x04;
    expect(verifySignedBundle({ ...bundle, sigB64: toBase64(badSig) })).toBe(false);

    // Relay challenge-response ML-DSA-87 signing
    const nonce = 'nonce-32-bytes-challenge-example-0001';
    const sigB64 = signRelayAuth(alice, nonce);
    expect(verifyRelayAuth('alice', nonce, bundle.dsaPubB64, sigB64)).toBe(true);
    expect(verifyRelayAuth('alice', 'wrong-nonce-value-0002', bundle.dsaPubB64, sigB64)).toBe(false);
    expect(verifyRelayAuth('bob', nonce, bundle.dsaPubB64, sigB64)).toBe(false);

    destroyIdentity(alice);
  });

  it('establishes authenticated signed handshakes, enforces key pinning, and computes symmetric safety numbers', () => {
    const alice = generateIdentity('alice');
    const bob = generateIdentity('bob');
    const mallory = generateIdentity('mallory');

    const bobBundle = createSignedBundle(bob);
    const { handshake, rootSecret: aliceRoot } = createSignedHandshake(alice, bobBundle, 1);
    const { rootSecret: bobRoot } = acceptSignedHandshake(bob, handshake);

    expect(bobRoot).toEqual(aliceRoot);

    // Tampered handshake epoch fails ML-DSA-87 verification
    expect(() => acceptSignedHandshake(bob, { ...handshake, epoch: 2 })).toThrow(
      /handshake signature/i,
    );

    // Key pinning detects MITM key swap
    const malloryBundle = createSignedBundle(mallory);
    expect(() => acceptSignedHandshake(bob, handshake, malloryBundle.dsaPubB64)).toThrow(
      /key changed/i,
    );

    // Safety numbers are symmetric and produce 12 x 5-digit blocks
    const snAlice = computeSafetyNumber(alice.dsa.publicKey, bob.dsa.publicKey);
    const snBob = computeSafetyNumber(bob.dsa.publicKey, alice.dsa.publicKey);
    expect(snAlice.blocks).toHaveLength(12);
    for (const block of snAlice.blocks) {
      expect(block).toMatch(/^\d{5}$/);
    }
    expect(snAlice).toEqual(snBob);

    destroyIdentity(alice);
    destroyIdentity(bob);
    destroyIdentity(mallory);
  });

  it('enforces HKDF-SHA-384 ratchet forward secrecy, out-of-order delivery, replay rejection, and epoch rekeying', () => {
    const alice = generateIdentity('alice');
    const bob = generateIdentity('bob');
    const bobBundle = createSignedBundle(bob);

    const { handshake, rootSecret: aRoot } = createSignedHandshake(alice, bobBundle, 1);
    const { rootSecret: bRoot } = acceptSignedHandshake(bob, handshake);

    const aliceSession = new RatchetSession(aRoot, 'alice', 'bob', 1);
    const bobSession = new RatchetSession(bRoot, 'bob', 'alice', 1);
    const aliceHash = hashIdentityKey(alice.dsa.publicKey);
    const bobHash = hashIdentityKey(bob.dsa.publicKey);

    // Send 3 messages from Alice and deliver out of order: #2, #0, #1
    const env0 = encryptRatchetedMessage(aliceSession, utf8Encode('msg-0'), aliceHash);
    const env1 = encryptRatchetedMessage(aliceSession, utf8Encode('msg-1'), aliceHash);
    const env2 = encryptRatchetedMessage(aliceSession, utf8Encode('msg-2'), aliceHash);

    expect(utf8Decode(decryptRatchetedMessage(bobSession, env2, aliceHash))).toBe('msg-2');
    expect(utf8Decode(decryptRatchetedMessage(bobSession, env0, aliceHash))).toBe('msg-0');
    expect(utf8Decode(decryptRatchetedMessage(bobSession, env1, aliceHash))).toBe('msg-1');

    // Replay of any previously accepted message MUST be rejected
    expect(() => decryptRatchetedMessage(bobSession, env0, aliceHash)).toThrow(RatchetError);
    expect(() => decryptRatchetedMessage(bobSession, env2, aliceHash)).toThrow(/Replay detected/i);

    // Bidirectional reply from Bob -> Alice
    const reply = encryptRatchetedMessage(bobSession, utf8Encode('ack-from-bob'), bobHash);
    expect(utf8Decode(decryptRatchetedMessage(aliceSession, reply, bobHash))).toBe('ack-from-bob');

    // Out-of-window sequence number (> MAX_SKIP) MUST be rejected
    const fakeFarEnv = { ...env2, seq: 3 + MAX_SKIP + 1 };
    expect(() => decryptRatchetedMessage(bobSession, fakeFarEnv, aliceHash)).toThrow(
      /exceeds max skip window/i,
    );

    // Tampered frame at seq=3 must fail AEAD WITHOUT advancing/corrupting Bob's ratchet
    const env3 = encryptRatchetedMessage(aliceSession, utf8Encode('legit-3'), aliceHash);
    const badCt = fromBase64(env3.ctB64);
    badCt[0] ^= 0xff;
    expect(() =>
      decryptRatchetedMessage(bobSession, { ...env3, ctB64: toBase64(badCt) }, aliceHash),
    ).toThrow();
    // Legitimate env3 still succeeds!
    expect(utf8Decode(decryptRatchetedMessage(bobSession, env3, aliceHash))).toBe('legit-3');

    // Ephemeral rekeying to Epoch 2
    const rekey = createSignedHandshake(alice, bobBundle, 2);
    const bobRekey = acceptSignedHandshake(bob, rekey.handshake);
    aliceSession.rekey(rekey.rootSecret, 2);
    bobSession.rekey(bobRekey.rootSecret, 2);

    // Stale epoch 1 frame is rejected
    expect(() => decryptRatchetedMessage(bobSession, env0, aliceHash)).toThrow(/stale epoch/i);

    // Epoch 2 message works cleanly
    const envEpoch2 = encryptRatchetedMessage(aliceSession, utf8Encode('post-compromise-ok'), aliceHash);
    expect(envEpoch2.epoch).toBe(2);
    expect(envEpoch2.seq).toBe(0);
    expect(utf8Decode(decryptRatchetedMessage(bobSession, envEpoch2, aliceHash))).toBe(
      'post-compromise-ok',
    );

    aliceSession.destroy();
    bobSession.destroy();
    destroyIdentity(alice);
    destroyIdentity(bob);
  });

  it('authenticates every AAD header field with XChaCha20-Poly1305', () => {
    const alice = generateIdentity('alice');
    const key = new Uint8Array(32).fill(0x5a);
    const senderHash = hashIdentityKey(alice.dsa.publicKey);
    const env = sealEnvelope(utf8Encode('strict-aad-test'), key, {
      from: 'alice',
      to: 'bob',
      epoch: 1,
      seq: 7,
      senderIdHash: senderHash,
    });

    expect(utf8Decode(openEnvelope(env, key))).toBe('strict-aad-test');

    // Every single AAD header mutation MUST fail Poly1305 authentication
    expect(() => openEnvelope({ ...env, from: 'mallory' }, key)).toThrow();
    expect(() => openEnvelope({ ...env, to: 'charlie' }, key)).toThrow();
    expect(() => openEnvelope({ ...env, epoch: 2 }, key)).toThrow();
    expect(() => openEnvelope({ ...env, seq: 8 }, key)).toThrow();
    expect(() => openEnvelope({ ...env, senderIdHash: '0'.repeat(96) }, key)).toThrow();

    // Nonce and ciphertext bitflips MUST fail
    const badNonce = fromBase64(env.nonceB64);
    badNonce[5] ^= 0x01;
    expect(() => openEnvelope({ ...env, nonceB64: toBase64(badNonce) }, key)).toThrow();

    const badCt = fromBase64(env.ctB64);
    badCt[badCt.length - 1] ^= 0x01;
    expect(() => openEnvelope({ ...env, ctB64: toBase64(badCt) }, key)).toThrow();

    destroyIdentity(alice);
  });

  it('encrypts and restores identity vault with PBKDF2-SHA-384 + AES-256-GCM and rejects wrong passphrases', async () => {
    const alice = generateIdentity('alice-vault');
    const vault = await exportEncryptedVault(alice, 'correct-horse-battery-staple-2027');

    expect(vault.format).toBe('cocoon-vault-v2');
    expect(vault.kdf).toBe('PBKDF2-SHA-384');
    expect(vault.iterations).toBe(200_000);
    expect(vault.cipher).toBe('AES-256-GCM');
    // Confirm raw secret keys do not appear in serialized vault
    const serialized = JSON.stringify(vault);
    expect(serialized).not.toContain(toBase64(alice.dsa.secretKey).slice(0, 32));
    expect(serialized).not.toContain(toBase64(alice.kem.secretKey).slice(0, 32));

    const restored = await importEncryptedVault(vault, 'correct-horse-battery-staple-2027');
    expect(restored.userId).toBe(alice.userId);
    expect(restored.dsa.publicKey).toEqual(alice.dsa.publicKey);
    expect(restored.dsa.secretKey).toEqual(alice.dsa.secretKey);
    expect(restored.kem.publicKey).toEqual(alice.kem.publicKey);
    expect(restored.kem.secretKey).toEqual(alice.kem.secretKey);
    expect(restored.x25519.publicKey).toEqual(alice.x25519.publicKey);
    expect(restored.x25519.secretKey).toEqual(alice.x25519.secretKey);

    // Wrong passphrase rejected
    await expect(importEncryptedVault(vault, 'wrong-passphrase-999')).rejects.toThrow(
      /wrong passphrase|tampered/i,
    );

    // Tampered ciphertext rejected
    const badCt = fromBase64(vault.ctB64);
    badCt[0] ^= 0x42;
    await expect(
      importEncryptedVault({ ...vault, ctB64: toBase64(badCt) }, 'correct-horse-battery-staple-2027'),
    ).rejects.toThrow();

    destroyIdentity(alice);
    destroyIdentity(restored);
  });
});
