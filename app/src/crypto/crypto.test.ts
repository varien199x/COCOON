import { sha384 } from '@noble/hashes/sha2';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import { createSignedBeacon, verifySignedBeacon } from './beacon';
import {
  decryptRatchetedMessage,
  encryptRatchetedMessage,
  openEnvelope,
  sealEnvelope,
} from './envelope';
import {
  createInviteDeepUri,
  createInviteUrl,
  decodeMessagePayload,
  encodeMessagePayload,
  exportSneakernetDrop,
  parseInviteInput,
  parseSneakernetDrop,
} from './invite';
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
  randomBytes,
  signRelayAuth,
  toBase64,
  toHex,
  utf8Decode,
  utf8Encode,
  verifyRelayAuth,
  verifySignedBundle,
} from './pqc';
import { MAX_SKIP, RatchetError, RatchetSession } from './ratchet';
import {
  buildAttestationTranscript,
  computeExpectedPcr0,
  createPinnedRelayRecord,
  verifyRelayAttestation,
  type RelayAttestationQuote,
} from './tee';
import {
  decryptVaultWithPrfOutput,
  encryptVaultWithPrfOutput,
  exportEncryptedVault,
  importEncryptedVault,
} from './vault';

function makeSignedTestQuote(
  nonce: string,
  mode: 'DEV_ATTESTATION' | 'HARDWARE_TEE' = 'DEV_ATTESTATION',
  overrides: Partial<Omit<RelayAttestationQuote, 'sigB64'>> = {},
): RelayAttestationQuote {
  const dsa = ml_dsa87.keygen(randomBytes(32));
  const kem = ml_kem1024.keygen();
  const codeMeasurementSha384 = toHex(sha384(utf8Encode('relay.ts-source-v3')));
  const platform = mode === 'HARDWARE_TEE' ? 'linux-tsm-amd-sev-snp' : 'local-software-measured (win32/x64)';
  const hwBytes = mode === 'HARDWARE_TEE' ? utf8Encode('REAL-SNP-HARDWARE-REPORT-BYTES') : undefined;
  const mrtdSha384 = hwBytes ? toHex(sha384(hwBytes)) : toHex(sha384(utf8Encode('dev-mrtd-seed')));
  const now = Date.now();

  const unsigned: Omit<RelayAttestationQuote, 'sigB64'> = {
    v: 3,
    attestation_mode: mode,
    platform,
    relayId: hashIdentityKey(dsa.publicKey).slice(0, 24),
    codeMeasurementSha384,
    pcr0Sha384: computeExpectedPcr0(codeMeasurementSha384, platform, mode),
    mrtdSha384,
    ...(hwBytes ? { hardwareQuoteB64: toBase64(hwBytes) } : {}),
    ephemeralKemPubB64: toBase64(kem.publicKey),
    attestationDsaPubB64: toBase64(dsa.publicKey),
    nonce,
    issuedAt: now,
    expiresAt: now + 120_000,
    ...overrides,
  };
  const sig = ml_dsa87.sign(dsa.secretKey, buildAttestationTranscript(unsigned));
  return { ...unsigned, sigB64: toBase64(sig) };
}

describe('COCOON v3 Post-Quantum Cryptography Core', () => {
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
    expect(verifySignedBundle({ ...bundle, userId: 'alice-spoof' })).toBe(false);

    const badX25519 = fromBase64(bundle.x25519PubB64);
    badX25519[0] ^= 0x01;
    expect(verifySignedBundle({ ...bundle, x25519PubB64: toBase64(badX25519) })).toBe(false);

    const badKem = fromBase64(bundle.mlKem1024PubB64);
    badKem[10] ^= 0x80;
    expect(verifySignedBundle({ ...bundle, mlKem1024PubB64: toBase64(badKem) })).toBe(false);

    const badSig = fromBase64(bundle.sigB64);
    badSig[42] ^= 0x04;
    expect(verifySignedBundle({ ...bundle, sigB64: toBase64(badSig) })).toBe(false);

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

    expect(() => acceptSignedHandshake(bob, { ...handshake, epoch: 2 })).toThrow(
      /handshake signature/i,
    );

    const malloryBundle = createSignedBundle(mallory);
    expect(() => acceptSignedHandshake(bob, handshake, malloryBundle.dsaPubB64)).toThrow(
      /key changed/i,
    );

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

    const env0 = encryptRatchetedMessage(aliceSession, utf8Encode('msg-0'), aliceHash);
    const env1 = encryptRatchetedMessage(aliceSession, utf8Encode('msg-1'), aliceHash);
    const env2 = encryptRatchetedMessage(aliceSession, utf8Encode('msg-2'), aliceHash);

    expect(utf8Decode(decryptRatchetedMessage(bobSession, env2, aliceHash))).toBe('msg-2');
    expect(utf8Decode(decryptRatchetedMessage(bobSession, env0, aliceHash))).toBe('msg-0');
    expect(utf8Decode(decryptRatchetedMessage(bobSession, env1, aliceHash))).toBe('msg-1');

    expect(() => decryptRatchetedMessage(bobSession, env0, aliceHash)).toThrow(RatchetError);
    expect(() => decryptRatchetedMessage(bobSession, env2, aliceHash)).toThrow(/Replay detected/i);

    const reply = encryptRatchetedMessage(bobSession, utf8Encode('ack-from-bob'), bobHash);
    expect(utf8Decode(decryptRatchetedMessage(aliceSession, reply, bobHash))).toBe('ack-from-bob');

    const fakeFarEnv = { ...env2, seq: 3 + MAX_SKIP + 1 };
    expect(() => decryptRatchetedMessage(bobSession, fakeFarEnv, aliceHash)).toThrow(
      /exceeds max skip window/i,
    );

    const env3 = encryptRatchetedMessage(aliceSession, utf8Encode('legit-3'), aliceHash);
    const badCt = fromBase64(env3.ctB64);
    badCt[0] ^= 0xff;
    expect(() =>
      decryptRatchetedMessage(bobSession, { ...env3, ctB64: toBase64(badCt) }, aliceHash),
    ).toThrow();
    expect(utf8Decode(decryptRatchetedMessage(bobSession, env3, aliceHash))).toBe('legit-3');

    const rekey = createSignedHandshake(alice, bobBundle, 2);
    const bobRekey = acceptSignedHandshake(bob, rekey.handshake);
    aliceSession.rekey(rekey.rootSecret, 2);
    bobSession.rekey(bobRekey.rootSecret, 2);

    expect(() => decryptRatchetedMessage(bobSession, env0, aliceHash)).toThrow(/stale epoch/i);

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

    expect(() => openEnvelope({ ...env, from: 'mallory' }, key)).toThrow();
    expect(() => openEnvelope({ ...env, to: 'charlie' }, key)).toThrow();
    expect(() => openEnvelope({ ...env, epoch: 2 }, key)).toThrow();
    expect(() => openEnvelope({ ...env, seq: 8 }, key)).toThrow();
    expect(() => openEnvelope({ ...env, senderIdHash: '0'.repeat(96) }, key)).toThrow();

    const badNonce = fromBase64(env.nonceB64);
    badNonce[5] ^= 0x01;
    expect(() => openEnvelope({ ...env, nonceB64: toBase64(badNonce) }, key)).toThrow();

    const badCt = fromBase64(env.ctB64);
    badCt[badCt.length - 1] ^= 0x01;
    expect(() => openEnvelope({ ...env, ctB64: toBase64(badCt) }, key)).toThrow();

    destroyIdentity(alice);
  });

  it('encrypts and restores identity vault with PBKDF2-SHA-384 + AES-256-GCM and WebAuthn PRF wrapping', async () => {
    const alice = generateIdentity('alice-vault');
    const vault = await exportEncryptedVault(alice, 'correct-horse-battery-staple-2027');

    expect(vault.format).toBe('cocoon-vault-v2');
    expect(vault.kdf).toBe('PBKDF2-SHA-384');
    expect(vault.iterations).toBe(200_000);
    expect(vault.cipher).toBe('AES-256-GCM');
    const serialized = JSON.stringify(vault);
    expect(serialized).not.toContain(toBase64(alice.dsa.secretKey).slice(0, 32));
    expect(serialized).not.toContain(toBase64(alice.kem.secretKey).slice(0, 32));

    const restored = await importEncryptedVault(vault, 'correct-horse-battery-staple-2027');
    expect(restored.userId).toBe(alice.userId);
    expect(restored.dsa.secretKey).toEqual(alice.dsa.secretKey);
    expect(restored.kem.secretKey).toEqual(alice.kem.secretKey);

    await expect(importEncryptedVault(vault, 'wrong-passphrase-999')).rejects.toThrow(
      /wrong passphrase|tampered/i,
    );

    const badCt = fromBase64(vault.ctB64);
    badCt[0] ^= 0x42;
    await expect(
      importEncryptedVault({ ...vault, ctB64: toBase64(badCt) }, 'correct-horse-battery-staple-2027'),
    ).rejects.toThrow();

    // WebAuthn Passkey PRF wrapping roundtrip + wrong PRF secret rejection
    const prfSecret = randomBytes(32);
    const prfSalt = randomBytes(32);
    const prfVault = await encryptVaultWithPrfOutput(alice, prfSecret, toBase64(randomBytes(16)), prfSalt);
    expect(prfVault.format).toBe('cocoon-vault-v3-prf');
    const restoredPrf = await decryptVaultWithPrfOutput(prfVault, prfSecret);
    expect(restoredPrf.dsa.publicKey).toEqual(alice.dsa.publicKey);
    await expect(decryptVaultWithPrfOutput(prfVault, randomBytes(32))).rejects.toThrow(/PRF key mismatch/i);

    destroyIdentity(alice);
    destroyIdentity(restored);
    destroyIdentity(restoredPrf);
  });

  it('verifies ML-DSA-87 TEE attestation quotes, rejects tampered PCR/measurements, and alerts on pinned relay key mismatch', () => {
    const nonce = toBase64(randomBytes(32));
    const devQuote = makeSignedTestQuote(nonce, 'DEV_ATTESTATION');
    const hwQuote = makeSignedTestQuote(nonce, 'HARDWARE_TEE');

    const devRes = verifyRelayAttestation(devQuote, nonce);
    expect(devRes.valid).toBe(true);
    expect(devRes.mode).toBe('DEV_ATTESTATION');
    expect(devRes.pinMismatch).toBe(false);

    const hwRes = verifyRelayAttestation(hwQuote, nonce);
    expect(hwRes.valid).toBe(true);
    expect(hwRes.mode).toBe('HARDWARE_TEE');

    // Wrong challenge nonce must fail
    expect(verifyRelayAttestation(devQuote, 'wrong-nonce').valid).toBe(false);

    // Tampered PCR0 / code measurement must fail
    const badPcr = { ...devQuote, pcr0Sha384: 'f'.repeat(96) };
    expect(verifyRelayAttestation(badPcr, nonce).valid).toBe(false);

    const badCode = { ...devQuote, codeMeasurementSha384: 'a'.repeat(96) };
    expect(verifyRelayAttestation(badCode, nonce).valid).toBe(false);

    // Tampered ML-DSA-87 signature must fail
    const badSig = fromBase64(devQuote.sigB64);
    badSig[12] ^= 0x10;
    expect(verifyRelayAttestation({ ...devQuote, sigB64: toBase64(badSig) }, nonce).valid).toBe(false);

    // Expired quote must fail freshness check
    expect(verifyRelayAttestation(devQuote, nonce, null, devQuote.expiresAt + 1000).valid).toBe(false);

    // Mismatched pinned relay key triggers immediate pinMismatch alert!
    const pin = createPinnedRelayRecord('ws://localhost:8787', devQuote);
    expect(verifyRelayAttestation(devQuote, nonce, pin).valid).toBe(true);

    const rogueRelayQuote = makeSignedTestQuote(nonce, 'DEV_ATTESTATION'); // different ML-DSA-87 key
    const pinFail = verifyRelayAttestation(rogueRelayQuote, nonce, pin);
    expect(pinFail.valid).toBe(false);
    expect(pinFail.pinMismatch).toBe(true);
    expect(pinFail.reason).toMatch(/PIN MISMATCH/i);
  });

  it('roundtrips compact #invite=... URLs and cocoon:// URIs, verifies ML-DSA-87, completes hybrid handshake, and rejects tampering', () => {
    const alice = generateIdentity('alice');
    const bob = generateIdentity('bob');
    const aliceBundle = createSignedBundle(alice);

    const url = createInviteUrl(aliceBundle, 'http://localhost:5173/', 'ws://localhost:8787');
    expect(url).toContain('#invite=');
    const decodedUrl = parseInviteInput(url);
    expect(decodedUrl.bundle.userId).toBe('alice');
    expect(decodedUrl.relayUrl).toBe('ws://localhost:8787');
    expect(verifySignedBundle(decodedUrl.bundle, 'alice')).toBe(true);

    const deepUri = createInviteDeepUri(aliceBundle);
    expect(deepUri.startsWith('cocoon://invite/')).toBe(true);
    const decodedUri = parseInviteInput(deepUri);
    expect(decodedUri.bundle.dsaPubB64).toBe(aliceBundle.dsaPubB64);

    // Complete full hybrid X25519 + ML-KEM-1024 handshake using the invite bundle
    const { handshake, rootSecret: bobRoot } = createSignedHandshake(bob, decodedUrl.bundle, 1);
    const { rootSecret: aliceRoot } = acceptSignedHandshake(alice, handshake);
    expect(aliceRoot).toEqual(bobRoot);

    // Tampered invite token rejected
    const tamperedUrl = `${url.slice(0, -4)}AAAA`;
    expect(() => parseInviteInput(tamperedUrl)).toThrow();

    // Encrypted attachment payload + Sneakernet .cocoon drop roundtrip
    const encoded = encodeMessagePayload('Check this blueprint', {
      name: 'schematic.png',
      mime: 'image/png',
      size: 4,
      dataB64: toBase64(new Uint8Array([1, 2, 3, 4])),
    });
    const decodedPayload = decodeMessagePayload(encoded);
    expect(decodedPayload.text).toBe('Check this blueprint');
    expect(decodedPayload.attachment?.name).toBe('schematic.png');

    const dropJson = exportSneakernetDrop({ format: 'cocoon-drop-v3', kind: 'handshake', handshake });
    const parsedDrop = parseSneakernetDrop(dropJson);
    expect(parsedDrop.kind).toBe('handshake');

    // #public-mesh ML-DSA-87 signed beacon roundtrip & tamper rejection
    const beacon = createSignedBeacon(alice, 'Mesh node online on 915MHz');
    expect(verifySignedBeacon(beacon)).toBe(true);
    expect(verifySignedBeacon({ ...beacon, text: 'Tampered beacon text' })).toBe(false);

    destroyIdentity(alice);
    destroyIdentity(bob);
  });
});
