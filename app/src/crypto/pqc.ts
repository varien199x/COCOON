import { x25519 } from '@noble/curves/ed25519';
import { sha384 } from '@noble/hashes/sha2';
import { sha3_256 } from '@noble/hashes/sha3';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

export const SUITE_ID = 'X25519+ML-KEM-1024 / ML-DSA-87 / XChaCha20-Poly1305';

export const ML_DSA_87_PUB_BYTES = 2592;
export const ML_DSA_87_SEC_BYTES = 4896;
export const ML_DSA_87_SIG_BYTES = 4627;
export const ML_KEM_1024_PUB_BYTES = 1568;
export const ML_KEM_1024_SEC_BYTES = 3168;
export const ML_KEM_1024_CT_BYTES = 1568;
export const X25519_KEY_BYTES = 32;

export const BUNDLE_DOMAIN = 'cocoon/v2/identity-bundle';
export const RELAY_AUTH_DOMAIN = 'cocoon/v2/relay-auth';
export const HYBRID_KEM_DOMAIN = 'cocoon/v2/hybrid-kem/x25519-mlkem1024';
export const HANDSHAKE_DOMAIN = 'cocoon/v2/handshake';
export const SAFETY_NUMBER_DOMAIN = 'cocoon/v2/safety-number';

const USER_ID_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function isValidUserId(userId: string): boolean {
  return typeof userId === 'string' && USER_ID_RE.test(userId);
}

export function utf8Encode(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function zeroize(bytes: Uint8Array | null | undefined): void {
  if (bytes) {
    bytes.fill(0);
  }
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`Expected uint32, got ${n}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, false);
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, Math.min(i + chunk, bytes.length));
    for (let j = 0; j < slice.length; j++) {
      binary += String.fromCharCode(slice[j]);
    }
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64.trim());
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface IdentityKeys {
  userId: string;
  dsa: KeyPair;
  kem: KeyPair;
  x25519: KeyPair;
  createdAt: number;
}

export interface SignedIdentityBundle {
  v: 2;
  userId: string;
  dsaPubB64: string;
  x25519PubB64: string;
  mlKem1024PubB64: string;
  createdAt: number;
  sigB64: string;
}

export interface HybridEncapsulation {
  sharedSecret: Uint8Array;
  ephemeralX25519Pub: Uint8Array;
  mlKemCiphertext: Uint8Array;
}

export interface SignedHandshake {
  v: 2;
  from: string;
  to: string;
  epoch: number;
  ephemeralX25519PubB64: string;
  mlKemCiphertextB64: string;
  senderBundle: SignedIdentityBundle;
  sigB64: string;
}

export interface SafetyNumber {
  blocks: string[];
  formatted: string;
  qrPayload: string;
  digestHex: string;
}

export function generateIdentity(userId: string): IdentityKeys {
  if (!isValidUserId(userId)) {
    throw new Error('Invalid userId: use 1-48 chars matching [a-zA-Z0-9._-]');
  }
  const dsaSeed = randomBytes(32);
  const dsa = ml_dsa87.keygen(dsaSeed);
  zeroize(dsaSeed);
  const kem = ml_kem1024.keygen();
  const x25519Sec = x25519.utils.randomPrivateKey();
  const x25519Pub = x25519.getPublicKey(x25519Sec);

  return {
    userId,
    dsa,
    kem,
    x25519: { publicKey: x25519Pub, secretKey: x25519Sec },
    createdAt: Date.now(),
  };
}

export function destroyIdentity(identity: IdentityKeys | null | undefined): void {
  if (!identity) return;
  zeroize(identity.dsa.secretKey);
  zeroize(identity.kem.secretKey);
  zeroize(identity.x25519.secretKey);
}

export function buildBundleTranscript(
  userId: string,
  x25519Pub: Uint8Array,
  mlKem1024Pub: Uint8Array,
): Uint8Array {
  const userBytes = utf8Encode(userId);
  return concatBytes(
    utf8Encode(BUNDLE_DOMAIN),
    u32be(userBytes.length),
    userBytes,
    x25519Pub,
    mlKem1024Pub,
  );
}

export function createSignedBundle(identity: IdentityKeys): SignedIdentityBundle {
  const transcript = buildBundleTranscript(
    identity.userId,
    identity.x25519.publicKey,
    identity.kem.publicKey,
  );
  const sig = ml_dsa87.sign(identity.dsa.secretKey, transcript);
  return {
    v: 2,
    userId: identity.userId,
    dsaPubB64: toBase64(identity.dsa.publicKey),
    x25519PubB64: toBase64(identity.x25519.publicKey),
    mlKem1024PubB64: toBase64(identity.kem.publicKey),
    createdAt: identity.createdAt,
    sigB64: toBase64(sig),
  };
}

export function verifySignedBundle(
  bundle: SignedIdentityBundle,
  expectedUserId?: string,
): boolean {
  try {
    if (!bundle || bundle.v !== 2) return false;
    if (!isValidUserId(bundle.userId)) return false;
    if (expectedUserId !== undefined && bundle.userId !== expectedUserId) return false;

    const dsaPub = fromBase64(bundle.dsaPubB64);
    const x25519Pub = fromBase64(bundle.x25519PubB64);
    const mlKemPub = fromBase64(bundle.mlKem1024PubB64);
    const sig = fromBase64(bundle.sigB64);

    if (
      dsaPub.length !== ML_DSA_87_PUB_BYTES ||
      x25519Pub.length !== X25519_KEY_BYTES ||
      mlKemPub.length !== ML_KEM_1024_PUB_BYTES ||
      sig.length !== ML_DSA_87_SIG_BYTES
    ) {
      return false;
    }

    const transcript = buildBundleTranscript(bundle.userId, x25519Pub, mlKemPub);
    return ml_dsa87.verify(dsaPub, transcript, sig);
  } catch {
    return false;
  }
}

export function buildRelayAuthMessage(userId: string, nonce: string): Uint8Array {
  return utf8Encode(`${RELAY_AUTH_DOMAIN}|${userId}|${nonce}`);
}

export function signRelayAuth(identity: IdentityKeys, nonce: string): string {
  const msg = buildRelayAuthMessage(identity.userId, nonce);
  const sig = ml_dsa87.sign(identity.dsa.secretKey, msg);
  return toBase64(sig);
}

export function verifyRelayAuth(
  userId: string,
  nonce: string,
  dsaPubB64: string,
  sigB64: string,
): boolean {
  try {
    if (!isValidUserId(userId) || typeof nonce !== 'string' || nonce.length < 16) return false;
    const dsaPub = fromBase64(dsaPubB64);
    const sig = fromBase64(sigB64);
    if (dsaPub.length !== ML_DSA_87_PUB_BYTES || sig.length !== ML_DSA_87_SIG_BYTES) return false;
    return ml_dsa87.verify(dsaPub, buildRelayAuthMessage(userId, nonce), sig);
  } catch {
    return false;
  }
}

function combineHybridSecrets(
  ssPq: Uint8Array,
  ssCl: Uint8Array,
  ctCl: Uint8Array,
  pkCl: Uint8Array,
): Uint8Array {
  // X-Wing-style domain-separated SHA3-256 combiner:
  // SHA3-256(domain || ss_pq || ss_cl || ct_cl || pk_cl) -> 32-byte hybrid root secret
  const material = concatBytes(utf8Encode(HYBRID_KEM_DOMAIN), ssPq, ssCl, ctCl, pkCl);
  try {
    return sha3_256(material);
  } finally {
    zeroize(material);
  }
}

export function encapsulateHybrid(
  recipientX25519Pub: Uint8Array,
  recipientMlKemPub: Uint8Array,
): HybridEncapsulation {
  if (recipientX25519Pub.length !== X25519_KEY_BYTES) {
    throw new Error(`Invalid X25519 public key length: ${recipientX25519Pub.length}`);
  }
  if (recipientMlKemPub.length !== ML_KEM_1024_PUB_BYTES) {
    throw new Error(`Invalid ML-KEM-1024 public key length: ${recipientMlKemPub.length}`);
  }

  const ephSec = x25519.utils.randomPrivateKey();
  const ephPub = x25519.getPublicKey(ephSec);
  let ssCl: Uint8Array | null = null;
  let ssPq: Uint8Array | null = null;

  try {
    ssCl = x25519.getSharedSecret(ephSec, recipientX25519Pub);
    if (isAllZero(ssCl)) {
      throw new Error('Rejected low-order X25519 public key');
    }
    const kemOut = ml_kem1024.encapsulate(recipientMlKemPub);
    ssPq = kemOut.sharedSecret;
    const sharedSecret = combineHybridSecrets(ssPq, ssCl, ephPub, recipientX25519Pub);
    return {
      sharedSecret,
      ephemeralX25519Pub: ephPub,
      mlKemCiphertext: kemOut.cipherText,
    };
  } finally {
    zeroize(ephSec);
    zeroize(ssCl);
    zeroize(ssPq);
  }
}

export function decapsulateHybrid(
  ephemeralX25519Pub: Uint8Array,
  mlKemCiphertext: Uint8Array,
  recipientX25519Sec: Uint8Array,
  recipientX25519Pub: Uint8Array,
  recipientMlKemSec: Uint8Array,
): Uint8Array {
  if (ephemeralX25519Pub.length !== X25519_KEY_BYTES) {
    throw new Error(`Invalid ephemeral X25519 key length: ${ephemeralX25519Pub.length}`);
  }
  if (mlKemCiphertext.length !== ML_KEM_1024_CT_BYTES) {
    throw new Error(`Invalid ML-KEM-1024 ciphertext length: ${mlKemCiphertext.length}`);
  }
  if (recipientX25519Sec.length !== X25519_KEY_BYTES || recipientX25519Pub.length !== X25519_KEY_BYTES) {
    throw new Error('Invalid local X25519 keypair');
  }
  if (recipientMlKemSec.length !== ML_KEM_1024_SEC_BYTES) {
    throw new Error('Invalid local ML-KEM-1024 secret key');
  }

  let ssCl: Uint8Array | null = null;
  let ssPq: Uint8Array | null = null;
  try {
    ssCl = x25519.getSharedSecret(recipientX25519Sec, ephemeralX25519Pub);
    if (isAllZero(ssCl)) {
      throw new Error('Rejected low-order ephemeral X25519 key');
    }
    ssPq = ml_kem1024.decapsulate(mlKemCiphertext, recipientMlKemSec);
    return combineHybridSecrets(ssPq, ssCl, ephemeralX25519Pub, recipientX25519Pub);
  } finally {
    zeroize(ssCl);
    zeroize(ssPq);
  }
}

function buildHandshakeTranscript(
  from: string,
  to: string,
  epoch: number,
  ephemeralX25519Pub: Uint8Array,
  mlKemCiphertext: Uint8Array,
): Uint8Array {
  const fromBytes = utf8Encode(from);
  const toBytes = utf8Encode(to);
  return concatBytes(
    utf8Encode(HANDSHAKE_DOMAIN),
    u32be(fromBytes.length),
    fromBytes,
    u32be(toBytes.length),
    toBytes,
    u32be(epoch),
    ephemeralX25519Pub,
    mlKemCiphertext,
  );
}

export function createSignedHandshake(
  identity: IdentityKeys,
  recipientBundle: SignedIdentityBundle,
  epoch: number,
): { handshake: SignedHandshake; rootSecret: Uint8Array } {
  if (!verifySignedBundle(recipientBundle)) {
    throw new Error('Cannot initiate handshake: recipient ML-DSA-87 bundle signature is invalid');
  }
  if (!Number.isInteger(epoch) || epoch < 1) {
    throw new Error(`Invalid handshake epoch: ${epoch}`);
  }

  const recipientX25519Pub = fromBase64(recipientBundle.x25519PubB64);
  const recipientMlKemPub = fromBase64(recipientBundle.mlKem1024PubB64);
  const { sharedSecret, ephemeralX25519Pub, mlKemCiphertext } = encapsulateHybrid(
    recipientX25519Pub,
    recipientMlKemPub,
  );

  const senderBundle = createSignedBundle(identity);
  const transcript = buildHandshakeTranscript(
    identity.userId,
    recipientBundle.userId,
    epoch,
    ephemeralX25519Pub,
    mlKemCiphertext,
  );
  const sig = ml_dsa87.sign(identity.dsa.secretKey, transcript);

  return {
    rootSecret: sharedSecret,
    handshake: {
      v: 2,
      from: identity.userId,
      to: recipientBundle.userId,
      epoch,
      ephemeralX25519PubB64: toBase64(ephemeralX25519Pub),
      mlKemCiphertextB64: toBase64(mlKemCiphertext),
      senderBundle,
      sigB64: toBase64(sig),
    },
  };
}

export function acceptSignedHandshake(
  identity: IdentityKeys,
  handshake: SignedHandshake,
  pinnedPeerDsaPubB64?: string,
): { rootSecret: Uint8Array; peerBundle: SignedIdentityBundle } {
  if (!handshake || handshake.v !== 2) {
    throw new Error('Invalid handshake version');
  }
  if (handshake.to !== identity.userId) {
    throw new Error(`Handshake addressed to ${handshake.to}, not ${identity.userId}`);
  }
  if (!Number.isInteger(handshake.epoch) || handshake.epoch < 1) {
    throw new Error('Invalid handshake epoch');
  }
  if (!verifySignedBundle(handshake.senderBundle, handshake.from)) {
    throw new Error('Handshake rejected: sender ML-DSA-87 identity bundle signature is invalid');
  }
  if (pinnedPeerDsaPubB64 && handshake.senderBundle.dsaPubB64 !== pinnedPeerDsaPubB64) {
    throw new Error('Handshake rejected: peer ML-DSA-87 identity key changed (possible MITM)');
  }

  const peerDsaPub = fromBase64(handshake.senderBundle.dsaPubB64);
  const ephX25519Pub = fromBase64(handshake.ephemeralX25519PubB64);
  const mlKemCt = fromBase64(handshake.mlKemCiphertextB64);
  const sig = fromBase64(handshake.sigB64);

  if (sig.length !== ML_DSA_87_SIG_BYTES) {
    throw new Error('Handshake rejected: malformed ML-DSA-87 signature');
  }

  const transcript = buildHandshakeTranscript(
    handshake.from,
    handshake.to,
    handshake.epoch,
    ephX25519Pub,
    mlKemCt,
  );
  if (!ml_dsa87.verify(peerDsaPub, transcript, sig)) {
    throw new Error('Handshake rejected: invalid ML-DSA-87 handshake signature');
  }

  const rootSecret = decapsulateHybrid(
    ephX25519Pub,
    mlKemCt,
    identity.x25519.secretKey,
    identity.x25519.publicKey,
    identity.kem.secretKey,
  );

  return { rootSecret, peerBundle: handshake.senderBundle };
}

export function hashIdentityKey(dsaPub: Uint8Array): string {
  return toHex(sha384(dsaPub));
}

export function formatIdentityFingerprint(dsaPub: Uint8Array): string {
  const hex = hashIdentityKey(dsaPub).slice(0, 32).toUpperCase();
  const groups: string[] = [];
  for (let i = 0; i < hex.length; i += 4) {
    groups.push(hex.slice(i, i + 4));
  }
  return groups.join(':');
}

export function computeSafetyNumber(dsaPubA: Uint8Array, dsaPubB: Uint8Array): SafetyNumber {
  const [first, second] = compareBytes(dsaPubA, dsaPubB) <= 0 ? [dsaPubA, dsaPubB] : [dsaPubB, dsaPubA];
  const digest = sha384(concatBytes(utf8Encode(SAFETY_NUMBER_DOMAIN), first, second));
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  const blocks: string[] = [];
  for (let i = 0; i < 12; i++) {
    const val = view.getUint32(i * 4, false) % 100000;
    blocks.push(val.toString().padStart(5, '0'));
  }
  const digestHex = toHex(digest);
  return {
    blocks,
    formatted: `${blocks.slice(0, 6).join(' ')}\n${blocks.slice(6).join(' ')}`,
    qrPayload: `cocoon-v2://safety/${digestHex}`,
    digestHex,
  };
}
