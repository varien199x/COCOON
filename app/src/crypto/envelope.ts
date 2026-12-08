import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import {
  fromBase64,
  isValidUserId,
  randomBytes,
  toBase64,
  utf8Encode,
  zeroize,
} from './pqc';
import type { RatchetSession } from './ratchet';

export const XCHACHA_NONCE_BYTES = 24;
export const POLY1305_TAG_BYTES = 16;

export interface EnvelopeHeader {
  from: string;
  to: string;
  epoch: number;
  seq: number;
  senderIdHash: string;
}

export interface WireEnvelope extends EnvelopeHeader {
  v: 2;
  nonceB64: string;
  ctB64: string;
}

const HEX_HASH_RE = /^[a-f0-9]{64,96}$/;

export function formatCanonicalAad(header: EnvelopeHeader): string {
  if (!isValidUserId(header.from) || !isValidUserId(header.to)) {
    throw new Error('Envelope header contains invalid sender or recipient ID');
  }
  if (!Number.isInteger(header.epoch) || header.epoch < 1) {
    throw new Error(`Invalid envelope epoch: ${header.epoch}`);
  }
  if (!Number.isInteger(header.seq) || header.seq < 0) {
    throw new Error(`Invalid envelope seq: ${header.seq}`);
  }
  if (!HEX_HASH_RE.test(header.senderIdHash)) {
    throw new Error('Invalid envelope senderIdHash');
  }
  return `cocoon/v2|${header.from}|${header.to}|${header.epoch}|${header.seq}|${header.senderIdHash}`;
}

export function buildCanonicalAad(header: EnvelopeHeader): Uint8Array {
  return utf8Encode(formatCanonicalAad(header));
}

export function sealEnvelope(
  plaintext: Uint8Array,
  messageKey: Uint8Array,
  header: EnvelopeHeader,
): WireEnvelope {
  if (messageKey.length !== 32) {
    throw new Error(`Expected 32-byte XChaCha20-Poly1305 key, got ${messageKey.length}`);
  }
  const nonce = randomBytes(XCHACHA_NONCE_BYTES);
  const aad = buildCanonicalAad(header);
  const ciphertext = xchacha20poly1305(messageKey, nonce, aad).encrypt(plaintext);

  return {
    v: 2,
    from: header.from,
    to: header.to,
    epoch: header.epoch,
    seq: header.seq,
    senderIdHash: header.senderIdHash,
    nonceB64: toBase64(nonce),
    ctB64: toBase64(ciphertext),
  };
}

export function openEnvelope(envelope: WireEnvelope, messageKey: Uint8Array): Uint8Array {
  if (!envelope || envelope.v !== 2) {
    throw new Error('Unsupported envelope version');
  }
  if (messageKey.length !== 32) {
    throw new Error(`Expected 32-byte XChaCha20-Poly1305 key, got ${messageKey.length}`);
  }
  const nonce = fromBase64(envelope.nonceB64);
  if (nonce.length !== XCHACHA_NONCE_BYTES) {
    throw new Error(`Invalid XChaCha20 nonce length: ${nonce.length}`);
  }
  const ciphertext = fromBase64(envelope.ctB64);
  if (ciphertext.length < POLY1305_TAG_BYTES) {
    throw new Error('Truncated ciphertext');
  }
  const aad = buildCanonicalAad(envelope);
  return xchacha20poly1305(messageKey, nonce, aad).decrypt(ciphertext);
}

export function encryptRatchetedMessage(
  session: RatchetSession,
  plaintext: Uint8Array,
  senderIdHash: string,
): WireEnvelope {
  const { epoch, seq, messageKey } = session.nextSendKey();
  try {
    return sealEnvelope(plaintext, messageKey, {
      from: session.localId,
      to: session.peerId,
      epoch,
      seq,
      senderIdHash,
    });
  } finally {
    zeroize(messageKey);
  }
}

export function decryptRatchetedMessage(
  session: RatchetSession,
  envelope: WireEnvelope,
  expectedPeerIdHash: string,
): Uint8Array {
  if (envelope.from !== session.peerId || envelope.to !== session.localId) {
    throw new Error('Envelope routing mismatch for active session');
  }
  if (envelope.senderIdHash !== expectedPeerIdHash) {
    throw new Error('Envelope senderIdHash does not match verified peer ML-DSA-87 identity');
  }
  return session.decryptWith(envelope.epoch, envelope.seq, (messageKey) =>
    openEnvelope(envelope, messageKey),
  );
}
