import {
  createSignedBundle,
  fromBase64,
  isValidUserId,
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SEC_BYTES,
  ML_KEM_1024_PUB_BYTES,
  ML_KEM_1024_SEC_BYTES,
  randomBytes,
  toBase64,
  utf8Decode,
  utf8Encode,
  verifySignedBundle,
  X25519_KEY_BYTES,
  zeroize,
  type IdentityKeys,
} from './pqc';

export const VAULT_FORMAT = 'cocoon-vault-v2' as const;
export const VAULT_KDF = 'PBKDF2-SHA-384' as const;
export const VAULT_ITERATIONS = 200_000;
export const VAULT_CIPHER = 'AES-256-GCM' as const;
const VAULT_AAD = utf8Encode(`${VAULT_FORMAT}|${VAULT_KDF}|${VAULT_ITERATIONS}|${VAULT_CIPHER}`);

export interface EncryptedVault {
  format: typeof VAULT_FORMAT;
  kdf: typeof VAULT_KDF;
  iterations: number;
  cipher: typeof VAULT_CIPHER;
  saltB64: string;
  ivB64: string;
  ctB64: string;
}

interface SerializedIdentity {
  v: 2;
  userId: string;
  createdAt: number;
  dsaPubB64: string;
  dsaSecB64: string;
  kemPubB64: string;
  kemSecB64: string;
  x25519PubB64: string;
  x25519SecB64: string;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveVaultKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this environment');
  }
  const passBytes = utf8Encode(passphrase);
  try {
    const keyMaterial = await subtle.importKey('raw', toArrayBuffer(passBytes), 'PBKDF2', false, [
      'deriveKey',
    ]);
    return await subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: toArrayBuffer(salt),
        iterations,
        hash: 'SHA-384',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  } finally {
    zeroize(passBytes);
  }
}

export async function exportEncryptedVault(
  identity: IdentityKeys,
  passphrase: string,
): Promise<EncryptedVault> {
  if (passphrase.length < 8) {
    throw new Error('Vault passphrase must be at least 8 characters');
  }

  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveVaultKey(passphrase, salt, VAULT_ITERATIONS);

  const payload: SerializedIdentity = {
    v: 2,
    userId: identity.userId,
    createdAt: identity.createdAt,
    dsaPubB64: toBase64(identity.dsa.publicKey),
    dsaSecB64: toBase64(identity.dsa.secretKey),
    kemPubB64: toBase64(identity.kem.publicKey),
    kemSecB64: toBase64(identity.kem.secretKey),
    x25519PubB64: toBase64(identity.x25519.publicKey),
    x25519SecB64: toBase64(identity.x25519.secretKey),
  };

  const pt = utf8Encode(JSON.stringify(payload));
  try {
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(VAULT_AAD),
      },
      key,
      toArrayBuffer(pt),
    );

    return {
      format: VAULT_FORMAT,
      kdf: VAULT_KDF,
      iterations: VAULT_ITERATIONS,
      cipher: VAULT_CIPHER,
      saltB64: toBase64(salt),
      ivB64: toBase64(iv),
      ctB64: toBase64(new Uint8Array(ctBuf)),
    };
  } finally {
    zeroize(pt);
  }
}

export async function importEncryptedVault(
  vault: EncryptedVault,
  passphrase: string,
): Promise<IdentityKeys> {
  if (!vault || vault.format !== VAULT_FORMAT) {
    throw new Error('Unrecognized vault format (expected cocoon-vault-v2)');
  }
  if (vault.kdf !== VAULT_KDF || vault.cipher !== VAULT_CIPHER) {
    throw new Error('Unsupported vault KDF or cipher suite');
  }
  if (!Number.isInteger(vault.iterations) || vault.iterations < VAULT_ITERATIONS) {
    throw new Error(`Vault PBKDF2 iterations below minimum (${VAULT_ITERATIONS})`);
  }
  if (!passphrase) {
    throw new Error('Passphrase is required to unlock vault');
  }

  const salt = fromBase64(vault.saltB64);
  const iv = fromBase64(vault.ivB64);
  const ct = fromBase64(vault.ctB64);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 16) {
    throw new Error('Malformed encrypted vault parameters');
  }

  const key = await deriveVaultKey(passphrase, salt, vault.iterations);
  let ptBytes: Uint8Array | null = null;
  try {
    const ptBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(VAULT_AAD),
      },
      key,
      toArrayBuffer(ct),
    );
    ptBytes = new Uint8Array(ptBuf);
    const parsed = JSON.parse(utf8Decode(ptBytes)) as SerializedIdentity;

    if (parsed.v !== 2 || !isValidUserId(parsed.userId)) {
      throw new Error('Corrupted identity payload inside vault');
    }

    const identity: IdentityKeys = {
      userId: parsed.userId,
      createdAt: parsed.createdAt,
      dsa: {
        publicKey: fromBase64(parsed.dsaPubB64),
        secretKey: fromBase64(parsed.dsaSecB64),
      },
      kem: {
        publicKey: fromBase64(parsed.kemPubB64),
        secretKey: fromBase64(parsed.kemSecB64),
      },
      x25519: {
        publicKey: fromBase64(parsed.x25519PubB64),
        secretKey: fromBase64(parsed.x25519SecB64),
      },
    };

    if (
      identity.dsa.publicKey.length !== ML_DSA_87_PUB_BYTES ||
      identity.dsa.secretKey.length !== ML_DSA_87_SEC_BYTES ||
      identity.kem.publicKey.length !== ML_KEM_1024_PUB_BYTES ||
      identity.kem.secretKey.length !== ML_KEM_1024_SEC_BYTES ||
      identity.x25519.publicKey.length !== X25519_KEY_BYTES ||
      identity.x25519.secretKey.length !== X25519_KEY_BYTES
    ) {
      throw new Error('Vault key lengths do not match CNSA 2.0 suite');
    }

    // Self-check keypair consistency by signing and verifying a bundle
    const bundle = createSignedBundle(identity);
    if (!verifySignedBundle(bundle, identity.userId)) {
      throw new Error('Vault identity failed ML-DSA-87 self-verification');
    }

    return identity;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Vault')) throw err;
    if (err instanceof Error && err.message.startsWith('Corrupted')) throw err;
    throw new Error('Failed to decrypt vault: wrong passphrase or tampered file');
  } finally {
    zeroize(ptBytes);
  }
}
