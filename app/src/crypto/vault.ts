import { hkdf } from '@noble/hashes/hkdf';
import { sha384 } from '@noble/hashes/sha2';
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
export const VAULT_PRF_KDF = 'WEBAUTHN-PRF-HKDF-SHA-384' as const;
export const VAULT_ITERATIONS = 200_000;
export const VAULT_CIPHER = 'AES-256-GCM' as const;

const VAULT_AAD = utf8Encode(`${VAULT_FORMAT}|${VAULT_KDF}|${VAULT_ITERATIONS}|${VAULT_CIPHER}`);
const PRF_VAULT_AAD = utf8Encode(`cocoon-vault-v3|${VAULT_PRF_KDF}|${VAULT_CIPHER}`);

const IDB_NAME = 'cocoon-v3-keystore';
const IDB_VERSION = 1;
const IDB_STORE = 'vaults';
const IDB_ACTIVE_KEY = 'active-session-vault';

export type CustodyMode = 'ram-only' | 'idb-passphrase' | 'idb-passkey-prf';

export interface EncryptedVault {
  format: typeof VAULT_FORMAT;
  kdf: typeof VAULT_KDF;
  iterations: number;
  cipher: typeof VAULT_CIPHER;
  saltB64: string;
  ivB64: string;
  ctB64: string;
}

export interface PasskeyPrfVault {
  format: 'cocoon-vault-v3-prf';
  kdf: typeof VAULT_PRF_KDF;
  cipher: typeof VAULT_CIPHER;
  credentialIdB64: string;
  prfSaltB64: string;
  ivB64: string;
  ctB64: string;
  userIdHint: string;
}

export type StoredLocalVault =
  | { kind: 'passphrase'; savedAt: number; userIdHint: string; vault: EncryptedVault }
  | { kind: 'passkey-prf'; savedAt: number; userIdHint: string; vault: PasskeyPrfVault };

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

function serializeIdentity(identity: IdentityKeys): SerializedIdentity {
  return {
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
}

function hydrateIdentity(parsed: SerializedIdentity): IdentityKeys {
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

  const bundle = createSignedBundle(identity);
  if (!verifySignedBundle(bundle, identity.userId)) {
    throw new Error('Vault identity failed ML-DSA-87 self-verification');
  }

  return identity;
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
  const pt = utf8Encode(JSON.stringify(serializeIdentity(identity)));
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
    return hydrateIdentity(parsed);
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Vault')) throw err;
    if (err instanceof Error && err.message.startsWith('Corrupted')) throw err;
    throw new Error('Failed to decrypt vault: wrong passphrase or tampered file');
  } finally {
    zeroize(ptBytes);
  }
}

/**
 * Pure WebCrypto AES-256-GCM wrapping driven by a 32-byte WebAuthn PRF output (via HKDF-SHA-384).
 */
export async function encryptVaultWithPrfOutput(
  identity: IdentityKeys,
  prfOutput: Uint8Array,
  credentialIdB64: string,
  prfSalt: Uint8Array,
): Promise<PasskeyPrfVault> {
  if (prfOutput.length < 32) {
    throw new Error('WebAuthn PRF output must be at least 32 bytes');
  }
  const wrappingKeyBytes = hkdf(
    sha384,
    prfOutput,
    prfSalt,
    utf8Encode('cocoon/v3/webauthn-prf-vault-key'),
    32,
  );
  const iv = randomBytes(12);
  const pt = utf8Encode(JSON.stringify(serializeIdentity(identity)));
  try {
    const aesKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(wrappingKeyBytes),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const ctBuf = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(PRF_VAULT_AAD) },
      aesKey,
      toArrayBuffer(pt),
    );
    return {
      format: 'cocoon-vault-v3-prf',
      kdf: VAULT_PRF_KDF,
      cipher: VAULT_CIPHER,
      credentialIdB64,
      prfSaltB64: toBase64(prfSalt),
      ivB64: toBase64(iv),
      ctB64: toBase64(new Uint8Array(ctBuf)),
      userIdHint: identity.userId,
    };
  } finally {
    zeroize(wrappingKeyBytes);
    zeroize(pt);
  }
}

export async function decryptVaultWithPrfOutput(
  vault: PasskeyPrfVault,
  prfOutput: Uint8Array,
): Promise<IdentityKeys> {
  if (!vault || vault.format !== 'cocoon-vault-v3-prf' || vault.kdf !== VAULT_PRF_KDF) {
    throw new Error('Invalid WebAuthn PRF vault format');
  }
  const prfSalt = fromBase64(vault.prfSaltB64);
  const iv = fromBase64(vault.ivB64);
  const ct = fromBase64(vault.ctB64);
  const wrappingKeyBytes = hkdf(
    sha384,
    prfOutput,
    prfSalt,
    utf8Encode('cocoon/v3/webauthn-prf-vault-key'),
    32,
  );
  let ptBytes: Uint8Array | null = null;
  try {
    const aesKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(wrappingKeyBytes),
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    const ptBuf = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(PRF_VAULT_AAD) },
      aesKey,
      toArrayBuffer(ct),
    );
    ptBytes = new Uint8Array(ptBuf);
    const parsed = JSON.parse(utf8Decode(ptBytes)) as SerializedIdentity;
    return hydrateIdentity(parsed);
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Vault')) throw err;
    if (err instanceof Error && err.message.startsWith('Corrupted')) throw err;
    throw new Error('Failed to unlock passkey vault: authenticator PRF key mismatch or tampered vault');
  } finally {
    zeroize(wrappingKeyBytes);
    zeroize(ptBytes);
  }
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof globalThis.window !== 'undefined' &&
    typeof globalThis.PublicKeyCredential !== 'undefined' &&
    Boolean(globalThis.navigator?.credentials?.create) &&
    Boolean(globalThis.navigator?.credentials?.get)
  );
}

interface PrfExtensionResults {
  prf?: {
    enabled?: boolean;
    results?: { first?: ArrayBuffer };
  };
}

export async function createWebAuthnPrfVault(identity: IdentityKeys): Promise<PasskeyPrfVault> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn Passkeys are not supported in this browser — use Passphrase custody');
  }
  const prfSalt = randomBytes(32);
  const challenge = randomBytes(32);
  const userHandle = utf8Encode(identity.userId).slice(0, 64);

  const created = (await navigator.credentials.create({
    publicKey: {
      rp: { name: 'COCOON v3 Post-Quantum Messenger' },
      user: {
        id: toArrayBuffer(userHandle),
        name: identity.userId,
        displayName: identity.userId,
      },
      challenge: toArrayBuffer(challenge),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: toArrayBuffer(prfSalt) } },
      } as unknown as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!created) {
    throw new Error('Passkey registration was cancelled');
  }
  const ext = created.getClientExtensionResults() as unknown as PrfExtensionResults;
  const credentialIdB64 = toBase64(new Uint8Array(created.rawId));

  let firstResult = ext.prf?.results?.first;
  if (!firstResult) {
    // Some authenticators evaluate PRF on get() rather than create()
    if (ext.prf?.enabled === false) {
      throw new Error('Authenticator does not support WebAuthn PRF extension — use Passphrase custody');
    }
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: toArrayBuffer(randomBytes(32)),
        allowCredentials: [{ type: 'public-key', id: created.rawId }],
        userVerification: 'required',
        timeout: 60_000,
        extensions: {
          prf: { eval: { first: toArrayBuffer(prfSalt) } },
        } as unknown as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!assertion) throw new Error('Passkey PRF evaluation cancelled');
    const getExt = assertion.getClientExtensionResults() as unknown as PrfExtensionResults;
    firstResult = getExt.prf?.results?.first;
  }

  if (!firstResult || firstResult.byteLength < 32) {
    throw new Error('Browser/authenticator did not return WebAuthn PRF secret — fall back to Passphrase');
  }

  const prfBytes = new Uint8Array(firstResult);
  try {
    return await encryptVaultWithPrfOutput(identity, prfBytes, credentialIdB64, prfSalt);
  } finally {
    zeroize(prfBytes);
  }
}

export async function unlockWebAuthnPrfVault(vault: PasskeyPrfVault): Promise<IdentityKeys> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn Passkeys are not supported in this browser');
  }
  const credId = fromBase64(vault.credentialIdB64);
  const prfSalt = fromBase64(vault.prfSaltB64);
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: toArrayBuffer(randomBytes(32)),
      allowCredentials: [{ type: 'public-key', id: toArrayBuffer(credId) }],
      userVerification: 'required',
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: toArrayBuffer(prfSalt) } },
      } as unknown as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Passkey authentication cancelled');
  }
  const ext = assertion.getClientExtensionResults() as unknown as PrfExtensionResults;
  const firstResult = ext.prf?.results?.first;
  if (!firstResult || firstResult.byteLength < 32) {
    throw new Error('Authenticator did not return PRF output for this passkey');
  }
  const prfBytes = new Uint8Array(firstResult);
  try {
    return await decryptVaultWithPrfOutput(vault, prfBytes);
  } finally {
    zeroize(prfBytes);
  }
}

// ============================================================================
// IndexedDB Encrypted Local Session Store (ZERO raw keys, ZERO localStorage)
// ============================================================================

export function isIndexedDbAvailable(): boolean {
  return typeof globalThis.indexedDB !== 'undefined';
}

function openKeystoreDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (!isIndexedDbAvailable()) {
      reject(new Error('IndexedDB is not available in this environment'));
      return;
    }
    const req = globalThis.indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB keystore'));
  });
}

export async function saveVaultToIndexedDb(record: StoredLocalVault): Promise<void> {
  const db = await openKeystoreDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(record, IDB_ACTIVE_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Failed to write encrypted vault to IndexedDB'));
    });
  } finally {
    db.close();
  }
}

export async function loadVaultFromIndexedDb(): Promise<StoredLocalVault | null> {
  if (!isIndexedDbAvailable()) return null;
  const db = await openKeystoreDb();
  try {
    return await new Promise<StoredLocalVault | null>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_ACTIVE_KEY);
      req.onsuccess = () => resolve((req.result as StoredLocalVault | undefined) ?? null);
      req.onerror = () => reject(req.error ?? new Error('Failed to read encrypted vault from IndexedDB'));
    });
  } finally {
    db.close();
  }
}

export async function clearVaultFromIndexedDb(): Promise<void> {
  if (!isIndexedDbAvailable()) return;
  const db = await openKeystoreDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(IDB_ACTIVE_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Failed to clear IndexedDB keystore'));
    });
  } finally {
    db.close();
  }
}
