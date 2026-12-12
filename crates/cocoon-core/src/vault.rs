//! Optional Encrypted Identity Backup Vault (Opt-In Only; Default is 100% RAM-Only)
//!
//! Uses PBKDF2-HMAC-SHA-384 (>= 200,000 iterations) + XChaCha20-Poly1305 with canonical
//! AAD binding. Stores ONLY the 32-byte FIPS 204 ML-DSA-87 seed + display name — never
//! ephemeral encryption keys or room history.

use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use zeroize::{Zeroize, Zeroizing};

use crate::identity::IdentityKeypair;
use crate::primitives::{
    aead_decrypt, aead_encrypt, b64_decode, b64_encode, random_bytes, TranscriptBuilder,
    ML_DSA_87_SEED_BYTES, XCHACHA_NONCE_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION};

pub const VAULT_FORMAT: &str = "cocoon-vault-v4";
pub const VAULT_KDF: &str = "PBKDF2-HMAC-SHA-384";
pub const VAULT_CIPHER: &str = "XChaCha20-Poly1305";
pub const VAULT_MIN_ITERATIONS: u32 = 200_000;
pub const VAULT_MIN_PASSPHRASE_LEN: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultV4 {
    pub format: String,
    pub v: u16,
    pub kdf: String,
    pub iterations: u32,
    pub cipher: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ct_b64: String,
}

#[derive(Serialize, Deserialize)]
struct VaultPlaintext {
    v: u16,
    display_name: String,
    created_at_ms: u64,
    dsa_seed_b64: String,
}

fn vault_aad(iterations: u32, salt: &[u8]) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(b"cocoon/v4/vault-aad");
    tb.push_str(VAULT_FORMAT)
        .push_u16(PROTOCOL_VERSION)
        .push_str(VAULT_KDF)
        .push_u32(iterations)
        .push_str(VAULT_CIPHER)
        .push_bytes(salt);
    tb.into_bytes()
}

pub fn export_encrypted_vault(
    identity: &IdentityKeypair,
    passphrase: &str,
) -> Result<EncryptedVaultV4> {
    if passphrase.len() < VAULT_MIN_PASSPHRASE_LEN {
        return Err(CocoonError::MalformedInput(format!(
            "vault passphrase must be at least {VAULT_MIN_PASSPHRASE_LEN} characters"
        )));
    }
    let salt = random_bytes::<16>()?;
    let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha384>(passphrase.as_bytes(), &salt, VAULT_MIN_ITERATIONS, key.as_mut());

    let pt_struct = VaultPlaintext {
        v: PROTOCOL_VERSION,
        display_name: identity.display_name().to_string(),
        created_at_ms: identity.created_at_ms(),
        dsa_seed_b64: b64_encode(identity.dsa_seed()),
    };
    let mut pt_bytes = Zeroizing::new(
        serde_json::to_vec(&pt_struct)
            .map_err(|e| CocoonError::MalformedInput(e.to_string()))?,
    );
    let aad = vault_aad(VAULT_MIN_ITERATIONS, &salt);
    let ct = aead_encrypt(&key, &nonce, &aad, &pt_bytes)?;
    pt_bytes.zeroize();

    Ok(EncryptedVaultV4 {
        format: VAULT_FORMAT.to_string(),
        v: PROTOCOL_VERSION,
        kdf: VAULT_KDF.to_string(),
        iterations: VAULT_MIN_ITERATIONS,
        cipher: VAULT_CIPHER.to_string(),
        salt_b64: b64_encode(&salt),
        nonce_b64: b64_encode(&nonce),
        ct_b64: b64_encode(&ct),
    })
}

pub fn import_encrypted_vault(
    vault: &EncryptedVaultV4,
    passphrase: &str,
) -> Result<IdentityKeypair> {
    if vault.format != VAULT_FORMAT
        || vault.v != PROTOCOL_VERSION
        || vault.kdf != VAULT_KDF
        || vault.cipher != VAULT_CIPHER
    {
        return Err(CocoonError::DowngradeOrVersionMismatch(
            "unsupported vault format or algorithm".into(),
        ));
    }
    if vault.iterations < VAULT_MIN_ITERATIONS || vault.iterations > 2_000_000 {
        return Err(CocoonError::DowngradeOrVersionMismatch(
            "vault PBKDF2 iteration count out of safe bounds".into(),
        ));
    }
    let salt = b64_decode(&vault.salt_b64)?;
    let nonce_raw = b64_decode(&vault.nonce_b64)?;
    let ct = b64_decode(&vault.ct_b64)?;
    if salt.len() != 16 || nonce_raw.len() != XCHACHA_NONCE_BYTES {
        return Err(CocoonError::MalformedInput("malformed vault salt or nonce".into()));
    }
    let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
    nonce.copy_from_slice(&nonce_raw);

    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha384>(passphrase.as_bytes(), &salt, vault.iterations, key.as_mut());
    let aad = vault_aad(vault.iterations, &salt);
    let pt_bytes = Zeroizing::new(aead_decrypt(&key, &nonce, &aad, &ct)?);

    let parsed: VaultPlaintext = serde_json::from_slice(&pt_bytes)
        .map_err(|_| CocoonError::MalformedInput("corrupted vault plaintext".into()))?;
    if parsed.v != PROTOCOL_VERSION {
        return Err(CocoonError::DowngradeOrVersionMismatch(
            "vault payload version mismatch".into(),
        ));
    }
    let seed_vec = Zeroizing::new(b64_decode(&parsed.dsa_seed_b64)?);
    if seed_vec.len() != ML_DSA_87_SEED_BYTES {
        return Err(CocoonError::InvalidKey("invalid ML-DSA-87 seed in vault".into()));
    }
    let mut seed = Zeroizing::new([0u8; ML_DSA_87_SEED_BYTES]);
    seed.copy_from_slice(&seed_vec);

    IdentityKeypair::from_seed(*seed, &parsed.display_name, parsed.created_at_ms)
}
