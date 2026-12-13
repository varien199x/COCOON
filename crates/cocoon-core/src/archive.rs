//! Encrypted Portable `.cocoon` Conversation Archives (`cocoon-archive-v4`)
//!
//! Security properties:
//! - Independent randomly generated 32-byte `archive_key` per export (never exports live
//!   session keys, ratchet state, or ML-DSA-87 signing keys).
//! - Protects `archive_key` using either:
//!   1. `Argon2id` passphrase derivation with strict lower AND upper resource bounds
//!      (prevents both KDF downgrade and malicious memory/CPU exhaustion bombs).
//!   2. Explicitly generated 256-bit random recovery secret (`HKDF-SHA-384` wrapping).
//! - Zero readable conversation metadata outside the authenticated ciphertext: room name,
//!   display names, timestamps, participants, messages, and attachments are ALL inside the
//!   padded XChaCha20-Poly1305 payload.
//! - Tampering with any header parameter, KDF cost, salt, wrapped key, or ciphertext fails
//!   authentication deterministically.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::padding::{pad_plaintext_with_limit, unpad_plaintext};
use crate::primitives::{
    aead_decrypt, aead_encrypt, b64_decode, b64_encode, hkdf_sha384, random_bytes,
    TranscriptBuilder, XCHACHA_NONCE_BYTES,
};
use crate::room::RoomAttachment;
use crate::{CocoonError, Result, PROTOCOL_VERSION};

pub const ARCHIVE_FORMAT: &str = "cocoon-archive-v4";
pub const ARCHIVE_CIPHER: &str = "XChaCha20-Poly1305";
pub const ARCHIVE_MIN_PASSPHRASE_LEN: usize = 8;

/// Default Argon2id parameters tuned for browser WASM safety + offline resistance (32 MiB, t=3, p=1).
pub const DEFAULT_ARGON2_MEM_KIB: u32 = 32_768;
pub const DEFAULT_ARGON2_TIME: u32 = 3;
pub const DEFAULT_ARGON2_LANES: u32 = 1;

/// Strict bounds enforced on untrusted archives BEFORE invoking Argon2id.
pub const MIN_ARGON2_MEM_KIB: u32 = 16_384;
pub const MAX_ARGON2_MEM_KIB: u32 = 131_072; // 128 MiB hard cap
pub const MIN_ARGON2_TIME: u32 = 2;
pub const MAX_ARGON2_TIME: u32 = 10;
pub const MIN_ARGON2_LANES: u32 = 1;
pub const MAX_ARGON2_LANES: u32 = 4;
pub const MAX_ARCHIVE_RAW_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

const WRAP_AAD_DOMAIN: &[u8] = b"cocoon/v4/archive-key-wrap-aad";
const PAYLOAD_AAD_DOMAIN: &[u8] = b"cocoon/v4/archive-payload-aad";
const RECOVERY_KDF_INFO: &[u8] = b"cocoon/v4/archive-recovery-wrap";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ArchiveKdf {
    Argon2id {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
    RecoverySecret,
}

/// Wire/file representation of an encrypted `.cocoon` archive.
/// Deliberately contains ZERO conversation metadata (no room name, senders, counts, or timestamps).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedArchive {
    pub format: String,
    pub v: u16,
    pub cipher: String,
    pub kdf: ArchiveKdf,
    pub salt_b64: String,
    pub key_nonce_b64: String,
    pub wrapped_key_b64: String,
    pub payload_nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveMessage {
    pub sender_name: String,
    pub text: String,
    pub sent_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment: Option<RoomAttachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchivePayload {
    pub room_name: String,
    pub exported_at_ms: u64,
    pub participants: Vec<String>,
    pub messages: Vec<ArchiveMessage>,
}

/// Generates a 256-bit high-entropy recovery secret formatted as 8 dash-separated hex blocks.
pub fn generate_recovery_secret() -> Result<String> {
    let bytes = Zeroizing::new(random_bytes::<32>()?);
    let hex_str = hex::encode(&*bytes).to_uppercase();
    let formatted = hex_str
        .as_bytes()
        .chunks(8)
        .map(|c| core::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-");
    Ok(formatted)
}

fn parse_recovery_secret(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    let clean: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 64 {
        return Err(CocoonError::MalformedInput(
            "recovery secret must contain 64 hex characters (256 bits)".into(),
        ));
    }
    let decoded = Zeroizing::new(
        hex::decode(&clean).map_err(|_| CocoonError::MalformedInput("invalid recovery secret".into()))?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn derive_kek(secret: &str, kdf: &ArchiveKdf, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    match kdf {
        ArchiveKdf::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => {
            if *m_cost_kib < MIN_ARGON2_MEM_KIB || *m_cost_kib > MAX_ARGON2_MEM_KIB {
                return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                    "Argon2id memory cost {} KiB out of safe bounds ({MIN_ARGON2_MEM_KIB}..={MAX_ARGON2_MEM_KIB})",
                    m_cost_kib
                )));
            }
            if *t_cost < MIN_ARGON2_TIME || *t_cost > MAX_ARGON2_TIME {
                return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                    "Argon2id time cost {} out of safe bounds ({MIN_ARGON2_TIME}..={MAX_ARGON2_TIME})",
                    t_cost
                )));
            }
            if *p_cost < MIN_ARGON2_LANES || *p_cost > MAX_ARGON2_LANES {
                return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                    "Argon2id lanes {} out of safe bounds ({MIN_ARGON2_LANES}..={MAX_ARGON2_LANES})",
                    p_cost
                )));
            }
            let params = Params::new(*m_cost_kib, *t_cost, *p_cost, Some(32))
                .map_err(|e| CocoonError::MalformedInput(e.to_string()))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            let mut out = Zeroizing::new([0u8; 32]);
            argon2
                .hash_password_into(secret.as_bytes(), salt, out.as_mut())
                .map_err(|e| CocoonError::MalformedInput(e.to_string()))?;
            Ok(out)
        }
        ArchiveKdf::RecoverySecret => {
            let raw = parse_recovery_secret(secret)?;
            Ok(hkdf_sha384::<32>(&*raw, Some(salt), RECOVERY_KDF_INFO))
        }
    }
}

fn build_wrap_aad(kdf: &ArchiveKdf, salt: &[u8; 16]) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(WRAP_AAD_DOMAIN);
    tb.push_str(ARCHIVE_FORMAT)
        .push_u16(PROTOCOL_VERSION)
        .push_str(ARCHIVE_CIPHER)
        .push_bytes(salt);
    match kdf {
        ArchiveKdf::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => {
            tb.push_str("argon2id")
                .push_u32(*m_cost_kib)
                .push_u32(*t_cost)
                .push_u32(*p_cost);
        }
        ArchiveKdf::RecoverySecret => {
            tb.push_str("recovery_secret");
        }
    }
    tb.into_bytes()
}

fn build_payload_aad(kdf: &ArchiveKdf, salt: &[u8; 16], wrapped_key: &[u8]) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(PAYLOAD_AAD_DOMAIN);
    tb.push_str(ARCHIVE_FORMAT)
        .push_u16(PROTOCOL_VERSION)
        .push_str(ARCHIVE_CIPHER)
        .push_bytes(&build_wrap_aad(kdf, salt))
        .push_bytes(wrapped_key);
    tb.into_bytes()
}

pub fn export_archive_with_passphrase(
    payload: &ArchivePayload,
    passphrase: &str,
) -> Result<EncryptedArchive> {
    if passphrase.len() < ARCHIVE_MIN_PASSPHRASE_LEN {
        return Err(CocoonError::MalformedInput(format!(
            "archive passphrase must be at least {ARCHIVE_MIN_PASSPHRASE_LEN} characters"
        )));
    }
    export_archive_inner(
        payload,
        passphrase,
        ArchiveKdf::Argon2id {
            m_cost_kib: DEFAULT_ARGON2_MEM_KIB,
            t_cost: DEFAULT_ARGON2_TIME,
            p_cost: DEFAULT_ARGON2_LANES,
        },
    )
}

pub fn export_archive_with_recovery_secret(
    payload: &ArchivePayload,
    recovery_secret: &str,
) -> Result<EncryptedArchive> {
    let _ = parse_recovery_secret(recovery_secret)?;
    export_archive_inner(payload, recovery_secret, ArchiveKdf::RecoverySecret)
}

fn export_archive_inner(
    payload: &ArchivePayload,
    secret: &str,
    kdf: ArchiveKdf,
) -> Result<EncryptedArchive> {
    let raw_json = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|e| CocoonError::MalformedInput(e.to_string()))?,
    );
    if raw_json.len() > MAX_ARCHIVE_RAW_BYTES {
        return Err(CocoonError::MalformedInput(
            "archive exceeds maximum size limit".into(),
        ));
    }

    let salt = random_bytes::<16>()?;
    let archive_key = Zeroizing::new(random_bytes::<32>()?);
    let kek = derive_kek(secret, &kdf, &salt)?;

    let key_nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
    let wrap_aad = build_wrap_aad(&kdf, &salt);
    let wrapped_key = aead_encrypt(&kek, &key_nonce, &wrap_aad, &*archive_key)?;

    let payload_nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
    let payload_aad = build_payload_aad(&kdf, &salt, &wrapped_key);
    let padded = Zeroizing::new(pad_plaintext_with_limit(
        &raw_json,
        MAX_ARCHIVE_RAW_BYTES + 64 * 1024,
    )?);
    let ciphertext = aead_encrypt(&archive_key, &payload_nonce, &payload_aad, &padded)?;

    Ok(EncryptedArchive {
        format: ARCHIVE_FORMAT.to_string(),
        v: PROTOCOL_VERSION,
        cipher: ARCHIVE_CIPHER.to_string(),
        kdf,
        salt_b64: b64_encode(&salt),
        key_nonce_b64: b64_encode(&key_nonce),
        wrapped_key_b64: b64_encode(&wrapped_key),
        payload_nonce_b64: b64_encode(&payload_nonce),
        ciphertext_b64: b64_encode(&ciphertext),
    })
}

pub fn open_archive(archive: &EncryptedArchive, secret: &str) -> Result<ArchivePayload> {
    if archive.format != ARCHIVE_FORMAT
        || archive.v != PROTOCOL_VERSION
        || archive.cipher != ARCHIVE_CIPHER
    {
        return Err(CocoonError::DowngradeOrVersionMismatch(
            "unsupported archive format or cipher".into(),
        ));
    }
    if archive.ciphertext_b64.len() > MAX_ARCHIVE_RAW_BYTES * 2 {
        return Err(CocoonError::MalformedInput(
            "archive exceeds maximum safe size".into(),
        ));
    }

    let salt_vec = b64_decode(&archive.salt_b64)?;
    let key_nonce_vec = b64_decode(&archive.key_nonce_b64)?;
    let wrapped_key = b64_decode(&archive.wrapped_key_b64)?;
    let payload_nonce_vec = b64_decode(&archive.payload_nonce_b64)?;
    let ciphertext = b64_decode(&archive.ciphertext_b64)?;

    if salt_vec.len() != 16
        || key_nonce_vec.len() != XCHACHA_NONCE_BYTES
        || payload_nonce_vec.len() != XCHACHA_NONCE_BYTES
    {
        return Err(CocoonError::MalformedInput(
            "malformed archive salt or nonce length".into(),
        ));
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);
    let mut key_nonce = [0u8; XCHACHA_NONCE_BYTES];
    key_nonce.copy_from_slice(&key_nonce_vec);
    let mut payload_nonce = [0u8; XCHACHA_NONCE_BYTES];
    payload_nonce.copy_from_slice(&payload_nonce_vec);

    let kek = derive_kek(secret, &archive.kdf, &salt)?;
    let wrap_aad = build_wrap_aad(&archive.kdf, &salt);
    let raw_key = Zeroizing::new(aead_decrypt(&kek, &key_nonce, &wrap_aad, &wrapped_key)?);
    if raw_key.len() != 32 {
        return Err(CocoonError::AeadFailure);
    }
    let mut archive_key = Zeroizing::new([0u8; 32]);
    archive_key.copy_from_slice(&raw_key);

    let payload_aad = build_payload_aad(&archive.kdf, &salt, &wrapped_key);
    let padded = Zeroizing::new(aead_decrypt(
        &archive_key,
        &payload_nonce,
        &payload_aad,
        &ciphertext,
    )?);
    let pt = Zeroizing::new(unpad_plaintext(&padded)?);
    serde_json::from_slice(&pt)
        .map_err(|_| CocoonError::MalformedInput("corrupted archive payload JSON".into()))
}
