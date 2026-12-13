//! Separated Identity & Ephemeral Prekey Management
//!
//! Resolves COCOON v3's static-KEM forward-secrecy flaw:
//! - `IdentityKeypair` holds ONLY the ML-DSA-87 signing identity (room-scoped & ephemeral by default).
//! - `PrekeyBundle` holds fresh ephemeral `X25519 + ML-KEM-1024` encryption keys signed by the
//!   identity key with explicit protocol version, suite ID, room scope, key ID, creation time,
//!   and expiration timestamp.
//! - Display names are mutable presentation metadata, decoupled from cryptographic `member_id`
//!   (which is deterministically derived from `SHA-384(dsa_pub)[..16]`).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::primitives::{
    b64_decode, b64_encode, ml_dsa87_verify, random_bytes, sha384_hex, DsaKeypair,
    MlKemKeypair, TranscriptBuilder, X25519Keypair, ML_DSA_87_PUB_BYTES, ML_KEM_1024_PUB_BYTES,
    X25519_KEY_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION, SUITE_ID};

pub const PREKEY_SIG_CTX: &[u8] = b"cocoon/v4/signed-prekey";
pub const SAFETY_NUMBER_DOMAIN: &[u8] = b"cocoon/v4/safety-number";
pub const MAX_DISPLAY_NAME_LEN: usize = 48;
pub const MAX_ROOM_NAME_LEN: usize = 64;

/// Returns true for control characters, Unicode BiDi override/isolate spoofing controls,
/// and invisible zero-width characters that can disguise identities or spoof UI labels.
pub fn is_unsafe_ui_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Cryptographically derived anonymous participant identifier: 16 bytes (32 hex chars) of SHA-384(dsa_pub).
pub fn derive_member_id(dsa_pub: &[u8]) -> String {
    sha384_hex(dsa_pub)[..32].to_string()
}

pub fn sanitize_display_name(raw: &str) -> Result<String> {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|&c| !is_unsafe_ui_char(c))
        .take(MAX_DISPLAY_NAME_LEN)
        .collect();
    if trimmed.is_empty() {
        return Err(CocoonError::MalformedInput(
            "display name cannot be empty".into(),
        ));
    }
    Ok(trimmed)
}

pub fn sanitize_room_name(raw: &str) -> String {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|&c| !is_unsafe_ui_char(c))
        .take(MAX_ROOM_NAME_LEN)
        .collect();
    if trimmed.is_empty() {
        "Private Room".to_string()
    } else {
        trimmed
    }
}

pub fn generate_anonymous_name() -> Result<String> {
    const ADJ: &[&str] = &[
        "amber", "cedar", "cinder", "cobalt", "coral", "drift", "ember", "fern", "flint",
        "harbor", "hazel", "ivory", "kestrel", "linden", "maple", "moss", "ochre", "pebble",
        "pine", "quartz", "river", "sage", "slate", "spruce", "thistle", "timber", "willow",
    ];
    let r = random_bytes::<4>()?;
    let word = ADJ[(r[0] as usize) % ADJ.len()];
    let suffix = hex::encode(&r[1..3]);
    Ok(format!("{word}-{suffix}"))
}

/// Long-lived (or room-scoped) authentication-only identity keypair (ML-DSA-87).
/// Never directly used for encryption or key encapsulation.
#[derive(ZeroizeOnDrop)]
pub struct IdentityKeypair {
    dsa: DsaKeypair,
    #[zeroize(skip)]
    member_id: String,
    #[zeroize(skip)]
    display_name: String,
    #[zeroize(skip)]
    created_at_ms: u64,
}

impl IdentityKeypair {
    pub fn generate(display_name: Option<&str>, now_ms: u64) -> Result<Self> {
        let name = match display_name {
            Some(n) => sanitize_display_name(n)?,
            None => generate_anonymous_name()?,
        };
        let dsa = DsaKeypair::generate()?;
        let member_id = derive_member_id(dsa.public_key());
        Ok(Self {
            dsa,
            member_id,
            display_name: name,
            created_at_ms: now_ms,
        })
    }

    pub fn from_seed(seed: [u8; 32], display_name: &str, created_at_ms: u64) -> Result<Self> {
        let name = sanitize_display_name(display_name)?;
        let dsa = DsaKeypair::from_seed(seed);
        let member_id = derive_member_id(dsa.public_key());
        Ok(Self {
            dsa,
            member_id,
            display_name: name,
            created_at_ms,
        })
    }

    pub fn member_id(&self) -> &str {
        &self.member_id
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn set_display_name(&mut self, name: &str) -> Result<()> {
        self.display_name = sanitize_display_name(name)?;
        Ok(())
    }

    pub fn created_at_ms(&self) -> u64 {
        self.created_at_ms
    }

    pub fn dsa_public_key(&self) -> &[u8] {
        self.dsa.public_key()
    }

    pub fn dsa_seed(&self) -> &[u8; 32] {
        self.dsa.seed_bytes()
    }

    pub fn fingerprint(&self) -> String {
        format_fingerprint(self.dsa.public_key())
    }

    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.dsa.sign(msg, ctx)
    }

    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.dsa.sign_deterministic(msg, ctx)
    }

    pub fn zeroize_secrets(&mut self) {
        self.dsa.zeroize();
    }
}

/// Ephemeral hybrid encryption keypair (X25519 + ML-KEM-1024), strictly separated
/// from the authentication key and rotated per session / epoch / room join.
#[derive(ZeroizeOnDrop)]
pub struct EphemeralPrekey {
    #[zeroize(skip)]
    pub key_id: u64,
    pub x25519: X25519Keypair,
    pub ml_kem: MlKemKeypair,
    #[zeroize(skip)]
    pub created_at_ms: u64,
    #[zeroize(skip)]
    pub expires_at_ms: u64,
}

impl EphemeralPrekey {
    pub fn zeroize_secrets(&mut self) {
        self.x25519.zeroize();
        self.ml_kem.zeroize();
    }

    pub fn generate(now_ms: u64, ttl_ms: u64) -> Result<Self> {
        let id_bytes = random_bytes::<8>()?;
        // Mask to 52 bits (< Number.MAX_SAFE_INTEGER) so JSON interop with JavaScript is 100% lossless.
        let key_id = (u64::from_be_bytes(id_bytes) & 0x000F_FFFF_FFFF_FFFF).max(1);
        let x25519 = X25519Keypair::generate()?;
        let ml_kem = MlKemKeypair::generate()?;
        Ok(Self {
            key_id,
            x25519,
            ml_kem,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        })
    }

    pub fn sign_public_package(
        &self,
        identity: &IdentityKeypair,
        scope_id: &str,
    ) -> Result<SignedKeyPackage> {
        let transcript = build_key_package_transcript(
            PROTOCOL_VERSION,
            SUITE_ID,
            scope_id,
            identity.member_id(),
            identity.dsa_public_key(),
            self.key_id,
            &self.x25519.public_bytes(),
            self.ml_kem.public_key(),
            self.created_at_ms,
            self.expires_at_ms,
        );
        let sig = identity.sign(&transcript, PREKEY_SIG_CTX)?;
        Ok(SignedKeyPackage {
            v: PROTOCOL_VERSION,
            suite: SUITE_ID.to_string(),
            scope_id: scope_id.to_string(),
            member_id: identity.member_id().to_string(),
            display_name: identity.display_name().to_string(),
            key_id: self.key_id,
            dsa_pub_b64: b64_encode(identity.dsa_public_key()),
            x25519_pub_b64: b64_encode(&self.x25519.public_bytes()),
            ml_kem_pub_b64: b64_encode(self.ml_kem.public_key()),
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
            sig_b64: b64_encode(&sig),
        })
    }
}

/// Public, ML-DSA-87 authenticated ephemeral key package for joining rooms or establishing sessions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedKeyPackage {
    pub v: u16,
    pub suite: String,
    pub scope_id: String,
    pub member_id: String,
    pub display_name: String,
    pub key_id: u64,
    pub dsa_pub_b64: String,
    pub x25519_pub_b64: String,
    pub ml_kem_pub_b64: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub sig_b64: String,
}

pub struct VerifiedKeyPackage {
    pub member_id: String,
    pub display_name: String,
    pub key_id: u64,
    pub dsa_pub: Vec<u8>,
    pub x25519_pub: [u8; X25519_KEY_BYTES],
    pub ml_kem_pub: Vec<u8>,
    pub expires_at_ms: u64,
}

#[allow(clippy::too_many_arguments)]
fn build_key_package_transcript(
    v: u16,
    suite: &str,
    scope_id: &str,
    member_id: &str,
    dsa_pub: &[u8],
    key_id: u64,
    x25519_pub: &[u8; X25519_KEY_BYTES],
    ml_kem_pub: &[u8],
    created_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(PREKEY_SIG_CTX);
    tb.push_u16(v)
        .push_str(suite)
        .push_str(scope_id)
        .push_str(member_id)
        .push_bytes(dsa_pub)
        .push_u64(key_id)
        .push_bytes(x25519_pub)
        .push_bytes(ml_kem_pub)
        .push_u64(created_at_ms)
        .push_u64(expires_at_ms);
    tb.into_bytes()
}

impl SignedKeyPackage {
    pub fn verify(&self, expected_scope_id: &str, now_ms: u64) -> Result<VerifiedKeyPackage> {
        if self.v != PROTOCOL_VERSION || self.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                "unsupported key package v={} suite={}",
                self.v, self.suite
            )));
        }
        if self.scope_id != expected_scope_id {
            return Err(CocoonError::IdentityMismatch(
                "key package scope_id mismatch".into(),
            ));
        }
        if self.expires_at_ms <= now_ms || self.expires_at_ms < self.created_at_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        let display_name = sanitize_display_name(&self.display_name)?;
        let dsa_pub = b64_decode(&self.dsa_pub_b64)?;
        let x25519_raw = b64_decode(&self.x25519_pub_b64)?;
        let ml_kem_pub = b64_decode(&self.ml_kem_pub_b64)?;
        let sig = b64_decode(&self.sig_b64)?;

        if dsa_pub.len() != ML_DSA_87_PUB_BYTES
            || x25519_raw.len() != X25519_KEY_BYTES
            || ml_kem_pub.len() != ML_KEM_1024_PUB_BYTES
        {
            return Err(CocoonError::InvalidKey(
                "key package public key length mismatch".into(),
            ));
        }
        crate::primitives::validate_hybrid_public_keys(&x25519_raw, &ml_kem_pub)?;

        let derived_id = derive_member_id(&dsa_pub);
        if derived_id != self.member_id {
            return Err(CocoonError::IdentityMismatch(
                "member_id does not match SHA-384(dsa_pub)".into(),
            ));
        }

        let mut x25519_pub = [0u8; X25519_KEY_BYTES];
        x25519_pub.copy_from_slice(&x25519_raw);

        let transcript = build_key_package_transcript(
            self.v,
            &self.suite,
            &self.scope_id,
            &self.member_id,
            &dsa_pub,
            self.key_id,
            &x25519_pub,
            &ml_kem_pub,
            self.created_at_ms,
            self.expires_at_ms,
        );
        ml_dsa87_verify(&dsa_pub, &transcript, PREKEY_SIG_CTX, &sig)?;

        Ok(VerifiedKeyPackage {
            member_id: derived_id,
            display_name,
            key_id: self.key_id,
            dsa_pub,
            x25519_pub,
            ml_kem_pub,
            expires_at_ms: self.expires_at_ms,
        })
    }
}

pub fn format_fingerprint(dsa_pub: &[u8]) -> String {
    let hex_str = sha384_hex(dsa_pub)[..32].to_uppercase();
    hex_str
        .as_bytes()
        .chunks(4)
        .map(|c| core::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SafetyNumber {
    pub blocks: Vec<String>,
    pub formatted: String,
    pub digest_hex: String,
}

/// Order-independent 60-digit safety number comparing two ML-DSA-87 identity public keys.
pub fn compute_safety_number(dsa_pub_a: &[u8], dsa_pub_b: &[u8]) -> SafetyNumber {
    let (first, second) = if dsa_pub_a <= dsa_pub_b {
        (dsa_pub_a, dsa_pub_b)
    } else {
        (dsa_pub_b, dsa_pub_a)
    };
    let mut tb = TranscriptBuilder::new(SAFETY_NUMBER_DOMAIN);
    tb.push_bytes(first).push_bytes(second);
    let digest = tb.hash_sha384();

    let mut blocks = Vec::with_capacity(12);
    for i in 0..12 {
        let val = u32::from_be_bytes([
            digest[i * 4],
            digest[i * 4 + 1],
            digest[i * 4 + 2],
            digest[i * 4 + 3],
        ]) % 100_000;
        blocks.push(format!("{val:05}"));
    }
    let formatted = format!("{} \n{}", blocks[..6].join(" "), blocks[6..].join(" "));
    SafetyNumber {
        blocks,
        formatted,
        digest_hex: hex::encode(digest),
    }
}
