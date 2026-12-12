//! Signed Release Manifest Authentication (`cocoon-release-manifest-v4`)
//!
//! Replaces trust-on-same-host `SHA256SUMS.txt` hashing with NIST FIPS 204 `ML-DSA-87`
//! detached release manifest signing verified against an independently established
//! public verification key.
//!
//! Security properties:
//! - Public key is NEVER read from the manifest itself; callers MUST supply an independently
//!   trusted public key (CLI `--verify-key`, env var, or out-of-band pinned release key).
//! - Canonical length-prefixed binary transcript prevents JSON whitespace/order malleability.
//! - Strict relative-path validation rejects absolute paths, `..`, backslashes, drive prefixes,
//!   control characters, and duplicate paths.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::primitives::{
    b64_decode, b64_encode, ml_dsa87_verify, sha384_hex, DsaKeypair, TranscriptBuilder,
    ML_DSA_87_PUB_BYTES, ML_DSA_87_SEED_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION};

pub const RELEASE_MANIFEST_FORMAT: &str = "cocoon-release-manifest-v4";
pub const RELEASE_SIG_CTX: &[u8] = b"cocoon/v4/release-manifest";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestFileEntry {
    pub path: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub format: String,
    pub v: u16,
    pub version: String,
    pub target: String,
    pub built_at_ms: u64,
    pub signing_key_id: String,
    pub files: Vec<ManifestFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub manifest: ReleaseManifest,
    pub sig_b64: String,
}

/// Validates a relative file path inside a release manifest against traversal, absolute paths,
/// Windows drive prefixes, backslashes, and control characters.
pub fn validate_manifest_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel != rel.trim()
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
        || rel.chars().any(|c| c.is_control())
    {
        return Err(CocoonError::MalformedInput(format!(
            "unsafe manifest path rejected: {rel:?}"
        )));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CocoonError::MalformedInput(format!(
                "path traversal or empty segment rejected: {rel:?}"
            )));
        }
    }
    Ok(())
}

pub fn release_key_id(dsa_pub: &[u8]) -> String {
    sha384_hex(dsa_pub)[..16].to_string()
}

fn canonical_manifest_transcript(m: &ReleaseManifest) -> Result<Vec<u8>> {
    if m.format != RELEASE_MANIFEST_FORMAT || m.v != PROTOCOL_VERSION {
        return Err(CocoonError::DowngradeOrVersionMismatch(
            "unsupported release manifest format or version".into(),
        ));
    }
    if m.files.is_empty() {
        return Err(CocoonError::MalformedInput(
            "release manifest contains zero files".into(),
        ));
    }

    let mut seen = HashSet::with_capacity(m.files.len());
    let mut seen_ci = HashSet::with_capacity(m.files.len());
    let mut sorted = m.files.clone();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));

    let mut tb = TranscriptBuilder::new(RELEASE_SIG_CTX);
    tb.push_str(&m.format)
        .push_u16(m.v)
        .push_str(&m.version)
        .push_str(&m.target)
        .push_u64(m.built_at_ms)
        .push_str(&m.signing_key_id)
        .push_u32(sorted.len() as u32);

    for f in &sorted {
        validate_manifest_path(&f.path)?;
        if !seen.insert(f.path.clone()) {
            return Err(CocoonError::MalformedInput(format!(
                "duplicate file path in manifest: {}",
                f.path
            )));
        }
        // Prevent cross-platform case-insensitive path collisions (Windows/macOS vs Linux)
        if !seen_ci.insert(f.path.to_ascii_lowercase()) {
            return Err(CocoonError::MalformedInput(format!(
                "case-insensitive path collision in manifest: {}",
                f.path
            )));
        }
        if f.sha256_hex.len() != 64 || !f.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CocoonError::MalformedInput(format!(
                "invalid sha256_hex for {}",
                f.path
            )));
        }
        tb.push_str(&f.path)
            .push_str(&f.sha256_hex.to_ascii_lowercase())
            .push_u64(f.size_bytes)
            .push_u16(if f.executable { 1 } else { 0 });
    }
    Ok(tb.into_bytes())
}

/// Generates an offline ML-DSA-87 release signing keypair returning `(seed_b64, pub_b64, key_id)`.
pub fn generate_release_signing_key() -> Result<(String, String, String)> {
    let kp = DsaKeypair::generate()?;
    let seed_b64 = b64_encode(kp.seed_bytes());
    let pub_b64 = b64_encode(kp.public_key());
    let key_id = release_key_id(kp.public_key());
    Ok((seed_b64, pub_b64, key_id))
}

/// Signs a release manifest offline using a 32-byte ML-DSA-87 seed (`seed_b64`).
pub fn sign_release_manifest(
    mut manifest: ReleaseManifest,
    seed_b64: &str,
) -> Result<SignedReleaseManifest> {
    let seed_vec = b64_decode(seed_b64.trim())?;
    if seed_vec.len() != ML_DSA_87_SEED_BYTES {
        return Err(CocoonError::InvalidKey(
            "release signing seed must be 32 bytes".into(),
        ));
    }
    let mut seed = [0u8; ML_DSA_87_SEED_BYTES];
    seed.copy_from_slice(&seed_vec);
    let kp = DsaKeypair::from_seed(seed);
    manifest.signing_key_id = release_key_id(kp.public_key());

    let transcript = canonical_manifest_transcript(&manifest)?;
    let sig = kp.sign(&transcript, RELEASE_SIG_CTX)?;
    Ok(SignedReleaseManifest {
        manifest,
        sig_b64: b64_encode(&sig),
    })
}

/// Verifies a signed release manifest strictly against an independently provided
/// ML-DSA-87 public key (`trusted_pub_b64`). Fails closed on any mismatch or tampering.
pub fn verify_release_manifest(
    signed: &SignedReleaseManifest,
    trusted_pub_b64: &str,
) -> Result<()> {
    verify_release_manifest_with_floor(signed, trusted_pub_b64, 0)
}

/// Verifies a signed release manifest with an optional minimum `built_at_ms` anti-rollback floor.
pub fn verify_release_manifest_with_floor(
    signed: &SignedReleaseManifest,
    trusted_pub_b64: &str,
    min_built_at_ms: u64,
) -> Result<()> {
    if signed.manifest.built_at_ms < min_built_at_ms {
        return Err(CocoonError::DowngradeOrVersionMismatch(format!(
            "release rollback rejected: built_at_ms {} < minimum floor {}",
            signed.manifest.built_at_ms, min_built_at_ms
        )));
    }
    let pub_bytes = b64_decode(trusted_pub_b64.trim())?;
    if pub_bytes.len() != ML_DSA_87_PUB_BYTES {
        return Err(CocoonError::InvalidKey(format!(
            "trusted release public key must be {ML_DSA_87_PUB_BYTES} bytes (ML-DSA-87)"
        )));
    }
    let expected_key_id = release_key_id(&pub_bytes);
    if signed.manifest.signing_key_id != expected_key_id {
        return Err(CocoonError::IdentityMismatch(format!(
            "manifest signing_key_id {} does not match trusted key {}",
            signed.manifest.signing_key_id, expected_key_id
        )));
    }
    let transcript = canonical_manifest_transcript(&signed.manifest)?;
    let sig = b64_decode(&signed.sig_b64)?;
    ml_dsa87_verify(&pub_bytes, &transcript, RELEASE_SIG_CTX, &sig)
}
