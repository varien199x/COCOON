//! COCOON v4 Cryptographic & Protocol Core
//!
//! Pure Rust implementation compiled both natively (for the zero-knowledge relay
//! and test harness) and to `wasm32-unknown-unknown` (for the browser client,
//! keeping all private keys and ratchet states inside WASM linear memory with
//! deterministic `zeroize` cleanup on drop).
//!
//! Cryptographic Suite (`cocoon-v4-hybrid-pq`):
//! - Identity & Commit Authentication: ML-DSA-87 (NIST FIPS 204) with native `ctx` domain separation
//! - Hybrid Key Encapsulation: X25519 + ML-KEM-1024 (NIST FIPS 203) via X-Wing-style SHA3-256 combiner
//! - Authenticated Encryption: XChaCha20-Poly1305 (24-byte nonces, canonical binary AAD)
//! - Key Derivation & Transcript Hashing: HKDF-SHA-384 & SHA-384
//! - 1:1 Ratchet: Triple Ratchet (Symmetric HKDF-SHA-384 + X25519 DH + Sparse ML-KEM-1024 PQ Ratchet)
//! - Disposable Group Rooms: Authenticated Group Epoch state machine with per-member Hybrid KEM commits,
//!   per-sender forward-secret chains, cryptographic removal exclusion, and protocol-level expiration.

#![forbid(unsafe_code)]

pub mod archive;
pub mod attestation;
pub mod identity;
#[cfg(feature = "extras")]
pub mod lora;
#[cfg(feature = "extras")]
pub mod mesh;
pub mod padding;
pub mod primitives;
#[cfg(feature = "extras")]
pub mod ratchet;
pub mod room;
pub mod signing;
pub mod transfer;
#[cfg(feature = "extras")]
pub mod vault;

#[cfg(all(test, feature = "extras"))]
mod tests;

use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 4;
pub const PROTOCOL_VERSION_V41: u16 = 41;
pub const SUITE_ID: &str = "cocoon-v4/X25519+ML-KEM-1024/ML-DSA-87/XChaCha20-Poly1305/HKDF-SHA-384";
pub const COCOON_ERROR_WIRE_PREFIX: &str = "COCOON_ERR:";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CocoonError {
    #[error("CSPRNG failure: {0}")]
    Rng(String),

    #[error("Invalid key length or encoding: {0}")]
    InvalidKey(String),

    #[error("Low-order or contributory-invalid elliptic curve point rejected")]
    LowOrderPoint,

    #[error("Signature verification failed: {0}")]
    InvalidSignature(String),

    #[error("AEAD authentication failed (tampered ciphertext, nonce, or AAD)")]
    AeadFailure,

    #[error("Protocol version or suite mismatch: {0}")]
    DowngradeOrVersionMismatch(String),

    #[error("Protocol upgrade required: {0}")]
    UpgradeRequired(String),

    #[error("Key confirmation failed (transcript or peer identity mismatch)")]
    KeyConfirmationFailed,

    #[error("Identity key mismatch (possible MITM or key substitution): {0}")]
    IdentityMismatch(String),

    #[error("Replay detected: {0}")]
    ReplayDetected(String),

    #[error("Stale epoch {got} (current {current})")]
    StaleEpoch { got: u64, current: u64 },

    #[error("Conflicting room history / fork detected: {0}")]
    ForkDetected(String),

    #[error("Removed from room: {0}")]
    MemberRemoved(String),

    #[error("Invite already consumed: {0}")]
    InviteConsumed(String),

    #[error("Invite revoked: {0}")]
    InviteRevoked(String),

    #[error("Invalid invite host binding: {0}")]
    InvalidInviteHost(String),

    #[error("Transfer expired or closed: {0}")]
    TransferExpired(String),

    #[error("Out of skip window: requested {seq}, next expected {next_expected} (max skip {max_skip})")]
    OutOfWindow {
        seq: u32,
        next_expected: u32,
        max_skip: u32,
    },

    #[error("Skipped key cache capacity exceeded")]
    SkippedKeyCapExceeded,

    #[error("Session or room has expired or been terminated")]
    ExpiredOrTerminated,

    #[error("Unauthorized room operation: {0}")]
    Unauthorized(String),

    #[error("Malformed input or wire frame: {0}")]
    MalformedInput(String),

    #[error("CRC-16 checksum mismatch")]
    CrcMismatch,

    #[error("Attestation verification failed: {0}")]
    AttestationFailed(String),
}

impl CocoonError {
    /// Stable machine-readable error code shared across Rust, WASM, Relay, and TypeScript.
    ///
    /// Includes all 10 normative v4.1 codes:
    /// `ROOM_FORK`, `STALE_EPOCH`, `MEMBER_REMOVED`, `INVITE_CONSUMED`, `INVITE_REVOKED`,
    /// `INVALID_INVITE_HOST`, `ATTESTATION_FAILED`, `UNAUTHENTICATED`, `TRANSFER_EXPIRED`,
    /// and `UPGRADE_REQUIRED`.
    pub fn code(&self) -> &'static str {
        match self {
            CocoonError::ForkDetected(_) => "ROOM_FORK",
            CocoonError::StaleEpoch { .. } => "STALE_EPOCH",
            CocoonError::MemberRemoved(_) => "MEMBER_REMOVED",
            CocoonError::InviteConsumed(_) => "INVITE_CONSUMED",
            CocoonError::InviteRevoked(_) => "INVITE_REVOKED",
            CocoonError::InvalidInviteHost(_) => "INVALID_INVITE_HOST",
            CocoonError::AttestationFailed(_) => "ATTESTATION_FAILED",
            CocoonError::InvalidSignature(_)
            | CocoonError::AeadFailure
            | CocoonError::KeyConfirmationFailed
            | CocoonError::IdentityMismatch(_)
            | CocoonError::Unauthorized(_) => "UNAUTHENTICATED",
            CocoonError::TransferExpired(_) => "TRANSFER_EXPIRED",
            CocoonError::UpgradeRequired(_) | CocoonError::DowngradeOrVersionMismatch(_) => {
                "UPGRADE_REQUIRED"
            }
            CocoonError::ExpiredOrTerminated => "EXPIRED_OR_TERMINATED",
            CocoonError::ReplayDetected(_) => "REPLAY_DETECTED",
            CocoonError::OutOfWindow { .. } => "OUT_OF_WINDOW",
            CocoonError::SkippedKeyCapExceeded => "SKIPPED_KEY_CAP_EXCEEDED",
            CocoonError::InvalidKey(_) | CocoonError::LowOrderPoint => "INVALID_KEY",
            CocoonError::MalformedInput(_) => "MALFORMED_INPUT",
            CocoonError::CrcMismatch => "CRC_MISMATCH",
            CocoonError::Rng(_) => "RNG_ERROR",
        }
    }

    /// Serializes this error as a `COCOON_ERR:{json}` payload for cross-runtime propagation.
    pub fn to_wire_json(&self) -> String {
        let details = match self {
            CocoonError::StaleEpoch { got, current } => Some(serde_json::json!({
                "got": got,
                "current": current,
            })),
            CocoonError::OutOfWindow {
                seq,
                next_expected,
                max_skip,
            } => Some(serde_json::json!({
                "seq": seq,
                "next_expected": next_expected,
                "max_skip": max_skip,
            })),
            _ => None,
        };
        let payload = if let Some(d) = details {
            serde_json::json!({
                "code": self.code(),
                "message": self.to_string(),
                "details": d,
            })
        } else {
            serde_json::json!({
                "code": self.code(),
                "message": self.to_string(),
            })
        };
        format!("{COCOON_ERROR_WIRE_PREFIX}{payload}")
    }
}

pub type Result<T> = core::result::Result<T, CocoonError>;
