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
pub const SUITE_ID: &str = "cocoon-v4/X25519+ML-KEM-1024/ML-DSA-87/XChaCha20-Poly1305/HKDF-SHA-384";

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

pub type Result<T> = core::result::Result<T, CocoonError>;
