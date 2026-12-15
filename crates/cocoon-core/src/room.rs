//! Disposable Encrypted Group Rooms (MLS-inspired Post-Quantum Group Epoch State Machine)
//!
//! Design goals:
//! - Primary COCOON workflow: Create Room -> Share Compact Fragment Link/QR -> Talk -> Expire.
//! - **Compact Invite Capabilities (~58 bytes raw, ~78 chars base64url)**:
//!   Stays strictly in URL fragment (`#room=...`), fits in a tiny scannable QR code, and
//!   authenticates retrieval of full post-quantum room welcome material from an untrusted relay.
//! - **Zero Permanent Shared Room Key**:
//!   Every join, removal, leave, or periodic PCS rekey advances `epoch -> epoch + 1` with fresh
//!   entropy encrypted individually to each active member's ephemeral `X25519 + ML-KEM-1024`
//!   keypair, signed over the full group transcript hash and roster by ML-DSA-87.
//! - **Per-Sender Forward-Secret Chains**:
//!   Within an epoch, each member encrypts using an independent HKDF-SHA-384 ratcheting chain
//!   with bounded out-of-order skipped keys (`MAX_GROUP_SKIP = 64`), zeroizing spent keys.
//! - **Cryptographic Exclusion & No History for New Joiners**:
//!   Removed members are omitted from the new epoch's hybrid KEM ciphertexts and immediately
//!   rejected. New joiners only receive `epoch_secret` for their join epoch onward.
//! - **Protocol-Level Expiration & Explicit Termination**:
//!   `expires_at_ms` is signed into every epoch commit and bound in every message AAD.
//!   Once expired or terminated, all key material is zeroized and future operations fail closed.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{
    derive_member_id, sanitize_display_name, sanitize_room_name, EphemeralPrekey, IdentityKeypair,
    SignedKeyPackage, VerifiedKeyPackage,
};
use crate::padding::{pad_plaintext, unpad_plaintext};
use crate::primitives::{
    aead_decrypt, aead_encrypt, b64_decode, b64_encode, b64url_decode, b64url_encode, ct_eq,
    hkdf_sha384, hmac_sha384, hybrid_decapsulate, hybrid_encapsulate, is_all_zero,
    ml_dsa87_verify, random_bytes, sha384, sha384_hex, validate_hybrid_public_keys,
    TranscriptBuilder, ML_DSA_87_PUB_BYTES, ML_KEM_1024_CT_BYTES, ML_KEM_1024_PUB_BYTES,
    X25519_KEY_BYTES, XCHACHA_NONCE_BYTES,
};
use crate::transfer::sanitize_filename;
use crate::{CocoonError, Result, PROTOCOL_VERSION, PROTOCOL_VERSION_V41, SUITE_ID};

pub const MAX_ROOM_MEMBERS: usize = 64;
pub const MAX_GROUP_SKIP: u32 = 64;
pub const MAX_GROUP_TOTAL_SKIPPED: usize = 256;
pub const MIN_ROOM_TTL_MS: u64 = 60_000; // 1 minute
pub const MAX_ROOM_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000; // 7 days
pub const MAX_MULTI_USE_INVITE_USES: u8 = 16;
pub const MAX_SEEN_CONFIRM_DIGESTS: usize = 512;

const COMMIT_SIG_CTX: &[u8] = b"cocoon/v4/room-commit";
const COMMIT_NOTICE_SIG_CTX: &[u8] = b"cocoon/v4/commit-removal-notice";
const ROOM_MSG_SIG_CTX: &[u8] = b"cocoon/v4/room-msg-sig";
const WELCOME_AUTH_DOMAIN: &[u8] = b"cocoon/v4/welcome-auth";
const ROOM_TOKEN_DOMAIN: &[u8] = b"cocoon/v4/room-routing-token";
const INVITE_AUTH_DOMAIN: &[u8] = b"cocoon/v4/invite-auth-token";
const INVITE_WRAP_INFO: &[u8] = b"cocoon/v4/invite-aead-key";
const INVITE_V41_SIG_CTX: &[u8] = b"cocoon/v4.1/invite-capability";
const EPOCH_CONFIRM_V41_SALT: &[u8] = b"cocoon/v4.1/epoch-confirm";
const EPOCH_CONFIRM_V41_SIG_CTX: &[u8] = b"cocoon/v4.1/epoch-confirm-sig";
const EPOCH_CONFIRM_V41_TAG_DOMAIN: &[u8] = b"cocoon/v4.1/confirm-sender-tag";
const EPOCH_CONFIRM_V41_AAD_DOMAIN: &[u8] = b"cocoon/v4.1/epoch-confirm-aad";
const ROSTER_HASH_V41_DOMAIN: &[u8] = b"cocoon/v4.1/roster-hash";
const EPOCH_DERIVE_INFO: &[u8] = b"cocoon/v4/room-epoch-secret";
const NEXT_EPOCH_CHAIN_INFO: &[u8] = b"cocoon/v4/next-epoch-chain";
const ROOM_META_KEY_INFO: &[u8] = b"cocoon/v4/room-meta-key";
const ROOM_META_AAD_DOMAIN: &[u8] = b"cocoon/v4/room-meta-aad";
const COMMIT_SEAL_KEY_INFO: &[u8] = b"cocoon/v4/commit-seal-key";
const COMMIT_TERMINATE_SEAL_INFO: &[u8] = b"cocoon/v4/commit-terminate-seal-key";
const COMMIT_NOTICE_KEY_INFO: &[u8] = b"cocoon/v4/commit-notice-key";
const COMMIT_SEAL_AAD_DOMAIN: &[u8] = b"cocoon/v4/commit-seal-aad";
const COMMIT_NOTICE_AAD_DOMAIN: &[u8] = b"cocoon/v4/commit-notice-aad";
const WRAP_RECIPIENT_TAG_DOMAIN: &[u8] = b"cocoon/v4/wrap-recipient-tag";
const WRAP_BINDING_DIGEST_DOMAIN: &[u8] = b"cocoon/v4/wrap-binding-digest";
const SENDER_CHAIN_INFO: &[u8] = b"cocoon/v4/room-sender-chain";
const SENDER_NEXT_INFO: &[u8] = b"cocoon/v4/room-sender-next";
const SENDER_MSG_INFO: &[u8] = b"cocoon/v4/room-sender-msg";
const MEMBER_WRAP_INFO: &[u8] = b"cocoon/v4/room-member-wrap";
const TRANSFER_WRAP_INFO: &[u8] = b"cocoon/v4/drop-transfer-key-wrap";
const ROOM_MSG_AAD_DOMAIN: &[u8] = b"cocoon/v4/room-msg-aad";
const INVITE_CAP_VERSION_V40: u8 = 4;
const INVITE_CAP_VERSION_V41: u8 = 41;
const INVITE_V40_RAW_BYTES: usize = 66;
const INVITE_V41_RAW_BYTES: usize = 139;

// ============================================================================
// Compact URL-Fragment Invite Capability (v4.1 Host-Bound Single-Use Default)
// ============================================================================

/// Computes the 32-byte host ML-DSA-87 public key fingerprint bound into v4.1 invites.
pub fn host_dsa_key_fingerprint(dsa_pub: &[u8]) -> [u8; 32] {
    let h = sha384(dsa_pub);
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&h[..32]);
    fp
}

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct InviteCapability {
    #[zeroize(skip)]
    pub version: u8,
    #[zeroize(skip)]
    pub room_id: [u8; 16],
    #[zeroize(skip)]
    pub invite_id: [u8; 8],
    pub invite_secret: [u8; 32],
    /// Raw 16-byte host member_id (all zero for legacy v4.0 invites).
    #[zeroize(skip)]
    pub host_member_id: [u8; 16],
    /// First 32 bytes of SHA-384(host_dsa_pub) (all zero for legacy v4.0 invites).
    #[zeroize(skip)]
    pub host_dsa_key_fingerprint: [u8; 32],
    #[zeroize(skip)]
    pub issued_at_ms: u64,
    #[zeroize(skip)]
    pub expires_at_ms: u64,
    #[zeroize(skip)]
    pub single_use: bool,
    #[zeroize(skip)]
    pub remaining_uses: u8,
    #[zeroize(skip)]
    pub random_nonce: [u8; 16],
    /// Host ML-DSA-87 signature over `canonical_v41_transcript()` (held by host and
    /// embedded inside Welcome `RoomCommit.invite_sig_b64` for joiner verification).
    #[zeroize(skip)]
    pub host_sig_b64: Option<String>,
}

impl InviteCapability {
    /// Generates a legacy v4.0 invite capability (retained for backward-compatibility tests).
    pub fn generate(room_id: [u8; 16], single_use: bool, expires_at_ms: u64) -> Result<Self> {
        Ok(Self {
            version: INVITE_CAP_VERSION_V40,
            room_id,
            invite_id: random_bytes::<8>()?,
            invite_secret: random_bytes::<32>()?,
            host_member_id: [0u8; 16],
            host_dsa_key_fingerprint: [0u8; 32],
            issued_at_ms: 0,
            expires_at_ms,
            single_use,
            remaining_uses: if single_use { 1 } else { MAX_MULTI_USE_INVITE_USES },
            random_nonce: [0u8; 16],
            host_sig_b64: None,
        })
    }

    /// Generates a COCOON v4.1 host-bound, ML-DSA-87 signed invite capability.
    /// Defaults to single-use (`remaining_uses = 1`). Optional multi-use caps at `MAX_MULTI_USE_INVITE_USES`.
    pub fn generate_v41(
        room_id: [u8; 16],
        host_identity: &IdentityKeypair,
        single_use: bool,
        max_uses: u8,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self> {
        let host_id_bytes = hex::decode(host_identity.member_id())
            .map_err(|_| CocoonError::InvalidKey("invalid host member_id hex".into()))?;
        if host_id_bytes.len() != 16 {
            return Err(CocoonError::InvalidKey("host member_id must be 16 bytes".into()));
        }
        let mut host_member_id = [0u8; 16];
        host_member_id.copy_from_slice(&host_id_bytes);
        let fp = host_dsa_key_fingerprint(host_identity.dsa_public_key());
        let effective_uses = if single_use {
            1
        } else {
            max_uses.clamp(2, MAX_MULTI_USE_INVITE_USES)
        };
        let mut cap = Self {
            version: INVITE_CAP_VERSION_V41,
            room_id,
            invite_id: random_bytes::<8>()?,
            invite_secret: random_bytes::<32>()?,
            host_member_id,
            host_dsa_key_fingerprint: fp,
            issued_at_ms,
            expires_at_ms,
            single_use,
            remaining_uses: effective_uses,
            random_nonce: random_bytes::<16>()?,
            host_sig_b64: None,
        };
        let transcript = cap.canonical_v41_transcript();
        let sig = host_identity.sign(&transcript, INVITE_V41_SIG_CTX)?;
        cap.host_sig_b64 = Some(b64_encode(&sig));
        Ok(cap)
    }

    pub fn protocol_version(&self) -> u16 {
        if self.version == INVITE_CAP_VERSION_V41 {
            PROTOCOL_VERSION_V41
        } else {
            PROTOCOL_VERSION
        }
    }

    pub fn is_legacy_v40(&self) -> bool {
        self.version == INVITE_CAP_VERSION_V40
    }

    pub fn room_id_hex(&self) -> String {
        hex::encode(self.room_id)
    }

    pub fn invite_id_hex(&self) -> String {
        hex::encode(self.invite_id)
    }

    pub fn host_member_id_hex(&self) -> Option<String> {
        if self.version == INVITE_CAP_VERSION_V41 {
            Some(hex::encode(self.host_member_id))
        } else {
            None
        }
    }

    pub fn host_dsa_key_fingerprint_hex(&self) -> Option<String> {
        if self.version == INVITE_CAP_VERSION_V41 {
            Some(hex::encode(self.host_dsa_key_fingerprint))
        } else {
            None
        }
    }

    /// Canonical binary transcript of `InviteCapabilityV41` signed by the host's ML-DSA-87 key.
    pub fn canonical_v41_transcript(&self) -> Vec<u8> {
        let mut tb = TranscriptBuilder::new(INVITE_V41_SIG_CTX);
        tb.push_u16(PROTOCOL_VERSION_V41)
            .push_bytes(&self.invite_id)
            .push_bytes(&self.room_id)
            .push_bytes(&self.host_member_id)
            .push_bytes(&self.host_dsa_key_fingerprint)
            .push_u64(self.issued_at_ms)
            .push_u64(self.expires_at_ms)
            .push_u16(if self.single_use { 1 } else { 0 })
            .push_u16(self.remaining_uses as u16)
            .push_bytes(&self.random_nonce);
        tb.into_bytes()
    }

    /// Opaque 32-byte routing token visible to relay (cannot be reversed to `room_id` or `invite_secret`).
    pub fn room_routing_token(&self) -> String {
        derive_room_routing_token(&self.room_id)
    }

    /// Opaque 32-byte invite auth token checked by relay to enforce single-use / expiration
    /// without learning `invite_secret`.
    pub fn invite_auth_token(&self) -> String {
        let mut tb = TranscriptBuilder::new(INVITE_AUTH_DOMAIN);
        tb.push_bytes(&self.room_id)
            .push_bytes(&self.invite_id)
            .push_bytes(&self.invite_secret);
        if self.version == INVITE_CAP_VERSION_V41 {
            tb.push_u16(PROTOCOL_VERSION_V41)
                .push_bytes(&self.host_member_id)
                .push_bytes(&self.host_dsa_key_fingerprint)
                .push_bytes(&self.random_nonce);
        }
        hex::encode(&tb.hash_sha384()[..32])
    }

    /// Symmetric AEAD key derived from `invite_secret` used to wrap/unwrap the host's PQC
    /// room announcement and the joiner's PQC join request over an untrusted relay.
    pub fn invite_aead_key(&self) -> Zeroizing<[u8; 32]> {
        let mut salt = [0u8; 24];
        salt[..16].copy_from_slice(&self.room_id);
        salt[16..24].copy_from_slice(&self.invite_id);
        hkdf_sha384::<32>(&self.invite_secret, Some(&salt), INVITE_WRAP_INFO)
    }

    /// Encodes compact binary capability safe for QR codes and URL fragments (`#room=...`).
    /// - v4.1: `139 bytes` -> `186 chars` base64url (host-bound, single-use default).
    /// - v4.0: `66 bytes` -> `88 chars` base64url (legacy).
    pub fn encode_fragment_token(&self) -> String {
        if self.version == INVITE_CAP_VERSION_V41 {
            let mut buf = Vec::with_capacity(INVITE_V41_RAW_BYTES);
            buf.push(INVITE_CAP_VERSION_V41);
            buf.push(if self.single_use { 1 } else { 0 });
            buf.push(self.remaining_uses);
            buf.extend_from_slice(&self.room_id);
            buf.extend_from_slice(&self.invite_id);
            buf.extend_from_slice(&self.host_member_id);
            buf.extend_from_slice(&self.host_dsa_key_fingerprint);
            buf.extend_from_slice(&self.invite_secret);
            buf.extend_from_slice(&self.issued_at_ms.to_be_bytes());
            buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
            buf.extend_from_slice(&self.random_nonce);
            debug_assert_eq!(buf.len(), INVITE_V41_RAW_BYTES);
            return b64url_encode(&buf);
        }
        let mut buf = Vec::with_capacity(INVITE_V40_RAW_BYTES);
        buf.push(INVITE_CAP_VERSION_V40);
        buf.push(if self.single_use { 1 } else { 0 });
        buf.extend_from_slice(&self.room_id);
        buf.extend_from_slice(&self.invite_id);
        buf.extend_from_slice(&self.invite_secret);
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        b64url_encode(&buf)
    }

    pub fn decode_fragment_token(raw: &str) -> Result<Self> {
        let token = extract_room_token(raw);
        let bytes = b64url_decode(token)?;
        if bytes.is_empty() {
            return Err(CocoonError::MalformedInput("empty invite capability".into()));
        }
        match bytes[0] {
            INVITE_CAP_VERSION_V41 => {
                if bytes.len() != INVITE_V41_RAW_BYTES {
                    return Err(CocoonError::MalformedInput(format!(
                        "invalid v4.1 invite capability length: expected {INVITE_V41_RAW_BYTES} bytes, got {}",
                        bytes.len()
                    )));
                }
                let single_use = match bytes[1] {
                    0 => false,
                    1 => true,
                    _ => return Err(CocoonError::MalformedInput("invalid v4.1 invite flags".into())),
                };
                let remaining_uses = bytes[2];
                if remaining_uses == 0 || remaining_uses > MAX_MULTI_USE_INVITE_USES {
                    return Err(CocoonError::MalformedInput(
                        "invalid v4.1 invite remaining_uses bound".into(),
                    ));
                }
                if single_use && remaining_uses != 1 {
                    return Err(CocoonError::MalformedInput(
                        "single_use invite must have remaining_uses == 1".into(),
                    ));
                }
                let mut room_id = [0u8; 16];
                room_id.copy_from_slice(&bytes[3..19]);
                let mut invite_id = [0u8; 8];
                invite_id.copy_from_slice(&bytes[19..27]);
                let mut host_member_id = [0u8; 16];
                host_member_id.copy_from_slice(&bytes[27..43]);
                let mut host_dsa_key_fingerprint = [0u8; 32];
                host_dsa_key_fingerprint.copy_from_slice(&bytes[43..75]);
                let mut invite_secret = [0u8; 32];
                invite_secret.copy_from_slice(&bytes[75..107]);
                let issued_at_ms = u64::from_be_bytes(bytes[107..115].try_into().unwrap());
                let expires_at_ms = u64::from_be_bytes(bytes[115..123].try_into().unwrap());
                let mut random_nonce = [0u8; 16];
                random_nonce.copy_from_slice(&bytes[123..139]);
                if is_all_zero(&host_member_id) || is_all_zero(&host_dsa_key_fingerprint) {
                    return Err(CocoonError::InvalidInviteHost(
                        "v4.1 invite missing host binding".into(),
                    ));
                }
                if expires_at_ms < issued_at_ms {
                    return Err(CocoonError::MalformedInput(
                        "v4.1 invite expires_at_ms precedes issued_at_ms".into(),
                    ));
                }
                Ok(Self {
                    version: INVITE_CAP_VERSION_V41,
                    room_id,
                    invite_id,
                    invite_secret,
                    host_member_id,
                    host_dsa_key_fingerprint,
                    issued_at_ms,
                    expires_at_ms,
                    single_use,
                    remaining_uses,
                    random_nonce,
                    host_sig_b64: None,
                })
            }
            INVITE_CAP_VERSION_V40 => {
                if bytes.len() != INVITE_V40_RAW_BYTES {
                    return Err(CocoonError::MalformedInput(format!(
                        "invalid v4.0 invite capability length: expected {INVITE_V40_RAW_BYTES} bytes, got {}",
                        bytes.len()
                    )));
                }
                let single_use = match bytes[1] {
                    0 => false,
                    1 => true,
                    _ => return Err(CocoonError::MalformedInput("invalid invite flags".into())),
                };
                let mut room_id = [0u8; 16];
                room_id.copy_from_slice(&bytes[2..18]);
                let mut invite_id = [0u8; 8];
                invite_id.copy_from_slice(&bytes[18..26]);
                let mut invite_secret = [0u8; 32];
                invite_secret.copy_from_slice(&bytes[26..58]);
                let expires_at_ms = u64::from_be_bytes(bytes[58..66].try_into().unwrap());

                Ok(Self {
                    version: INVITE_CAP_VERSION_V40,
                    room_id,
                    invite_id,
                    invite_secret,
                    host_member_id: [0u8; 16],
                    host_dsa_key_fingerprint: [0u8; 32],
                    issued_at_ms: 0,
                    expires_at_ms,
                    single_use,
                    remaining_uses: if single_use { 1 } else { MAX_MULTI_USE_INVITE_USES },
                    random_nonce: [0u8; 16],
                    host_sig_b64: None,
                })
            }
            other => Err(CocoonError::UpgradeRequired(format!(
                "unsupported invite version {other} — please update COCOON to join this room"
            ))),
        }
    }

    pub fn wrap_invite_payload(&self, purpose: &str, plaintext: &[u8]) -> Result<SealedInviteBlob> {
        let key = self.invite_aead_key();
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let mut tb = TranscriptBuilder::new(b"cocoon/v4/invite-blob-aad");
        tb.push_u16(self.protocol_version())
            .push_bytes(&self.room_id)
            .push_bytes(&self.invite_id)
            .push_str(purpose)
            .push_u64(self.expires_at_ms);
        if self.version == INVITE_CAP_VERSION_V41 {
            tb.push_bytes(&self.host_member_id)
                .push_bytes(&self.host_dsa_key_fingerprint)
                .push_bytes(&self.random_nonce);
        }
        let aad = tb.into_bytes();
        let ct = aead_encrypt(&key, &nonce, &aad, plaintext)?;
        Ok(SealedInviteBlob {
            invite_id_hex: self.invite_id_hex(),
            purpose: purpose.to_string(),
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
        })
    }

    pub fn unwrap_invite_payload(&self, blob: &SealedInviteBlob, expected_purpose: &str) -> Result<Vec<u8>> {
        if blob.invite_id_hex != self.invite_id_hex() || blob.purpose != expected_purpose {
            return Err(CocoonError::IdentityMismatch(
                "invite blob id or purpose mismatch".into(),
            ));
        }
        let key = self.invite_aead_key();
        let nonce_raw = b64_decode(&blob.nonce_b64)?;
        if nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid invite blob nonce".into()));
        }
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);
        let ct = b64_decode(&blob.ct_b64)?;
        let mut tb = TranscriptBuilder::new(b"cocoon/v4/invite-blob-aad");
        tb.push_u16(self.protocol_version())
            .push_bytes(&self.room_id)
            .push_bytes(&self.invite_id)
            .push_str(expected_purpose)
            .push_u64(self.expires_at_ms);
        if self.version == INVITE_CAP_VERSION_V41 {
            tb.push_bytes(&self.host_member_id)
                .push_bytes(&self.host_dsa_key_fingerprint)
                .push_bytes(&self.random_nonce);
        }
        let aad = tb.into_bytes();
        aead_decrypt(&key, &nonce, &aad, &ct)
    }
}

fn extract_room_token(raw: &str) -> &str {
    let trimmed = raw.trim();
    let after_prefix = if let Some(idx) = trimmed.find("#room=") {
        &trimmed[idx + "#room=".len()..]
    } else if let Some(rest) = trimmed.strip_prefix("room=") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("cocoon://room/") {
        rest
    } else {
        trimmed
    };
    after_prefix.split('&').next().unwrap_or(after_prefix).trim()
}

pub fn derive_room_routing_token(room_id: &[u8; 16]) -> String {
    let mut tb = TranscriptBuilder::new(ROOM_TOKEN_DOMAIN);
    tb.push_bytes(room_id);
    hex::encode(&tb.hash_sha384()[..32])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedInviteBlob {
    pub invite_id_hex: String,
    pub purpose: String,
    pub nonce_b64: String,
    pub ct_b64: String,
}

// ============================================================================
// Group Member, Epoch Commit, and Encrypted Room Messages
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoomMemberPublic {
    pub member_id: String,
    pub display_name: String,
    pub key_id: u64,
    pub dsa_pub_b64: String,
    pub x25519_pub_b64: String,
    pub ml_kem_pub_b64: String,
    pub is_host: bool,
}

/// Anonymous per-member hybrid-KEM key wrap carried on the wire in `SealedRoomCommit`.
/// Contains ZERO `recipient_member_id` or `recipient_key_id` in cleartext.
/// `recipient_tag_b64` is a 16-byte per-epoch opaque tag derived from secret `room_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedKeyWrap {
    pub recipient_tag_b64: String,
    pub ephemeral_x25519_pub_b64: String,
    pub ml_kem_ct_b64: String,
    pub nonce_b64: String,
    pub wrapped_epoch_secret_b64: String,
}

/// Cryptographic binding inside the encrypted `RoomCommit` tying each outer `SealedKeyWrap`
/// to an authorized recipient member & prekey ID without duplicating ML-KEM ciphertexts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberWrapBinding {
    pub recipient_member_id: String,
    pub recipient_key_id: u64,
    pub recipient_tag_b64: String,
    pub wrap_digest_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CommitAction {
    Create,
    AddMember { member_id: String },
    RemoveMember { member_id: String },
    Leave { member_id: String },
    Rekey,
    Terminate,
}

/// Inner signed room-control payload. Always encrypted inside `SealedRoomCommit` before
/// leaving the client; NEVER transmitted in cleartext over an untrusted relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomCommit {
    pub v: u16,
    pub suite: String,
    pub room_id_hex: String,
    pub room_name: String,
    pub host_member_id: String,
    pub committer_member_id: String,
    pub epoch: u64,
    pub expires_at_ms: u64,
    pub require_approval: bool,
    pub action: CommitAction,
    pub prev_transcript_hash_hex: String,
    pub roster: Vec<RoomMemberPublic>,
    pub key_wrap_bindings: Vec<MemberWrapBinding>,
    pub created_at_ms: u64,
    /// HMAC-SHA-384(invite_aead_key, "cocoon/v4/welcome-auth" || transcript_hash) binding
    /// a Welcome commit to the inviter's possession of `invite_secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome_auth_b64: Option<String>,
    /// Host ML-DSA-87 signature over `InviteCapability::canonical_v41_transcript()` for v4.1 Welcomes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_sig_b64: Option<String>,
    pub sig_b64: String,
}

/// Wire-level encrypted room-control envelope forwarded by untrusted relays.
///
/// The relay observes ONLY `{ v, room_routing_token, epoch, expires_at_ms, key_wraps,
/// commit_nonce_b64, sealed_commit_ct_b64, notice_nonce_b64, sealed_notice_b64 }` —
/// NEVER `room_id_hex`, `room_name`, `host_member_id`, `committer_member_id`, `roster`,
/// `display_name`, participant public keys, or membership `action`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedRoomCommit {
    pub v: u16,
    pub room_routing_token: String,
    pub epoch: u64,
    pub expires_at_ms: u64,
    pub key_wraps: Vec<SealedKeyWrap>,
    pub commit_nonce_b64: String,
    pub sealed_commit_ct_b64: String,
    pub notice_nonce_b64: String,
    pub sealed_notice_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CommitNotice {
    EpochAdvanced {
        epoch: u64,
    },
    MemberRemoved {
        v: u16,
        suite: String,
        room_id_hex: String,
        epoch: u64,
        prev_transcript_hash_hex: String,
        host_member_id: String,
        removed_member_id: String,
        sig_b64: String,
    },
    Terminated {
        epoch: u64,
    },
}

/// Fork-readable, individually ML-DSA-87 authenticated `EpochConfirmV41` envelope.
///
/// Encrypted under a stable room confirmation channel:
/// `confirmation_key = HKDF-SHA-384(ikm = room_id, salt = "cocoon/v4.1/epoch-confirm", info = sender_member_id)`
/// so even peers forked onto divergent epoch secrets can verify signatures, decrypt, compare
/// `(epoch, transcript_hash, roster_hash)`, and lock immediately with `ROOM_FORK`.
/// Relay observes ONLY opaque `room_routing_token` and `sender_tag_b64` (never cleartext IDs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedEpochConfirmV41 {
    pub v: u16,
    pub room_routing_token: String,
    pub sender_tag_b64: String,
    pub epoch: u64,
    pub sender_sequence: u64,
    pub nonce_b64: String,
    pub ct_b64: String,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EpochConfirmPayloadV41 {
    room_id_hex: String,
    epoch: u64,
    transcript_hash_hex: String,
    roster_hash_hex: String,
    sender_member_id: String,
    sender_sequence: u64,
    random_nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EpochConfirmOutcome {
    Confirmed {
        sender_member_id: String,
        epoch: u64,
    },
    Duplicate,
    LaggingPeer {
        sender_member_id: String,
        peer_epoch: u64,
        local_epoch: u64,
    },
    AheadPeer {
        sender_member_id: String,
        peer_epoch: u64,
        local_epoch: u64,
    },
}

/// Sealed-sender, individually ML-DSA-87 authenticated room message envelope.
/// External observers and the relay NEVER see `sender_member_id` or `seq`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomMessageEnvelope {
    pub v: u16,
    pub room_routing_token: String,
    pub epoch: u64,
    pub expires_at_ms: u64,
    pub header_nonce_b64: String,
    pub sealed_header_b64: String,
    pub nonce_b64: String,
    pub ct_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedMessageHeader {
    sender_member_id: String,
    seq: u32,
    sender_sig_b64: String,
}

/// Result of authenticating and decrypting a `RoomMessageEnvelope`.
/// `sender_member_id` is cryptographically verified via ML-DSA-87 against the epoch roster.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedRoomMessage {
    pub sender_member_id: String,
    pub seq: u32,
    pub epoch: u64,
    pub payload: RoomAppPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoomAppPayload {
    Text {
        msg_id: String,
        text: String,
        display_name: String,
        sent_at_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        attachment: Option<RoomAttachment>,
    },
    Rename {
        display_name: String,
        sent_at_ms: u64,
    },
    DeliveryAck {
        msg_id: String,
    },
    FileOffer {
        transfer_id: String,
        file_name: String,
        mime: String,
        total_bytes: u64,
        chunk_size: usize,
        total_chunks: u64,
    },
    FileAccept {
        transfer_id: String,
    },
    FileDecline {
        transfer_id: String,
    },
    FileKeyGrant {
        transfer_id: String,
        recipient_member_id: String,
        recipient_key_id: u64,
        ephemeral_x25519_pub_b64: String,
        ml_kem_ct_b64: String,
        nonce_b64: String,
        wrapped_key_b64: String,
    },
    FileAck {
        transfer_id: String,
        next_expected_chunk: u64,
        window_chunks: u32,
    },
    FileComplete {
        transfer_id: String,
        total_bytes: u64,
        total_chunks: u64,
        sha384_hex: String,
    },
    FileCancel {
        transfer_id: String,
        reason: String,
    },
    /// Authenticated non-host prekey rotation: lets members rotate X25519 + ML-KEM-1024 prekeys
    /// without racing the Host on epoch numbers (eliminating rekey storms and split-brain forks).
    PrekeyUpdate {
        key_id: u64,
        x25519_pub_b64: String,
        ml_kem_pub_b64: String,
    },
    /// Authenticated per-epoch transcript & roster agreement confirmation.
    /// Allows participants to detect relay-induced group divergence whenever any confirmed peer's
    /// transcript hash or roster fingerprint disagrees with local state.
    EpochConfirm {
        epoch: u64,
        transcript_hash_hex: String,
        roster_fingerprint: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomAttachment {
    pub name: String,
    pub mime: String,
    pub size: usize,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomSnapshot {
    pub protocol_version: u16,
    pub is_legacy_v40: bool,
    pub locked_for_fork: bool,
    pub room_id_hex: String,
    pub routing_token: String,
    pub room_name: String,
    pub epoch: u64,
    pub host_member_id: String,
    pub local_member_id: String,
    pub is_host: bool,
    pub require_approval: bool,
    pub expires_at_ms: u64,
    pub terminated: bool,
    pub transcript_hash_hex: String,
    pub roster_hash_hex: String,
    pub members: Vec<RoomMemberPublic>,
    pub confirmed_member_ids: Vec<String>,
    pub active_invites: usize,
    /// True when our current ephemeral prekey has already been used to unwrap an epoch commit;
    /// rotating via `PrekeyUpdate` + Host rekey immediately zeroizes the spent prekey.
    pub needs_prekey_rotation: bool,
}

struct SenderChain {
    chain_key: [u8; 32],
    next_seq: u32,
    seen: HashSet<u32>,
    skipped: BTreeMap<u32, [u8; 32]>,
}

impl Drop for SenderChain {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        for key in self.skipped.values_mut() {
            key.zeroize();
        }
        self.skipped.clear();
        self.seen.clear();
    }
}

impl SenderChain {
    fn derive(epoch_secret: &[u8; 32], transcript_hash: &[u8; 48], member_id: &str) -> Self {
        let mut info = Vec::with_capacity(SENDER_CHAIN_INFO.len() + 1 + member_id.len());
        info.extend_from_slice(SENDER_CHAIN_INFO);
        info.push(b'|');
        info.extend_from_slice(member_id.as_bytes());
        let ck = hkdf_sha384::<32>(epoch_secret, Some(transcript_hash), &info);
        Self {
            chain_key: *ck,
            next_seq: 0,
            seen: HashSet::new(),
            skipped: BTreeMap::new(),
        }
    }

    fn next_send_key(&mut self) -> Result<(u32, Zeroizing<[u8; 32]>)> {
        let seq = self.next_seq;
        let msg_key = hkdf_sha384::<32>(&self.chain_key, None, SENDER_MSG_INFO);
        let next_ck = hkdf_sha384::<32>(&self.chain_key, None, SENDER_NEXT_INFO);
        self.chain_key.zeroize();
        self.chain_key = *next_ck;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| CocoonError::MalformedInput("sender seq overflow".into()))?;
        Ok((seq, msg_key))
    }

    fn decrypt_with<F, T>(&mut self, seq: u32, decrypt_fn: F) -> Result<T>
    where
        F: FnOnce(&[u8; 32]) -> Result<T>,
    {
        if self.seen.contains(&seq) {
            return Err(CocoonError::ReplayDetected(format!(
                "duplicate group message seq={seq}"
            )));
        }
        if let Some(skipped_key) = self.skipped.get(&seq) {
            let key_copy = Zeroizing::new(*skipped_key);
            let res = decrypt_fn(&key_copy)?;
            if let Some(mut removed) = self.skipped.remove(&seq) {
                removed.zeroize();
            }
            self.seen.insert(seq);
            return Ok(res);
        }
        if seq < self.next_seq {
            return Err(CocoonError::ReplayDetected(format!(
                "expired or already consumed group seq={seq}"
            )));
        }
        let skip = seq - self.next_seq;
        if skip > MAX_GROUP_SKIP {
            return Err(CocoonError::OutOfWindow {
                seq,
                next_expected: self.next_seq,
                max_skip: MAX_GROUP_SKIP,
            });
        }
        if self.skipped.len() + (skip as usize) > MAX_GROUP_TOTAL_SKIPPED {
            return Err(CocoonError::SkippedKeyCapExceeded);
        }

        // Speculative forward step so tampered frames never mutate sender chain
        let mut cursor = Zeroizing::new(self.chain_key);
        let mut pending_skips: Vec<(u32, [u8; 32])> = Vec::new();
        let mut target_key = Zeroizing::new([0u8; 32]);
        for s in self.next_seq..=seq {
            let mk = hkdf_sha384::<32>(&*cursor, None, SENDER_MSG_INFO);
            let next_c = hkdf_sha384::<32>(&*cursor, None, SENDER_NEXT_INFO);
            cursor = next_c;
            if s == seq {
                target_key = mk;
            } else {
                pending_skips.push((s, *mk));
            }
        }

        let result = decrypt_fn(&target_key)?;

        // Authenticated -> commit chain advancement
        self.chain_key.zeroize();
        self.chain_key = *cursor;
        for (s, k) in pending_skips {
            self.skipped.insert(s, k);
        }
        self.next_seq = seq + 1;
        self.seen.insert(seq);
        Ok(result)
    }
}

fn canonical_commit_transcript(commit: &RoomCommit) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(COMMIT_SIG_CTX);
    tb.push_u16(commit.v)
        .push_str(&commit.suite)
        .push_str(&commit.room_id_hex)
        .push_str(&commit.room_name)
        .push_str(&commit.host_member_id)
        .push_str(&commit.committer_member_id)
        .push_u64(commit.epoch)
        .push_u64(commit.expires_at_ms)
        .push_u16(if commit.require_approval { 1 } else { 0 })
        .push_str(&commit.prev_transcript_hash_hex)
        .push_u64(commit.created_at_ms);

    match &commit.action {
        CommitAction::Create => {
            tb.push_str("create");
        }
        CommitAction::AddMember { member_id } => {
            tb.push_str("add").push_str(member_id);
        }
        CommitAction::RemoveMember { member_id } => {
            tb.push_str("remove").push_str(member_id);
        }
        CommitAction::Leave { member_id } => {
            tb.push_str("leave").push_str(member_id);
        }
        CommitAction::Rekey => {
            tb.push_str("rekey");
        }
        CommitAction::Terminate => {
            tb.push_str("terminate");
        }
    }

    tb.push_u32(commit.roster.len() as u32);
    for m in &commit.roster {
        tb.push_str(&m.member_id)
            .push_str(&m.display_name)
            .push_u64(m.key_id)
            .push_str(&m.dsa_pub_b64)
            .push_str(&m.x25519_pub_b64)
            .push_str(&m.ml_kem_pub_b64)
            .push_u16(if m.is_host { 1 } else { 0 });
    }

    tb.push_u32(commit.key_wrap_bindings.len() as u32);
    for w in &commit.key_wrap_bindings {
        tb.push_str(&w.recipient_member_id)
            .push_u64(w.recipient_key_id)
            .push_str(&w.recipient_tag_b64)
            .push_str(&w.wrap_digest_hex);
    }

    tb.into_bytes()
}

/// Derives an opaque 16-byte per-epoch recipient tag from secret `room_id`, preventing the relay
/// from learning `member_id` or `key_id` or correlating wraps across epochs.
pub fn derive_wrap_recipient_tag(
    room_id: &[u8; 16],
    epoch: u64,
    member_id: &str,
    key_id: u64,
) -> String {
    let mut tb = TranscriptBuilder::new(WRAP_RECIPIENT_TAG_DOMAIN);
    tb.push_u16(PROTOCOL_VERSION)
        .push_bytes(room_id)
        .push_u64(epoch)
        .push_str(member_id)
        .push_u64(key_id);
    b64_encode(&tb.hash_sha384()[..16])
}

fn sealed_wrap_digest_hex(wrap: &SealedKeyWrap) -> String {
    let mut tb = TranscriptBuilder::new(WRAP_BINDING_DIGEST_DOMAIN);
    tb.push_str(&wrap.recipient_tag_b64)
        .push_str(&wrap.ephemeral_x25519_pub_b64)
        .push_str(&wrap.ml_kem_ct_b64)
        .push_str(&wrap.nonce_b64)
        .push_str(&wrap.wrapped_epoch_secret_b64);
    sha384_hex(&tb.into_bytes())
}

fn hash_sealed_wraps(wraps: &[SealedKeyWrap]) -> [u8; 48] {
    let mut tb = TranscriptBuilder::new(WRAP_BINDING_DIGEST_DOMAIN);
    tb.push_u32(wraps.len() as u32);
    for w in wraps {
        tb.push_str(&sealed_wrap_digest_hex(w));
    }
    tb.hash_sha384()
}

fn commit_salt(room_id: &[u8; 16], epoch: u64) -> [u8; 24] {
    let mut salt = [0u8; 24];
    salt[..16].copy_from_slice(room_id);
    salt[16..24].copy_from_slice(&epoch.to_be_bytes());
    salt
}

fn derive_commit_seal_key(epoch_secret: &[u8; 32], room_id: &[u8; 16], epoch: u64) -> Zeroizing<[u8; 32]> {
    let salt = commit_salt(room_id, epoch);
    hkdf_sha384::<32>(epoch_secret, Some(&salt), COMMIT_SEAL_KEY_INFO)
}

fn derive_terminate_seal_key(
    prev_metadata_key: &[u8; 32],
    room_id: &[u8; 16],
    epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let salt = commit_salt(room_id, epoch);
    hkdf_sha384::<32>(prev_metadata_key, Some(&salt), COMMIT_TERMINATE_SEAL_INFO)
}

fn derive_commit_notice_key(
    prev_metadata_key: &[u8; 32],
    room_id: &[u8; 16],
    epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let salt = commit_salt(room_id, epoch);
    hkdf_sha384::<32>(prev_metadata_key, Some(&salt), COMMIT_NOTICE_KEY_INFO)
}

fn derive_confirm_sender_tag(room_id: &[u8; 16], sender_member_id: &str) -> String {
    let mut tb = TranscriptBuilder::new(EPOCH_CONFIRM_V41_TAG_DOMAIN);
    tb.push_u16(PROTOCOL_VERSION_V41)
        .push_bytes(room_id)
        .push_str(sender_member_id);
    b64_encode(&tb.hash_sha384()[..16])
}

/// Normative v4.1 stable room-confirmation key:
/// `HKDF-SHA-384(ikm = room_id, salt = "cocoon/v4.1/epoch-confirm", info = sender_member_id)`
fn derive_epoch_confirm_v41_key(room_id: &[u8; 16], sender_member_id: &str) -> Zeroizing<[u8; 32]> {
    hkdf_sha384::<32>(
        room_id,
        Some(EPOCH_CONFIRM_V41_SALT),
        sender_member_id.as_bytes(),
    )
}

fn epoch_confirm_v41_aad(
    v: u16,
    room_routing_token: &str,
    sender_tag_b64: &str,
    epoch: u64,
    sender_sequence: u64,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(EPOCH_CONFIRM_V41_AAD_DOMAIN);
    tb.push_u16(v)
        .push_str(SUITE_ID)
        .push_str(room_routing_token)
        .push_str(sender_tag_b64)
        .push_u64(epoch)
        .push_u64(sender_sequence)
        .push_bytes(nonce);
    tb.into_bytes()
}

fn epoch_confirm_v41_sig_transcript(
    v: u16,
    room_routing_token: &str,
    sender_tag_b64: &str,
    epoch: u64,
    sender_sequence: u64,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ct: &[u8],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(EPOCH_CONFIRM_V41_SIG_CTX);
    tb.push_u16(v)
        .push_str(SUITE_ID)
        .push_str(room_routing_token)
        .push_str(sender_tag_b64)
        .push_u64(epoch)
        .push_u64(sender_sequence)
        .push_bytes(nonce)
        .push_bytes(ct);
    tb.into_bytes()
}

fn compute_roster_hash_hex(room_id: &[u8; 16], members: &BTreeMap<String, RoomMemberPublic>) -> String {
    let mut tb = TranscriptBuilder::new(ROSTER_HASH_V41_DOMAIN);
    tb.push_bytes(room_id);
    tb.push_u32(members.len() as u32);
    for (id, m) in members {
        tb.push_str(id)
            .push_str(&m.dsa_pub_b64)
            .push_u16(if m.is_host { 1 } else { 0 });
    }
    sha384_hex(&tb.into_bytes())
}

fn check_protocol_version_match(expected: u16, got: u16, context: &str) -> Result<()> {
    if got == expected {
        return Ok(());
    }
    if got > PROTOCOL_VERSION_V41 || (got != PROTOCOL_VERSION && got != PROTOCOL_VERSION_V41) {
        return Err(CocoonError::UpgradeRequired(format!(
            "{context}: unsupported protocol version {got} (upgrade required)"
        )));
    }
    Err(CocoonError::DowngradeOrVersionMismatch(format!(
        "{context}: protocol version mismatch (expected {expected}, got {got})"
    )))
}

fn commit_seal_aad(
    protocol_version: u16,
    room_id: &[u8; 16],
    routing_token: &str,
    epoch: u64,
    expires_at_ms: u64,
    wraps_digest: &[u8; 48],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(COMMIT_SEAL_AAD_DOMAIN);
    tb.push_u16(protocol_version)
        .push_str(SUITE_ID)
        .push_bytes(room_id)
        .push_str(routing_token)
        .push_u64(epoch)
        .push_u64(expires_at_ms)
        .push_bytes(wraps_digest);
    tb.into_bytes()
}

fn commit_notice_aad(
    protocol_version: u16,
    room_id: &[u8; 16],
    routing_token: &str,
    epoch: u64,
    expires_at_ms: u64,
    commit_nonce: &[u8; XCHACHA_NONCE_BYTES],
    sealed_commit_ct: &[u8],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(COMMIT_NOTICE_AAD_DOMAIN);
    tb.push_u16(protocol_version)
        .push_str(SUITE_ID)
        .push_bytes(room_id)
        .push_str(routing_token)
        .push_u64(epoch)
        .push_u64(expires_at_ms)
        .push_bytes(commit_nonce)
        .push_bytes(sealed_commit_ct);
    tb.into_bytes()
}

fn removal_notice_transcript(
    protocol_version: u16,
    room_id_hex: &str,
    epoch: u64,
    prev_transcript_hash_hex: &str,
    host_member_id: &str,
    removed_member_id: &str,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(COMMIT_NOTICE_SIG_CTX);
    tb.push_u16(protocol_version)
        .push_str(SUITE_ID)
        .push_str(room_id_hex)
        .push_u64(epoch)
        .push_str(prev_transcript_hash_hex)
        .push_str(host_member_id)
        .push_str(removed_member_id);
    tb.into_bytes()
}

fn room_msg_aad(
    protocol_version: u16,
    room_id: &[u8; 16],
    transcript_hash: &[u8; 48],
    epoch: u64,
    sender_member_id: &str,
    seq: u32,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(ROOM_MSG_AAD_DOMAIN);
    tb.push_u16(protocol_version)
        .push_str(SUITE_ID)
        .push_bytes(room_id)
        .push_bytes(transcript_hash)
        .push_u64(epoch)
        .push_str(sender_member_id)
        .push_u32(seq)
        .push_u64(expires_at_ms);
    tb.into_bytes()
}

fn room_meta_aad(
    protocol_version: u16,
    room_id: &[u8; 16],
    transcript_hash: &[u8; 48],
    epoch: u64,
    expires_at_ms: u64,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ct: &[u8],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(ROOM_META_AAD_DOMAIN);
    tb.push_u16(protocol_version)
        .push_str(SUITE_ID)
        .push_bytes(room_id)
        .push_bytes(transcript_hash)
        .push_u64(epoch)
        .push_u64(expires_at_ms)
        .push_bytes(nonce)
        .push_bytes(ct);
    tb.into_bytes()
}

#[allow(clippy::too_many_arguments)]
fn room_msg_sig_transcript(
    protocol_version: u16,
    room_id: &[u8; 16],
    transcript_hash: &[u8; 48],
    epoch: u64,
    sender_member_id: &str,
    seq: u32,
    expires_at_ms: u64,
    nonce: &[u8; XCHACHA_NONCE_BYTES],
    ct: &[u8],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(ROOM_MSG_SIG_CTX);
    tb.push_u16(protocol_version)
        .push_str(SUITE_ID)
        .push_bytes(room_id)
        .push_bytes(transcript_hash)
        .push_u64(epoch)
        .push_str(sender_member_id)
        .push_u32(seq)
        .push_u64(expires_at_ms)
        .push_bytes(nonce)
        .push_bytes(ct);
    tb.into_bytes()
}

fn compute_welcome_auth(invite: &InviteCapability, transcript_hash: &[u8; 48]) -> [u8; 48] {
    let key = invite.invite_aead_key();
    let mut tb = TranscriptBuilder::new(WELCOME_AUTH_DOMAIN);
    tb.push_u16(invite.protocol_version())
        .push_bytes(&invite.room_id)
        .push_bytes(&invite.invite_id)
        .push_bytes(transcript_hash);
    if invite.version == INVITE_CAP_VERSION_V41 {
        tb.push_bytes(&invite.host_member_id)
            .push_bytes(&invite.host_dsa_key_fingerprint)
            .push_bytes(&invite.random_nonce);
    }
    hmac_sha384(&*key, &tb.into_bytes())
}

fn wrap_epoch_secret_for_member(
    member: &RoomMemberPublic,
    room_id: &[u8; 16],
    epoch: u64,
    epoch_secret: &[u8; 32],
) -> Result<(SealedKeyWrap, MemberWrapBinding)> {
    let x_raw = b64_decode(&member.x25519_pub_b64)?;
    let kem_pub = b64_decode(&member.ml_kem_pub_b64)?;
    if x_raw.len() != X25519_KEY_BYTES || kem_pub.len() != ML_KEM_1024_PUB_BYTES {
        return Err(CocoonError::InvalidKey(
            "member public key length mismatch during epoch wrap".into(),
        ));
    }
    let mut x_pub = [0u8; 32];
    x_pub.copy_from_slice(&x_raw);

    let enc = hybrid_encapsulate(&x_pub, &kem_pub)?;
    let wrap_key = hkdf_sha384::<32>(&*enc.shared_secret, Some(room_id), MEMBER_WRAP_INFO);
    let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;

    let mut aad_tb = TranscriptBuilder::new(MEMBER_WRAP_INFO);
    aad_tb
        .push_u16(PROTOCOL_VERSION)
        .push_bytes(room_id)
        .push_u64(epoch)
        .push_str(&member.member_id)
        .push_u64(member.key_id);
    let aad = aad_tb.into_bytes();

    let wrapped = aead_encrypt(&wrap_key, &nonce, &aad, epoch_secret)?;
    let recipient_tag_b64 = derive_wrap_recipient_tag(room_id, epoch, &member.member_id, member.key_id);
    let sealed_wrap = SealedKeyWrap {
        recipient_tag_b64: recipient_tag_b64.clone(),
        ephemeral_x25519_pub_b64: b64_encode(&enc.ephemeral_x25519_pub),
        ml_kem_ct_b64: b64_encode(&enc.ml_kem_ciphertext),
        nonce_b64: b64_encode(&nonce),
        wrapped_epoch_secret_b64: b64_encode(&wrapped),
    };
    let binding = MemberWrapBinding {
        recipient_member_id: member.member_id.clone(),
        recipient_key_id: member.key_id,
        recipient_tag_b64,
        wrap_digest_hex: sealed_wrap_digest_hex(&sealed_wrap),
    };
    Ok((sealed_wrap, binding))
}

fn unwrap_epoch_secret(
    wrap: &SealedKeyWrap,
    local_prekey: &EphemeralPrekey,
    room_id: &[u8; 16],
    epoch: u64,
    local_member_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let expected_tag = derive_wrap_recipient_tag(room_id, epoch, local_member_id, local_prekey.key_id);
    if wrap.recipient_tag_b64 != expected_tag {
        return Err(CocoonError::InvalidKey(
            "key wrap recipient tag does not match local member or prekey".into(),
        ));
    }
    let eph_raw = b64_decode(&wrap.ephemeral_x25519_pub_b64)?;
    let kem_ct = b64_decode(&wrap.ml_kem_ct_b64)?;
    let nonce_raw = b64_decode(&wrap.nonce_b64)?;
    let ct = b64_decode(&wrap.wrapped_epoch_secret_b64)?;
    if eph_raw.len() != X25519_KEY_BYTES
        || kem_ct.len() != ML_KEM_1024_CT_BYTES
        || nonce_raw.len() != XCHACHA_NONCE_BYTES
    {
        return Err(CocoonError::InvalidKey("malformed member key wrap".into()));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&eph_raw);
    let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
    nonce.copy_from_slice(&nonce_raw);

    let ss = hybrid_decapsulate(&eph_pub, &kem_ct, &local_prekey.x25519, &local_prekey.ml_kem)?;
    let wrap_key = hkdf_sha384::<32>(&*ss, Some(room_id), MEMBER_WRAP_INFO);

    let mut aad_tb = TranscriptBuilder::new(MEMBER_WRAP_INFO);
    aad_tb
        .push_u16(PROTOCOL_VERSION)
        .push_bytes(room_id)
        .push_u64(epoch)
        .push_str(local_member_id)
        .push_u64(local_prekey.key_id);
    let aad = aad_tb.into_bytes();

    let raw = Zeroizing::new(aead_decrypt(&wrap_key, &nonce, &aad, &ct)?);
    if raw.len() != 32 {
        return Err(CocoonError::InvalidKey(
            "unwrapped epoch secret has wrong length".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    Ok(out)
}

fn verify_wrap_bindings(
    outer_wraps: &[SealedKeyWrap],
    bindings: &[MemberWrapBinding],
    roster: &[RoomMemberPublic],
    committer_member_id: &str,
    room_id: &[u8; 16],
    epoch: u64,
) -> Result<()> {
    if outer_wraps.len() != bindings.len() {
        return Err(CocoonError::KeyConfirmationFailed);
    }
    let mut expected_recipients: HashSet<&str> = roster
        .iter()
        .filter(|m| m.member_id != committer_member_id)
        .map(|m| m.member_id.as_str())
        .collect();
    if bindings.len() != expected_recipients.len() {
        return Err(CocoonError::KeyConfirmationFailed);
    }
    for (wrap, binding) in outer_wraps.iter().zip(bindings.iter()) {
        if !expected_recipients.remove(binding.recipient_member_id.as_str()) {
            return Err(CocoonError::KeyConfirmationFailed);
        }
        let expected_tag = derive_wrap_recipient_tag(
            room_id,
            epoch,
            &binding.recipient_member_id,
            binding.recipient_key_id,
        );
        if wrap.recipient_tag_b64 != expected_tag
            || binding.recipient_tag_b64 != expected_tag
            || binding.wrap_digest_hex != sealed_wrap_digest_hex(wrap)
        {
            return Err(CocoonError::KeyConfirmationFailed);
        }
    }
    Ok(())
}

/// Active participant state inside a disposable encrypted group room.
///
/// Forward-secrecy invariant: raw `epoch_secret` is NEVER retained after `install_epoch`.
/// Only the one-way `next_epoch_chaining_secret`, `metadata_key`, and per-sender forward-secret
/// ratcheting chains remain in memory, so mid-epoch RAM compromise cannot recover earlier messages.
pub struct RoomSession {
    protocol_version: u16,
    room_id: [u8; 16],
    routing_token: String,
    room_name: String,
    host_member_id: String,
    require_approval: bool,
    expires_at_ms: u64,
    epoch: u64,
    transcript_hash: [u8; 48],
    terminated: bool,
    locked_for_fork: bool,
    needs_prekey_rotation: bool,

    local_identity: IdentityKeypair,
    local_prekey: EphemeralPrekey,
    pending_prekey: Option<EphemeralPrekey>,

    members: BTreeMap<String, RoomMemberPublic>,
    confirmed_peers: HashSet<String>,
    epoch_transcripts: BTreeMap<u64, [u8; 48]>,
    next_epoch_chaining_secret: Zeroizing<[u8; 32]>,
    metadata_key: Zeroizing<[u8; 32]>,
    sender_chains: HashMap<String, SenderChain>,
    active_invites: HashMap<String, InviteCapability>,
    consumed_invites: HashSet<String>,
    revoked_invites: HashSet<String>,

    confirm_send_seq: u64,
    confirm_seq_by_sender: HashMap<String, u64>,
    seen_confirm_digests: HashSet<[u8; 48]>,
    seen_confirm_order: Vec<[u8; 48]>,
    observed_peer_confirms: BTreeMap<u64, (String, String)>,
}

impl Drop for RoomSession {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

impl RoomSession {
    /// Creates a new disposable encrypted room (COCOON v4.1) with a fresh anonymous
    /// room-scoped identity and a host-bound, default-single-use `InviteCapabilityV41`.
    pub fn create(
        room_name: &str,
        display_name: Option<&str>,
        ttl_ms: u64,
        require_approval: bool,
        now_ms: u64,
    ) -> Result<(Self, RoomCommit, InviteCapability)> {
        Self::create_with_version(
            PROTOCOL_VERSION_V41,
            room_name,
            display_name,
            ttl_ms,
            require_approval,
            now_ms,
        )
    }

    /// Creates a legacy v4.0 room (used strictly for backward-compatibility and downgrade tests).
    pub fn create_legacy_v40(
        room_name: &str,
        display_name: Option<&str>,
        ttl_ms: u64,
        require_approval: bool,
        now_ms: u64,
    ) -> Result<(Self, RoomCommit, InviteCapability)> {
        Self::create_with_version(
            PROTOCOL_VERSION,
            room_name,
            display_name,
            ttl_ms,
            require_approval,
            now_ms,
        )
    }

    fn create_with_version(
        protocol_version: u16,
        room_name: &str,
        display_name: Option<&str>,
        ttl_ms: u64,
        require_approval: bool,
        now_ms: u64,
    ) -> Result<(Self, RoomCommit, InviteCapability)> {
        let clamped_ttl = ttl_ms.clamp(MIN_ROOM_TTL_MS, MAX_ROOM_TTL_MS);
        let expires_at_ms = now_ms.saturating_add(clamped_ttl);
        let clean_room_name = sanitize_room_name(room_name);

        let room_id = random_bytes::<16>()?;
        let routing_token = derive_room_routing_token(&room_id);
        let local_identity = IdentityKeypair::generate(display_name, now_ms)?;
        let local_prekey = EphemeralPrekey::generate(now_ms, clamped_ttl)?;

        let host_member = RoomMemberPublic {
            member_id: local_identity.member_id().to_string(),
            display_name: local_identity.display_name().to_string(),
            key_id: local_prekey.key_id,
            dsa_pub_b64: b64_encode(local_identity.dsa_public_key()),
            x25519_pub_b64: b64_encode(&local_prekey.x25519.public_bytes()),
            ml_kem_pub_b64: b64_encode(local_prekey.ml_kem.public_key()),
            is_host: true,
        };

        let init_entropy = Zeroizing::new(random_bytes::<32>()?);
        let prev_hash = [0u8; 48];
        let mut commit = RoomCommit {
            v: protocol_version,
            suite: SUITE_ID.to_string(),
            room_id_hex: hex::encode(room_id),
            room_name: clean_room_name.clone(),
            host_member_id: host_member.member_id.clone(),
            committer_member_id: host_member.member_id.clone(),
            epoch: 1,
            expires_at_ms,
            require_approval,
            action: CommitAction::Create,
            prev_transcript_hash_hex: hex::encode(prev_hash),
            roster: vec![host_member.clone()],
            key_wrap_bindings: Vec::new(),
            created_at_ms: now_ms,
            welcome_auth_b64: None,
            invite_sig_b64: None,
            sig_b64: String::new(),
        };

        let transcript = canonical_commit_transcript(&commit);
        let transcript_hash = sha384(&transcript);
        let mut epoch_secret =
            hkdf_sha384::<32>(&*init_entropy, Some(&transcript_hash), EPOCH_DERIVE_INFO);
        let metadata_key = hkdf_sha384::<32>(&*epoch_secret, Some(&transcript_hash), ROOM_META_KEY_INFO);
        let next_epoch_chaining_secret =
            hkdf_sha384::<32>(&*epoch_secret, Some(&transcript_hash), NEXT_EPOCH_CHAIN_INFO);
        let sig = local_identity.sign(&transcript, COMMIT_SIG_CTX)?;
        commit.sig_b64 = b64_encode(&sig);

        let mut members = BTreeMap::new();
        members.insert(host_member.member_id.clone(), host_member.clone());

        let mut sender_chains = HashMap::new();
        sender_chains.insert(
            host_member.member_id.clone(),
            SenderChain::derive(&epoch_secret, &transcript_hash, &host_member.member_id),
        );
        // Immediately zeroize raw epoch_secret so mid-epoch RAM compromise cannot re-derive seq=0
        epoch_secret.zeroize();

        // v4.1 default invitations are host-bound and single-use (remaining_uses = 1)
        let invite = if protocol_version == PROTOCOL_VERSION_V41 {
            InviteCapability::generate_v41(
                room_id,
                &local_identity,
                true,
                1,
                now_ms,
                expires_at_ms,
            )?
        } else {
            InviteCapability::generate(room_id, false, expires_at_ms)?
        };
        let mut active_invites = HashMap::new();
        active_invites.insert(invite.invite_id_hex(), invite.clone());

        let mut epoch_transcripts = BTreeMap::new();
        epoch_transcripts.insert(1, transcript_hash);

        let mut confirmed_peers = HashSet::new();
        confirmed_peers.insert(local_identity.member_id().to_string());

        let session = Self {
            protocol_version,
            room_id,
            routing_token,
            room_name: clean_room_name,
            host_member_id: local_identity.member_id().to_string(),
            require_approval,
            expires_at_ms,
            epoch: 1,
            transcript_hash,
            terminated: false,
            locked_for_fork: false,
            needs_prekey_rotation: false,
            local_identity,
            local_prekey,
            pending_prekey: None,
            members,
            confirmed_peers,
            epoch_transcripts,
            next_epoch_chaining_secret,
            metadata_key,
            sender_chains,
            active_invites,
            consumed_invites: HashSet::new(),
            revoked_invites: HashSet::new(),
            confirm_send_seq: 0,
            confirm_seq_by_sender: HashMap::new(),
            seen_confirm_digests: HashSet::new(),
            seen_confirm_order: Vec::new(),
            observed_peer_confirms: BTreeMap::new(),
        };

        Ok((session, commit, invite))
    }

    /// Generates an additional single-use (default) or bounded multi-use expiring invite capability (host only).
    pub fn create_invite(&mut self, single_use: bool, invite_ttl_ms: u64, now_ms: u64) -> Result<InviteCapability> {
        let max_uses = if single_use { 1 } else { MAX_MULTI_USE_INVITE_USES };
        self.create_invite_with_uses(single_use, max_uses, invite_ttl_ms, now_ms)
    }

    /// Generates an invite capability with an explicit usage limit (1 for single-use, 2..=16 for multi-use).
    pub fn create_invite_with_uses(
        &mut self,
        single_use: bool,
        max_uses: u8,
        invite_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<InviteCapability> {
        self.assert_active(now_ms)?;
        if !self.is_host() {
            return Err(CocoonError::Unauthorized(
                "only room host can mint new invitations".into(),
            ));
        }
        let exp = now_ms
            .saturating_add(invite_ttl_ms.max(MIN_ROOM_TTL_MS))
            .min(self.expires_at_ms);
        let cap = if self.protocol_version == PROTOCOL_VERSION_V41 {
            InviteCapability::generate_v41(
                self.room_id,
                &self.local_identity,
                single_use,
                max_uses,
                now_ms,
                exp,
            )?
        } else {
            InviteCapability::generate(self.room_id, single_use, exp)?
        };
        self.active_invites.insert(cap.invite_id_hex(), cap.clone());
        Ok(cap)
    }

    /// Explicitly revokes one active invitation so any future join attempt fails with `INVITE_REVOKED`.
    pub fn revoke_invite(&mut self, invite_id_hex: &str) -> bool {
        let existed = self.active_invites.remove(invite_id_hex).is_some();
        self.revoked_invites.insert(invite_id_hex.to_string());
        existed
    }

    /// Revokes all active invitations (invoked on member removal, expiration, or host migration).
    pub fn revoke_all_invites(&mut self) {
        for (id, mut cap) in self.active_invites.drain() {
            cap.zeroize();
            self.revoked_invites.insert(id);
        }
    }

    /// Validates and atomically consumes one use of an invite ID on join.
    /// Returns `INVITE_CONSUMED` on reuse and `INVITE_REVOKED` on revoked/unknown invites.
    pub fn validate_and_consume_invite(
        &mut self,
        invite_id_hex: &str,
        now_ms: u64,
    ) -> Result<InviteCapability> {
        self.assert_active(now_ms)?;
        if self.consumed_invites.contains(invite_id_hex) {
            return Err(CocoonError::InviteConsumed(
                "invitation has already been consumed".into(),
            ));
        }
        if self.revoked_invites.contains(invite_id_hex) {
            return Err(CocoonError::InviteRevoked(
                "invitation was revoked".into(),
            ));
        }
        let Some(entry) = self.active_invites.get_mut(invite_id_hex) else {
            return Err(CocoonError::InviteRevoked(
                "unknown or revoked invitation".into(),
            ));
        };
        if entry.expires_at_ms <= now_ms {
            self.active_invites.remove(invite_id_hex);
            self.revoked_invites.insert(invite_id_hex.to_string());
            return Err(CocoonError::ExpiredOrTerminated);
        }
        if entry.remaining_uses == 0 {
            self.active_invites.remove(invite_id_hex);
            self.consumed_invites.insert(invite_id_hex.to_string());
            return Err(CocoonError::InviteConsumed(
                "invitation usage limit exhausted".into(),
            ));
        }
        let snapshot_cap = entry.clone();
        entry.remaining_uses = entry.remaining_uses.saturating_sub(1);
        if entry.single_use || entry.remaining_uses == 0 {
            self.active_invites.remove(invite_id_hex);
            self.consumed_invites.insert(invite_id_hex.to_string());
        }
        Ok(snapshot_cap)
    }

    /// Joiner prepares a signed room-scoped identity + ephemeral PQ prekey package to request admission.
    pub fn prepare_join(
        invite: &InviteCapability,
        display_name: Option<&str>,
        now_ms: u64,
    ) -> Result<(PendingRoomJoin, SignedKeyPackage, SealedInviteBlob)> {
        if invite.expires_at_ms <= now_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        let ttl = invite.expires_at_ms.saturating_sub(now_ms).max(MIN_ROOM_TTL_MS);
        let identity = IdentityKeypair::generate(display_name, now_ms)?;
        let prekey = EphemeralPrekey::generate(now_ms, ttl)?;
        let key_pkg = prekey.sign_public_package(&identity, &invite.room_id_hex())?;
        let pkg_json = serde_json::to_vec(&key_pkg)
            .map_err(|e| CocoonError::MalformedInput(e.to_string()))?;
        let sealed_join = invite.wrap_invite_payload("join_request", &pkg_json)?;
        Ok((
            PendingRoomJoin {
                invite: invite.clone(),
                identity,
                prekey,
            },
            key_pkg,
            sealed_join,
        ))
    }

    /// Host unwraps an encrypted join request using the matching active invite capability.
    pub fn unwrap_join_request(
        &mut self,
        blob: &SealedInviteBlob,
        now_ms: u64,
    ) -> Result<SignedKeyPackage> {
        self.assert_active(now_ms)?;
        if self.consumed_invites.contains(&blob.invite_id_hex) {
            return Err(CocoonError::InviteConsumed(
                "invitation has already been consumed".into(),
            ));
        }
        if self.revoked_invites.contains(&blob.invite_id_hex) {
            return Err(CocoonError::InviteRevoked(
                "invitation was revoked".into(),
            ));
        }
        let invite = self
            .active_invites
            .get(&blob.invite_id_hex)
            .ok_or_else(|| CocoonError::InviteRevoked("unknown or revoked invite id".into()))?;
        if invite.expires_at_ms <= now_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        let raw = invite.unwrap_invite_payload(blob, "join_request")?;
        let pkg: SignedKeyPackage = serde_json::from_slice(&raw)
            .map_err(|_| CocoonError::MalformedInput("invalid join key package JSON".into()))?;
        pkg.verify(&self.room_id_hex(), now_ms)?;
        Ok(pkg)
    }

    /// Host adds a verified joiner, advances the group epoch with fresh PQ+X25519 wrapped secret,
    /// and returns an encrypted `SealedRoomCommit`. New joiner gets ONLY the new epoch secret (zero history).
    pub fn add_member(
        &mut self,
        joiner_pkg: &SignedKeyPackage,
        invite_id_hex: Option<&str>,
        now_ms: u64,
    ) -> Result<SealedRoomCommit> {
        self.assert_active(now_ms)?;
        if !self.is_host() {
            return Err(CocoonError::Unauthorized(
                "only room host can admit members".into(),
            ));
        }
        if self.members.len() >= MAX_ROOM_MEMBERS {
            return Err(CocoonError::Unauthorized(format!(
                "room reached maximum capacity ({MAX_ROOM_MEMBERS} members)"
            )));
        }
        let verified: VerifiedKeyPackage = joiner_pkg.verify(&self.room_id_hex(), now_ms)?;
        let used_invite = if let Some(inv_id) = invite_id_hex {
            Some(self.validate_and_consume_invite(inv_id, now_ms)?)
        } else {
            self.active_invites.values().next().cloned()
        };
        if self.members.contains_key(&verified.member_id) {
            return Err(CocoonError::IdentityMismatch(
                "member_id is already active in room".into(),
            ));
        }
        let new_member = RoomMemberPublic {
            member_id: verified.member_id.clone(),
            display_name: verified.display_name,
            key_id: verified.key_id,
            dsa_pub_b64: b64_encode(&verified.dsa_pub),
            x25519_pub_b64: b64_encode(&verified.x25519_pub),
            ml_kem_pub_b64: b64_encode(&verified.ml_kem_pub),
            is_host: false,
        };

        let mut next_members = self.members.clone();
        next_members.insert(new_member.member_id.clone(), new_member.clone());

        self.commit_epoch_transition(
            CommitAction::AddMember {
                member_id: new_member.member_id,
            },
            next_members,
            used_invite.as_ref(),
            now_ms,
        )
    }

    /// Host cryptographically removes a member: advances epoch with fresh entropy and wraps the
    /// new epoch secret ONLY for remaining members. The removed member is cryptographically excluded.
    pub fn remove_member(&mut self, target_member_id: &str, now_ms: u64) -> Result<SealedRoomCommit> {
        self.assert_active(now_ms)?;
        if !self.is_host() {
            return Err(CocoonError::Unauthorized(
                "only room host can remove members".into(),
            ));
        }
        if target_member_id == self.host_member_id {
            return Err(CocoonError::Unauthorized(
                "host cannot remove self; use terminate_room instead".into(),
            ));
        }
        if !self.members.contains_key(target_member_id) {
            return Err(CocoonError::MalformedInput(
                "target member not in room".into(),
            ));
        }
        let mut next_members = self.members.clone();
        next_members.remove(target_member_id);

        // Revoke active invites so an evicted member holding any invite cannot rejoin or spoof Welcomes
        self.revoke_all_invites();

        // Also rotate host's own ephemeral prekey for PCS on removal
        let remaining_ttl = self.expires_at_ms.saturating_sub(now_ms).max(MIN_ROOM_TTL_MS);
        self.local_prekey = EphemeralPrekey::generate(now_ms, remaining_ttl)?;
        if let Some(me) = next_members.get_mut(self.local_identity.member_id()) {
            me.key_id = self.local_prekey.key_id;
            me.x25519_pub_b64 = b64_encode(&self.local_prekey.x25519.public_bytes());
            me.ml_kem_pub_b64 = b64_encode(self.local_prekey.ml_kem.public_key());
        }

        self.commit_epoch_transition(
            CommitAction::RemoveMember {
                member_id: target_member_id.to_string(),
            },
            next_members,
            None,
            now_ms,
        )
    }

    /// Host-serialized Post-Compromise Security (PCS) rekey across all active room members.
    /// Rotates and zeroizes the host's spent `local_prekey` and wraps fresh epoch entropy to
    /// every active member's latest authenticated prekey.
    pub fn rekey_room(&mut self, now_ms: u64) -> Result<SealedRoomCommit> {
        self.assert_active(now_ms)?;
        if !self.is_host() {
            return Err(CocoonError::Unauthorized(
                "only room host sequences epoch commits; non-host members use rotate_local_prekey".into(),
            ));
        }
        let mut next_members = self.members.clone();
        let remaining_ttl = self.expires_at_ms.saturating_sub(now_ms).max(MIN_ROOM_TTL_MS);
        self.local_prekey = EphemeralPrekey::generate(now_ms, remaining_ttl)?;
        self.pending_prekey = None;
        self.needs_prekey_rotation = false;
        if let Some(me) = next_members.get_mut(self.local_identity.member_id()) {
            me.key_id = self.local_prekey.key_id;
            me.x25519_pub_b64 = b64_encode(&self.local_prekey.x25519.public_bytes());
            me.ml_kem_pub_b64 = b64_encode(self.local_prekey.ml_kem.public_key());
        }
        self.commit_epoch_transition(CommitAction::Rekey, next_members, None, now_ms)
    }

    /// Generates a fresh ephemeral `X25519 + ML-KEM-1024` prekey and returns an encrypted,
    /// ML-DSA-87 signed `PrekeyUpdate` envelope so the Host can include it in the next epoch
    /// commit without concurrent-commit contention. Once confirmed, the old prekey is zeroized.
    pub fn rotate_local_prekey(&mut self, now_ms: u64) -> Result<RoomMessageEnvelope> {
        self.assert_active(now_ms)?;
        let remaining_ttl = self.expires_at_ms.saturating_sub(now_ms).max(MIN_ROOM_TTL_MS);
        let fresh = EphemeralPrekey::generate(now_ms, remaining_ttl)?;
        let payload = RoomAppPayload::PrekeyUpdate {
            key_id: fresh.key_id,
            x25519_pub_b64: b64_encode(&fresh.x25519.public_bytes()),
            ml_kem_pub_b64: b64_encode(fresh.ml_kem.public_key()),
        };
        self.pending_prekey = Some(fresh);
        self.encrypt_message(&payload, now_ms)
    }

    /// Creates a legacy v4.0 epoch-keyed `EpochConfirm` message (retained for v4.0 legacy rooms).
    pub fn create_epoch_confirm(&mut self, now_ms: u64) -> Result<RoomMessageEnvelope> {
        self.assert_active(now_ms)?;
        let payload = RoomAppPayload::EpochConfirm {
            epoch: self.epoch,
            transcript_hash_hex: hex::encode(self.transcript_hash),
            roster_fingerprint: self.room_safety_fingerprint(),
        };
        self.encrypt_message(&payload, now_ms)
    }

    /// Deterministic SHA-384 hash of the active room roster (`member_id`, pinned ML-DSA-87 key, `is_host`).
    pub fn roster_hash_hex(&self) -> String {
        compute_roster_hash_hex(&self.room_id, &self.members)
    }

    /// Creates a COCOON v4.1 fork-readable, ML-DSA-87 authenticated `SealedEpochConfirmV41`.
    /// Encrypted under `HKDF-SHA-384(ikm = room_id, salt = "cocoon/v4.1/epoch-confirm", info = sender_member_id)`
    /// so peers forked onto divergent epoch secrets can still verify, decrypt, compare, and lock!
    pub fn create_epoch_confirm_v41(&mut self, now_ms: u64) -> Result<SealedEpochConfirmV41> {
        self.assert_active(now_ms)?;
        let my_id = self.local_identity.member_id().to_string();
        let next_seq = self
            .confirm_send_seq
            .checked_add(1)
            .ok_or_else(|| CocoonError::MalformedInput("confirm sequence overflow".into()))?;
        let random_nonce = random_bytes::<16>()?;
        let payload = EpochConfirmPayloadV41 {
            room_id_hex: self.room_id_hex(),
            epoch: self.epoch,
            transcript_hash_hex: hex::encode(self.transcript_hash),
            roster_hash_hex: self.roster_hash_hex(),
            sender_member_id: my_id.clone(),
            sender_sequence: next_seq,
            random_nonce_b64: b64_encode(&random_nonce),
        };
        let raw_json = Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|e| CocoonError::MalformedInput(e.to_string()))?,
        );
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let sender_tag_b64 = derive_confirm_sender_tag(&self.room_id, &my_id);
        let key = derive_epoch_confirm_v41_key(&self.room_id, &my_id);
        let aad = epoch_confirm_v41_aad(
            PROTOCOL_VERSION_V41,
            &self.routing_token,
            &sender_tag_b64,
            self.epoch,
            next_seq,
            &nonce,
        );
        let ct = aead_encrypt(&key, &nonce, &aad, &raw_json)?;
        let sig_transcript = epoch_confirm_v41_sig_transcript(
            PROTOCOL_VERSION_V41,
            &self.routing_token,
            &sender_tag_b64,
            self.epoch,
            next_seq,
            &nonce,
            &ct,
        );
        let sig = self
            .local_identity
            .sign(&sig_transcript, EPOCH_CONFIRM_V41_SIG_CTX)?;
        self.confirm_send_seq = next_seq;
        Ok(SealedEpochConfirmV41 {
            v: PROTOCOL_VERSION_V41,
            room_routing_token: self.routing_token.clone(),
            sender_tag_b64,
            epoch: self.epoch,
            sender_sequence: next_seq,
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
            sig_b64: b64_encode(&sig),
        })
    }

    /// Processes an incoming `SealedEpochConfirmV41` following the normative 6-step v4.1 receive order:
    /// 1. Validate outer framing and deduplicate exact frames.
    /// 2. Verify sender's ML-DSA-87 signature against currently pinned roster BEFORE decryption.
    /// 3. Decrypt using stable `confirmation_key` bound to all non-secret metadata via AAD.
    /// 4. Compare `(epoch, transcript_hash, roster_hash)` with local state and peer observations.
    /// 5. On conflict: lock session, wipe all secrets, and fail closed with `ROOM_FORK`.
    /// 6. On valid agreement: mark sender confirmed.
    pub fn apply_epoch_confirm_v41(
        &mut self,
        confirm: &SealedEpochConfirmV41,
        now_ms: u64,
    ) -> Result<EpochConfirmOutcome> {
        if self.locked_for_fork {
            return Err(CocoonError::ForkDetected(
                "session is locked after room history conflict".into(),
            ));
        }
        self.assert_active(now_ms)?;

        // Step 1: Validate outer framing and deduplicate exact frames
        if confirm.v != PROTOCOL_VERSION_V41 {
            return Err(CocoonError::UpgradeRequired(format!(
                "unsupported EpochConfirmV41 version {}",
                confirm.v
            )));
        }
        if confirm.room_routing_token != self.routing_token {
            return Err(CocoonError::IdentityMismatch(
                "EpochConfirmV41 routing token mismatch".into(),
            ));
        }
        if confirm.sender_sequence == 0
            || confirm.ct_b64.len() > 8_192
            || confirm.sig_b64.len() > 8_192
            || confirm.sender_tag_b64.len() > 64
        {
            return Err(CocoonError::MalformedInput(
                "EpochConfirmV41 outer frame out of bounds".into(),
            ));
        }
        let nonce_raw = b64_decode(&confirm.nonce_b64)?;
        if nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput(
                "invalid EpochConfirmV41 nonce length".into(),
            ));
        }
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);
        let ct = b64_decode(&confirm.ct_b64)?;
        let sig = b64_decode(&confirm.sig_b64)?;

        let sig_transcript = epoch_confirm_v41_sig_transcript(
            confirm.v,
            &confirm.room_routing_token,
            &confirm.sender_tag_b64,
            confirm.epoch,
            confirm.sender_sequence,
            &nonce,
            &ct,
        );
        let frame_digest = sha384(&[&sig_transcript[..], &sig[..]].concat());
        if self.seen_confirm_digests.contains(&frame_digest) {
            return Ok(EpochConfirmOutcome::Duplicate);
        }

        // Step 2: Resolve sender against currently pinned roster & verify ML-DSA-87 signature BEFORE decryption
        let sender = self
            .members
            .values()
            .find(|m| derive_confirm_sender_tag(&self.room_id, &m.member_id) == confirm.sender_tag_b64)
            .cloned()
            .ok_or_else(|| {
                CocoonError::Unauthorized(
                    "EpochConfirmV41 sender is not in currently pinned roster".into(),
                )
            })?;
        let sender_dsa_pub = b64_decode(&sender.dsa_pub_b64)?;
        ml_dsa87_verify(
            &sender_dsa_pub,
            &sig_transcript,
            EPOCH_CONFIRM_V41_SIG_CTX,
            &sig,
        )?;

        // Step 3: Decrypt using stable room confirmation key bound to outer AAD
        let key = derive_epoch_confirm_v41_key(&self.room_id, &sender.member_id);
        let aad = epoch_confirm_v41_aad(
            confirm.v,
            &confirm.room_routing_token,
            &confirm.sender_tag_b64,
            confirm.epoch,
            confirm.sender_sequence,
            &nonce,
        );
        let pt = Zeroizing::new(aead_decrypt(&key, &nonce, &aad, &ct)?);
        let payload: EpochConfirmPayloadV41 = serde_json::from_slice(&pt).map_err(|_| {
            CocoonError::MalformedInput("malformed EpochConfirmPayloadV41 JSON".into())
        })?;

        if payload.room_id_hex != self.room_id_hex()
            || payload.epoch != confirm.epoch
            || payload.sender_member_id != sender.member_id
            || payload.sender_sequence != confirm.sender_sequence
        {
            return Err(CocoonError::KeyConfirmationFailed);
        }
        let rand_nonce = b64_decode(&payload.random_nonce_b64)?;
        if rand_nonce.len() != 16 {
            return Err(CocoonError::MalformedInput(
                "EpochConfirmPayloadV41 random_nonce must be 16 bytes".into(),
            ));
        }

        // Enforce monotonic sender_sequence to reject reordered/replayed confirmations
        if let Some(&last_seq) = self.confirm_seq_by_sender.get(&sender.member_id) {
            if payload.sender_sequence <= last_seq {
                return Err(CocoonError::ReplayDetected(format!(
                    "replayed or out-of-order EpochConfirmV41 seq={} (last={last_seq})",
                    payload.sender_sequence
                )));
            }
        }

        // Record authenticated frame digest in bounded dedup cache
        if self.seen_confirm_order.len() >= MAX_SEEN_CONFIRM_DIGESTS {
            let evicted = self.seen_confirm_order.remove(0);
            self.seen_confirm_digests.remove(&evicted);
        }
        self.seen_confirm_digests.insert(frame_digest);
        self.seen_confirm_order.push(frame_digest);
        self.confirm_seq_by_sender
            .insert(sender.member_id.clone(), payload.sender_sequence);

        // Step 4 & 5: Compare (epoch, transcript_hash, roster_hash) with local state & lock on conflict
        let mut fork_reason: Option<String> = None;
        if payload.epoch == self.epoch {
            let expected_th = hex::encode(self.transcript_hash);
            let expected_rh = self.roster_hash_hex();
            if !ct_eq(payload.transcript_hash_hex.as_bytes(), expected_th.as_bytes())
                || !ct_eq(payload.roster_hash_hex.as_bytes(), expected_rh.as_bytes())
            {
                fork_reason = Some(format!(
                    "peer {} confirmed conflicting transcript or roster for epoch {}",
                    sender.member_id, self.epoch
                ));
            }
        } else if let Some(seen_local_th) = self.epoch_transcripts.get(&payload.epoch) {
            let expected_th = hex::encode(seen_local_th);
            if !ct_eq(payload.transcript_hash_hex.as_bytes(), expected_th.as_bytes()) {
                fork_reason = Some(format!(
                    "peer {} confirmed conflicting transcript for historical epoch {}",
                    sender.member_id, payload.epoch
                ));
            }
        }

        if fork_reason.is_none() {
            if let Some((prev_th, prev_rh)) = self.observed_peer_confirms.get(&payload.epoch) {
                if !ct_eq(prev_th.as_bytes(), payload.transcript_hash_hex.as_bytes())
                    || !ct_eq(prev_rh.as_bytes(), payload.roster_hash_hex.as_bytes())
                {
                    fork_reason = Some(format!(
                        "peers confirmed conflicting room histories for epoch {}",
                        payload.epoch
                    ));
                }
            }
        }

        if let Some(reason) = fork_reason {
            self.lock_for_fork_and_wipe();
            return Err(CocoonError::ForkDetected(reason));
        }

        // Record observed authenticated peer confirmation (bounded)
        self.observed_peer_confirms.insert(
            payload.epoch,
            (payload.transcript_hash_hex, payload.roster_hash_hex),
        );
        while self.observed_peer_confirms.len() > 32 {
            if let Some(oldest) = self.observed_peer_confirms.keys().next().copied() {
                self.observed_peer_confirms.remove(&oldest);
            }
        }

        // Step 6: On valid agreement, mark sender confirmed
        if payload.epoch == self.epoch {
            self.confirmed_peers.insert(sender.member_id.clone());
            Ok(EpochConfirmOutcome::Confirmed {
                sender_member_id: sender.member_id,
                epoch: payload.epoch,
            })
        } else if payload.epoch < self.epoch {
            Ok(EpochConfirmOutcome::LaggingPeer {
                sender_member_id: sender.member_id,
                peer_epoch: payload.epoch,
                local_epoch: self.epoch,
            })
        } else {
            Ok(EpochConfirmOutcome::AheadPeer {
                sender_member_id: sender.member_id,
                peer_epoch: payload.epoch,
                local_epoch: self.epoch,
            })
        }
    }

    #[cfg(test)]
    pub(crate) fn create_divergent_epoch_confirm_v41_for_test(
        &mut self,
        epoch: u64,
        divergent_transcript_hash_hex: String,
        divergent_roster_hash_hex: String,
    ) -> Result<SealedEpochConfirmV41> {
        let my_id = self.local_identity.member_id().to_string();
        let next_seq = self.confirm_send_seq + 1;
        let random_nonce = random_bytes::<16>()?;
        let payload = EpochConfirmPayloadV41 {
            room_id_hex: self.room_id_hex(),
            epoch,
            transcript_hash_hex: divergent_transcript_hash_hex,
            roster_hash_hex: divergent_roster_hash_hex,
            sender_member_id: my_id.clone(),
            sender_sequence: next_seq,
            random_nonce_b64: b64_encode(&random_nonce),
        };
        let raw_json = serde_json::to_vec(&payload).unwrap();
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let sender_tag_b64 = derive_confirm_sender_tag(&self.room_id, &my_id);
        let key = derive_epoch_confirm_v41_key(&self.room_id, &my_id);
        let aad = epoch_confirm_v41_aad(
            PROTOCOL_VERSION_V41,
            &self.routing_token,
            &sender_tag_b64,
            epoch,
            next_seq,
            &nonce,
        );
        let ct = aead_encrypt(&key, &nonce, &aad, &raw_json)?;
        let sig_transcript = epoch_confirm_v41_sig_transcript(
            PROTOCOL_VERSION_V41,
            &self.routing_token,
            &sender_tag_b64,
            epoch,
            next_seq,
            &nonce,
            &ct,
        );
        let sig = self
            .local_identity
            .sign(&sig_transcript, EPOCH_CONFIRM_V41_SIG_CTX)?;
        self.confirm_send_seq = next_seq;
        Ok(SealedEpochConfirmV41 {
            v: PROTOCOL_VERSION_V41,
            room_routing_token: self.routing_token.clone(),
            sender_tag_b64,
            epoch,
            sender_sequence: next_seq,
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
            sig_b64: b64_encode(&sig),
        })
    }

    /// Explicit room termination (host only): seals a signed termination commit under the current
    /// epoch's metadata key and immediately wipes all secrets.
    pub fn terminate_room(&mut self, now_ms: u64) -> Result<SealedRoomCommit> {
        if self.terminated {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        if !self.is_host() {
            return Err(CocoonError::Unauthorized(
                "only room host can terminate the room".into(),
            ));
        }
        let next_epoch = self.epoch + 1;
        let mut commit = RoomCommit {
            v: self.protocol_version,
            suite: SUITE_ID.to_string(),
            room_id_hex: self.room_id_hex(),
            room_name: self.room_name.clone(),
            host_member_id: self.host_member_id.clone(),
            committer_member_id: self.local_identity.member_id().to_string(),
            epoch: next_epoch,
            expires_at_ms: now_ms,
            require_approval: self.require_approval,
            action: CommitAction::Terminate,
            prev_transcript_hash_hex: hex::encode(self.transcript_hash),
            roster: Vec::new(),
            key_wrap_bindings: Vec::new(),
            created_at_ms: now_ms,
            welcome_auth_b64: None,
            invite_sig_b64: None,
            sig_b64: String::new(),
        };
        let transcript = canonical_commit_transcript(&commit);
        let sig = self.local_identity.sign(&transcript, COMMIT_SIG_CTX)?;
        commit.sig_b64 = b64_encode(&sig);

        let seal_key = derive_terminate_seal_key(&self.metadata_key, &self.room_id, next_epoch);
        let sealed = self.seal_commit_envelope(
            &commit,
            Vec::new(),
            &seal_key,
            &CommitNotice::Terminated { epoch: next_epoch },
        )?;

        self.epoch = next_epoch;
        self.terminated = true;
        self.wipe_secrets();
        Ok(sealed)
    }

    fn seal_commit_envelope(
        &self,
        commit: &RoomCommit,
        key_wraps: Vec<SealedKeyWrap>,
        seal_key: &[u8; 32],
        notice: &CommitNotice,
    ) -> Result<SealedRoomCommit> {
        let commit_json = Zeroizing::new(
            serde_json::to_vec(commit).map_err(|e| CocoonError::MalformedInput(e.to_string()))?,
        );
        let padded_commit = Zeroizing::new(pad_plaintext(&commit_json)?);
        let commit_nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let wraps_digest = hash_sealed_wraps(&key_wraps);
        let c_aad = commit_seal_aad(
            self.protocol_version,
            &self.room_id,
            &self.routing_token,
            commit.epoch,
            commit.expires_at_ms,
            &wraps_digest,
        );
        let sealed_commit_ct = aead_encrypt(seal_key, &commit_nonce, &c_aad, &padded_commit)?;

        let notice_key = derive_commit_notice_key(&self.metadata_key, &self.room_id, commit.epoch);
        let notice_json = Zeroizing::new(
            serde_json::to_vec(notice).map_err(|e| CocoonError::MalformedInput(e.to_string()))?,
        );
        let padded_notice = Zeroizing::new(pad_plaintext(&notice_json)?);
        let notice_nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let n_aad = commit_notice_aad(
            self.protocol_version,
            &self.room_id,
            &self.routing_token,
            commit.epoch,
            commit.expires_at_ms,
            &commit_nonce,
            &sealed_commit_ct,
        );
        let sealed_notice = aead_encrypt(&notice_key, &notice_nonce, &n_aad, &padded_notice)?;

        Ok(SealedRoomCommit {
            v: self.protocol_version,
            room_routing_token: self.routing_token.clone(),
            epoch: commit.epoch,
            expires_at_ms: commit.expires_at_ms,
            key_wraps,
            commit_nonce_b64: b64_encode(&commit_nonce),
            sealed_commit_ct_b64: b64_encode(&sealed_commit_ct),
            notice_nonce_b64: b64_encode(&notice_nonce),
            sealed_notice_b64: b64_encode(&sealed_notice),
        })
    }

    fn commit_epoch_transition(
        &mut self,
        action: CommitAction,
        next_members: BTreeMap<String, RoomMemberPublic>,
        welcome_invite: Option<&InviteCapability>,
        now_ms: u64,
    ) -> Result<SealedRoomCommit> {
        let next_epoch = self.epoch + 1;
        let fresh_entropy = Zeroizing::new(random_bytes::<32>()?);
        let roster: Vec<RoomMemberPublic> = next_members.values().cloned().collect();

        // Derive fresh epoch secret mixing fresh CSPRNG entropy + one-way next_epoch_chaining_secret
        // + previous transcript hash. Removed members never receive fresh_entropy or new_epoch_secret.
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(&*self.next_epoch_chaining_secret);
        ikm.extend_from_slice(&*fresh_entropy);
        let new_epoch_secret =
            hkdf_sha384::<32>(&ikm, Some(&self.transcript_hash), EPOCH_DERIVE_INFO);

        let mut key_wraps = Vec::with_capacity(roster.len());
        let mut key_wrap_bindings = Vec::with_capacity(roster.len());
        for m in &roster {
            if m.member_id == self.local_identity.member_id() {
                continue;
            }
            let (wrap, binding) = wrap_epoch_secret_for_member(
                m,
                &self.room_id,
                next_epoch,
                &new_epoch_secret,
            )?;
            key_wraps.push(wrap);
            key_wrap_bindings.push(binding);
        }

        let prev_th_hex = hex::encode(self.transcript_hash);
        let notice = match &action {
            CommitAction::RemoveMember { member_id } => {
                let n_transcript = removal_notice_transcript(
                    self.protocol_version,
                    &self.room_id_hex(),
                    next_epoch,
                    &prev_th_hex,
                    &self.host_member_id,
                    member_id,
                );
                let n_sig = self.local_identity.sign(&n_transcript, COMMIT_NOTICE_SIG_CTX)?;
                CommitNotice::MemberRemoved {
                    v: self.protocol_version,
                    suite: SUITE_ID.to_string(),
                    room_id_hex: self.room_id_hex(),
                    epoch: next_epoch,
                    prev_transcript_hash_hex: prev_th_hex.clone(),
                    host_member_id: self.host_member_id.clone(),
                    removed_member_id: member_id.clone(),
                    sig_b64: b64_encode(&n_sig),
                }
            }
            _ => CommitNotice::EpochAdvanced { epoch: next_epoch },
        };

        let mut commit = RoomCommit {
            v: self.protocol_version,
            suite: SUITE_ID.to_string(),
            room_id_hex: self.room_id_hex(),
            room_name: self.room_name.clone(),
            host_member_id: self.host_member_id.clone(),
            committer_member_id: self.local_identity.member_id().to_string(),
            epoch: next_epoch,
            expires_at_ms: self.expires_at_ms,
            require_approval: self.require_approval,
            action,
            prev_transcript_hash_hex: prev_th_hex,
            roster,
            key_wrap_bindings,
            created_at_ms: now_ms,
            welcome_auth_b64: None,
            invite_sig_b64: None,
            sig_b64: String::new(),
        };

        let transcript = canonical_commit_transcript(&commit);
        let new_transcript_hash = sha384(&transcript);
        if let Some(inv) = welcome_invite {
            let mac = compute_welcome_auth(inv, &new_transcript_hash);
            commit.welcome_auth_b64 = Some(b64_encode(&mac));
            if inv.version == INVITE_CAP_VERSION_V41 {
                commit.invite_sig_b64 = inv.host_sig_b64.clone();
            }
        }
        let sig = self.local_identity.sign(&transcript, COMMIT_SIG_CTX)?;
        commit.sig_b64 = b64_encode(&sig);

        let seal_key = derive_commit_seal_key(&new_epoch_secret, &self.room_id, next_epoch);
        let sealed = self.seal_commit_envelope(&commit, key_wraps, &seal_key, &notice)?;

        // Commit state locally and immediately zeroize raw new_epoch_secret & old chains
        self.install_epoch(next_epoch, new_transcript_hash, new_epoch_secret, next_members);
        Ok(sealed)
    }

    /// Decrypts and applies an incoming `SealedRoomCommit` for an existing room member.
    ///
    /// Security invariants:
    /// - Zero circular key dependency: remaining members unwrap `new_epoch_secret` via their
    ///   anonymous `SealedKeyWrap` to decrypt the inner signed `RoomCommit`; `Terminate` commits
    ///   decrypt under the current epoch's `metadata_key`.
    /// - Removed members receive NO key wrap and CANNOT decrypt the new epoch secret or new roster.
    ///   They verify Host's ML-DSA-87 signature on `CommitNotice::MemberRemoved` before wiping state,
    ///   preventing a malicious relay from DoSing honest members with bogus wraps.
    /// - Enforces strict single-step epoch progression, pinned ML-DSA-87 keys, wrap-binding
    ///   integrity, equivocation/fork detection, non-increasing TTL, and immediate `epoch_secret`
    ///   zeroization.
    pub fn apply_commit(&mut self, sealed: &SealedRoomCommit, now_ms: u64) -> Result<CommitAction> {
        if self.locked_for_fork {
            return Err(CocoonError::ForkDetected(
                "session is locked after room history conflict".into(),
            ));
        }
        if self.terminated {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        check_protocol_version_match(self.protocol_version, sealed.v, "sealed commit")?;
        if sealed.room_routing_token != self.routing_token {
            return Err(CocoonError::IdentityMismatch(
                "sealed commit routing token mismatch".into(),
            ));
        }
        if sealed.key_wraps.len() > MAX_ROOM_MEMBERS
            || sealed.sealed_commit_ct_b64.len() > 512 * 1024
            || sealed.sealed_notice_b64.len() > 32 * 1024
        {
            return Err(CocoonError::MalformedInput(
                "sealed commit exceeds safe bounds".into(),
            ));
        }

        let commit_nonce_raw = b64_decode(&sealed.commit_nonce_b64)?;
        if commit_nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid sealed commit nonce".into()));
        }
        let mut commit_nonce = [0u8; XCHACHA_NONCE_BYTES];
        commit_nonce.copy_from_slice(&commit_nonce_raw);
        let sealed_commit_ct = b64_decode(&sealed.sealed_commit_ct_b64)?;
        let wraps_digest = hash_sealed_wraps(&sealed.key_wraps);
        let c_aad = commit_seal_aad(
            self.protocol_version,
            &self.room_id,
            &self.routing_token,
            sealed.epoch,
            sealed.expires_at_ms,
            &wraps_digest,
        );

        // Path 1: Zero key_wraps occurs in TWO legitimate cases:
        // (a) Explicit room termination (sealed under current epoch `terminate_seal_key`), OR
        // (b) 2-party RemoveMember leaving only the Host (sealed under new_epoch_secret, with
        //     Host-signed `MemberRemoved` notice in `sealed_notice_b64` under `notice_key`).
        if sealed.key_wraps.is_empty() {
            let seal_key = derive_terminate_seal_key(&self.metadata_key, &self.room_id, sealed.epoch);
            if let Ok(padded) = aead_decrypt(&seal_key, &commit_nonce, &c_aad, &sealed_commit_ct) {
                let padded = Zeroizing::new(padded);
                let raw = Zeroizing::new(unpad_plaintext(&padded)?);
                let commit: RoomCommit = serde_json::from_slice(&raw)
                    .map_err(|_| CocoonError::MalformedInput("malformed decrypted terminate commit".into()))?;
                if !matches!(commit.action, CommitAction::Terminate) {
                    return Err(CocoonError::Unauthorized(
                        "zero-wrap commit must be a Terminate action".into(),
                    ));
                }
                self.verify_inner_commit_common(&commit, sealed)?;
                self.epoch = commit.epoch;
                self.terminated = true;
                self.wipe_secrets();
                return Ok(CommitAction::Terminate);
            }
            if sealed.epoch == self.epoch + 1 {
                if let Ok(true) =
                    self.verify_removal_notice_for_self(sealed, &commit_nonce, &sealed_commit_ct)
                {
                    self.terminated = true;
                    self.wipe_secrets();
                    return Err(CocoonError::MemberRemoved("removed from room by host".into()));
                }
            }
            return Err(CocoonError::AeadFailure);
        }

        // Path 2: Look up our anonymous SealedKeyWrap by per-epoch opaque recipient tag
        let local_id = self.local_identity.member_id().to_string();
        let cur_tag = derive_wrap_recipient_tag(
            &self.room_id,
            sealed.epoch,
            &local_id,
            self.local_prekey.key_id,
        );
        let pend_tag = self.pending_prekey.as_ref().map(|p| {
            derive_wrap_recipient_tag(&self.room_id, sealed.epoch, &local_id, p.key_id)
        });

        let matched = if let Some(ref pt) = pend_tag {
            if let Some(w) = sealed.key_wraps.iter().find(|w| &w.recipient_tag_b64 == pt) {
                Some((w, true))
            } else {
                sealed
                    .key_wraps
                    .iter()
                    .find(|w| w.recipient_tag_b64 == cur_tag)
                    .map(|w| (w, false))
            }
        } else {
            sealed
                .key_wraps
                .iter()
                .find(|w| w.recipient_tag_b64 == cur_tag)
                .map(|w| (w, false))
        };

        let Some((my_wrap, promoted_pending)) = matched else {
            // No wrap for us: check if Host signed an authentic MemberRemoved notice for epoch + 1.
            // Without a valid Host ML-DSA-87 signature on the notice, fail WITHOUT wiping state (anti-DoS).
            if sealed.epoch == self.epoch + 1 {
                if let Ok(true) =
                    self.verify_removal_notice_for_self(sealed, &commit_nonce, &sealed_commit_ct)
                {
                    self.terminated = true;
                    self.wipe_secrets();
                    return Err(CocoonError::MemberRemoved("removed from room by host".into()));
                }
            }
            if sealed.epoch > self.epoch + 1 || sealed.epoch <= self.epoch {
                return Err(CocoonError::StaleEpoch {
                    got: sealed.epoch,
                    current: self.epoch,
                });
            }
            return Err(CocoonError::Unauthorized(
                "commit does not include key wrap for local member".into(),
            ));
        };

        let new_epoch_secret = if promoted_pending {
            let pending = self.pending_prekey.as_ref().ok_or_else(|| {
                CocoonError::InvalidKey("missing pending prekey".into())
            })?;
            unwrap_epoch_secret(my_wrap, pending, &self.room_id, sealed.epoch, &local_id)?
        } else {
            unwrap_epoch_secret(
                my_wrap,
                &self.local_prekey,
                &self.room_id,
                sealed.epoch,
                &local_id,
            )?
        };

        let seal_key = derive_commit_seal_key(&new_epoch_secret, &self.room_id, sealed.epoch);
        let padded = Zeroizing::new(aead_decrypt(
            &seal_key,
            &commit_nonce,
            &c_aad,
            &sealed_commit_ct,
        )?);
        let raw = Zeroizing::new(unpad_plaintext(&padded)?);
        let commit: RoomCommit = serde_json::from_slice(&raw)
            .map_err(|_| CocoonError::MalformedInput("malformed decrypted commit".into()))?;

        let (candidate_hash, committer_is_host) =
            match self.verify_inner_commit_common(&commit, sealed) {
                Ok(res) => res,
                Err(CocoonError::ForkDetected(reason)) => {
                    self.lock_for_fork_and_wipe();
                    return Err(CocoonError::ForkDetected(reason));
                }
                Err(err) => return Err(err),
            };

        if matches!(commit.action, CommitAction::Terminate) {
            self.epoch = commit.epoch;
            self.terminated = true;
            self.wipe_secrets();
            return Ok(CommitAction::Terminate);
        }

        if commit.expires_at_ms > self.expires_at_ms {
            return Err(CocoonError::Unauthorized(
                "commit cannot extend room expiration".into(),
            ));
        }
        if commit.expires_at_ms <= now_ms {
            self.terminated = true;
            self.wipe_secrets();
            return Err(CocoonError::ExpiredOrTerminated);
        }

        verify_wrap_bindings(
            &sealed.key_wraps,
            &commit.key_wrap_bindings,
            &commit.roster,
            &commit.committer_member_id,
            &self.room_id,
            commit.epoch,
        )?;

        // Verify roster integrity, identity pinning, and exact per-action membership diff
        let mut next_members = BTreeMap::new();
        for m in &commit.roster {
            let dsa_pub = b64_decode(&m.dsa_pub_b64)?;
            if dsa_pub.len() != ML_DSA_87_PUB_BYTES || derive_member_id(&dsa_pub) != m.member_id {
                return Err(CocoonError::IdentityMismatch(
                    "roster member_id mismatch".into(),
                ));
            }
            if m.is_host != (m.member_id == self.host_member_id) {
                return Err(CocoonError::Unauthorized(
                    "invalid is_host flag in commit roster".into(),
                ));
            }
            if let Some(prev) = self.members.get(&m.member_id) {
                if prev.dsa_pub_b64 != m.dsa_pub_b64 {
                    return Err(CocoonError::IdentityMismatch(format!(
                        "pinned ML-DSA-87 key changed for member {}",
                        m.member_id
                    )));
                }
                if !committer_is_host
                    && m.member_id != commit.committer_member_id
                    && (prev.key_id != m.key_id
                        || prev.x25519_pub_b64 != m.x25519_pub_b64
                        || prev.ml_kem_pub_b64 != m.ml_kem_pub_b64)
                {
                    return Err(CocoonError::Unauthorized(format!(
                        "commit illegally modified prekey for non-committer {}",
                        m.member_id
                    )));
                }
            }
            if next_members.insert(m.member_id.clone(), m.clone()).is_some() {
                return Err(CocoonError::MalformedInput("duplicate member in roster".into()));
            }
        }

        match &commit.action {
            CommitAction::Rekey => {
                if next_members.len() != self.members.len()
                    || !self.members.keys().all(|k| next_members.contains_key(k))
                {
                    return Err(CocoonError::Unauthorized(
                        "Rekey commit cannot add or remove room members".into(),
                    ));
                }
            }
            CommitAction::AddMember { member_id } => {
                if self.members.contains_key(member_id)
                    || !next_members.contains_key(member_id)
                    || next_members.len() != self.members.len() + 1
                    || !self.members.keys().all(|k| next_members.contains_key(k))
                {
                    return Err(CocoonError::Unauthorized(
                        "AddMember roster diff does not match action".into(),
                    ));
                }
            }
            CommitAction::RemoveMember { member_id } | CommitAction::Leave { member_id } => {
                if !self.members.contains_key(member_id)
                    || next_members.contains_key(member_id)
                    || next_members.len() + 1 != self.members.len()
                    || !next_members.keys().all(|k| self.members.contains_key(k))
                {
                    return Err(CocoonError::Unauthorized(
                        "Remove/Leave roster diff does not match action".into(),
                    ));
                }
            }
            CommitAction::Create | CommitAction::Terminate => unreachable!(),
        }

        if !next_members.contains_key(self.local_identity.member_id()) {
            self.terminated = true;
            self.wipe_secrets();
            return Err(CocoonError::MemberRemoved(
                "removed from room by host".into(),
            ));
        }

        // Cross-check against any authenticated peer EpochConfirmV41 already observed for this epoch
        if let Some((peer_th, peer_rh)) = self.observed_peer_confirms.get(&commit.epoch) {
            let local_th = hex::encode(candidate_hash);
            let local_rh = compute_roster_hash_hex(&self.room_id, &next_members);
            if !ct_eq(peer_th.as_bytes(), local_th.as_bytes())
                || !ct_eq(peer_rh.as_bytes(), local_rh.as_bytes())
            {
                self.lock_for_fork_and_wipe();
                return Err(CocoonError::ForkDetected(format!(
                    "commit for epoch {} conflicts with authenticated peer EpochConfirmV41",
                    commit.epoch
                )));
            }
        }

        if promoted_pending {
            if let Some(fresh) = self.pending_prekey.take() {
                // Old local_prekey is dropped & zeroized immediately via ZeroizeOnDrop!
                self.local_prekey = fresh;
                self.needs_prekey_rotation = false;
            }
        } else {
            self.needs_prekey_rotation = true;
        }

        let applied_action = commit.action.clone();
        self.expires_at_ms = commit.expires_at_ms;
        self.install_epoch(commit.epoch, candidate_hash, new_epoch_secret, next_members);
        Ok(applied_action)
    }

    fn verify_inner_commit_common(
        &self,
        commit: &RoomCommit,
        sealed: &SealedRoomCommit,
    ) -> Result<([u8; 48], bool)> {
        check_protocol_version_match(self.protocol_version, commit.v, "inner commit")?;
        if commit.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(
                "commit suite mismatch".into(),
            ));
        }
        if commit.epoch != sealed.epoch || commit.expires_at_ms != sealed.expires_at_ms {
            return Err(CocoonError::KeyConfirmationFailed);
        }
        if commit.room_id_hex != self.room_id_hex() {
            return Err(CocoonError::IdentityMismatch("commit room_id mismatch".into()));
        }
        if commit.host_member_id != self.host_member_id {
            return Err(CocoonError::Unauthorized(
                "commit cannot alter room host_member_id".into(),
            ));
        }
        if commit.roster.len() > MAX_ROOM_MEMBERS || commit.key_wrap_bindings.len() > MAX_ROOM_MEMBERS {
            return Err(CocoonError::MalformedInput(
                "commit exceeds maximum member capacity".into(),
            ));
        }

        let committer = self.members.get(&commit.committer_member_id).ok_or_else(|| {
            CocoonError::Unauthorized("commit signed by non-member".into())
        })?;
        match &commit.action {
            CommitAction::Create => {
                return Err(CocoonError::Unauthorized(
                    "cannot apply Create commit to an active room".into(),
                ));
            }
            CommitAction::AddMember { .. }
            | CommitAction::RemoveMember { .. }
            | CommitAction::Rekey
            | CommitAction::Terminate => {
                if !committer.is_host {
                    return Err(CocoonError::Unauthorized(
                        "epoch commit must be signed by room host".into(),
                    ));
                }
            }
            CommitAction::Leave { member_id } => {
                if !committer.is_host || member_id == &self.host_member_id {
                    return Err(CocoonError::Unauthorized(
                        "Leave commit must be serialized and signed by the room host for a non-host member".into(),
                    ));
                }
            }
        }

        let committer_dsa_pub = b64_decode(&committer.dsa_pub_b64)?;
        let sig = b64_decode(&commit.sig_b64)?;
        let transcript = canonical_commit_transcript(commit);
        let candidate_hash = sha384(&transcript);
        ml_dsa87_verify(&committer_dsa_pub, &transcript, COMMIT_SIG_CTX, &sig)?;

        // Equivocation / fork detection: two validly signed commits for the same epoch with
        // different transcript hashes prove a compromised host or relay-induced fork -> FAIL CLOSED!
        if let Some(seen_hash) = self.epoch_transcripts.get(&commit.epoch) {
            if !ct_eq(seen_hash, &candidate_hash) {
                return Err(CocoonError::ForkDetected(format!(
                    "conflicting validly signed commit observed for epoch {}",
                    commit.epoch
                )));
            }
            return Err(CocoonError::StaleEpoch {
                got: commit.epoch,
                current: self.epoch,
            });
        }

        if commit.epoch != self.epoch + 1 {
            return Err(CocoonError::StaleEpoch {
                got: commit.epoch,
                current: self.epoch,
            });
        }
        if commit.prev_transcript_hash_hex != hex::encode(self.transcript_hash) {
            return Err(CocoonError::KeyConfirmationFailed);
        }

        if !committer.is_host
            && (commit.room_name != self.room_name
                || commit.require_approval != self.require_approval)
        {
            return Err(CocoonError::Unauthorized(
                "non-host commit cannot alter room settings".into(),
            ));
        }

        Ok((candidate_hash, committer.is_host))
    }

    fn verify_removal_notice_for_self(
        &self,
        sealed: &SealedRoomCommit,
        commit_nonce: &[u8; XCHACHA_NONCE_BYTES],
        sealed_commit_ct: &[u8],
    ) -> Result<bool> {
        let notice_nonce_raw = b64_decode(&sealed.notice_nonce_b64)?;
        if notice_nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Ok(false);
        }
        let mut notice_nonce = [0u8; XCHACHA_NONCE_BYTES];
        notice_nonce.copy_from_slice(&notice_nonce_raw);
        let sealed_notice_ct = b64_decode(&sealed.sealed_notice_b64)?;
        let notice_key = derive_commit_notice_key(&self.metadata_key, &self.room_id, sealed.epoch);
        let n_aad = commit_notice_aad(
            self.protocol_version,
            &self.room_id,
            &self.routing_token,
            sealed.epoch,
            sealed.expires_at_ms,
            commit_nonce,
            sealed_commit_ct,
        );
        let padded = Zeroizing::new(aead_decrypt(
            &notice_key,
            &notice_nonce,
            &n_aad,
            &sealed_notice_ct,
        )?);
        let raw = Zeroizing::new(unpad_plaintext(&padded)?);
        let notice: CommitNotice = serde_json::from_slice(&raw)
            .map_err(|_| CocoonError::MalformedInput("malformed commit notice".into()))?;
        let CommitNotice::MemberRemoved {
            v,
            suite,
            room_id_hex,
            epoch,
            prev_transcript_hash_hex,
            host_member_id,
            removed_member_id,
            sig_b64,
        } = notice
        else {
            return Ok(false);
        };
        if v != self.protocol_version
            || suite != SUITE_ID
            || room_id_hex != self.room_id_hex()
            || epoch != sealed.epoch
            || prev_transcript_hash_hex != hex::encode(self.transcript_hash)
            || host_member_id != self.host_member_id
            || removed_member_id != self.local_identity.member_id()
        {
            return Ok(false);
        }
        let host = self.members.get(&self.host_member_id).ok_or_else(|| {
            CocoonError::Unauthorized("missing pinned host key".into())
        })?;
        let host_dsa_pub = b64_decode(&host.dsa_pub_b64)?;
        let sig = b64_decode(&sig_b64)?;
        let transcript = removal_notice_transcript(
            self.protocol_version,
            &room_id_hex,
            epoch,
            &prev_transcript_hash_hex,
            &host_member_id,
            &removed_member_id,
        );
        ml_dsa87_verify(&host_dsa_pub, &transcript, COMMIT_NOTICE_SIG_CTX, &sig)?;
        Ok(true)
    }

    fn install_epoch(
        &mut self,
        new_epoch: u64,
        new_transcript_hash: [u8; 48],
        mut new_epoch_secret: Zeroizing<[u8; 32]>,
        next_members: BTreeMap<String, RoomMemberPublic>,
    ) {
        self.next_epoch_chaining_secret.zeroize();
        self.metadata_key.zeroize();
        self.sender_chains.clear();

        let metadata_key =
            hkdf_sha384::<32>(&*new_epoch_secret, Some(&new_transcript_hash), ROOM_META_KEY_INFO);
        let next_epoch_chaining_secret = hkdf_sha384::<32>(
            &*new_epoch_secret,
            Some(&new_transcript_hash),
            NEXT_EPOCH_CHAIN_INFO,
        );

        let mut chains = HashMap::with_capacity(next_members.len());
        for member_id in next_members.keys() {
            chains.insert(
                member_id.clone(),
                SenderChain::derive(&new_epoch_secret, &new_transcript_hash, member_id),
            );
        }
        // Immediately zeroize raw new_epoch_secret so mid-epoch RAM compromise cannot re-derive chains
        new_epoch_secret.zeroize();

        self.epoch = new_epoch;
        self.transcript_hash = new_transcript_hash;
        self.epoch_transcripts.insert(new_epoch, new_transcript_hash);
        while self.epoch_transcripts.len() > 32 {
            if let Some(oldest) = self.epoch_transcripts.keys().next().copied() {
                self.epoch_transcripts.remove(&oldest);
            }
        }
        self.metadata_key = metadata_key;
        self.next_epoch_chaining_secret = next_epoch_chaining_secret;
        self.members = next_members;
        self.confirmed_peers.clear();
        self.confirmed_peers
            .insert(self.local_identity.member_id().to_string());
        self.sender_chains = chains;
    }

    /// Encrypts a `RoomAppPayload` with:
    /// 1. Per-sender forward-secret HKDF-SHA-384 chain key + padded XChaCha20-Poly1305.
    /// 2. Individual ML-DSA-87 sender signature over canonical transcript + ciphertext.
    /// 3. Sealed-sender header encrypting `(sender_member_id, seq, sender_sig_b64)` under
    ///    epoch `metadata_key` so the relay never observes sender identity or sequence numbers.
    pub fn encrypt_message(
        &mut self,
        payload: &RoomAppPayload,
        now_ms: u64,
    ) -> Result<RoomMessageEnvelope> {
        self.assert_active(now_ms)?;
        let my_id = self.local_identity.member_id().to_string();
        let chain = self
            .sender_chains
            .get_mut(&my_id)
            .ok_or_else(|| CocoonError::Unauthorized("local member not in active epoch".into()))?;
        let (seq, msg_key) = chain.next_send_key()?;

        let raw_json = serde_json::to_vec(payload)
            .map_err(|e| CocoonError::MalformedInput(e.to_string()))?;
        let padded = pad_plaintext(&raw_json)?;
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let aad = room_msg_aad(
            self.protocol_version,
            &self.room_id,
            &self.transcript_hash,
            self.epoch,
            &my_id,
            seq,
            self.expires_at_ms,
        );
        let ct = aead_encrypt(&msg_key, &nonce, &aad, &padded)?;

        // Sign canonical message transcript with individual ML-DSA-87 identity key
        let sig_transcript = room_msg_sig_transcript(
            self.protocol_version,
            &self.room_id,
            &self.transcript_hash,
            self.epoch,
            &my_id,
            seq,
            self.expires_at_ms,
            &nonce,
            &ct,
        );
        let sender_sig = self.local_identity.sign(&sig_transcript, ROOM_MSG_SIG_CTX)?;

        let header = SealedMessageHeader {
            sender_member_id: my_id,
            seq,
            sender_sig_b64: b64_encode(&sender_sig),
        };
        let header_json = Zeroizing::new(
            serde_json::to_vec(&header).map_err(|e| CocoonError::MalformedInput(e.to_string()))?,
        );
        let header_nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let meta_aad = room_meta_aad(
            self.protocol_version,
            &self.room_id,
            &self.transcript_hash,
            self.epoch,
            self.expires_at_ms,
            &nonce,
            &ct,
        );
        let sealed_header = aead_encrypt(&self.metadata_key, &header_nonce, &meta_aad, &header_json)?;

        Ok(RoomMessageEnvelope {
            v: self.protocol_version,
            room_routing_token: self.routing_token.clone(),
            epoch: self.epoch,
            expires_at_ms: self.expires_at_ms,
            header_nonce_b64: b64_encode(&header_nonce),
            sealed_header_b64: b64_encode(&sealed_header),
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
        })
    }

    /// Unseals, individually verifies ML-DSA-87 sender signature BEFORE advancing any receive chain,
    /// and decrypts an incoming `RoomMessageEnvelope`.
    pub fn decrypt_message_verified(
        &mut self,
        env: &RoomMessageEnvelope,
        now_ms: u64,
    ) -> Result<VerifiedRoomMessage> {
        if self.locked_for_fork {
            return Err(CocoonError::ForkDetected(
                "session is locked after room history conflict".into(),
            ));
        }
        self.assert_active(now_ms)?;
        check_protocol_version_match(self.protocol_version, env.v, "message envelope")?;
        if env.room_routing_token != self.routing_token {
            return Err(CocoonError::IdentityMismatch("wrong room routing token".into()));
        }
        if env.epoch != self.epoch {
            return Err(CocoonError::StaleEpoch {
                got: env.epoch,
                current: self.epoch,
            });
        }
        if env.expires_at_ms != self.expires_at_ms || env.expires_at_ms <= now_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        // Bound untrusted input sizes BEFORE base64 decoding or signature verification
        if env.sealed_header_b64.len() > 16_384 || env.ct_b64.len() > 1_048_576 {
            return Err(CocoonError::MalformedInput(
                "envelope exceeds maximum safe size".into(),
            ));
        }

        let header_nonce_raw = b64_decode(&env.header_nonce_b64)?;
        let nonce_raw = b64_decode(&env.nonce_b64)?;
        if header_nonce_raw.len() != XCHACHA_NONCE_BYTES || nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid nonce length".into()));
        }
        let mut header_nonce = [0u8; XCHACHA_NONCE_BYTES];
        header_nonce.copy_from_slice(&header_nonce_raw);
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);
        let sealed_header_ct = b64_decode(&env.sealed_header_b64)?;
        let ct = b64_decode(&env.ct_b64)?;

        // 1. Unseal header under epoch metadata_key (bound to outer fields + body nonce + ct)
        let meta_aad = room_meta_aad(
            self.protocol_version,
            &self.room_id,
            &self.transcript_hash,
            env.epoch,
            env.expires_at_ms,
            &nonce,
            &ct,
        );
        let header_raw = Zeroizing::new(aead_decrypt(
            &self.metadata_key,
            &header_nonce,
            &meta_aad,
            &sealed_header_ct,
        )?);
        let header: SealedMessageHeader = serde_json::from_slice(&header_raw)
            .map_err(|_| CocoonError::MalformedInput("malformed sealed message header".into()))?;

        // 2. Verify individual ML-DSA-87 sender signature against pinned roster key BEFORE touching SenderChain
        let sender_member = self.members.get(&header.sender_member_id).ok_or_else(|| {
            CocoonError::Unauthorized("sender is not an active member of this epoch".into())
        })?;
        let sender_dsa_pub = b64_decode(&sender_member.dsa_pub_b64)?;
        let sender_sig = b64_decode(&header.sender_sig_b64)?;
        let sig_transcript = room_msg_sig_transcript(
            self.protocol_version,
            &self.room_id,
            &self.transcript_hash,
            env.epoch,
            &header.sender_member_id,
            header.seq,
            env.expires_at_ms,
            &nonce,
            &ct,
        );
        ml_dsa87_verify(&sender_dsa_pub, &sig_transcript, ROOM_MSG_SIG_CTX, &sender_sig)?;

        // 3. Only after individual sender authentication succeeds: advance SenderChain & decrypt
        let aad = room_msg_aad(
            self.protocol_version,
            &self.room_id,
            &self.transcript_hash,
            env.epoch,
            &header.sender_member_id,
            header.seq,
            env.expires_at_ms,
        );
        let chain = self
            .sender_chains
            .get_mut(&header.sender_member_id)
            .ok_or_else(|| CocoonError::Unauthorized("missing sender chain".into()))?;

        let pt_bytes = chain.decrypt_with(header.seq, |msg_key| {
            let padded = aead_decrypt(msg_key, &nonce, &aad, &ct)?;
            unpad_plaintext(&padded)
        })?;

        let mut payload: RoomAppPayload = serde_json::from_slice(&pt_bytes)
            .map_err(|_| CocoonError::MalformedInput("invalid room message payload JSON".into()))?;

        // Sanitize untrusted attachment/file names at the cryptographic boundary
        match &mut payload {
            RoomAppPayload::Text { attachment: Some(att), .. } => {
                att.name = sanitize_filename(&att.name);
            }
            RoomAppPayload::FileOffer { file_name, .. } => {
                *file_name = sanitize_filename(file_name);
            }
            RoomAppPayload::Rename { display_name, .. } => {
                if let Ok(clean) = sanitize_display_name(display_name) {
                    if let Some(m) = self.members.get_mut(&header.sender_member_id) {
                        m.display_name = clean;
                    }
                }
            }
            RoomAppPayload::PrekeyUpdate {
                key_id,
                x25519_pub_b64,
                ml_kem_pub_b64,
            } => {
                if *key_id > 0 {
                    if let (Ok(xr), Ok(kp)) = (b64_decode(x25519_pub_b64), b64_decode(ml_kem_pub_b64)) {
                        if validate_hybrid_public_keys(&xr, &kp).is_ok() {
                            if let Some(m) = self.members.get_mut(&header.sender_member_id) {
                                m.key_id = *key_id;
                                m.x25519_pub_b64 = x25519_pub_b64.clone();
                                m.ml_kem_pub_b64 = ml_kem_pub_b64.clone();
                            }
                        }
                    }
                }
            }
            RoomAppPayload::EpochConfirm {
                epoch,
                transcript_hash_hex,
                roster_fingerprint,
            } => {
                if *epoch != self.epoch {
                    return Err(CocoonError::StaleEpoch {
                        got: *epoch,
                        current: self.epoch,
                    });
                }
                let expected_th = hex::encode(self.transcript_hash);
                let expected_fp = self.room_safety_fingerprint();
                if !ct_eq(transcript_hash_hex.as_bytes(), expected_th.as_bytes())
                    || !ct_eq(roster_fingerprint.as_bytes(), expected_fp.as_bytes())
                {
                    self.lock_for_fork_and_wipe();
                    return Err(CocoonError::ForkDetected(format!(
                        "peer {} confirmed conflicting transcript or roster for epoch {}",
                        header.sender_member_id, self.epoch
                    )));
                }
                self.confirmed_peers.insert(header.sender_member_id.clone());
            }
            _ => {}
        }

        Ok(VerifiedRoomMessage {
            sender_member_id: header.sender_member_id,
            seq: header.seq,
            epoch: env.epoch,
            payload,
        })
    }

    pub fn decrypt_message(
        &mut self,
        env: &RoomMessageEnvelope,
        now_ms: u64,
    ) -> Result<RoomAppPayload> {
        Ok(self.decrypt_message_verified(env, now_ms)?.payload)
    }

    /// Wraps an independent 32-byte file transfer key specifically to one active room member
    /// via Hybrid KEM (`X25519 + ML-KEM-1024`) bound to `(room_id, epoch, transfer_id, sender, recipient)`.
    pub fn wrap_transfer_key_for_member(
        &mut self,
        transfer_id: &str,
        recipient_member_id: &str,
        transfer_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<RoomAppPayload> {
        self.assert_active(now_ms)?;
        let recipient = self.members.get(recipient_member_id).ok_or_else(|| {
            CocoonError::Unauthorized("transfer recipient is not an active room member".into())
        })?;
        let x_raw = b64_decode(&recipient.x25519_pub_b64)?;
        let kem_pub = b64_decode(&recipient.ml_kem_pub_b64)?;
        if x_raw.len() != X25519_KEY_BYTES || kem_pub.len() != ML_KEM_1024_PUB_BYTES {
            return Err(CocoonError::InvalidKey("invalid recipient prekey lengths".into()));
        }
        let mut x_pub = [0u8; 32];
        x_pub.copy_from_slice(&x_raw);

        let enc = hybrid_encapsulate(&x_pub, &kem_pub)?;
        let wrap_key = hkdf_sha384::<32>(&*enc.shared_secret, Some(&self.room_id), TRANSFER_WRAP_INFO);
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let mut aad_tb = TranscriptBuilder::new(TRANSFER_WRAP_INFO);
        aad_tb
            .push_u16(PROTOCOL_VERSION)
            .push_bytes(&self.room_id)
            .push_u64(self.epoch)
            .push_str(transfer_id)
            .push_str(self.local_identity.member_id())
            .push_str(recipient_member_id)
            .push_u64(recipient.key_id);
        let wrapped = aead_encrypt(&wrap_key, &nonce, &aad_tb.into_bytes(), transfer_key)?;

        Ok(RoomAppPayload::FileKeyGrant {
            transfer_id: transfer_id.to_string(),
            recipient_member_id: recipient_member_id.to_string(),
            recipient_key_id: recipient.key_id,
            ephemeral_x25519_pub_b64: b64_encode(&enc.ephemeral_x25519_pub),
            ml_kem_ct_b64: b64_encode(&enc.ml_kem_ciphertext),
            nonce_b64: b64_encode(&nonce),
            wrapped_key_b64: b64_encode(&wrapped),
        })
    }

    /// Unwraps an incoming `FileKeyGrant` using our local ephemeral prekey inside WASM/Rust memory.
    pub fn unwrap_transfer_key(
        &mut self,
        payload: &RoomAppPayload,
        verified_sender_member_id: &str,
        now_ms: u64,
    ) -> Result<(String, Zeroizing<[u8; 32]>)> {
        self.assert_active(now_ms)?;
        if !self.members.contains_key(verified_sender_member_id) {
            return Err(CocoonError::Unauthorized(
                "file transfer sender is not an active member".into(),
            ));
        }
        let RoomAppPayload::FileKeyGrant {
            transfer_id,
            recipient_member_id,
            recipient_key_id,
            ephemeral_x25519_pub_b64,
            ml_kem_ct_b64,
            nonce_b64,
            wrapped_key_b64,
        } = payload
        else {
            return Err(CocoonError::MalformedInput("expected FileKeyGrant payload".into()));
        };

        let prekey = if recipient_member_id == self.local_identity.member_id()
            && *recipient_key_id == self.local_prekey.key_id
        {
            &self.local_prekey
        } else if recipient_member_id == self.local_identity.member_id()
            && self
                .pending_prekey
                .as_ref()
                .is_some_and(|p| p.key_id == *recipient_key_id)
        {
            self.pending_prekey.as_ref().unwrap()
        } else {
            return Err(CocoonError::Unauthorized(
                "FileKeyGrant is not addressed to local member or active prekey".into(),
            ));
        };
        let eph_raw = b64_decode(ephemeral_x25519_pub_b64)?;
        let kem_ct = b64_decode(ml_kem_ct_b64)?;
        let nonce_raw = b64_decode(nonce_b64)?;
        let ct = b64_decode(wrapped_key_b64)?;
        if eph_raw.len() != X25519_KEY_BYTES
            || kem_ct.len() != ML_KEM_1024_CT_BYTES
            || nonce_raw.len() != XCHACHA_NONCE_BYTES
        {
            return Err(CocoonError::InvalidKey("malformed FileKeyGrant".into()));
        }
        let mut eph_pub = [0u8; 32];
        eph_pub.copy_from_slice(&eph_raw);
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);

        let ss = hybrid_decapsulate(
            &eph_pub,
            &kem_ct,
            &prekey.x25519,
            &prekey.ml_kem,
        )?;
        let wrap_key = hkdf_sha384::<32>(&*ss, Some(&self.room_id), TRANSFER_WRAP_INFO);
        let mut aad_tb = TranscriptBuilder::new(TRANSFER_WRAP_INFO);
        aad_tb
            .push_u16(PROTOCOL_VERSION)
            .push_bytes(&self.room_id)
            .push_u64(self.epoch)
            .push_str(transfer_id)
            .push_str(verified_sender_member_id)
            .push_str(self.local_identity.member_id())
            .push_u64(prekey.key_id);
        let raw = Zeroizing::new(aead_decrypt(&wrap_key, &nonce, &aad_tb.into_bytes(), &ct)?);
        if raw.len() != 32 {
            return Err(CocoonError::InvalidKey("invalid unwrapped transfer key length".into()));
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&raw);
        Ok((transfer_id.clone(), out))
    }

    pub fn set_local_display_name(&mut self, name: &str, now_ms: u64) -> Result<RoomMessageEnvelope> {
        self.assert_active(now_ms)?;
        self.local_identity.set_display_name(name)?;
        let clean = self.local_identity.display_name().to_string();
        if let Some(m) = self.members.get_mut(self.local_identity.member_id()) {
            m.display_name = clean.clone();
        }
        self.encrypt_message(
            &RoomAppPayload::Rename {
                display_name: clean,
                sent_at_ms: now_ms,
            },
            now_ms,
        )
    }

    pub fn check_expiration(&mut self, now_ms: u64) -> bool {
        if self.terminated || now_ms >= self.expires_at_ms {
            self.terminated = true;
            self.wipe_secrets();
            true
        } else {
            false
        }
    }

    pub fn leave_and_wipe(&mut self) {
        self.terminated = true;
        self.wipe_secrets();
    }

    pub fn lock_for_fork_and_wipe(&mut self) {
        self.locked_for_fork = true;
        self.terminated = true;
        self.wipe_secrets();
    }

    fn wipe_secrets(&mut self) {
        self.next_epoch_chaining_secret.zeroize();
        self.metadata_key.zeroize();
        self.room_id.zeroize();
        self.local_identity.zeroize_secrets();
        self.local_prekey.zeroize_secrets();
        self.pending_prekey = None;
        self.sender_chains.clear();
        for (_, mut inv) in self.active_invites.drain() {
            inv.zeroize();
        }
        self.confirmed_peers.clear();
        self.epoch_transcripts.clear();
        self.seen_confirm_digests.clear();
        self.seen_confirm_order.clear();
        self.confirm_seq_by_sender.clear();
        self.observed_peer_confirms.clear();
    }

    /// Returns true iff all secret material inside this `RoomSession` has been deterministically zeroized.
    pub fn secrets_wiped(&self) -> bool {
        is_all_zero(&self.room_id)
            && is_all_zero(&*self.metadata_key)
            && is_all_zero(&*self.next_epoch_chaining_secret)
            && is_all_zero(self.local_identity.dsa_seed())
            && self.pending_prekey.is_none()
            && self.sender_chains.is_empty()
            && self.active_invites.is_empty()
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub fn is_legacy_v40(&self) -> bool {
        self.protocol_version == PROTOCOL_VERSION
    }

    pub fn is_locked_for_fork(&self) -> bool {
        self.locked_for_fork
    }

    pub fn room_id(&self) -> &[u8; 16] {
        &self.room_id
    }

    pub fn is_member(&self, member_id: &str) -> bool {
        self.members.contains_key(member_id)
    }

    fn assert_active(&mut self, now_ms: u64) -> Result<()> {
        if self.locked_for_fork {
            return Err(CocoonError::ForkDetected(
                "session is locked after room history conflict".into(),
            ));
        }
        if self.check_expiration(now_ms) {
            Err(CocoonError::ExpiredOrTerminated)
        } else {
            Ok(())
        }
    }

    pub fn is_host(&self) -> bool {
        self.local_identity.member_id() == self.host_member_id
    }

    pub fn room_id_hex(&self) -> String {
        hex::encode(self.room_id)
    }

    pub fn routing_token(&self) -> &str {
        &self.routing_token
    }

    pub fn local_member_id(&self) -> &str {
        self.local_identity.member_id()
    }

    pub fn local_display_name(&self) -> &str {
        self.local_identity.display_name()
    }

    pub fn local_fingerprint(&self) -> String {
        self.local_identity.fingerprint()
    }

    pub fn local_dsa_pub(&self) -> &[u8] {
        self.local_identity.dsa_public_key()
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn snapshot(&self) -> RoomSnapshot {
        let mut confirmed_member_ids: Vec<String> = self.confirmed_peers.iter().cloned().collect();
        confirmed_member_ids.sort();
        RoomSnapshot {
            protocol_version: self.protocol_version,
            is_legacy_v40: self.protocol_version == PROTOCOL_VERSION,
            locked_for_fork: self.locked_for_fork,
            room_id_hex: self.room_id_hex(),
            routing_token: self.routing_token.clone(),
            room_name: self.room_name.clone(),
            epoch: self.epoch,
            host_member_id: self.host_member_id.clone(),
            local_member_id: self.local_identity.member_id().to_string(),
            is_host: self.is_host(),
            require_approval: self.require_approval,
            expires_at_ms: self.expires_at_ms,
            terminated: self.terminated,
            transcript_hash_hex: hex::encode(self.transcript_hash),
            roster_hash_hex: self.roster_hash_hex(),
            members: self.members.values().cloned().collect(),
            confirmed_member_ids,
            active_invites: self.active_invites.len(),
            needs_prekey_rotation: self.needs_prekey_rotation,
        }
    }

    /// Computes pairwise 60-digit safety number between local member and another room member.
    pub fn safety_number_with(&self, peer_member_id: &str) -> Result<crate::identity::SafetyNumber> {
        let peer = self
            .members
            .get(peer_member_id)
            .ok_or_else(|| CocoonError::MalformedInput("peer not in room".into()))?;
        let peer_dsa = b64_decode(&peer.dsa_pub_b64)?;
        Ok(crate::identity::compute_safety_number(
            self.local_identity.dsa_public_key(),
            &peer_dsa,
        ))
    }

    /// Computes a single room-wide verification fingerprint over the sorted ML-DSA-87 keys of all active members.
    pub fn room_safety_fingerprint(&self) -> String {
        let mut tb = TranscriptBuilder::new(b"cocoon/v4/room-safety-fingerprint");
        tb.push_bytes(&self.room_id);
        for (id, m) in &self.members {
            tb.push_str(id).push_str(&m.dsa_pub_b64);
        }
        let hex_str = sha384_hex(&tb.into_bytes())[..32].to_uppercase();
        hex_str
            .as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// Joiner's pending admission state holding their room-scoped ML-DSA-87 identity and ephemeral
/// PQ prekey until the host admits them with a signed `RoomCommit`.
pub struct PendingRoomJoin {
    pub invite: InviteCapability,
    pub identity: IdentityKeypair,
    pub prekey: EphemeralPrekey,
}

impl PendingRoomJoin {
    /// Returns true if `sealed` contains an anonymous recipient wrap addressed to this pending joiner.
    /// Allows concurrent joiners to ignore unrelated commits without consuming their pending state.
    pub fn matches_commit(&self, sealed: &SealedRoomCommit) -> bool {
        if sealed.v != self.invite.protocol_version()
            || sealed.room_routing_token != self.invite.room_routing_token()
        {
            return false;
        }
        let my_tag = derive_wrap_recipient_tag(
            &self.invite.room_id,
            sealed.epoch,
            self.identity.member_id(),
            self.prekey.key_id,
        );
        sealed.key_wraps.iter().any(|w| w.recipient_tag_b64 == my_tag)
    }

    /// Completes joining the room upon receiving the host's encrypted `SealedRoomCommit` containing
    /// our anonymous hybrid-KEM-wrapped epoch secret and authenticated inner Welcome commit.
    pub fn complete_join(self, sealed: &SealedRoomCommit, now_ms: u64) -> Result<RoomSession> {
        let expected_v = self.invite.protocol_version();
        check_protocol_version_match(expected_v, sealed.v, "welcome sealed commit")?;
        if sealed.room_routing_token != self.invite.room_routing_token() {
            return Err(CocoonError::IdentityMismatch(
                "welcome commit routing token mismatch".into(),
            ));
        }
        if sealed.expires_at_ms <= now_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        if sealed.key_wraps.len() > MAX_ROOM_MEMBERS
            || sealed.sealed_commit_ct_b64.len() > 512 * 1024
        {
            return Err(CocoonError::MalformedInput(
                "welcome commit exceeds safe bounds".into(),
            ));
        }

        let my_tag = derive_wrap_recipient_tag(
            &self.invite.room_id,
            sealed.epoch,
            self.identity.member_id(),
            self.prekey.key_id,
        );
        let my_wrap = sealed
            .key_wraps
            .iter()
            .find(|w| w.recipient_tag_b64 == my_tag)
            .ok_or_else(|| {
                CocoonError::Unauthorized("welcome commit missing key wrap for joiner".into())
            })?;
        let mut epoch_secret = unwrap_epoch_secret(
            my_wrap,
            &self.prekey,
            &self.invite.room_id,
            sealed.epoch,
            self.identity.member_id(),
        )?;

        let commit_nonce_raw = b64_decode(&sealed.commit_nonce_b64)?;
        if commit_nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid welcome commit nonce".into()));
        }
        let mut commit_nonce = [0u8; XCHACHA_NONCE_BYTES];
        commit_nonce.copy_from_slice(&commit_nonce_raw);
        let sealed_commit_ct = b64_decode(&sealed.sealed_commit_ct_b64)?;
        let wraps_digest = hash_sealed_wraps(&sealed.key_wraps);
        let c_aad = commit_seal_aad(
            expected_v,
            &self.invite.room_id,
            &sealed.room_routing_token,
            sealed.epoch,
            sealed.expires_at_ms,
            &wraps_digest,
        );
        let seal_key = derive_commit_seal_key(&epoch_secret, &self.invite.room_id, sealed.epoch);
        let padded = Zeroizing::new(aead_decrypt(
            &seal_key,
            &commit_nonce,
            &c_aad,
            &sealed_commit_ct,
        )?);
        let raw = Zeroizing::new(unpad_plaintext(&padded)?);
        let commit: RoomCommit = serde_json::from_slice(&raw)
            .map_err(|_| CocoonError::MalformedInput("malformed decrypted welcome commit".into()))?;

        check_protocol_version_match(expected_v, commit.v, "welcome inner commit")?;
        if commit.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(
                "welcome commit suite mismatch".into(),
            ));
        }
        if commit.epoch != sealed.epoch || commit.expires_at_ms != sealed.expires_at_ms {
            return Err(CocoonError::KeyConfirmationFailed);
        }
        if commit.room_id_hex != self.invite.room_id_hex() {
            return Err(CocoonError::IdentityMismatch(
                "welcome commit room_id mismatch".into(),
            ));
        }
        if commit.expires_at_ms <= now_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }

        let host_entry = commit
            .roster
            .iter()
            .find(|m| m.member_id == commit.host_member_id && m.is_host)
            .ok_or_else(|| CocoonError::Unauthorized("welcome commit missing host in roster".into()))?;
        if commit.committer_member_id != host_entry.member_id {
            return Err(CocoonError::Unauthorized(
                "welcome commit must be signed by room host".into(),
            ));
        }

        let host_dsa_pub = b64_decode(&host_entry.dsa_pub_b64)?;
        if host_dsa_pub.len() != ML_DSA_87_PUB_BYTES
            || derive_member_id(&host_dsa_pub) != host_entry.member_id
        {
            return Err(CocoonError::IdentityMismatch(
                "host member_id mismatch in welcome commit".into(),
            ));
        }

        // v4.1 Host-Binding Verification: verify Welcome host matches invited host_member_id,
        // host_dsa_key_fingerprint, and host ML-DSA-87 signature over canonical InviteCapabilityV41!
        if self.invite.version == INVITE_CAP_VERSION_V41 {
            let expected_host_id = hex::encode(self.invite.host_member_id);
            if commit.host_member_id != expected_host_id || host_entry.member_id != expected_host_id {
                return Err(CocoonError::InvalidInviteHost(
                    "welcome host_member_id does not match host-bound invitation".into(),
                ));
            }
            let actual_fp = host_dsa_key_fingerprint(&host_dsa_pub);
            if !ct_eq(&actual_fp, &self.invite.host_dsa_key_fingerprint) {
                return Err(CocoonError::InvalidInviteHost(
                    "welcome host ML-DSA-87 key fingerprint does not match invitation".into(),
                ));
            }
            let invite_sig_b64 = commit.invite_sig_b64.as_deref().ok_or_else(|| {
                CocoonError::InvalidInviteHost(
                    "v4.1 welcome missing host ML-DSA-87 signature over InviteCapabilityV41".into(),
                )
            })?;
            let invite_sig = b64_decode(invite_sig_b64).map_err(|_| {
                CocoonError::InvalidInviteHost("malformed v4.1 invite signature encoding".into())
            })?;
            let inv_transcript = self.invite.canonical_v41_transcript();
            ml_dsa87_verify(&host_dsa_pub, &inv_transcript, INVITE_V41_SIG_CTX, &invite_sig)
                .map_err(|_| {
                    CocoonError::InvalidInviteHost(
                        "host ML-DSA-87 signature over InviteCapabilityV41 is invalid".into(),
                    )
                })?;
        }

        let sig = b64_decode(&commit.sig_b64)?;
        let transcript = canonical_commit_transcript(&commit);
        let transcript_hash = sha384(&transcript);
        ml_dsa87_verify(&host_dsa_pub, &transcript, COMMIT_SIG_CTX, &sig)?;

        // Verify inviter possession of `invite_secret` via constant-time welcome_auth HMAC
        let welcome_auth_b64 = commit.welcome_auth_b64.as_deref().ok_or_else(|| {
            CocoonError::KeyConfirmationFailed
        })?;
        let got_auth = b64_decode(welcome_auth_b64)?;
        let expected_auth = compute_welcome_auth(&self.invite, &transcript_hash);
        if !ct_eq(&got_auth, &expected_auth) {
            return Err(CocoonError::KeyConfirmationFailed);
        }

        // Verify Welcome commit action, wrap bindings, and joiner keys untouched
        if commit.action
            != (CommitAction::AddMember {
                member_id: self.identity.member_id().to_string(),
            })
        {
            return Err(CocoonError::Unauthorized(
                "welcome commit action does not add local joiner".into(),
            ));
        }
        verify_wrap_bindings(
            &sealed.key_wraps,
            &commit.key_wrap_bindings,
            &commit.roster,
            &commit.committer_member_id,
            &self.invite.room_id,
            commit.epoch,
        )?;

        let mut members = BTreeMap::new();
        for m in &commit.roster {
            if members.contains_key(&m.member_id) {
                return Err(CocoonError::MalformedInput(
                    "duplicate member_id in welcome roster".into(),
                ));
            }
            if m.is_host != (m.member_id == commit.host_member_id) {
                return Err(CocoonError::IdentityMismatch(
                    "welcome roster host flag invariant violated".into(),
                ));
            }
            let dsa_pub = b64_decode(&m.dsa_pub_b64)?;
            let x_pub = b64_decode(&m.x25519_pub_b64)?;
            let kem_pub = b64_decode(&m.ml_kem_pub_b64)?;
            if dsa_pub.len() != ML_DSA_87_PUB_BYTES || derive_member_id(&dsa_pub) != m.member_id {
                return Err(CocoonError::IdentityMismatch(
                    "roster member_id mismatch".into(),
                ));
            }
            validate_hybrid_public_keys(&x_pub, &kem_pub)?;
            if m.member_id == self.identity.member_id()
                && (m.key_id != self.prekey.key_id
                    || m.dsa_pub_b64 != b64_encode(self.identity.dsa_public_key())
                    || m.x25519_pub_b64 != b64_encode(&self.prekey.x25519.public_bytes())
                    || m.ml_kem_pub_b64 != b64_encode(self.prekey.ml_kem.public_key()))
            {
                return Err(CocoonError::IdentityMismatch(
                    "welcome commit substituted joiner keys".into(),
                ));
            }
            members.insert(m.member_id.clone(), m.clone());
        }

        let metadata_key =
            hkdf_sha384::<32>(&*epoch_secret, Some(&transcript_hash), ROOM_META_KEY_INFO);
        let next_epoch_chaining_secret =
            hkdf_sha384::<32>(&*epoch_secret, Some(&transcript_hash), NEXT_EPOCH_CHAIN_INFO);
        let mut sender_chains = HashMap::with_capacity(members.len());
        for id in members.keys() {
            sender_chains.insert(
                id.clone(),
                SenderChain::derive(&epoch_secret, &transcript_hash, id),
            );
        }
        // Immediately zeroize raw epoch_secret after deriving chains & chaining secret
        epoch_secret.zeroize();

        let mut epoch_transcripts = BTreeMap::new();
        epoch_transcripts.insert(commit.epoch, transcript_hash);
        let mut confirmed_peers = HashSet::new();
        confirmed_peers.insert(self.identity.member_id().to_string());

        Ok(RoomSession {
            protocol_version: expected_v,
            room_id: self.invite.room_id,
            routing_token: derive_room_routing_token(&self.invite.room_id),
            room_name: sanitize_room_name(&commit.room_name),
            host_member_id: commit.host_member_id.clone(),
            require_approval: commit.require_approval,
            expires_at_ms: commit.expires_at_ms,
            epoch: commit.epoch,
            transcript_hash,
            terminated: false,
            locked_for_fork: false,
            needs_prekey_rotation: true,
            local_identity: self.identity,
            local_prekey: self.prekey,
            pending_prekey: None,
            members,
            confirmed_peers,
            epoch_transcripts,
            next_epoch_chaining_secret,
            metadata_key,
            sender_chains,
            active_invites: HashMap::new(),
            consumed_invites: HashSet::new(),
            revoked_invites: HashSet::new(),
            confirm_send_seq: 0,
            confirm_seq_by_sender: HashMap::new(),
            seen_confirm_digests: HashSet::new(),
            seen_confirm_order: Vec::new(),
            observed_peer_confirms: BTreeMap::new(),
        })
    }
}
