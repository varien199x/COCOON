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
    derive_member_id, sanitize_display_name, EphemeralPrekey, IdentityKeypair, SignedKeyPackage,
    VerifiedKeyPackage,
};
use crate::padding::{pad_plaintext, unpad_plaintext};
use crate::primitives::{
    aead_decrypt, aead_encrypt, b64_decode, b64_encode, b64url_decode, b64url_encode,
    hkdf_sha384, hybrid_decapsulate, hybrid_encapsulate, ml_dsa87_verify, random_bytes, sha384,
    sha384_hex, TranscriptBuilder, ML_DSA_87_PUB_BYTES, ML_KEM_1024_CT_BYTES,
    ML_KEM_1024_PUB_BYTES, X25519_KEY_BYTES, XCHACHA_NONCE_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION, SUITE_ID};

pub const MAX_ROOM_MEMBERS: usize = 64;
pub const MAX_GROUP_SKIP: u32 = 64;
pub const MAX_GROUP_TOTAL_SKIPPED: usize = 256;
pub const MIN_ROOM_TTL_MS: u64 = 60_000; // 1 minute
pub const MAX_ROOM_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000; // 7 days

const COMMIT_SIG_CTX: &[u8] = b"cocoon/v4/room-commit";
const ROOM_TOKEN_DOMAIN: &[u8] = b"cocoon/v4/room-routing-token";
const INVITE_AUTH_DOMAIN: &[u8] = b"cocoon/v4/invite-auth-token";
const INVITE_WRAP_INFO: &[u8] = b"cocoon/v4/invite-aead-key";
const EPOCH_DERIVE_INFO: &[u8] = b"cocoon/v4/room-epoch-secret";
const SENDER_CHAIN_INFO: &[u8] = b"cocoon/v4/room-sender-chain";
const SENDER_NEXT_INFO: &[u8] = b"cocoon/v4/room-sender-next";
const SENDER_MSG_INFO: &[u8] = b"cocoon/v4/room-sender-msg";
const MEMBER_WRAP_INFO: &[u8] = b"cocoon/v4/room-member-wrap";
const ROOM_MSG_AAD_DOMAIN: &[u8] = b"cocoon/v4/room-msg-aad";
const INVITE_CAP_VERSION: u8 = 4;

// ============================================================================
// Compact URL-Fragment Invite Capability (~58B binary -> ~78 chars base64url)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct InviteCapability {
    #[zeroize(skip)]
    pub room_id: [u8; 16],
    #[zeroize(skip)]
    pub invite_id: [u8; 8],
    pub invite_secret: [u8; 32],
    #[zeroize(skip)]
    pub single_use: bool,
    #[zeroize(skip)]
    pub expires_at_ms: u64,
}

impl InviteCapability {
    pub fn generate(room_id: [u8; 16], single_use: bool, expires_at_ms: u64) -> Result<Self> {
        Ok(Self {
            room_id,
            invite_id: random_bytes::<8>()?,
            invite_secret: random_bytes::<32>()?,
            single_use,
            expires_at_ms,
        })
    }

    pub fn room_id_hex(&self) -> String {
        hex::encode(self.room_id)
    }

    pub fn invite_id_hex(&self) -> String {
        hex::encode(self.invite_id)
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

    /// Encodes compact binary capability (`66 bytes` -> `88 chars` base64url) safe for QR codes
    /// and URL fragments (`#room=...`).
    pub fn encode_fragment_token(&self) -> String {
        let mut buf = Vec::with_capacity(66);
        buf.push(INVITE_CAP_VERSION);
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
        if bytes.len() != 66 {
            return Err(CocoonError::MalformedInput(format!(
                "invalid invite capability length: expected 66 bytes, got {}",
                bytes.len()
            )));
        }
        if bytes[0] != INVITE_CAP_VERSION {
            return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                "unsupported invite version {}",
                bytes[0]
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
        let mut exp_bytes = [0u8; 8];
        exp_bytes.copy_from_slice(&bytes[58..66]);
        let expires_at_ms = u64::from_be_bytes(exp_bytes);

        Ok(Self {
            room_id,
            invite_id,
            invite_secret,
            single_use,
            expires_at_ms,
        })
    }

    pub fn wrap_invite_payload(&self, purpose: &str, plaintext: &[u8]) -> Result<SealedInviteBlob> {
        let key = self.invite_aead_key();
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let mut tb = TranscriptBuilder::new(b"cocoon/v4/invite-blob-aad");
        tb.push_u16(PROTOCOL_VERSION)
            .push_bytes(&self.room_id)
            .push_bytes(&self.invite_id)
            .push_str(purpose)
            .push_u64(self.expires_at_ms);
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
        tb.push_u16(PROTOCOL_VERSION)
            .push_bytes(&self.room_id)
            .push_bytes(&self.invite_id)
            .push_str(expected_purpose)
            .push_u64(self.expires_at_ms);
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberKeyWrap {
    pub recipient_member_id: String,
    pub recipient_key_id: u64,
    pub ephemeral_x25519_pub_b64: String,
    pub ml_kem_ct_b64: String,
    pub nonce_b64: String,
    pub wrapped_epoch_secret_b64: String,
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
    pub key_wraps: Vec<MemberKeyWrap>,
    pub created_at_ms: u64,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomMessageEnvelope {
    pub v: u16,
    pub room_routing_token: String,
    pub epoch: u64,
    pub sender_member_id: String,
    pub seq: u32,
    pub expires_at_ms: u64,
    pub nonce_b64: String,
    pub ct_b64: String,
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
    pub members: Vec<RoomMemberPublic>,
    pub active_invites: usize,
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

    tb.push_u32(commit.key_wraps.len() as u32);
    for w in &commit.key_wraps {
        tb.push_str(&w.recipient_member_id)
            .push_u64(w.recipient_key_id)
            .push_str(&w.ephemeral_x25519_pub_b64)
            .push_str(&w.ml_kem_ct_b64)
            .push_str(&w.nonce_b64)
            .push_str(&w.wrapped_epoch_secret_b64);
    }

    tb.into_bytes()
}

fn room_msg_aad(
    room_id: &[u8; 16],
    transcript_hash: &[u8; 48],
    epoch: u64,
    sender_member_id: &str,
    seq: u32,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(ROOM_MSG_AAD_DOMAIN);
    tb.push_u16(PROTOCOL_VERSION)
        .push_str(SUITE_ID)
        .push_bytes(room_id)
        .push_bytes(transcript_hash)
        .push_u64(epoch)
        .push_str(sender_member_id)
        .push_u32(seq)
        .push_u64(expires_at_ms);
    tb.into_bytes()
}

fn wrap_epoch_secret_for_member(
    member: &RoomMemberPublic,
    room_id: &[u8; 16],
    epoch: u64,
    epoch_secret: &[u8; 32],
) -> Result<MemberKeyWrap> {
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
    Ok(MemberKeyWrap {
        recipient_member_id: member.member_id.clone(),
        recipient_key_id: member.key_id,
        ephemeral_x25519_pub_b64: b64_encode(&enc.ephemeral_x25519_pub),
        ml_kem_ct_b64: b64_encode(&enc.ml_kem_ciphertext),
        nonce_b64: b64_encode(&nonce),
        wrapped_epoch_secret_b64: b64_encode(&wrapped),
    })
}

fn unwrap_epoch_secret(
    wrap: &MemberKeyWrap,
    local_prekey: &EphemeralPrekey,
    room_id: &[u8; 16],
    epoch: u64,
    local_member_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    if wrap.recipient_member_id != local_member_id || wrap.recipient_key_id != local_prekey.key_id {
        return Err(CocoonError::InvalidKey(
            "key wrap does not match local member or prekey id".into(),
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

    let raw = aead_decrypt(&wrap_key, &nonce, &aad, &ct)?;
    if raw.len() != 32 {
        return Err(CocoonError::InvalidKey(
            "unwrapped epoch secret has wrong length".into(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Active participant state inside a disposable encrypted group room.
pub struct RoomSession {
    room_id: [u8; 16],
    routing_token: String,
    room_name: String,
    host_member_id: String,
    require_approval: bool,
    expires_at_ms: u64,
    epoch: u64,
    transcript_hash: [u8; 48],
    terminated: bool,

    local_identity: IdentityKeypair,
    local_prekey: EphemeralPrekey,

    members: BTreeMap<String, RoomMemberPublic>,
    epoch_secret: Zeroizing<[u8; 32]>,
    sender_chains: HashMap<String, SenderChain>,
    active_invites: HashMap<String, InviteCapability>,
    consumed_invites: HashSet<String>,
}

impl Drop for RoomSession {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

impl RoomSession {
    /// Creates a new disposable encrypted room with a fresh anonymous room-scoped identity.
    pub fn create(
        room_name: &str,
        display_name: Option<&str>,
        ttl_ms: u64,
        require_approval: bool,
        now_ms: u64,
    ) -> Result<(Self, RoomCommit, InviteCapability)> {
        let clamped_ttl = ttl_ms.clamp(MIN_ROOM_TTL_MS, MAX_ROOM_TTL_MS);
        let expires_at_ms = now_ms.saturating_add(clamped_ttl);
        let clean_room_name = sanitize_display_name(room_name)?;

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
            v: PROTOCOL_VERSION,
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
            key_wraps: Vec::new(),
            created_at_ms: now_ms,
            sig_b64: String::new(),
        };

        let transcript = canonical_commit_transcript(&commit);
        let transcript_hash = sha384(&transcript);
        let epoch_secret = hkdf_sha384::<32>(&*init_entropy, Some(&transcript_hash), EPOCH_DERIVE_INFO);
        let sig = local_identity.sign(&transcript, COMMIT_SIG_CTX)?;
        commit.sig_b64 = b64_encode(&sig);

        let mut members = BTreeMap::new();
        members.insert(host_member.member_id.clone(), host_member.clone());

        let mut sender_chains = HashMap::new();
        sender_chains.insert(
            host_member.member_id.clone(),
            SenderChain::derive(&epoch_secret, &transcript_hash, &host_member.member_id),
        );

        let invite = InviteCapability::generate(room_id, false, expires_at_ms)?;
        let mut active_invites = HashMap::new();
        active_invites.insert(invite.invite_id_hex(), invite.clone());

        let session = Self {
            room_id,
            routing_token,
            room_name: clean_room_name,
            host_member_id: local_identity.member_id().to_string(),
            require_approval,
            expires_at_ms,
            epoch: 1,
            transcript_hash,
            terminated: false,
            local_identity,
            local_prekey,
            members,
            epoch_secret,
            sender_chains,
            active_invites,
            consumed_invites: HashSet::new(),
        };

        Ok((session, commit, invite))
    }

    /// Generates an additional single-use or multi-use expiring invite capability (host only).
    pub fn create_invite(&mut self, single_use: bool, invite_ttl_ms: u64, now_ms: u64) -> Result<InviteCapability> {
        self.assert_active(now_ms)?;
        if !self.is_host() {
            return Err(CocoonError::Unauthorized(
                "only room host can mint new invitations".into(),
            ));
        }
        let exp = now_ms
            .saturating_add(invite_ttl_ms.max(MIN_ROOM_TTL_MS))
            .min(self.expires_at_ms);
        let cap = InviteCapability::generate(self.room_id, single_use, exp)?;
        self.active_invites.insert(cap.invite_id_hex(), cap.clone());
        Ok(cap)
    }

    /// Validates an invite ID on join (enforcing single-use & invite expiration).
    pub fn validate_and_consume_invite(&mut self, invite_id_hex: &str, now_ms: u64) -> Result<()> {
        self.assert_active(now_ms)?;
        if self.consumed_invites.contains(invite_id_hex) {
            return Err(CocoonError::ReplayDetected(
                "single-use invitation has already been consumed".into(),
            ));
        }
        let cap = self
            .active_invites
            .get(invite_id_hex)
            .ok_or_else(|| CocoonError::Unauthorized("unknown or revoked invitation".into()))?;
        if cap.expires_at_ms <= now_ms {
            self.active_invites.remove(invite_id_hex);
            return Err(CocoonError::ExpiredOrTerminated);
        }
        if cap.single_use {
            self.active_invites.remove(invite_id_hex);
            self.consumed_invites.insert(invite_id_hex.to_string());
        }
        Ok(())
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
        let invite = self
            .active_invites
            .get(&blob.invite_id_hex)
            .ok_or_else(|| CocoonError::Unauthorized("unknown or expired invite id".into()))?;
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
    /// and returns a signed `RoomCommit`. New joiner gets ONLY the new epoch secret (zero history).
    pub fn add_member(
        &mut self,
        joiner_pkg: &SignedKeyPackage,
        invite_id_hex: Option<&str>,
        now_ms: u64,
    ) -> Result<RoomCommit> {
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
        if let Some(inv_id) = invite_id_hex {
            self.validate_and_consume_invite(inv_id, now_ms)?;
        }

        let verified: VerifiedKeyPackage = joiner_pkg.verify(&self.room_id_hex(), now_ms)?;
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
            now_ms,
        )
    }

    /// Host cryptographically removes a member: advances epoch with fresh entropy and wraps the
    /// new epoch secret ONLY for remaining members. The removed member is cryptographically excluded.
    pub fn remove_member(&mut self, target_member_id: &str, now_ms: u64) -> Result<RoomCommit> {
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
            now_ms,
        )
    }

    /// Automatic or manual Post-Compromise Security (PCS) rekey across all active room members.
    pub fn rekey_room(&mut self, now_ms: u64) -> Result<RoomCommit> {
        self.assert_active(now_ms)?;
        let mut next_members = self.members.clone();
        let remaining_ttl = self.expires_at_ms.saturating_sub(now_ms).max(MIN_ROOM_TTL_MS);
        self.local_prekey = EphemeralPrekey::generate(now_ms, remaining_ttl)?;
        if let Some(me) = next_members.get_mut(self.local_identity.member_id()) {
            me.key_id = self.local_prekey.key_id;
            me.x25519_pub_b64 = b64_encode(&self.local_prekey.x25519.public_bytes());
            me.ml_kem_pub_b64 = b64_encode(self.local_prekey.ml_kem.public_key());
        }
        self.commit_epoch_transition(CommitAction::Rekey, next_members, now_ms)
    }

    /// Explicit room termination (host only): signs a termination commit and immediately wipes all keys.
    pub fn terminate_room(&mut self, now_ms: u64) -> Result<RoomCommit> {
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
            v: PROTOCOL_VERSION,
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
            key_wraps: Vec::new(),
            created_at_ms: now_ms,
            sig_b64: String::new(),
        };
        let transcript = canonical_commit_transcript(&commit);
        let sig = self.local_identity.sign(&transcript, COMMIT_SIG_CTX)?;
        commit.sig_b64 = b64_encode(&sig);
        self.epoch = next_epoch;
        self.terminated = true;
        self.wipe_secrets();
        Ok(commit)
    }

    fn commit_epoch_transition(
        &mut self,
        action: CommitAction,
        next_members: BTreeMap<String, RoomMemberPublic>,
        now_ms: u64,
    ) -> Result<RoomCommit> {
        let next_epoch = self.epoch + 1;
        let fresh_entropy = Zeroizing::new(random_bytes::<32>()?);
        let roster: Vec<RoomMemberPublic> = next_members.values().cloned().collect();

        // Derive fresh epoch secret mixing fresh CSPRNG entropy + previous epoch secret + previous transcript
        // (For removals, fresh_entropy is NOT encrypted to the removed member so even knowing old epoch_secret
        // cannot compute new_epoch_secret!)
        let mut ikm = Zeroizing::new(Vec::with_capacity(64));
        ikm.extend_from_slice(&*self.epoch_secret);
        ikm.extend_from_slice(&*fresh_entropy);
        let new_epoch_secret =
            hkdf_sha384::<32>(&ikm, Some(&self.transcript_hash), EPOCH_DERIVE_INFO);

        let mut key_wraps = Vec::with_capacity(roster.len());
        for m in &roster {
            if m.member_id == self.local_identity.member_id() {
                continue;
            }
            key_wraps.push(wrap_epoch_secret_for_member(
                m,
                &self.room_id,
                next_epoch,
                &new_epoch_secret,
            )?);
        }

        let mut commit = RoomCommit {
            v: PROTOCOL_VERSION,
            suite: SUITE_ID.to_string(),
            room_id_hex: self.room_id_hex(),
            room_name: self.room_name.clone(),
            host_member_id: self.host_member_id.clone(),
            committer_member_id: self.local_identity.member_id().to_string(),
            epoch: next_epoch,
            expires_at_ms: self.expires_at_ms,
            require_approval: self.require_approval,
            action,
            prev_transcript_hash_hex: hex::encode(self.transcript_hash),
            roster,
            key_wraps,
            created_at_ms: now_ms,
            sig_b64: String::new(),
        };

        let transcript = canonical_commit_transcript(&commit);
        let new_transcript_hash = sha384(&transcript);
        let sig = self.local_identity.sign(&transcript, COMMIT_SIG_CTX)?;
        commit.sig_b64 = b64_encode(&sig);

        // Commit state locally and zeroize old epoch keys & sender chains
        self.install_epoch(next_epoch, new_transcript_hash, new_epoch_secret, next_members);
        Ok(commit)
    }

    /// Applies an incoming signed `RoomCommit` for an existing room member.
    /// Verifies ML-DSA-87 signature from an authorized member, rejects stale/downgraded epochs,
    /// handles termination or local removal cleanly, and unwraps the new epoch secret.
    pub fn apply_commit(&mut self, commit: &RoomCommit, now_ms: u64) -> Result<()> {
        if self.terminated {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        if commit.v != PROTOCOL_VERSION || commit.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(
                "commit version or suite mismatch".into(),
            ));
        }
        if commit.room_id_hex != self.room_id_hex() {
            return Err(CocoonError::IdentityMismatch("commit room_id mismatch".into()));
        }
        if commit.epoch <= self.epoch {
            return Err(CocoonError::StaleEpoch {
                got: commit.epoch,
                current: self.epoch,
            });
        }
        if commit.prev_transcript_hash_hex != hex::encode(self.transcript_hash) {
            return Err(CocoonError::KeyConfirmationFailed);
        }

        // Verify committer authorization & ML-DSA-87 signature using current roster's pinned key
        let committer = self.members.get(&commit.committer_member_id).ok_or_else(|| {
            CocoonError::Unauthorized("commit signed by non-member".into())
        })?;
        match &commit.action {
            CommitAction::AddMember { .. }
            | CommitAction::RemoveMember { .. }
            | CommitAction::Terminate => {
                if !committer.is_host {
                    return Err(CocoonError::Unauthorized(
                        "administrative commit must be signed by room host".into(),
                    ));
                }
            }
            _ => {}
        }

        let committer_dsa_pub = b64_decode(&committer.dsa_pub_b64)?;
        let sig = b64_decode(&commit.sig_b64)?;
        let transcript = canonical_commit_transcript(commit);
        ml_dsa87_verify(&committer_dsa_pub, &transcript, COMMIT_SIG_CTX, &sig)?;

        if matches!(commit.action, CommitAction::Terminate) {
            self.epoch = commit.epoch;
            self.terminated = true;
            self.wipe_secrets();
            return Ok(());
        }

        if commit.expires_at_ms <= now_ms {
            self.terminated = true;
            self.wipe_secrets();
            return Err(CocoonError::ExpiredOrTerminated);
        }

        // Verify roster integrity & check whether local member is still present
        let mut next_members = BTreeMap::new();
        for m in &commit.roster {
            let dsa_pub = b64_decode(&m.dsa_pub_b64)?;
            if dsa_pub.len() != ML_DSA_87_PUB_BYTES || derive_member_id(&dsa_pub) != m.member_id {
                return Err(CocoonError::IdentityMismatch(
                    "roster member_id mismatch".into(),
                ));
            }
            // Pinning check: existing member's ML-DSA-87 identity key cannot silently mutate
            if let Some(prev) = self.members.get(&m.member_id) {
                if prev.dsa_pub_b64 != m.dsa_pub_b64 {
                    return Err(CocoonError::IdentityMismatch(format!(
                        "pinned ML-DSA-87 key changed for member {}",
                        m.member_id
                    )));
                }
            }
            next_members.insert(m.member_id.clone(), m.clone());
        }

        if !next_members.contains_key(self.local_identity.member_id()) {
            // We were cryptographically removed from the room -> wipe all state immediately
            self.terminated = true;
            self.wipe_secrets();
            return Err(CocoonError::Unauthorized(
                "removed from room by host".into(),
            ));
        }

        // Unwrap our hybrid KEM encrypted epoch secret
        let my_wrap = commit
            .key_wraps
            .iter()
            .find(|w| w.recipient_member_id == self.local_identity.member_id())
            .ok_or_else(|| {
                CocoonError::Unauthorized("commit does not include key wrap for local member".into())
            })?;
        let new_epoch_secret = unwrap_epoch_secret(
            my_wrap,
            &self.local_prekey,
            &self.room_id,
            commit.epoch,
            self.local_identity.member_id(),
        )?;

        let new_transcript_hash = sha384(&transcript);
        self.expires_at_ms = commit.expires_at_ms;
        self.install_epoch(commit.epoch, new_transcript_hash, new_epoch_secret, next_members);
        Ok(())
    }

    fn install_epoch(
        &mut self,
        new_epoch: u64,
        new_transcript_hash: [u8; 48],
        new_epoch_secret: Zeroizing<[u8; 32]>,
        next_members: BTreeMap<String, RoomMemberPublic>,
    ) {
        self.epoch_secret.zeroize();
        self.sender_chains.clear();

        let mut chains = HashMap::with_capacity(next_members.len());
        for member_id in next_members.keys() {
            chains.insert(
                member_id.clone(),
                SenderChain::derive(&new_epoch_secret, &new_transcript_hash, member_id),
            );
        }
        self.epoch = new_epoch;
        self.transcript_hash = new_transcript_hash;
        self.epoch_secret = new_epoch_secret;
        self.members = next_members;
        self.sender_chains = chains;
    }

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
            &self.room_id,
            &self.transcript_hash,
            self.epoch,
            &my_id,
            seq,
            self.expires_at_ms,
        );
        let ct = aead_encrypt(&msg_key, &nonce, &aad, &padded)?;

        Ok(RoomMessageEnvelope {
            v: PROTOCOL_VERSION,
            room_routing_token: self.routing_token.clone(),
            epoch: self.epoch,
            sender_member_id: my_id,
            seq,
            expires_at_ms: self.expires_at_ms,
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
        })
    }

    pub fn decrypt_message(
        &mut self,
        env: &RoomMessageEnvelope,
        now_ms: u64,
    ) -> Result<RoomAppPayload> {
        self.assert_active(now_ms)?;
        if env.v != PROTOCOL_VERSION {
            return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                "unsupported envelope version {}",
                env.v
            )));
        }
        if env.room_routing_token != self.routing_token {
            return Err(CocoonError::IdentityMismatch("wrong room routing token".into()));
        }
        if env.epoch < self.epoch {
            return Err(CocoonError::StaleEpoch {
                got: env.epoch,
                current: self.epoch,
            });
        }
        if env.epoch > self.epoch {
            return Err(CocoonError::StaleEpoch {
                got: env.epoch,
                current: self.epoch,
            });
        }
        if env.expires_at_ms != self.expires_at_ms || env.expires_at_ms <= now_ms {
            return Err(CocoonError::ExpiredOrTerminated);
        }
        if !self.members.contains_key(&env.sender_member_id) {
            return Err(CocoonError::Unauthorized(
                "sender is not an active member of this epoch".into(),
            ));
        }

        let nonce_raw = b64_decode(&env.nonce_b64)?;
        if nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid nonce length".into()));
        }
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);
        let ct = b64_decode(&env.ct_b64)?;

        let aad = room_msg_aad(
            &self.room_id,
            &self.transcript_hash,
            env.epoch,
            &env.sender_member_id,
            env.seq,
            env.expires_at_ms,
        );

        let chain = self
            .sender_chains
            .get_mut(&env.sender_member_id)
            .ok_or_else(|| CocoonError::Unauthorized("missing sender chain".into()))?;

        let pt_bytes = chain.decrypt_with(env.seq, |msg_key| {
            let padded = aead_decrypt(msg_key, &nonce, &aad, &ct)?;
            unpad_plaintext(&padded)
        })?;

        let payload: RoomAppPayload = serde_json::from_slice(&pt_bytes)
            .map_err(|_| CocoonError::MalformedInput("invalid room message payload JSON".into()))?;

        if let RoomAppPayload::Rename { ref display_name, .. } = payload {
            if let Ok(clean) = sanitize_display_name(display_name) {
                if let Some(m) = self.members.get_mut(&env.sender_member_id) {
                    m.display_name = clean;
                }
            }
        }
        Ok(payload)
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

    fn wipe_secrets(&mut self) {
        self.epoch_secret.zeroize();
        self.sender_chains.clear();
        self.active_invites.clear();
    }

    fn assert_active(&mut self, now_ms: u64) -> Result<()> {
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
        RoomSnapshot {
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
            members: self.members.values().cloned().collect(),
            active_invites: self.active_invites.len(),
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
    /// Completes joining the room upon receiving the host's signed `RoomCommit` containing our
    /// hybrid-KEM-wrapped epoch secret.
    pub fn complete_join(self, commit: &RoomCommit, now_ms: u64) -> Result<RoomSession> {
        if commit.v != PROTOCOL_VERSION || commit.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(
                "welcome commit version/suite mismatch".into(),
            ));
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
        let sig = b64_decode(&commit.sig_b64)?;
        let transcript = canonical_commit_transcript(commit);
        ml_dsa87_verify(&host_dsa_pub, &transcript, COMMIT_SIG_CTX, &sig)?;

        let my_wrap = commit
            .key_wraps
            .iter()
            .find(|w| w.recipient_member_id == self.identity.member_id())
            .ok_or_else(|| {
                CocoonError::Unauthorized("welcome commit missing key wrap for joiner".into())
            })?;
        let epoch_secret = unwrap_epoch_secret(
            my_wrap,
            &self.prekey,
            &self.invite.room_id,
            commit.epoch,
            self.identity.member_id(),
        )?;

        let mut members = BTreeMap::new();
        for m in &commit.roster {
            let dsa_pub = b64_decode(&m.dsa_pub_b64)?;
            if dsa_pub.len() != ML_DSA_87_PUB_BYTES || derive_member_id(&dsa_pub) != m.member_id {
                return Err(CocoonError::IdentityMismatch(
                    "roster member_id mismatch".into(),
                ));
            }
            members.insert(m.member_id.clone(), m.clone());
        }

        let transcript_hash = sha384(&transcript);
        let mut sender_chains = HashMap::with_capacity(members.len());
        for id in members.keys() {
            sender_chains.insert(
                id.clone(),
                SenderChain::derive(&epoch_secret, &transcript_hash, id),
            );
        }

        Ok(RoomSession {
            room_id: self.invite.room_id,
            routing_token: derive_room_routing_token(&self.invite.room_id),
            room_name: commit.room_name.clone(),
            host_member_id: commit.host_member_id.clone(),
            require_approval: commit.require_approval,
            expires_at_ms: commit.expires_at_ms,
            epoch: commit.epoch,
            transcript_hash,
            terminated: false,
            local_identity: self.identity,
            local_prekey: self.prekey,
            members,
            epoch_secret,
            sender_chains,
            active_invites: HashMap::new(),
            consumed_invites: HashSet::new(),
        })
    }
}
