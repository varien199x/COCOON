//! Triple Ratchet Protocol (Symmetric + X25519 DH + Sparse Post-Quantum ML-KEM-1024)
//!
//! Inspired by Signal's Double Ratchet + Sparse Post-Quantum Ratchet (SPQR) / Triple Ratchet:
//! 1. **Initial Handshake**: Authenticated with ML-DSA-87 over canonical transcript binding
//!    version, suite, session_id, both member IDs, both ML-DSA-87 pubkeys, and ephemeral
//!    X25519 + ML-KEM-1024 keys. Includes explicit HMAC-SHA-384 key confirmation and
//!    deterministic tie-breaking for simultaneous handshakes.
//! 2. **Per-Message Symmetric Ratchet**: HKDF-SHA-384 advances chain key on every message and
//!    immediately zeroizes spent keys.
//! 3. **Per-Turn Classical DH Ratchet**: Every turn attaches a fresh X25519 ratchet public key
//!    providing immediate classical FS and PCS.
//! 4. **Automatic Sparse Post-Quantum Ratchet**: Every `PQ_REKEY_TURN_INTERVAL` turns (or when
//!    manually triggered), a peer advertises a fresh ephemeral ML-KEM-1024 encapsulation key in
//!    the authenticated header; the peer encapsulates on its reply and both mix the fresh
//!    ML-KEM-1024 shared secret into the root key, zeroizing the old decapsulation key.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{EphemeralPrekey, IdentityKeypair, SignedKeyPackage};
use crate::padding::{pad_plaintext, unpad_plaintext};
use crate::primitives::{
    aead_decrypt, aead_encrypt, b64_decode, b64_encode, hkdf_sha384, hmac_sha384,
    hybrid_decapsulate, hybrid_encapsulate, ml_dsa87_verify, ml_kem1024_encapsulate,
    random_bytes, verify_hmac_sha384, MlKemKeypair, TranscriptBuilder, X25519Keypair,
    ML_DSA_87_PUB_BYTES, ML_KEM_1024_CT_BYTES, ML_KEM_1024_PUB_BYTES, X25519_KEY_BYTES,
    XCHACHA_NONCE_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION, SUITE_ID};

pub const MAX_SKIP_PER_CHAIN: u32 = 64;
pub const MAX_TOTAL_SKIPPED_KEYS: usize = 256;
pub const PQ_REKEY_TURN_INTERVAL: u32 = 6;

const HANDSHAKE_SIG_CTX: &[u8] = b"cocoon/v4/triple-ratchet-hs";
const INFO_INIT_ROOT: &[u8] = b"cocoon/v4/ratchet/init-root";
const INFO_KEY_CONFIRM: &[u8] = b"cocoon/v4/ratchet/key-confirm";
const INFO_DH_STEP: &[u8] = b"cocoon/v4/ratchet/dh-step";
const INFO_PQ_STEP: &[u8] = b"cocoon/v4/ratchet/pq-step";
const INFO_CHAIN_NEXT: &[u8] = b"cocoon/v4/ratchet/chain-next";
const INFO_MSG_KEY: &[u8] = b"cocoon/v4/ratchet/msg-key";
const AAD_DOMAIN: &[u8] = b"cocoon/v4/ratchet-msg-aad";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeInit {
    pub v: u16,
    pub suite: String,
    pub session_id: String,
    pub initiator_id: String,
    pub responder_id: String,
    pub target_prekey_id: u64,
    pub initiator_dsa_pub_b64: String,
    pub responder_dsa_pub_b64: String,
    pub ephemeral_x25519_pub_b64: String,
    pub ml_kem_ct_b64: String,
    pub initiator_ratchet_x25519_pub_b64: String,
    pub initiator_next_pq_ek_b64: String,
    pub confirmation_mac_b64: String,
    pub created_at_ms: u64,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeAck {
    pub v: u16,
    pub suite: String,
    pub session_id: String,
    pub responder_id: String,
    pub initiator_id: String,
    pub responder_ratchet_x25519_pub_b64: String,
    pub ml_kem_reply_ct_b64: String,
    pub confirmation_mac_b64: String,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetHeader {
    pub v: u16,
    pub session_id: String,
    pub sender_id: String,
    pub dh_pub_b64: String,
    pub pn: u32,
    pub n: u32,
    pub pq_epoch: u64,
    /// Optional sparse PQ encapsulation key advertised for the peer's next PQ ratchet step
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_pq_ek_b64: Option<String>,
    /// Optional ML-KEM-1024 ciphertext advancing `pq_epoch`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_ct_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetMessage {
    pub header: RatchetHeader,
    pub nonce_b64: String,
    pub ct_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetStateSnapshot {
    pub session_id: String,
    pub local_id: String,
    pub peer_id: String,
    pub confirmed: bool,
    pub pq_epoch: u64,
    pub dh_turns: u32,
    pub send_n: u32,
    pub recv_n: u32,
    pub skipped_buffered: usize,
}

fn kdf_rk(root_key: &[u8; 32], input: &[u8], info: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let okm = hkdf_sha384::<64>(input, Some(root_key), info);
    let mut new_rk = Zeroizing::new([0u8; 32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    new_rk.copy_from_slice(&okm[..32]);
    chain.copy_from_slice(&okm[32..64]);
    (new_rk, chain)
}

fn kdf_rk_only(root_key: &[u8; 32], input: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    hkdf_sha384::<32>(input, Some(root_key), info)
}

fn kdf_ck(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let next_ck = hkdf_sha384::<32>(chain_key, None, INFO_CHAIN_NEXT);
    let msg_key = hkdf_sha384::<32>(chain_key, None, INFO_MSG_KEY);
    (next_ck, msg_key)
}

#[allow(clippy::too_many_arguments)]
fn build_hs_init_transcript(
    v: u16,
    suite: &str,
    session_id: &str,
    initiator_id: &str,
    responder_id: &str,
    target_prekey_id: u64,
    initiator_dsa_pub: &[u8],
    responder_dsa_pub: &[u8],
    eph_x25519: &[u8; 32],
    ml_kem_ct: &[u8],
    init_ratchet_pub: &[u8; 32],
    init_next_pq_ek: &[u8],
    created_at_ms: u64,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(HANDSHAKE_SIG_CTX);
    tb.push_u16(v)
        .push_str(suite)
        .push_str(session_id)
        .push_str(initiator_id)
        .push_str(responder_id)
        .push_u64(target_prekey_id)
        .push_bytes(initiator_dsa_pub)
        .push_bytes(responder_dsa_pub)
        .push_bytes(eph_x25519)
        .push_bytes(ml_kem_ct)
        .push_bytes(init_ratchet_pub)
        .push_bytes(init_next_pq_ek)
        .push_u64(created_at_ms);
    tb.into_bytes()
}

fn build_hs_ack_transcript(
    v: u16,
    suite: &str,
    session_id: &str,
    responder_id: &str,
    initiator_id: &str,
    init_transcript_hash: &[u8; 48],
    resp_ratchet_pub: &[u8; 32],
    ml_kem_reply_ct: &[u8],
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(b"cocoon/v4/triple-ratchet-ack");
    tb.push_u16(v)
        .push_str(suite)
        .push_str(session_id)
        .push_str(responder_id)
        .push_str(initiator_id)
        .push_bytes(init_transcript_hash)
        .push_bytes(resp_ratchet_pub)
        .push_bytes(ml_kem_reply_ct);
    tb.into_bytes()
}

fn build_message_aad(
    header: &RatchetHeader,
    transcript_hash: &[u8; 48],
    dh_pub: &[u8; 32],
    next_pq_ek: Option<&[u8]>,
    pq_ct: Option<&[u8]>,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(AAD_DOMAIN);
    tb.push_u16(header.v)
        .push_str(SUITE_ID)
        .push_str(&header.session_id)
        .push_str(&header.sender_id)
        .push_bytes(transcript_hash)
        .push_bytes(dh_pub)
        .push_u32(header.pn)
        .push_u32(header.n)
        .push_u64(header.pq_epoch)
        .push_bytes(next_pq_ek.unwrap_or(&[]))
        .push_bytes(pq_ct.unwrap_or(&[]));
    tb.into_bytes()
}

/// Deterministic tie-breaker for simultaneous handshake initiation between two peers.
/// Returns `true` if `local_id` wins initiation priority over `peer_id`.
pub fn simultaneous_init_local_wins(local_id: &str, peer_id: &str) -> bool {
    local_id < peer_id
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SkippedKeyEntry {
    key: [u8; 32],
}

pub struct TripleRatchetSession {
    session_id: String,
    local_id: String,
    peer_id: String,
    peer_dsa_pub: Vec<u8>,
    transcript_hash: [u8; 48],
    confirmed: bool,

    root_key: Zeroizing<[u8; 32]>,
    send_chain: Option<Zeroizing<[u8; 32]>>,
    recv_chain: Option<Zeroizing<[u8; 32]>>,

    dh_self: X25519Keypair,
    dh_peer: Option<[u8; 32]>,

    /// Local ephemeral ML-KEM-1024 keypair awaiting peer's PQ ciphertext
    pending_local_pq: Option<MlKemKeypair>,
    /// Whether we need to advertise `pending_local_pq` on our next outbound message
    advertise_local_pq: bool,
    /// Peer's advertised ML-KEM-1024 encapsulation key awaiting our encapsulation
    pending_peer_pq_ek: Option<Vec<u8>>,
    /// True after receiving a new peer DH key so the next `encrypt()` advances DH (+ optional PQ) cleanly in lockstep
    need_send_ratchet: bool,

    pq_epoch: u64,
    dh_turns: u32,
    turns_since_pq: u32,
    send_n: u32,
    recv_n: u32,
    prev_send_n: u32,

    skipped_keys: BTreeMap<([u8; 32], u32), SkippedKeyEntry>,
    seen_messages: HashSet<([u8; 32], u32)>,
    destroyed: bool,
}

impl Drop for TripleRatchetSession {
    fn drop(&mut self) {
        self.destroy();
    }
}

impl TripleRatchetSession {
    /// Initiator creates an authenticated mutual-PQ handshake toward `peer_pkg`.
    pub fn initiate(
        local_identity: &IdentityKeypair,
        peer_pkg: &SignedKeyPackage,
        scope_id: &str,
        now_ms: u64,
    ) -> Result<(Self, HandshakeInit)> {
        let verified_peer = peer_pkg.verify(scope_id, now_ms)?;
        if verified_peer.member_id == local_identity.member_id() {
            return Err(CocoonError::MalformedInput(
                "cannot initiate session with self".into(),
            ));
        }

        let session_id = hex::encode(random_bytes::<16>()?);
        let enc = hybrid_encapsulate(&verified_peer.x25519_pub, &verified_peer.ml_kem_pub)?;
        let dh_self = X25519Keypair::generate()?;
        let pending_local_pq = MlKemKeypair::generate()?;

        let transcript = build_hs_init_transcript(
            PROTOCOL_VERSION,
            SUITE_ID,
            &session_id,
            local_identity.member_id(),
            &verified_peer.member_id,
            verified_peer.key_id,
            local_identity.dsa_public_key(),
            &verified_peer.dsa_pub,
            &enc.ephemeral_x25519_pub,
            &enc.ml_kem_ciphertext,
            &dh_self.public_bytes(),
            pending_local_pq.public_key(),
            now_ms,
        );
        let transcript_hash = crate::primitives::sha384(&transcript);

        let root_key = hkdf_sha384::<32>(&*enc.shared_secret, Some(&transcript_hash), INFO_INIT_ROOT);
        let confirm_key = hkdf_sha384::<32>(&*root_key, Some(&transcript_hash), INFO_KEY_CONFIRM);
        let confirm_mac = hmac_sha384(&*confirm_key, &transcript_hash);
        let sig = local_identity.sign(&transcript, HANDSHAKE_SIG_CTX)?;

        // Derive initial send chain so initiator can also send 0-RTT messages if desired;
        // once HandshakeAck arrives, responder's DH + ML-KEM-1024 reply advances root_key & confirms.
        let (root_after_init, send_chain) = kdf_rk(
            &root_key,
            &*dh_self.dh(&verified_peer.x25519_pub)?,
            INFO_DH_STEP,
        );

        let hs_init = HandshakeInit {
            v: PROTOCOL_VERSION,
            suite: SUITE_ID.to_string(),
            session_id: session_id.clone(),
            initiator_id: local_identity.member_id().to_string(),
            responder_id: verified_peer.member_id.clone(),
            target_prekey_id: verified_peer.key_id,
            initiator_dsa_pub_b64: b64_encode(local_identity.dsa_public_key()),
            responder_dsa_pub_b64: b64_encode(&verified_peer.dsa_pub),
            ephemeral_x25519_pub_b64: b64_encode(&enc.ephemeral_x25519_pub),
            ml_kem_ct_b64: b64_encode(&enc.ml_kem_ciphertext),
            initiator_ratchet_x25519_pub_b64: b64_encode(&dh_self.public_bytes()),
            initiator_next_pq_ek_b64: b64_encode(pending_local_pq.public_key()),
            confirmation_mac_b64: b64_encode(&confirm_mac),
            created_at_ms: now_ms,
            sig_b64: b64_encode(&sig),
        };

        let session = Self {
            session_id,
            local_id: local_identity.member_id().to_string(),
            peer_id: verified_peer.member_id,
            peer_dsa_pub: verified_peer.dsa_pub,
            transcript_hash,
            confirmed: false,
            root_key: root_after_init,
            send_chain: Some(send_chain),
            recv_chain: None,
            dh_self,
            dh_peer: Some(verified_peer.x25519_pub),
            pending_local_pq: Some(pending_local_pq),
            advertise_local_pq: false,
            pending_peer_pq_ek: None,
            need_send_ratchet: false,
            pq_epoch: 1,
            dh_turns: 1,
            turns_since_pq: 0,
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            skipped_keys: BTreeMap::new(),
            seen_messages: HashSet::new(),
            destroyed: false,
        };

        Ok((session, hs_init))
    }

    /// Responder verifies `HandshakeInit` (including ML-DSA-87 signature, pinned peer identity if any,
    /// and HMAC key confirmation), performs mutual ML-KEM-1024 encapsulation to initiator's fresh PQ key,
    /// and returns an authenticated `HandshakeAck`.
    pub fn accept(
        local_identity: &IdentityKeypair,
        local_prekey: &EphemeralPrekey,
        init: &HandshakeInit,
        pinned_peer_dsa_pub: Option<&[u8]>,
    ) -> Result<(Self, HandshakeAck)> {
        if init.v != PROTOCOL_VERSION || init.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                "unsupported handshake v={} suite={}",
                init.v, init.suite
            )));
        }
        if init.responder_id != local_identity.member_id() {
            return Err(CocoonError::IdentityMismatch(
                "handshake not addressed to local identity".into(),
            ));
        }
        if init.target_prekey_id != local_prekey.key_id {
            return Err(CocoonError::InvalidKey(
                "handshake targets unknown or rotated ephemeral prekey".into(),
            ));
        }

        let init_dsa_pub = b64_decode(&init.initiator_dsa_pub_b64)?;
        let resp_dsa_pub = b64_decode(&init.responder_dsa_pub_b64)?;
        let eph_x25519_raw = b64_decode(&init.ephemeral_x25519_pub_b64)?;
        let ml_kem_ct = b64_decode(&init.ml_kem_ct_b64)?;
        let init_ratchet_raw = b64_decode(&init.initiator_ratchet_x25519_pub_b64)?;
        let init_next_pq_ek = b64_decode(&init.initiator_next_pq_ek_b64)?;
        let confirm_mac = b64_decode(&init.confirmation_mac_b64)?;
        let sig = b64_decode(&init.sig_b64)?;

        if init_dsa_pub.len() != ML_DSA_87_PUB_BYTES
            || resp_dsa_pub != local_identity.dsa_public_key()
            || eph_x25519_raw.len() != X25519_KEY_BYTES
            || ml_kem_ct.len() != ML_KEM_1024_CT_BYTES
            || init_ratchet_raw.len() != X25519_KEY_BYTES
            || init_next_pq_ek.len() != ML_KEM_1024_PUB_BYTES
        {
            return Err(CocoonError::InvalidKey(
                "handshake contains malformed key or ciphertext lengths".into(),
            ));
        }

        if crate::identity::derive_member_id(&init_dsa_pub) != init.initiator_id {
            return Err(CocoonError::IdentityMismatch(
                "initiator_id does not match ML-DSA-87 public key".into(),
            ));
        }

        if let Some(pinned) = pinned_peer_dsa_pub {
            if !crate::primitives::ct_eq(pinned, &init_dsa_pub) {
                return Err(CocoonError::IdentityMismatch(
                    "peer ML-DSA-87 identity key changed from pinned value".into(),
                ));
            }
        }

        let mut eph_x25519 = [0u8; 32];
        eph_x25519.copy_from_slice(&eph_x25519_raw);
        let mut init_ratchet_pub = [0u8; 32];
        init_ratchet_pub.copy_from_slice(&init_ratchet_raw);

        let transcript = build_hs_init_transcript(
            init.v,
            &init.suite,
            &init.session_id,
            &init.initiator_id,
            &init.responder_id,
            init.target_prekey_id,
            &init_dsa_pub,
            &resp_dsa_pub,
            &eph_x25519,
            &ml_kem_ct,
            &init_ratchet_pub,
            &init_next_pq_ek,
            init.created_at_ms,
        );
        ml_dsa87_verify(&init_dsa_pub, &transcript, HANDSHAKE_SIG_CTX, &sig)?;
        let transcript_hash = crate::primitives::sha384(&transcript);

        let ss = hybrid_decapsulate(
            &eph_x25519,
            &ml_kem_ct,
            &local_prekey.x25519,
            &local_prekey.ml_kem,
        )?;
        let root_key = hkdf_sha384::<32>(&*ss, Some(&transcript_hash), INFO_INIT_ROOT);
        let confirm_key = hkdf_sha384::<32>(&*root_key, Some(&transcript_hash), INFO_KEY_CONFIRM);
        if !verify_hmac_sha384(&*confirm_key, &transcript_hash, &confirm_mac) {
            return Err(CocoonError::KeyConfirmationFailed);
        }

        // Match initiator's 0-RTT receive chain before advancing with responder's fresh DH + PQ
        let (root_after_init, recv_chain) = kdf_rk(
            &root_key,
            &*local_prekey.x25519.dh(&init_ratchet_pub)?,
            INFO_DH_STEP,
        );

        // Responder immediately contributes fresh ephemeral X25519 AND encapsulates to initiator's PQ key!
        let (pq_reply_ct, pq_reply_ss) = ml_kem1024_encapsulate(&init_next_pq_ek)?;
        let root_after_pq = kdf_rk_only(&root_after_init, &*pq_reply_ss, INFO_PQ_STEP);
        let dh_self = X25519Keypair::generate()?;
        let (root_final, send_chain) = kdf_rk(
            &root_after_pq,
            &*dh_self.dh(&init_ratchet_pub)?,
            INFO_DH_STEP,
        );

        let ack_transcript = build_hs_ack_transcript(
            PROTOCOL_VERSION,
            SUITE_ID,
            &init.session_id,
            local_identity.member_id(),
            &init.initiator_id,
            &transcript_hash,
            &dh_self.public_bytes(),
            &pq_reply_ct,
        );
        let ack_hash = crate::primitives::sha384(&ack_transcript);
        let ack_confirm_key = hkdf_sha384::<32>(&*root_final, Some(&ack_hash), INFO_KEY_CONFIRM);
        let ack_mac = hmac_sha384(&*ack_confirm_key, &ack_hash);
        let ack_sig = local_identity.sign(&ack_transcript, HANDSHAKE_SIG_CTX)?;

        let ack = HandshakeAck {
            v: PROTOCOL_VERSION,
            suite: SUITE_ID.to_string(),
            session_id: init.session_id.clone(),
            responder_id: local_identity.member_id().to_string(),
            initiator_id: init.initiator_id.clone(),
            responder_ratchet_x25519_pub_b64: b64_encode(&dh_self.public_bytes()),
            ml_kem_reply_ct_b64: b64_encode(&pq_reply_ct),
            confirmation_mac_b64: b64_encode(&ack_mac),
            sig_b64: b64_encode(&ack_sig),
        };

        let session = Self {
            session_id: init.session_id.clone(),
            local_id: local_identity.member_id().to_string(),
            peer_id: init.initiator_id.clone(),
            peer_dsa_pub: init_dsa_pub,
            transcript_hash,
            confirmed: true,
            root_key: root_final,
            send_chain: Some(send_chain),
            recv_chain: Some(recv_chain),
            dh_self,
            dh_peer: Some(init_ratchet_pub),
            pending_local_pq: None,
            advertise_local_pq: false,
            pending_peer_pq_ek: None,
            need_send_ratchet: false,
            pq_epoch: 2,
            dh_turns: 2,
            turns_since_pq: 0,
            send_n: 0,
            recv_n: 0,
            prev_send_n: 0,
            skipped_keys: BTreeMap::new(),
            seen_messages: HashSet::new(),
            destroyed: false,
        };

        Ok((session, ack))
    }

    /// Initiator verifies responder's `HandshakeAck`, decapsulates the mutual ML-KEM-1024 reply,
    /// verifies authenticated key confirmation, and marks the session confirmed.
    pub fn process_ack(&mut self, ack: &HandshakeAck) -> Result<()> {
        self.assert_alive()?;
        if ack.v != PROTOCOL_VERSION || ack.suite != SUITE_ID {
            return Err(CocoonError::DowngradeOrVersionMismatch(
                "handshake ack version or suite mismatch".into(),
            ));
        }
        if ack.session_id != self.session_id
            || ack.responder_id != self.peer_id
            || ack.initiator_id != self.local_id
        {
            return Err(CocoonError::IdentityMismatch(
                "handshake ack routing or session mismatch".into(),
            ));
        }
        if self.confirmed {
            return Err(CocoonError::ReplayDetected(
                "handshake ack already processed".into(),
            ));
        }

        let resp_ratchet_raw = b64_decode(&ack.responder_ratchet_x25519_pub_b64)?;
        let ml_kem_reply_ct = b64_decode(&ack.ml_kem_reply_ct_b64)?;
        let ack_mac = b64_decode(&ack.confirmation_mac_b64)?;
        let sig = b64_decode(&ack.sig_b64)?;

        if resp_ratchet_raw.len() != X25519_KEY_BYTES
            || ml_kem_reply_ct.len() != ML_KEM_1024_CT_BYTES
        {
            return Err(CocoonError::InvalidKey(
                "malformed handshake ack key lengths".into(),
            ));
        }
        let mut resp_ratchet_pub = [0u8; 32];
        resp_ratchet_pub.copy_from_slice(&resp_ratchet_raw);

        let ack_transcript = build_hs_ack_transcript(
            ack.v,
            &ack.suite,
            &ack.session_id,
            &ack.responder_id,
            &ack.initiator_id,
            &self.transcript_hash,
            &resp_ratchet_pub,
            &ml_kem_reply_ct,
        );
        ml_dsa87_verify(&self.peer_dsa_pub, &ack_transcript, HANDSHAKE_SIG_CTX, &sig)?;
        let ack_hash = crate::primitives::sha384(&ack_transcript);

        let pending_pq = self
            .pending_local_pq
            .as_ref()
            .ok_or_else(|| CocoonError::InvalidKey("missing pending local PQ key".into()))?;
        let pq_ss = pending_pq.decapsulate(&ml_kem_reply_ct)?;

        let root_after_pq = kdf_rk_only(&self.root_key, &*pq_ss, INFO_PQ_STEP);
        let (root_final, recv_chain) = kdf_rk(
            &root_after_pq,
            &*self.dh_self.dh(&resp_ratchet_pub)?,
            INFO_DH_STEP,
        );

        let ack_confirm_key = hkdf_sha384::<32>(&*root_final, Some(&ack_hash), INFO_KEY_CONFIRM);
        if !verify_hmac_sha384(&*ack_confirm_key, &ack_hash, &ack_mac) {
            return Err(CocoonError::KeyConfirmationFailed);
        }

        // Key confirmation verified -> commit mutual PQ ratchet state & zeroize spent PQ secret.
        // `need_send_ratchet = true` ensures our next outbound message performs the fresh DH step
        // from the exact same `root_final` the responder holds.
        self.pending_local_pq = None;
        self.dh_peer = Some(resp_ratchet_pub);
        self.root_key = root_final;
        self.recv_chain = Some(recv_chain);
        self.send_chain = None;
        self.recv_n = 0;
        self.need_send_ratchet = true;
        self.pq_epoch = 2;
        self.dh_turns = 2;
        self.confirmed = true;
        Ok(())
    }

    pub fn trigger_pq_rekey(&mut self) -> Result<()> {
        self.assert_alive()?;
        if self.pending_local_pq.is_none() {
            self.pending_local_pq = Some(MlKemKeypair::generate()?);
            self.advertise_local_pq = true;
        }
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage> {
        self.assert_alive()?;

        // Lazy DH (+ optional Sparse PQ) send-ratchet step in exact lockstep with peer's root_key
        let mut pq_ct_bytes: Option<Vec<u8>> = None;
        let has_peer_pq = self.pending_peer_pq_ek.is_some();
        if self.need_send_ratchet || has_peer_pq {
            let mut working_root = Zeroizing::new(*self.root_key);
            if let Some(peer_ek) = self.pending_peer_pq_ek.take() {
                let (ct, pq_ss) = ml_kem1024_encapsulate(&peer_ek)?;
                working_root = kdf_rk_only(&working_root, &*pq_ss, INFO_PQ_STEP);
                self.pq_epoch += 1;
                self.turns_since_pq = 0;
                pq_ct_bytes = Some(ct);
            }
            let dh_peer = self
                .dh_peer
                .ok_or_else(|| CocoonError::InvalidKey("missing peer DH key".into()))?;
            let new_dh = X25519Keypair::generate()?;
            let (root_next, send_chain) =
                kdf_rk(&working_root, &*new_dh.dh(&dh_peer)?, INFO_DH_STEP);
            self.prev_send_n = self.send_n;
            self.send_n = 0;
            self.dh_self = new_dh;
            self.root_key = root_next;
            self.send_chain = Some(send_chain);
            self.dh_turns += 1;
            self.need_send_ratchet = false;
        }
        if pq_ct_bytes.is_none()
            && self.turns_since_pq >= PQ_REKEY_TURN_INTERVAL
            && self.pending_local_pq.is_none()
        {
            // Automatically initiate sparse PQ rekey without interrupting conversation
            self.pending_local_pq = Some(MlKemKeypair::generate()?);
            self.advertise_local_pq = true;
        }

        let next_pq_ek_bytes = if self.advertise_local_pq {
            self.advertise_local_pq = false;
            self.pending_local_pq
                .as_ref()
                .map(|kp| kp.public_key().to_vec())
        } else {
            None
        };

        let send_chain = self
            .send_chain
            .as_ref()
            .ok_or_else(|| CocoonError::MalformedInput("send chain uninitialized".into()))?;
        let (next_chain, msg_key) = kdf_ck(send_chain);
        let n = self.send_n;
        let dh_pub = self.dh_self.public_bytes();

        let header = RatchetHeader {
            v: PROTOCOL_VERSION,
            session_id: self.session_id.clone(),
            sender_id: self.local_id.clone(),
            dh_pub_b64: b64_encode(&dh_pub),
            pn: self.prev_send_n,
            n,
            pq_epoch: self.pq_epoch,
            next_pq_ek_b64: next_pq_ek_bytes.as_deref().map(b64_encode),
            pq_ct_b64: pq_ct_bytes.as_deref().map(b64_encode),
        };

        let aad = build_message_aad(
            &header,
            &self.transcript_hash,
            &dh_pub,
            next_pq_ek_bytes.as_deref(),
            pq_ct_bytes.as_deref(),
        );
        let padded = pad_plaintext(plaintext)?;
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let ct = aead_encrypt(&msg_key, &nonce, &aad, &padded)?;

        self.send_chain = Some(next_chain);
        self.send_n = self.send_n.checked_add(1).ok_or_else(|| {
            CocoonError::MalformedInput("sequence counter exhausted".into())
        })?;

        Ok(RatchetMessage {
            header,
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
        })
    }

    pub fn decrypt(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>> {
        self.assert_alive()?;
        let header = &msg.header;
        if header.v != PROTOCOL_VERSION {
            return Err(CocoonError::DowngradeOrVersionMismatch(format!(
                "unsupported message version {}",
                header.v
            )));
        }
        if header.session_id != self.session_id || header.sender_id != self.peer_id {
            return Err(CocoonError::IdentityMismatch(
                "message session_id or sender_id mismatch".into(),
            ));
        }

        let dh_pub_raw = b64_decode(&header.dh_pub_b64)?;
        if dh_pub_raw.len() != X25519_KEY_BYTES {
            return Err(CocoonError::InvalidKey("invalid header dh_pub".into()));
        }
        let mut dh_pub = [0u8; 32];
        dh_pub.copy_from_slice(&dh_pub_raw);

        let next_pq_ek = match &header.next_pq_ek_b64 {
            Some(s) => {
                let b = b64_decode(s)?;
                if b.len() != ML_KEM_1024_PUB_BYTES {
                    return Err(CocoonError::InvalidKey("invalid next_pq_ek length".into()));
                }
                Some(b)
            }
            None => None,
        };
        let pq_ct = match &header.pq_ct_b64 {
            Some(s) => {
                let b = b64_decode(s)?;
                if b.len() != ML_KEM_1024_CT_BYTES {
                    return Err(CocoonError::InvalidKey("invalid pq_ct length".into()));
                }
                Some(b)
            }
            None => None,
        };

        let nonce_raw = b64_decode(&msg.nonce_b64)?;
        if nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid nonce length".into()));
        }
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);
        let ct = b64_decode(&msg.ct_b64)?;

        let aad = build_message_aad(
            header,
            &self.transcript_hash,
            &dh_pub,
            next_pq_ek.as_deref(),
            pq_ct.as_deref(),
        );

        let msg_tag = (dh_pub, header.n);
        if self.seen_messages.contains(&msg_tag) {
            return Err(CocoonError::ReplayDetected(format!(
                "duplicate ratchet message n={}",
                header.n
            )));
        }

        // Case 1: Out-of-order message whose key is already buffered in skipped_keys
        if let Some(entry) = self.skipped_keys.get(&msg_tag) {
            let padded = aead_decrypt(&entry.key, &nonce, &aad, &ct)?;
            let pt = unpad_plaintext(&padded)?;
            self.skipped_keys.remove(&msg_tag);
            self.seen_messages.insert(msg_tag);
            return Ok(pt);
        }

        let is_new_dh = self.dh_peer != Some(dh_pub);

        // Speculatively compute candidate state so tampered/spoofed packets NEVER mutate state
        if is_new_dh {
            if header.pq_epoch < self.pq_epoch {
                return Err(CocoonError::StaleEpoch {
                    got: header.pq_epoch,
                    current: self.pq_epoch,
                });
            }

            // Collect skipped keys from previous receiving chain (bounded)
            let mut new_skipped: Vec<(([u8; 32], u32), [u8; 32])> = Vec::new();
            if let (Some(prev_peer_dh), Some(prev_recv_chain)) = (self.dh_peer, &self.recv_chain) {
                if header.pn > self.recv_n {
                    let delta = header.pn - self.recv_n;
                    if delta > MAX_SKIP_PER_CHAIN {
                        return Err(CocoonError::OutOfWindow {
                            seq: header.pn,
                            next_expected: self.recv_n,
                            max_skip: MAX_SKIP_PER_CHAIN,
                        });
                    }
                    let mut cursor = Zeroizing::new(**prev_recv_chain);
                    for seq in self.recv_n..header.pn {
                        let (next_c, mk) = kdf_ck(&cursor);
                        cursor = next_c;
                        new_skipped.push(((prev_peer_dh, seq), *mk));
                    }
                }
            }

            // Optional PQ ratchet step if peer attached a ciphertext for our pending_local_pq
            let mut working_root = Zeroizing::new(*self.root_key);
            let mut next_pq_epoch = self.pq_epoch;
            let mut consumed_local_pq = false;
            if let Some(ref ct_bytes) = pq_ct {
                let local_pq = self.pending_local_pq.as_ref().ok_or_else(|| {
                    CocoonError::InvalidKey("received unexpected pq_ct without pending PQ key".into())
                })?;
                let pq_ss = local_pq.decapsulate(ct_bytes)?;
                working_root = kdf_rk_only(&working_root, &*pq_ss, INFO_PQ_STEP);
                next_pq_epoch += 1;
                consumed_local_pq = true;
            }
            if header.pq_epoch != next_pq_epoch {
                return Err(CocoonError::StaleEpoch {
                    got: header.pq_epoch,
                    current: next_pq_epoch,
                });
            }

            // Classical DH ratchet step
            let (root_after_recv, recv_chain_start) =
                kdf_rk(&working_root, &*self.dh_self.dh(&dh_pub)?, INFO_DH_STEP);

            if header.n > MAX_SKIP_PER_CHAIN {
                return Err(CocoonError::OutOfWindow {
                    seq: header.n,
                    next_expected: 0,
                    max_skip: MAX_SKIP_PER_CHAIN,
                });
            }
            if self.skipped_keys.len() + new_skipped.len() + (header.n as usize) > MAX_TOTAL_SKIPPED_KEYS {
                return Err(CocoonError::SkippedKeyCapExceeded);
            }

            let mut cursor = recv_chain_start;
            let mut target_mk = Zeroizing::new([0u8; 32]);
            for seq in 0..=header.n {
                let (next_c, mk) = kdf_ck(&cursor);
                cursor = next_c;
                if seq == header.n {
                    target_mk = mk;
                } else {
                    new_skipped.push(((dh_pub, seq), *mk));
                }
            }

            // Authenticate ciphertext BEFORE committing any state!
            let padded = aead_decrypt(&target_mk, &nonce, &aad, &ct)?;
            let pt = unpad_plaintext(&padded)?;

            // Verified! Commit DH + optional PQ receive ratchet transition; defer send ratchet until next `encrypt()`.
            for (k, v) in new_skipped {
                self.skipped_keys.insert(k, SkippedKeyEntry { key: v });
            }
            if consumed_local_pq {
                self.pending_local_pq = None;
                self.turns_since_pq = 0;
            } else {
                self.turns_since_pq = self.turns_since_pq.saturating_add(1);
            }
            if let Some(ek) = next_pq_ek {
                // Tie-break simultaneous PQ advertisement so we don't deadlock
                if self.pending_local_pq.is_none() || !simultaneous_init_local_wins(&self.local_id, &self.peer_id) {
                    self.pending_peer_pq_ek = Some(ek);
                }
            }

            self.recv_n = header.n + 1;
            self.dh_peer = Some(dh_pub);
            self.root_key = root_after_recv;
            self.recv_chain = Some(cursor);
            self.need_send_ratchet = true;
            self.pq_epoch = next_pq_epoch;
            self.dh_turns += 1;
            self.seen_messages.insert(msg_tag);
            Ok(pt)
        } else {
            // Same DH ratchet chain
            if header.n < self.recv_n {
                return Err(CocoonError::ReplayDetected(format!(
                    "expired or already-consumed sequence {} (next expected {})",
                    header.n, self.recv_n
                )));
            }
            let skip_count = header.n - self.recv_n;
            if skip_count > MAX_SKIP_PER_CHAIN {
                return Err(CocoonError::OutOfWindow {
                    seq: header.n,
                    next_expected: self.recv_n,
                    max_skip: MAX_SKIP_PER_CHAIN,
                });
            }
            if self.skipped_keys.len() + (skip_count as usize) > MAX_TOTAL_SKIPPED_KEYS {
                return Err(CocoonError::SkippedKeyCapExceeded);
            }

            let recv_chain = self
                .recv_chain
                .as_ref()
                .ok_or_else(|| CocoonError::MalformedInput("recv chain uninitialized".into()))?;
            let mut cursor = Zeroizing::new(**recv_chain);
            let mut new_skipped: Vec<(([u8; 32], u32), [u8; 32])> = Vec::new();
            let mut target_mk = Zeroizing::new([0u8; 32]);
            for seq in self.recv_n..=header.n {
                let (next_c, mk) = kdf_ck(&cursor);
                cursor = next_c;
                if seq == header.n {
                    target_mk = mk;
                } else {
                    new_skipped.push(((dh_pub, seq), *mk));
                }
            }

            let padded = aead_decrypt(&target_mk, &nonce, &aad, &ct)?;
            let pt = unpad_plaintext(&padded)?;

            for (k, v) in new_skipped {
                self.skipped_keys.insert(k, SkippedKeyEntry { key: v });
            }
            if let Some(ek) = next_pq_ek {
                if self.pending_local_pq.is_none() || !simultaneous_init_local_wins(&self.local_id, &self.peer_id) {
                    self.pending_peer_pq_ek = Some(ek);
                }
            }
            self.recv_chain = Some(cursor);
            self.recv_n = header.n + 1;
            self.seen_messages.insert(msg_tag);
            Ok(pt)
        }
    }

    pub fn snapshot(&self) -> RatchetStateSnapshot {
        RatchetStateSnapshot {
            session_id: self.session_id.clone(),
            local_id: self.local_id.clone(),
            peer_id: self.peer_id.clone(),
            confirmed: self.confirmed,
            pq_epoch: self.pq_epoch,
            dh_turns: self.dh_turns,
            send_n: self.send_n,
            recv_n: self.recv_n,
            skipped_buffered: self.skipped_keys.len(),
        }
    }

    pub fn destroy(&mut self) {
        if self.destroyed {
            return;
        }
        self.destroyed = true;
        self.root_key.zeroize();
        self.send_chain = None;
        self.recv_chain = None;
        self.pending_local_pq = None;
        self.skipped_keys.clear();
        self.seen_messages.clear();
    }

    fn assert_alive(&self) -> Result<()> {
        if self.destroyed {
            Err(CocoonError::ExpiredOrTerminated)
        } else {
            Ok(())
        }
    }
}
