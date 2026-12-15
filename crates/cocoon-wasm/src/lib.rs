//! COCOON v4 WebAssembly Bindings (`cocoon-wasm`)
//!
//! Security boundary: ALL private keys (ML-DSA-87 seeds, X25519 private keys,
//! ML-KEM-1024 decapsulation keys, Triple Ratchet root/chain/skipped keys, and
//! Disposable Room epoch secrets & sender chains) live exclusively inside WASM
//! linear memory behind opaque handles implementing `Drop` + `Zeroize`.
//! Raw secret key material is never returned to JavaScript.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use cocoon_core::archive::{
    export_archive_with_passphrase, export_archive_with_recovery_secret, generate_recovery_secret,
    open_archive, ArchivePayload, EncryptedArchive,
};
use cocoon_core::attestation::{
    verify_relay_attestation, verify_relay_attestation_v41, ClientAttestChallenge, PinnedRelay,
    RelayAttestationQuote,
};
use cocoon_core::identity::SignedKeyPackage;
use cocoon_core::room::{
    CommitAction, InviteCapability, PendingRoomJoin, RoomAppPayload, RoomMessageEnvelope,
    RoomSession, SealedEpochConfirmV41, SealedInviteBlob, SealedRoomCommit,
};
use cocoon_core::transfer::{
    sanitize_filename, EncryptedFileChunk, FileTransferReceiver, FileTransferSender,
    DEFAULT_DROP_CHUNK_BYTES, MAX_CONCURRENT_TRANSFERS,
};
use cocoon_core::{CocoonError, PROTOCOL_VERSION, PROTOCOL_VERSION_V41, SUITE_ID};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn to_cocoon_js_err(err: CocoonError) -> JsValue {
    JsError::new(&err.to_wire_json()).into()
}

fn to_js_err(err: impl core::fmt::Display) -> JsValue {
    let msg = err.to_string();
    let wrapped = CocoonError::MalformedInput(msg);
    JsError::new(&wrapped.to_wire_json()).into()
}

fn to_json<T: Serialize>(val: &T) -> Result<String, JsValue> {
    serde_json::to_string(val).map_err(to_js_err)
}

#[derive(Serialize)]
struct ProtocolInfo {
    version: u16,
    legacy_version: u16,
    suite_id: &'static str,
    engine: &'static str,
    primitives: [&'static str; 5],
}

#[wasm_bindgen]
pub fn protocol_info_json() -> Result<String, JsValue> {
    to_json(&ProtocolInfo {
        version: PROTOCOL_VERSION_V41,
        legacy_version: PROTOCOL_VERSION,
        suite_id: SUITE_ID,
        engine: "Rust/WebAssembly (zero-JS-secret linear memory)",
        primitives: [
            "X25519 (RFC 7748)",
            "ML-KEM-1024 (NIST FIPS 203)",
            "ML-DSA-87 (NIST FIPS 204)",
            "XChaCha20-Poly1305",
            "HKDF-SHA-384 + SHA3-256",
        ],
    })
}

#[derive(Serialize)]
struct DecodedInvitePublic {
    version: u8,
    is_legacy_v40: bool,
    room_id_hex: String,
    routing_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    host_member_id: Option<String>,
    host_dsa_key_fingerprint: Option<String>,
    single_use: bool,
    remaining_uses: u8,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

#[wasm_bindgen]
pub fn inspect_invite_token_json(raw_input: &str) -> Result<String, JsValue> {
    let cap = InviteCapability::decode_fragment_token(raw_input).map_err(to_cocoon_js_err)?;
    to_json(&DecodedInvitePublic {
        version: cap.version,
        is_legacy_v40: cap.is_legacy_v40(),
        room_id_hex: cap.room_id_hex(),
        routing_token: cap.room_routing_token(),
        invite_id_hex: cap.invite_id_hex(),
        invite_auth_token: cap.invite_auth_token(),
        host_member_id: cap.host_member_id_hex(),
        host_dsa_key_fingerprint: cap.host_dsa_key_fingerprint_hex(),
        single_use: cap.single_use,
        remaining_uses: cap.remaining_uses,
        issued_at_ms: cap.issued_at_ms,
        expires_at_ms: cap.expires_at_ms,
    })
}

#[wasm_bindgen]
pub fn create_client_attest_challenge_json(now_ms: f64) -> Result<String, JsValue> {
    let ch = ClientAttestChallenge::generate(now_ms.max(0.0) as u64).map_err(to_cocoon_js_err)?;
    to_json(&ch)
}

#[wasm_bindgen]
pub fn verify_relay_attestation_v41_json(
    quote_json: &str,
    challenge_json: &str,
    expected_conn_id: &str,
    expected_relay_instance_id: Option<String>,
    pinned_json: Option<String>,
    now_ms: f64,
) -> Result<String, JsValue> {
    let quote: RelayAttestationQuote = serde_json::from_str(quote_json).map_err(to_js_err)?;
    let challenge: ClientAttestChallenge =
        serde_json::from_str(challenge_json).map_err(to_js_err)?;
    let pinned: Option<PinnedRelay> = match pinned_json {
        Some(ref s) if !s.trim().is_empty() => Some(serde_json::from_str(s).map_err(to_js_err)?),
        _ => None,
    };
    let res = verify_relay_attestation_v41(
        &quote,
        &challenge,
        expected_conn_id,
        expected_relay_instance_id
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        pinned.as_ref(),
        None,
        None,
        now_ms.max(0.0) as u64,
    );
    to_json(&res)
}

#[wasm_bindgen]
pub fn verify_relay_attestation_json(
    quote_json: &str,
    expected_nonce: &str,
    pinned_json: Option<String>,
    now_ms: f64,
) -> Result<String, JsValue> {
    let quote: RelayAttestationQuote = serde_json::from_str(quote_json).map_err(to_js_err)?;
    let pinned: Option<PinnedRelay> = match pinned_json {
        Some(ref s) if !s.trim().is_empty() => Some(serde_json::from_str(s).map_err(to_js_err)?),
        _ => None,
    };
    let res = verify_relay_attestation(
        &quote,
        expected_nonce,
        pinned.as_ref(),
        None,
        None,
        now_ms.max(0.0) as u64,
    );
    to_json(&res)
}

// ============================================================================
// Disposable Encrypted Room Handle (Secrets Stay Inside WASM Linear Memory)
// ============================================================================

#[derive(Serialize)]
struct CreatedRoomResult {
    snapshot: cocoon_core::room::RoomSnapshot,
    invite_fragment_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    invite_version: u8,
    invite_single_use: bool,
    invite_remaining_uses: u8,
    invite_expires_at_ms: u64,
    room_safety_fingerprint: String,
}

#[derive(Serialize)]
struct MintedInviteResult {
    invite_fragment_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    version: u8,
    single_use: bool,
    remaining_uses: u8,
    expires_at_ms: u64,
}

#[wasm_bindgen]
pub fn sanitize_filename_wasm(raw: &str) -> String {
    sanitize_filename(raw)
}

#[wasm_bindgen]
pub struct WasmRoom {
    inner: RoomSession,
    initial_invite_fragment: Option<String>,
    initial_invite_auth: Option<String>,
    senders: HashMap<String, FileTransferSender>,
    receivers: HashMap<String, FileTransferReceiver>,
}

#[wasm_bindgen]
impl WasmRoom {
    /// Creates a new disposable encrypted room with an auto-generated room-scoped ML-DSA-87 identity.
    #[wasm_bindgen(constructor)]
    pub fn create(
        room_name: &str,
        display_name: Option<String>,
        ttl_ms: f64,
        require_approval: bool,
        now_ms: f64,
    ) -> Result<WasmRoom, JsValue> {
        let (session, _commit, invite) = RoomSession::create(
            room_name,
            display_name.as_deref().filter(|s| !s.trim().is_empty()),
            ttl_ms.max(60_000.0) as u64,
            require_approval,
            now_ms.max(0.0) as u64,
        )
        .map_err(to_cocoon_js_err)?;

        let invite_fragment = invite.encode_fragment_token();
        let invite_auth = invite.invite_auth_token();
        Ok(WasmRoom {
            inner: session,
            initial_invite_fragment: Some(invite_fragment),
            initial_invite_auth: Some(invite_auth),
            senders: HashMap::new(),
            receivers: HashMap::new(),
        })
    }

    /// Returns creation metadata (initial host-bound single-use invite token, auth token, snapshot).
    pub fn take_creation_bundle_json(&mut self) -> Result<String, JsValue> {
        let snap = self.inner.snapshot();
        let frag = self
            .initial_invite_fragment
            .take()
            .ok_or_else(|| to_js_err("creation bundle already taken or joined room"))?;
        let auth = self.initial_invite_auth.take().unwrap_or_default();
        let decoded = InviteCapability::decode_fragment_token(&frag).ok();
        to_json(&CreatedRoomResult {
            room_safety_fingerprint: self.inner.room_safety_fingerprint(),
            invite_expires_at_ms: decoded.as_ref().map(|c| c.expires_at_ms).unwrap_or(snap.expires_at_ms),
            invite_version: decoded.as_ref().map(|c| c.version).unwrap_or(41),
            invite_single_use: decoded.as_ref().map(|c| c.single_use).unwrap_or(true),
            invite_remaining_uses: decoded.as_ref().map(|c| c.remaining_uses).unwrap_or(1),
            invite_fragment_token: frag,
            invite_id_hex: decoded.as_ref().map(|c| c.invite_id_hex()).unwrap_or_default(),
            invite_auth_token: auth,
            snapshot: snap,
        })
    }

    pub fn snapshot_json(&self) -> Result<String, JsValue> {
        to_json(&self.inner.snapshot())
    }

    pub fn room_safety_fingerprint(&self) -> String {
        self.inner.room_safety_fingerprint()
    }

    pub fn local_fingerprint(&self) -> String {
        self.inner.local_fingerprint()
    }

    pub fn routing_token(&self) -> String {
        self.inner.routing_token().to_string()
    }

    pub fn safety_number_with_json(&self, peer_member_id: &str) -> Result<String, JsValue> {
        let sn = self.inner.safety_number_with(peer_member_id).map_err(to_cocoon_js_err)?;
        to_json(&sn)
    }

    pub fn mint_invite_json(
        &mut self,
        single_use: bool,
        invite_ttl_ms: f64,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let max_uses = if single_use { 1 } else { 16 };
        self.mint_invite_with_uses_json(single_use, max_uses, invite_ttl_ms, now_ms)
    }

    pub fn mint_invite_with_uses_json(
        &mut self,
        single_use: bool,
        max_uses: u8,
        invite_ttl_ms: f64,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let cap = self
            .inner
            .create_invite_with_uses(
                single_use,
                max_uses,
                invite_ttl_ms.max(60_000.0) as u64,
                now_ms.max(0.0) as u64,
            )
            .map_err(to_cocoon_js_err)?;
        to_json(&MintedInviteResult {
            invite_fragment_token: cap.encode_fragment_token(),
            invite_id_hex: cap.invite_id_hex(),
            invite_auth_token: cap.invite_auth_token(),
            version: cap.version,
            single_use: cap.single_use,
            remaining_uses: cap.remaining_uses,
            expires_at_ms: cap.expires_at_ms,
        })
    }

    pub fn revoke_invite(&mut self, invite_id_hex: &str) -> bool {
        self.inner.revoke_invite(invite_id_hex)
    }

    pub fn revoke_all_invites(&mut self) {
        self.inner.revoke_all_invites();
    }

    /// Host unwraps an encrypted `SealedInviteBlob` join request into a verified `SignedKeyPackage` JSON.
    pub fn unwrap_join_request_json(&mut self, blob_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let blob: SealedInviteBlob = serde_json::from_str(blob_json).map_err(to_js_err)?;
        let pkg = self
            .inner
            .unwrap_join_request(&blob, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&pkg)
    }

    /// Host admits a verified `SignedKeyPackage` JSON, advances epoch, and returns signed `RoomCommit` JSON.
    pub fn admit_member_json(
        &mut self,
        key_package_json: &str,
        invite_id_hex: Option<String>,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let pkg: SignedKeyPackage = serde_json::from_str(key_package_json).map_err(to_js_err)?;
        let commit = self
            .inner
            .add_member(&pkg, invite_id_hex.as_deref(), now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&commit)
    }

    /// Host cryptographically removes a member, cancels active transfers, and returns the signed rekeyed `RoomCommit` JSON.
    pub fn remove_member_json(&mut self, member_id: &str, now_ms: f64) -> Result<String, JsValue> {
        let commit = self
            .inner
            .remove_member(member_id, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        self.wipe_transfers();
        to_json(&commit)
    }

    /// Host-serialized post-compromise security (PCS) rekey across all active members.
    pub fn rekey_room_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let commit = self
            .inner
            .rekey_room(now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&commit)
    }

    /// Generates a fresh ephemeral prekey and returns an encrypted, ML-DSA-87 signed
    /// `PrekeyUpdate` envelope so non-host members rotate prekeys without epoch contention.
    pub fn rotate_local_prekey_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let env = self
            .inner
            .rotate_local_prekey(now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&env)
    }

    /// Creates a legacy v4.0 epoch-keyed `EpochConfirm` envelope.
    pub fn create_epoch_confirm_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let env = self
            .inner
            .create_epoch_confirm(now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&env)
    }

    /// Creates a v4.1 fork-readable, ML-DSA-87 authenticated `SealedEpochConfirmV41` JSON.
    pub fn create_epoch_confirm_v41_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let confirm = self
            .inner
            .create_epoch_confirm_v41(now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&confirm)
    }

    /// Processes an incoming `SealedEpochConfirmV41` JSON in normative 6-step order.
    /// Locks and wipes all room & transfer secrets on `ROOM_FORK`.
    pub fn apply_epoch_confirm_v41_json(
        &mut self,
        confirm_json: &str,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let confirm: SealedEpochConfirmV41 =
            serde_json::from_str(confirm_json).map_err(to_js_err)?;
        match self
            .inner
            .apply_epoch_confirm_v41(&confirm, now_ms.max(0.0) as u64)
        {
            Ok(outcome) => to_json(&outcome),
            Err(err) => {
                if self.inner.snapshot().terminated || self.inner.is_locked_for_fork() {
                    self.wipe_transfers();
                }
                Err(to_cocoon_js_err(err))
            }
        }
    }

    /// Host explicitly terminates the room, wipes all secrets, and returns sealed termination commit JSON.
    pub fn terminate_room_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let commit = self
            .inner
            .terminate_room(now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        self.wipe_transfers();
        to_json(&commit)
    }

    /// Decrypts and applies an incoming `SealedRoomCommit` JSON and returns the updated `RoomSnapshot` JSON.
    /// Automatically wipes active file transfer keys on any membership removal, leave, fork, or termination.
    pub fn apply_commit_json(&mut self, commit_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let sealed: SealedRoomCommit = serde_json::from_str(commit_json).map_err(to_js_err)?;
        match self.inner.apply_commit(&sealed, now_ms.max(0.0) as u64) {
            Ok(action) => {
                if matches!(
                    action,
                    CommitAction::RemoveMember { .. }
                        | CommitAction::Leave { .. }
                        | CommitAction::Terminate
                ) {
                    self.wipe_transfers();
                }
                self.snapshot_json()
            }
            Err(err) => {
                if self.inner.snapshot().terminated || self.inner.is_locked_for_fork() {
                    self.wipe_transfers();
                }
                Err(to_cocoon_js_err(err))
            }
        }
    }

    /// Encrypts a `RoomAppPayload` JSON into a sealed-sender, ML-DSA-87 signed `RoomMessageEnvelope` JSON.
    pub fn encrypt_payload_json(&mut self, payload_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let payload: RoomAppPayload = serde_json::from_str(payload_json).map_err(to_js_err)?;
        let env = self
            .inner
            .encrypt_message(&payload, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&env)
    }

    /// Decrypts a `RoomMessageEnvelope` JSON into a `RoomAppPayload` JSON (after ML-DSA-87 verification).
    pub fn decrypt_envelope_json(&mut self, envelope_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let env: RoomMessageEnvelope = serde_json::from_str(envelope_json).map_err(to_js_err)?;
        match self.inner.decrypt_message(&env, now_ms.max(0.0) as u64) {
            Ok(payload) => to_json(&payload),
            Err(err) => {
                if self.inner.snapshot().terminated || self.inner.is_locked_for_fork() {
                    self.wipe_transfers();
                }
                Err(to_cocoon_js_err(err))
            }
        }
    }

    /// Decrypts a `RoomMessageEnvelope` JSON and returns `{ sender_member_id, seq, epoch, payload }`
    /// where `sender_member_id` is cryptographically verified by ML-DSA-87.
    pub fn decrypt_envelope_verified_json(
        &mut self,
        envelope_json: &str,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let env: RoomMessageEnvelope = serde_json::from_str(envelope_json).map_err(to_js_err)?;
        match self.inner.decrypt_message_verified(&env, now_ms.max(0.0) as u64) {
            Ok(verified) => to_json(&verified),
            Err(err) => {
                if self.inner.snapshot().terminated || self.inner.is_locked_for_fork() {
                    self.wipe_transfers();
                }
                Err(to_cocoon_js_err(err))
            }
        }
    }

    /// Changes local display name without altering cryptographic identity; returns encrypted Rename envelope.
    pub fn set_display_name_json(&mut self, name: &str, now_ms: f64) -> Result<String, JsValue> {
        let env = self
            .inner
            .set_local_display_name(name, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&env)
    }

    // ---- COCOON Drop Streaming Encrypted File Transfers (keys stay inside WASM memory) ----

    pub fn start_file_offer_json(
        &mut self,
        file_name: &str,
        mime: &str,
        total_bytes: f64,
        chunk_size: u32,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        if self.senders.len() + self.receivers.len() >= MAX_CONCURRENT_TRANSFERS {
            return Err(to_js_err("maximum concurrent file transfers reached"));
        }
        let req_chunk = if chunk_size == 0 {
            DEFAULT_DROP_CHUNK_BYTES
        } else {
            chunk_size as usize
        };
        let sender = FileTransferSender::new(
            *self.inner.room_id(),
            self.inner.epoch(),
            self.inner.local_member_id().to_string(),
            file_name,
            mime,
            total_bytes.max(0.0) as u64,
            req_chunk,
        )
        .map_err(to_cocoon_js_err)?;

        let offer_payload = RoomAppPayload::FileOffer {
            transfer_id: sender.transfer_id.clone(),
            file_name: sender.file_name.clone(),
            mime: sender.mime.clone(),
            total_bytes: sender.total_bytes,
            chunk_size: sender.chunk_size,
            total_chunks: sender.total_chunks,
        };
        let env = self
            .inner
            .encrypt_message(&offer_payload, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;

        #[derive(Serialize)]
        struct OfferOut {
            transfer_id: String,
            file_name: String,
            mime: String,
            total_bytes: u64,
            chunk_size: usize,
            total_chunks: u64,
            envelope: RoomMessageEnvelope,
        }
        let out = OfferOut {
            transfer_id: sender.transfer_id.clone(),
            file_name: sender.file_name.clone(),
            mime: sender.mime.clone(),
            total_bytes: sender.total_bytes,
            chunk_size: sender.chunk_size,
            total_chunks: sender.total_chunks,
            envelope: env,
        };
        self.senders.insert(sender.transfer_id.clone(), sender);
        to_json(&out)
    }

    pub fn grant_file_key_json(
        &mut self,
        transfer_id: &str,
        recipient_member_id: &str,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let key_copy = Zeroizing::new({
            let sender = self
                .senders
                .get(transfer_id)
                .ok_or_else(|| to_js_err("unknown outbound transfer"))?;
            *sender.transfer_key().map_err(to_cocoon_js_err)?
        });
        let grant_payload = self
            .inner
            .wrap_transfer_key_for_member(
                transfer_id,
                recipient_member_id,
                &key_copy,
                now_ms.max(0.0) as u64,
            )
            .map_err(to_cocoon_js_err)?;
        let env = self
            .inner
            .encrypt_message(&grant_payload, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        to_json(&env)
    }

    pub fn encrypt_file_chunk_json(
        &mut self,
        transfer_id: &str,
        chunk_index: f64,
        plaintext: &[u8],
    ) -> Result<String, JsValue> {
        let sender = self
            .senders
            .get_mut(transfer_id)
            .ok_or_else(|| to_cocoon_js_err(CocoonError::TransferExpired("unknown or closed outbound transfer".into())))?;
        let chunk = sender
            .encrypt_next_chunk(chunk_index.max(0.0) as u64, plaintext)
            .map_err(to_cocoon_js_err)?;
        to_json(&chunk)
    }

    pub fn finish_file_send_json(&mut self, transfer_id: &str, now_ms: f64) -> Result<String, JsValue> {
        let mut sender = self
            .senders
            .remove(transfer_id)
            .ok_or_else(|| to_cocoon_js_err(CocoonError::TransferExpired("unknown or closed outbound transfer".into())))?;
        let total_bytes = sender.total_bytes;
        let total_chunks = sender.total_chunks;
        let sha384_hex = sender.finish_digest_hex().map_err(to_cocoon_js_err)?;
        let complete_payload = RoomAppPayload::FileComplete {
            transfer_id: transfer_id.to_string(),
            total_bytes,
            total_chunks,
            sha384_hex: sha384_hex.clone(),
        };
        let env = self
            .inner
            .encrypt_message(&complete_payload, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        #[derive(Serialize)]
        struct CompleteOut {
            sha384_hex: String,
            envelope: RoomMessageEnvelope,
        }
        to_json(&CompleteOut {
            sha384_hex,
            envelope: env,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn accept_file_key_grant(
        &mut self,
        grant_payload_json: &str,
        verified_sender_member_id: &str,
        file_name: &str,
        total_bytes: f64,
        chunk_size: u32,
        total_chunks: f64,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        if self.senders.len() + self.receivers.len() >= MAX_CONCURRENT_TRANSFERS {
            return Err(to_js_err("maximum concurrent file transfers reached"));
        }
        let payload: RoomAppPayload = serde_json::from_str(grant_payload_json).map_err(to_js_err)?;
        let (transfer_id, transfer_key) = self
            .inner
            .unwrap_transfer_key(&payload, verified_sender_member_id, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        let receiver = FileTransferReceiver::new(
            transfer_id.clone(),
            *self.inner.room_id(),
            self.inner.epoch(),
            verified_sender_member_id.to_string(),
            file_name,
            total_bytes.max(0.0) as u64,
            chunk_size as usize,
            total_chunks.max(0.0) as u64,
            *transfer_key,
        )
        .map_err(to_cocoon_js_err)?;
        self.receivers.insert(transfer_id.clone(), receiver);
        Ok(transfer_id)
    }

    pub fn decrypt_file_chunk_bytes(&mut self, chunk_json: &str) -> Result<Vec<u8>, JsValue> {
        let chunk: EncryptedFileChunk = serde_json::from_str(chunk_json).map_err(to_js_err)?;
        let receiver = self
            .receivers
            .get_mut(&chunk.transfer_id)
            .ok_or_else(|| to_cocoon_js_err(CocoonError::TransferExpired("unknown or unaccepted inbound transfer".into())))?;
        receiver.decrypt_chunk(&chunk).map_err(to_cocoon_js_err)
    }

    pub fn verify_file_complete(
        &mut self,
        transfer_id: &str,
        expected_sha384_hex: &str,
    ) -> Result<bool, JsValue> {
        let mut receiver = self
            .receivers
            .remove(transfer_id)
            .ok_or_else(|| to_cocoon_js_err(CocoonError::TransferExpired("unknown inbound transfer".into())))?;
        receiver
            .verify_completion(expected_sha384_hex)
            .map_err(to_cocoon_js_err)?;
        Ok(true)
    }

    pub fn cancel_file_transfer(&mut self, transfer_id: &str) {
        if let Some(mut s) = self.senders.remove(transfer_id) {
            s.cancel();
        }
        if let Some(mut r) = self.receivers.remove(transfer_id) {
            r.cancel();
        }
    }

    fn wipe_transfers(&mut self) {
        for (_, mut s) in self.senders.drain() {
            s.cancel();
        }
        for (_, mut r) in self.receivers.drain() {
            r.cancel();
        }
    }

    pub fn secrets_wiped(&self) -> bool {
        self.inner.secrets_wiped() && self.senders.is_empty() && self.receivers.is_empty()
    }

    pub fn lock_for_fork_and_wipe(&mut self) {
        self.wipe_transfers();
        self.inner.lock_for_fork_and_wipe();
    }

    pub fn check_expiration(&mut self, now_ms: f64) -> bool {
        let expired = self.inner.check_expiration(now_ms.max(0.0) as u64);
        if expired {
            self.wipe_transfers();
        }
        expired
    }

    pub fn leave_and_wipe(&mut self) {
        self.wipe_transfers();
        self.inner.leave_and_wipe();
    }
}

// ============================================================================
// Pending Room Join Handle
// ============================================================================

#[derive(Serialize)]
struct PendingJoinBundle {
    invite_version: u8,
    is_legacy_v40: bool,
    room_id_hex: String,
    routing_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    host_member_id: Option<String>,
    host_dsa_key_fingerprint: Option<String>,
    single_use: bool,
    remaining_uses: u8,
    member_id: String,
    display_name: String,
    expires_at_ms: u64,
    sealed_join_blob: SealedInviteBlob,
}

#[wasm_bindgen]
pub struct WasmPendingJoin {
    inner: Option<PendingRoomJoin>,
    bundle_json: String,
}

#[wasm_bindgen]
impl WasmPendingJoin {
    #[wasm_bindgen(constructor)]
    pub fn prepare(
        raw_invite_input: &str,
        display_name: Option<String>,
        now_ms: f64,
    ) -> Result<WasmPendingJoin, JsValue> {
        let cap = InviteCapability::decode_fragment_token(raw_invite_input).map_err(to_cocoon_js_err)?;
        let (pending, _pkg, sealed_join_blob) = RoomSession::prepare_join(
            &cap,
            display_name.as_deref().filter(|s| !s.trim().is_empty()),
            now_ms.max(0.0) as u64,
        )
        .map_err(to_cocoon_js_err)?;

        let bundle = PendingJoinBundle {
            invite_version: cap.version,
            is_legacy_v40: cap.is_legacy_v40(),
            room_id_hex: cap.room_id_hex(),
            routing_token: cap.room_routing_token(),
            invite_id_hex: cap.invite_id_hex(),
            invite_auth_token: cap.invite_auth_token(),
            host_member_id: cap.host_member_id_hex(),
            host_dsa_key_fingerprint: cap.host_dsa_key_fingerprint_hex(),
            single_use: cap.single_use,
            remaining_uses: cap.remaining_uses,
            member_id: pending.identity.member_id().to_string(),
            display_name: pending.identity.display_name().to_string(),
            expires_at_ms: cap.expires_at_ms,
            sealed_join_blob,
        };
        Ok(WasmPendingJoin {
            inner: Some(pending),
            bundle_json: to_json(&bundle)?,
        })
    }

    pub fn join_bundle_json(&self) -> String {
        self.bundle_json.clone()
    }

    pub fn complete_join(&mut self, commit_json: &str, now_ms: f64) -> Result<WasmRoom, JsValue> {
        let sealed: SealedRoomCommit = serde_json::from_str(commit_json).map_err(to_js_err)?;
        let pending_ref = self
            .inner
            .as_ref()
            .ok_or_else(|| to_js_err("pending join already consumed"))?;
        // Concurrent-join safety: do NOT consume PendingRoomJoin if this sealed commit targets
        // a different participant (no matching anonymous recipient tag).
        if !pending_ref.matches_commit(&sealed) {
            return Err(to_cocoon_js_err(CocoonError::Unauthorized(
                "sealed commit does not target this pending joiner".into(),
            )));
        }
        let pending = self
            .inner
            .take()
            .ok_or_else(|| to_js_err("pending join already consumed"))?;
        let session = pending
            .complete_join(&sealed, now_ms.max(0.0) as u64)
            .map_err(to_cocoon_js_err)?;
        Ok(WasmRoom {
            inner: session,
            initial_invite_fragment: None,
            initial_invite_auth: None,
            senders: HashMap::new(),
            receivers: HashMap::new(),
        })
    }
}

// ============================================================================
// Encrypted Portable `.cocoon` Archives
// ============================================================================

#[wasm_bindgen]
pub fn generate_archive_recovery_secret() -> Result<String, JsValue> {
    generate_recovery_secret().map_err(to_cocoon_js_err)
}

#[wasm_bindgen]
pub fn export_archive_passphrase_json(
    payload_json: &str,
    passphrase: &str,
) -> Result<String, JsValue> {
    let payload: ArchivePayload = serde_json::from_str(payload_json).map_err(to_js_err)?;
    let archive = export_archive_with_passphrase(&payload, passphrase).map_err(to_cocoon_js_err)?;
    to_json(&archive)
}

#[wasm_bindgen]
pub fn export_archive_recovery_json(
    payload_json: &str,
    recovery_secret: &str,
) -> Result<String, JsValue> {
    let payload: ArchivePayload = serde_json::from_str(payload_json).map_err(to_js_err)?;
    let archive =
        export_archive_with_recovery_secret(&payload, recovery_secret).map_err(to_cocoon_js_err)?;
    to_json(&archive)
}

#[wasm_bindgen]
pub fn open_archive_json(archive_json: &str, secret: &str) -> Result<String, JsValue> {
    let archive: EncryptedArchive = serde_json::from_str(archive_json).map_err(to_js_err)?;
    let payload = open_archive(&archive, secret).map_err(to_cocoon_js_err)?;
    to_json(&payload)
}
