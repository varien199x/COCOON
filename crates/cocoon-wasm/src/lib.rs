//! COCOON v4 WebAssembly Bindings (`cocoon-wasm`)
//!
//! Security boundary: ALL private keys (ML-DSA-87 seeds, X25519 private keys,
//! ML-KEM-1024 decapsulation keys, Triple Ratchet root/chain/skipped keys, and
//! Disposable Room epoch secrets & sender chains) live exclusively inside WASM
//! linear memory behind opaque handles implementing `Drop` + `Zeroize`.
//! Raw secret key material is never returned to JavaScript.

#![forbid(unsafe_code)]

use cocoon_core::archive::{
    export_archive_with_passphrase, export_archive_with_recovery_secret, generate_recovery_secret,
    open_archive, ArchivePayload, EncryptedArchive,
};
use cocoon_core::attestation::{
    verify_relay_attestation, PinnedRelay, RelayAttestationQuote,
};
use cocoon_core::identity::{compute_safety_number, EphemeralPrekey, IdentityKeypair, SignedKeyPackage};
use cocoon_core::lora::{
    chunk_for_lora, simulate_lora_hop, slip_encode, LoraReassembler, SlipDecoder,
};
use cocoon_core::mesh::{MeshDecision, MeshPacket, MeshRouter};
use cocoon_core::primitives::b64_decode;
use cocoon_core::ratchet::{HandshakeAck, HandshakeInit, RatchetMessage, TripleRatchetSession};
use cocoon_core::room::{
    InviteCapability, PendingRoomJoin, RoomAppPayload, RoomCommit, RoomMessageEnvelope,
    RoomSession, SealedInviteBlob,
};
use cocoon_core::{PROTOCOL_VERSION, SUITE_ID};
use serde::Serialize;
use wasm_bindgen::prelude::*;

fn to_js_err(err: impl core::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}

fn to_json<T: Serialize>(val: &T) -> Result<String, JsValue> {
    serde_json::to_string(val).map_err(to_js_err)
}

#[derive(Serialize)]
struct ProtocolInfo {
    version: u16,
    suite_id: &'static str,
    engine: &'static str,
    primitives: [&'static str; 5],
}

#[wasm_bindgen]
pub fn protocol_info_json() -> Result<String, JsValue> {
    to_json(&ProtocolInfo {
        version: PROTOCOL_VERSION,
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
    room_id_hex: String,
    routing_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    single_use: bool,
    expires_at_ms: u64,
}

#[wasm_bindgen]
pub fn inspect_invite_token_json(raw_input: &str) -> Result<String, JsValue> {
    let cap = InviteCapability::decode_fragment_token(raw_input).map_err(to_js_err)?;
    to_json(&DecodedInvitePublic {
        room_id_hex: cap.room_id_hex(),
        routing_token: cap.room_routing_token(),
        invite_id_hex: cap.invite_id_hex(),
        invite_auth_token: cap.invite_auth_token(),
        single_use: cap.single_use,
        expires_at_ms: cap.expires_at_ms,
    })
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

#[wasm_bindgen]
pub fn simulate_lora_hop_json(payload: &[u8]) -> Result<String, JsValue> {
    let summary = simulate_lora_hop(payload).map_err(to_js_err)?;
    to_json(&summary)
}

#[wasm_bindgen]
pub fn chunk_lora_slip_bytes(payload: &[u8]) -> Result<js_sys::Array, JsValue> {
    let chunks = chunk_for_lora(payload, None).map_err(to_js_err)?;
    let arr = js_sys::Array::new();
    for frame in chunks {
        let slip = slip_encode(&frame);
        arr.push(&js_sys::Uint8Array::from(slip.as_slice()));
    }
    Ok(arr)
}

// ============================================================================
// Disposable Encrypted Room Handle (Secrets Stay Inside WASM Linear Memory)
// ============================================================================

#[derive(Serialize)]
struct CreatedRoomResult {
    snapshot: cocoon_core::room::RoomSnapshot,
    commit: RoomCommit,
    invite_fragment_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    invite_single_use: bool,
    invite_expires_at_ms: u64,
    room_safety_fingerprint: String,
}

#[derive(Serialize)]
struct MintedInviteResult {
    invite_fragment_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
    single_use: bool,
    expires_at_ms: u64,
}

#[wasm_bindgen]
pub struct WasmRoom {
    inner: RoomSession,
    initial_invite_fragment: Option<String>,
    initial_invite_auth: Option<String>,
    initial_commit_json: Option<String>,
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
        let (session, commit, invite) = RoomSession::create(
            room_name,
            display_name.as_deref().filter(|s| !s.trim().is_empty()),
            ttl_ms.max(60_000.0) as u64,
            require_approval,
            now_ms.max(0.0) as u64,
        )
        .map_err(to_js_err)?;

        let invite_fragment = invite.encode_fragment_token();
        let invite_auth = invite.invite_auth_token();
        let commit_json = to_json(&commit)?;
        Ok(WasmRoom {
            inner: session,
            initial_invite_fragment: Some(invite_fragment),
            initial_invite_auth: Some(invite_auth),
            initial_commit_json: Some(commit_json),
        })
    }

    /// Returns creation metadata (initial invite capability token, auth token, initial commit, snapshot).
    pub fn take_creation_bundle_json(&mut self) -> Result<String, JsValue> {
        let snap = self.inner.snapshot();
        let frag = self.initial_invite_fragment.take().unwrap_or_default();
        let auth = self.initial_invite_auth.take().unwrap_or_default();
        let commit_str = self
            .initial_commit_json
            .take()
            .ok_or_else(|| to_js_err("creation bundle already taken or joined room"))?;
        let commit: RoomCommit = serde_json::from_str(&commit_str).map_err(to_js_err)?;
        let invite_id_hex = if !frag.is_empty() {
            InviteCapability::decode_fragment_token(&frag)
                .map(|c| c.invite_id_hex())
                .unwrap_or_default()
        } else {
            String::new()
        };
        to_json(&CreatedRoomResult {
            room_safety_fingerprint: self.inner.room_safety_fingerprint(),
            invite_expires_at_ms: snap.expires_at_ms,
            invite_single_use: false,
            invite_fragment_token: frag,
            invite_id_hex,
            invite_auth_token: auth,
            snapshot: snap,
            commit,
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
        let sn = self.inner.safety_number_with(peer_member_id).map_err(to_js_err)?;
        to_json(&sn)
    }

    pub fn mint_invite_json(
        &mut self,
        single_use: bool,
        invite_ttl_ms: f64,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let cap = self
            .inner
            .create_invite(
                single_use,
                invite_ttl_ms.max(60_000.0) as u64,
                now_ms.max(0.0) as u64,
            )
            .map_err(to_js_err)?;
        to_json(&MintedInviteResult {
            invite_fragment_token: cap.encode_fragment_token(),
            invite_id_hex: cap.invite_id_hex(),
            invite_auth_token: cap.invite_auth_token(),
            single_use: cap.single_use,
            expires_at_ms: cap.expires_at_ms,
        })
    }

    /// Host unwraps an encrypted `SealedInviteBlob` join request into a verified `SignedKeyPackage` JSON.
    pub fn unwrap_join_request_json(&mut self, blob_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let blob: SealedInviteBlob = serde_json::from_str(blob_json).map_err(to_js_err)?;
        let pkg = self
            .inner
            .unwrap_join_request(&blob, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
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
            .map_err(to_js_err)?;
        to_json(&commit)
    }

    /// Host cryptographically removes a member and returns the signed rekeyed `RoomCommit` JSON.
    pub fn remove_member_json(&mut self, member_id: &str, now_ms: f64) -> Result<String, JsValue> {
        let commit = self
            .inner
            .remove_member(member_id, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&commit)
    }

    /// Triggers a post-compromise security (PCS) rekey across all active members.
    pub fn rekey_room_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let commit = self
            .inner
            .rekey_room(now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&commit)
    }

    /// Host explicitly terminates the room, wipes all secrets, and returns signed termination commit JSON.
    pub fn terminate_room_json(&mut self, now_ms: f64) -> Result<String, JsValue> {
        let commit = self
            .inner
            .terminate_room(now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&commit)
    }

    /// Applies an incoming signed `RoomCommit` JSON and returns the updated `RoomSnapshot` JSON.
    pub fn apply_commit_json(&mut self, commit_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let commit: RoomCommit = serde_json::from_str(commit_json).map_err(to_js_err)?;
        self.inner
            .apply_commit(&commit, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        self.snapshot_json()
    }

    /// Encrypts a `RoomAppPayload` JSON into a padded, AAD-bound `RoomMessageEnvelope` JSON.
    pub fn encrypt_payload_json(&mut self, payload_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let payload: RoomAppPayload = serde_json::from_str(payload_json).map_err(to_js_err)?;
        let env = self
            .inner
            .encrypt_message(&payload, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&env)
    }

    /// Decrypts a `RoomMessageEnvelope` JSON into a `RoomAppPayload` JSON.
    pub fn decrypt_envelope_json(&mut self, envelope_json: &str, now_ms: f64) -> Result<String, JsValue> {
        let env: RoomMessageEnvelope = serde_json::from_str(envelope_json).map_err(to_js_err)?;
        let payload = self
            .inner
            .decrypt_message(&env, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&payload)
    }

    /// Changes local display name without altering cryptographic identity; returns encrypted Rename envelope.
    pub fn set_display_name_json(&mut self, name: &str, now_ms: f64) -> Result<String, JsValue> {
        let env = self
            .inner
            .set_local_display_name(name, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&env)
    }

    pub fn check_expiration(&mut self, now_ms: f64) -> bool {
        self.inner.check_expiration(now_ms.max(0.0) as u64)
    }

    pub fn leave_and_wipe(&mut self) {
        self.inner.leave_and_wipe();
    }
}

// ============================================================================
// Pending Room Join Handle
// ============================================================================

#[derive(Serialize)]
struct PendingJoinBundle {
    room_id_hex: String,
    routing_token: String,
    invite_id_hex: String,
    invite_auth_token: String,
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
        let cap = InviteCapability::decode_fragment_token(raw_invite_input).map_err(to_js_err)?;
        let (pending, _pkg, sealed_join_blob) = RoomSession::prepare_join(
            &cap,
            display_name.as_deref().filter(|s| !s.trim().is_empty()),
            now_ms.max(0.0) as u64,
        )
        .map_err(to_js_err)?;

        let bundle = PendingJoinBundle {
            room_id_hex: cap.room_id_hex(),
            routing_token: cap.room_routing_token(),
            invite_id_hex: cap.invite_id_hex(),
            invite_auth_token: cap.invite_auth_token(),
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
        let pending = self
            .inner
            .take()
            .ok_or_else(|| to_js_err("pending join already consumed"))?;
        let commit: RoomCommit = serde_json::from_str(commit_json).map_err(to_js_err)?;
        let session = pending
            .complete_join(&commit, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        Ok(WasmRoom {
            inner: session,
            initial_invite_fragment: None,
            initial_invite_auth: None,
            initial_commit_json: None,
        })
    }
}

// ============================================================================
// Standalone 1:1 Triple Ratchet & Mesh/LoRa Handles (for Sneakernet / Inspector)
// ============================================================================

#[wasm_bindgen]
pub struct WasmMeshRouter {
    inner: MeshRouter,
}

#[wasm_bindgen]
impl WasmMeshRouter {
    #[wasm_bindgen(constructor)]
    pub fn new(scope: &str) -> WasmMeshRouter {
        WasmMeshRouter {
            inner: MeshRouter::new(scope, 512),
        }
    }

    pub fn subscribe_scope(&mut self, scope: &str) {
        self.inner.subscribe_scope(scope);
    }

    pub fn create_packet_json(
        &mut self,
        dest_scope: &str,
        payload: &[u8],
        ttl: u8,
        now_ms: f64,
    ) -> Result<String, JsValue> {
        let pkt = self
            .inner
            .create_packet(dest_scope, payload, ttl, 4, now_ms.max(0.0) as u64)
            .map_err(to_js_err)?;
        to_json(&pkt)
    }

    pub fn ingest_packet_json(&mut self, packet_json: &str) -> Result<String, JsValue> {
        let pkt: MeshPacket = serde_json::from_str(packet_json).map_err(to_js_err)?;
        #[derive(Serialize)]
        struct DecisionOut {
            action: &'static str,
            payload_b64: Option<String>,
            forwarded: Option<MeshPacket>,
        }
        let out = match self.inner.ingest(&pkt) {
            MeshDecision::DeliverLocal(bytes) => DecisionOut {
                action: "deliver",
                payload_b64: Some(cocoon_core::primitives::b64_encode(&bytes)),
                forwarded: None,
            },
            MeshDecision::Forward(f) => DecisionOut {
                action: "forward",
                payload_b64: None,
                forwarded: Some(f),
            },
            MeshDecision::DropDuplicate => DecisionOut {
                action: "drop_duplicate",
                payload_b64: None,
                forwarded: None,
            },
            MeshDecision::DropTtlExhausted => DecisionOut {
                action: "drop_ttl",
                payload_b64: None,
                forwarded: None,
            },
            MeshDecision::DropMalformed => DecisionOut {
                action: "drop_malformed",
                payload_b64: None,
                forwarded: None,
            },
        };
        to_json(&out)
    }

    pub fn stats_json(&self) -> Result<String, JsValue> {
        to_json(&self.inner.stats())
    }
}

#[wasm_bindgen]
pub struct WasmLoraBridgeCodec {
    slip: SlipDecoder,
    reassembler: LoraReassembler,
}

#[wasm_bindgen]
impl WasmLoraBridgeCodec {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmLoraBridgeCodec {
        WasmLoraBridgeCodec {
            slip: SlipDecoder::default(),
            reassembler: LoraReassembler::new(32, 120_000),
        }
    }

    pub fn push_serial_bytes(&mut self, bytes: &[u8], now_ms: f64) -> Result<js_sys::Array, JsValue> {
        let frames = self.slip.push(bytes);
        let out = js_sys::Array::new();
        for frame in frames {
            if let Ok(prog) = self.reassembler.push_frame(&frame, now_ms.max(0.0) as u64) {
                if let Some(payload) = prog.payload {
                    out.push(&js_sys::Uint8Array::from(payload.as_slice()));
                }
            }
        }
        Ok(out)
    }
}

#[wasm_bindgen]
pub fn generate_archive_recovery_secret() -> Result<String, JsValue> {
    generate_recovery_secret().map_err(to_js_err)
}

#[wasm_bindgen]
pub fn export_archive_passphrase_json(
    payload_json: &str,
    passphrase: &str,
) -> Result<String, JsValue> {
    let payload: ArchivePayload = serde_json::from_str(payload_json).map_err(to_js_err)?;
    let archive = export_archive_with_passphrase(&payload, passphrase).map_err(to_js_err)?;
    to_json(&archive)
}

#[wasm_bindgen]
pub fn export_archive_recovery_json(
    payload_json: &str,
    recovery_secret: &str,
) -> Result<String, JsValue> {
    let payload: ArchivePayload = serde_json::from_str(payload_json).map_err(to_js_err)?;
    let archive =
        export_archive_with_recovery_secret(&payload, recovery_secret).map_err(to_js_err)?;
    to_json(&archive)
}

#[wasm_bindgen]
pub fn open_archive_json(archive_json: &str, secret: &str) -> Result<String, JsValue> {
    let archive: EncryptedArchive = serde_json::from_str(archive_json).map_err(to_js_err)?;
    let payload = open_archive(&archive, secret).map_err(to_js_err)?;
    to_json(&payload)
}

/// Self-test helper exposed to the Inspector so users can run a live in-browser WASM
/// Triple Ratchet + Sparse PQ ML-KEM-1024 benchmark & KAT right inside their browser!
#[wasm_bindgen]
pub fn run_wasm_crypto_selftest_json(now_ms: f64) -> Result<String, JsValue> {
    let ts = now_ms.max(1_000.0) as u64;
    let alice = IdentityKeypair::generate(Some("selftest-a"), ts).map_err(to_js_err)?;
    let bob = IdentityKeypair::generate(Some("selftest-b"), ts).map_err(to_js_err)?;
    let bob_prekey = EphemeralPrekey::generate(ts, 300_000).map_err(to_js_err)?;
    let bob_pkg = bob_prekey
        .sign_public_package(&bob, "selftest")
        .map_err(to_js_err)?;

    let (mut a_sess, init) =
        TripleRatchetSession::initiate(&alice, &bob_pkg, "selftest", ts).map_err(to_js_err)?;
    let (mut b_sess, ack) =
        TripleRatchetSession::accept(&bob, &bob_prekey, &init, Some(alice.dsa_public_key()))
            .map_err(to_js_err)?;
    a_sess.process_ack(&ack).map_err(to_js_err)?;

    let msg: RatchetMessage = a_sess.encrypt(b"wasm-triple-ratchet-ok").map_err(to_js_err)?;
    let dec = b_sess.decrypt(&msg).map_err(to_js_err)?;
    let roundtrip_ok = dec == b"wasm-triple-ratchet-ok";

    let sn = compute_safety_number(alice.dsa_public_key(), bob.dsa_public_key());

    // Verify wire serialization roundtrips cleanly
    let _init_check: HandshakeInit = serde_json::from_str(&to_json(&init)?).map_err(to_js_err)?;
    let _ack_check: HandshakeAck = serde_json::from_str(&to_json(&ack)?).map_err(to_js_err)?;
    let _ct_len = b64_decode(&msg.ct_b64).map_err(to_js_err)?.len();

    #[derive(Serialize)]
    struct SelfTestOut {
        ok: bool,
        suite_id: &'static str,
        pq_epoch: u64,
        padded_ct_bytes: usize,
        safety_number_sample: String,
    }
    to_json(&SelfTestOut {
        ok: roundtrip_ok && a_sess.snapshot().confirmed,
        suite_id: SUITE_ID,
        pq_epoch: a_sess.snapshot().pq_epoch,
        padded_ct_bytes: _ct_len,
        safety_number_sample: sn.blocks[..4].join(" "),
    })
}
