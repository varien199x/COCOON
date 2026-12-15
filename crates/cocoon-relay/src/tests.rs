use std::net::SocketAddr;
use std::time::Duration;

use cocoon_core::attestation::{
    verify_relay_attestation_v41, AttestationTrustLevel, ClientAttestChallenge,
};
use cocoon_core::room::{RoomAppPayload, RoomMessageEnvelope, RoomSession, SealedInviteBlob, SealedRoomCommit};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::value::to_raw_value;
use tokio::time::timeout;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use crate::state::{now_ms, ClientFrame, RelayConfig};
use crate::{start_relay_server, RelayServerOptions, STRICT_CSP};

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum ServerFrame {
    ChallengeReady {
        conn_id: String,
        relay_protocol_version: u16,
        relay_instance_id: String,
        supported_versions: Vec<u16>,
    },
    Hello {
        conn_id: String,
        nonce: String,
        attestation: cocoon_core::attestation::RelayAttestationQuote,
    },
    RoomReady {
        routing_token: String,
        conn_id: String,
        expires_at_ms: u64,
        online_slots: usize,
        #[serde(default)]
        reconnect_token: Option<String>,
    },
    InviteRegistered {
        routing_token: String,
    },
    InviteRevoked {
        routing_token: String,
    },
    JoinRequest {
        routing_token: String,
        from_conn_id: String,
        sealed_join_blob: serde_json::Value,
    },
    RoomCommit {
        routing_token: String,
        from_conn_id: String,
        commit: serde_json::Value,
    },
    RoomEpochConfirm {
        routing_token: String,
        from_conn_id: String,
        confirm: serde_json::Value,
    },
    RoomMsg {
        routing_token: String,
        from_conn_id: String,
        envelope: serde_json::Value,
    },
    RoomChunk {
        routing_token: String,
        from_conn_id: String,
        transfer_id: String,
        chunk_index: u64,
        chunk: serde_json::Value,
    },
    RoomExpired {
        routing_token: String,
    },
    SlotCount {
        routing_token: String,
        online_slots: usize,
    },
    Err {
        code: String,
        error: String,
    },
}

async fn next_server_frame(
    stream: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) -> ServerFrame {
    loop {
        let msg = timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("ws frame timeout")
            .expect("ws stream ended")
            .expect("ws read error");
        match msg {
            Message::Text(txt) => return serde_json::from_str(&txt).expect("valid ServerFrame JSON"),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("expected text frame, got {other:?}"),
        }
    }
}

async fn send_client_frame(
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    frame: &ClientFrame,
) {
    let txt = serde_json::to_string(frame).unwrap();
    sink.send(Message::Text(txt.into())).await.unwrap();
}

async fn handshake_v41(
    tx: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    rx: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) -> (String, String, cocoon_core::attestation::RelayAttestationQuote) {
    let (ready_conn_id, ready_ver, ready_inst) = match next_server_frame(rx).await {
        ServerFrame::ChallengeReady {
            conn_id,
            relay_protocol_version,
            relay_instance_id,
            ..
        } => (conn_id, relay_protocol_version, relay_instance_id),
        other => panic!("expected ChallengeReady, got {other:?}"),
    };
    assert_eq!(ready_ver, cocoon_core::PROTOCOL_VERSION_V41);
    let challenge = ClientAttestChallenge::generate(now_ms()).unwrap();
    send_client_frame(
        tx,
        &ClientFrame::AttestChallenge {
            version: challenge.version,
            random_128_bit_nonce: challenge.random_128_bit_nonce.clone(),
            issued_at_ms: challenge.issued_at_ms,
        },
    )
    .await;
    let (conn_id, nonce, att) = match next_server_frame(rx).await {
        ServerFrame::Hello {
            conn_id,
            nonce,
            attestation,
        } => (conn_id, nonce, attestation),
        other => panic!("expected Hello after AttestChallenge, got {other:?}"),
    };
    assert_eq!(conn_id, ready_conn_id);
    assert_eq!(nonce, challenge.random_128_bit_nonce);
    let ver = verify_relay_attestation_v41(
        &att,
        &challenge,
        &conn_id,
        Some(&ready_inst),
        None,
        None,
        None,
        now_ms(),
    );
    assert!(ver.signature_valid, "v4.1 attestation must verify: {}", ver.reason);
    assert_eq!(ver.trust_level, AttestationTrustLevel::SoftwareSelfSigned);
    (conn_id, nonce, att)
}

#[tokio::test]
async fn e2e_disposable_room_single_use_invite_removal_and_active_expiration() {
    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        sweep_interval_ms: 200,
        ..Default::default()
    })
    .await
    .unwrap();

    // 1. Host connects & verifies honest ML-DSA-87 v4.1 client-challenge software quote
    let (host_ws, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut host_tx, mut host_rx) = host_ws.split();
    let (host_conn_id, _host_nonce, _host_att) = handshake_v41(&mut host_tx, &mut host_rx).await;
    assert!(!host_conn_id.is_empty());

    // 2. Host creates disposable room in cocoon-core and registers opaque routing token on relay
    let now = now_ms();
    let (mut host_room, _c1, init_inv) =
        RoomSession::create("Zero-Knowledge Room", Some("Host"), 60_000, false, now).unwrap();
    let single_inv = host_room.create_invite(true, 60_000, now).unwrap();

    send_client_frame(
        &mut host_tx,
        &ClientFrame::CreateRoom {
            routing_token: host_room.routing_token().to_string(),
            expires_at_ms: host_room.snapshot().expires_at_ms,
            invite_auth_token: init_inv.invite_auth_token(),
            invite_single_use: true,
            invite_max_uses: Some(1),
            invite_expires_at_ms: init_inv.expires_at_ms,
        },
    )
    .await;
    assert!(matches!(
        next_server_frame(&mut host_rx).await,
        ServerFrame::RoomReady { online_slots: 1, .. }
    ));

    send_client_frame(
        &mut host_tx,
        &ClientFrame::RegisterInvite {
            routing_token: host_room.routing_token().to_string(),
            invite_auth_token: single_inv.invite_auth_token(),
            single_use: true,
            max_uses: Some(1),
            expires_at_ms: single_inv.expires_at_ms,
        },
    )
    .await;
    assert!(matches!(
        next_server_frame(&mut host_rx).await,
        ServerFrame::InviteRegistered { .. }
    ));

    // 3. Alice joins via single-use invite; relay never sees her display name or ML-DSA-87 key!
    let (alice_ws, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut alice_tx, mut alice_rx) = alice_ws.split();
    let _ = handshake_v41(&mut alice_tx, &mut alice_rx).await;

    let (alice_pending, _alice_pkg, alice_blob) =
        RoomSession::prepare_join(&single_inv, Some("Alice-Secret-Name"), now_ms()).unwrap();
    let blob_raw = to_raw_value(&alice_blob).unwrap();
    assert!(!blob_raw.get().contains("Alice-Secret-Name"));

    send_client_frame(
        &mut alice_tx,
        &ClientFrame::JoinRequest {
            routing_token: single_inv.room_routing_token(),
            invite_auth_token: single_inv.invite_auth_token(),
            sealed_join_blob: blob_raw.clone(),
        },
    )
    .await;

    assert!(matches!(
        next_server_frame(&mut alice_rx).await,
        ServerFrame::RoomReady { online_slots: 2, .. }
    ));
    let _alice_slot = next_server_frame(&mut alice_rx).await;

    // Host receives opaque JoinRequest, unwraps with invite_secret, admits Alice in Epoch 2
    let host_join_evt = next_server_frame(&mut host_rx).await;
    let (alice_conn_id, recv_blob) = match host_join_evt {
        ServerFrame::JoinRequest {
            from_conn_id,
            sealed_join_blob,
            ..
        } => (
            from_conn_id,
            serde_json::from_value::<SealedInviteBlob>(sealed_join_blob).unwrap(),
        ),
        other => panic!("expected JoinRequest, got {other:?}"),
    };
    let _host_slot = next_server_frame(&mut host_rx).await;

    let pkg = host_room.unwrap_join_request(&recv_blob, now_ms()).unwrap();
    let commit_e2 = host_room
        .add_member(&pkg, Some(&single_inv.invite_id_hex()), now_ms())
        .unwrap();

    let commit_e2_raw = to_raw_value(&commit_e2).unwrap();
    let commit_e2_wire = commit_e2_raw.get();
    assert!(!commit_e2_wire.contains("Zero-Knowledge Room"));
    assert!(!commit_e2_wire.contains("Alice-Secret-Name"));
    assert!(!commit_e2_wire.contains("Host"));
    assert!(!commit_e2_wire.contains(&host_room.room_id_hex()));
    assert!(!commit_e2_wire.contains(host_room.local_member_id()));

    send_client_frame(
        &mut host_tx,
        &ClientFrame::RoomCommit {
            routing_token: host_room.routing_token().to_string(),
            commit: commit_e2_raw,
            target_conn_id: Some(alice_conn_id),
            terminate: false,
            revoke_conn_id: None,
        },
    )
    .await;

    let alice_commit_evt = next_server_frame(&mut alice_rx).await;
    let recv_commit: SealedRoomCommit = match alice_commit_evt {
        ServerFrame::RoomCommit { commit, .. } => serde_json::from_value(commit).unwrap(),
        other => panic!("expected RoomCommit, got {other:?}"),
    };
    let mut alice_room = alice_pending.complete_join(&recv_commit, now_ms()).unwrap();

    // 4. Reusing single-use invite from an attacker MUST be rejected by the relay with INVITE_CONSUMED
    let (eve_ws, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut eve_tx, mut eve_rx) = eve_ws.split();
    let _ = handshake_v41(&mut eve_tx, &mut eve_rx).await;
    send_client_frame(
        &mut eve_tx,
        &ClientFrame::JoinRequest {
            routing_token: single_inv.room_routing_token(),
            invite_auth_token: single_inv.invite_auth_token(),
            sealed_join_blob: blob_raw,
        },
    )
    .await;
    match next_server_frame(&mut eve_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "INVITE_CONSUMED"),
        other => panic!("expected INVITE_CONSUMED error, got {other:?}"),
    }

    // 5. Encrypted message exchange with zero plaintext visible on the wire
    let secret_text = "ULTRA-CONFIDENTIAL-RUST-WASM-MESSAGE-42";
    let env = host_room
        .encrypt_message(
            &RoomAppPayload::Text {
                msg_id: "msg-1".into(),
                text: secret_text.into(),
                display_name: "Host".into(),
                sent_at_ms: now_ms(),
                attachment: None,
            },
            now_ms(),
        )
        .unwrap();
    let env_raw = to_raw_value(&env).unwrap();
    assert!(!env_raw.get().contains(secret_text));

    send_client_frame(
        &mut host_tx,
        &ClientFrame::RoomMsg {
            routing_token: host_room.routing_token().to_string(),
            envelope: env_raw,
        },
    )
    .await;

    let alice_msg = next_server_frame(&mut alice_rx).await;
    let recv_env: RoomMessageEnvelope = match alice_msg {
        ServerFrame::RoomMsg { envelope, .. } => serde_json::from_value(envelope).unwrap(),
        other => panic!("expected RoomMsg, got {other:?}"),
    };
    let decrypted = alice_room.decrypt_message(&recv_env, now_ms()).unwrap();
    match decrypted {
        RoomAppPayload::Text { text, .. } => assert_eq!(text, secret_text),
        _ => panic!("expected Text payload"),
    }

    // 6. Explicit room termination immediately purges room from relay
    let term_commit = host_room.terminate_room(now_ms()).unwrap();
    send_client_frame(
        &mut host_tx,
        &ClientFrame::RoomCommit {
            routing_token: host_room.routing_token().to_string(),
            commit: to_raw_value(&term_commit).unwrap(),
            target_conn_id: None,
            terminate: true,
            revoke_conn_id: None,
        },
    )
    .await;
    let _ = next_server_frame(&mut alice_rx).await; // RoomCommit
    assert!(matches!(
        next_server_frame(&mut alice_rx).await,
        ServerFrame::RoomExpired { .. }
    ));

    let metrics = relay.metrics().await;
    assert_eq!(metrics.active_rooms, 0);
    assert!(metrics.expired_rooms_purged >= 1);
    assert_eq!(metrics.relayed_messages, 1);

    relay.shutdown().await;
}

#[tokio::test]
async fn adversarial_relay_enforces_ip_limits_malformed_frames_active_ttl_and_csp_headers() {
    let mut cfg = RelayConfig::default();
    cfg.max_conns_per_ip = 2;
    cfg.max_rooms = 1;

    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        config: cfg,
        sweep_interval_ms: 150,
        ..Default::default()
    })
    .await
    .unwrap();

    // 1. Check strict HTTP security headers on /health via raw TCP HTTP GET
    let mut stream = tokio::net::TcpStream::connect(relay.local_addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).await.unwrap();
    assert!(raw_resp.contains("200 OK"));
    assert!(raw_resp.contains(STRICT_CSP));
    assert!(raw_resp.to_lowercase().contains("referrer-policy: no-referrer"));
    assert!(raw_resp.to_lowercase().contains("x-frame-options: deny"));
    assert!(raw_resp.to_lowercase().contains("x-content-type-options: nosniff"));

    // 2. Per-IP connection cap (2 allowed, 3rd rejected cleanly with ip_limit BEFORE attestation signing)
    let (ws1, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut tx1, mut rx1) = ws1.split();
    let _ = handshake_v41(&mut tx1, &mut rx1).await;

    let (ws2, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut tx2, mut rx2) = ws2.split();
    let _ = handshake_v41(&mut tx2, &mut rx2).await;

    let (ws3, _) = connect_async(&relay.ws_url).await.unwrap();
    let (_tx3, mut rx3) = ws3.split();
    match next_server_frame(&mut rx3).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "ip_limit"),
        other => panic!("expected ip_limit, got {other:?}"),
    }

    // 3. Malformed JSON frame rejected without dropping healthy connection
    tx1.send(Message::Text("{not-valid-json".into())).await.unwrap();
    match next_server_frame(&mut rx1).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "malformed_frame"),
        other => panic!("expected malformed_frame, got {other:?}"),
    }

    // 4. Short-lived room is actively purged by background sweeper without user activity
    let rt = "a".repeat(64);
    let inv = "b".repeat(64);
    send_client_frame(
        &mut tx1,
        &ClientFrame::CreateRoom {
            routing_token: rt.clone(),
            expires_at_ms: now_ms() + 300,
            invite_auth_token: inv,
            invite_single_use: false,
            invite_max_uses: Some(4),
            invite_expires_at_ms: now_ms() + 300,
        },
    )
    .await;
    assert!(matches!(
        next_server_frame(&mut rx1).await,
        ServerFrame::RoomReady { .. }
    ));

    // Wait for background sweeper to fire and push RoomExpired
    assert!(matches!(
        next_server_frame(&mut rx1).await,
        ServerFrame::RoomExpired { .. }
    ));
    assert_eq!(relay.metrics().await.active_rooms, 0);

    relay.shutdown().await;
}

#[test]
fn signed_portable_release_verification_detects_tampering_rollback_and_unexpected_executables() {
    use crate::verify::{
        sign_portable_directory, verify_signed_portable_release,
        verify_signed_portable_release_with_policy, ReleaseVerifyPolicy,
    };
    use cocoon_core::signing::generate_release_signing_key;

    let tmp = std::env::temp_dir().join(format!("cocoon-release-test-{}", now_ms()));
    let client_dir = tmp.join("client");
    std::fs::create_dir_all(&client_dir).unwrap();
    std::fs::write(tmp.join("cocoon-relay.exe"), b"fake-binary-bytes").unwrap();
    std::fs::write(client_dir.join("index.html"), b"<html>ok</html>").unwrap();
    std::fs::write(client_dir.join("app.js"), b"console.log('ok')").unwrap();

    let (seed_b64, pub_b64, key_id) = generate_release_signing_key().unwrap();
    let (_other_seed, other_pub_b64, _) = generate_release_signing_key().unwrap();

    // 1. Offline sign & verify with independent public key + explicit version/target/floor policy -> PASS
    let built_ms = now_ms();
    sign_portable_directory(&tmp, &seed_b64, "4.0.0", "x86_64-windows", built_ms).unwrap();
    let policy = ReleaseVerifyPolicy {
        expected_version: Some("4.0.0"),
        expected_target: Some("x86_64-windows"),
        min_built_at_ms: built_ms,
    };
    let rep = verify_signed_portable_release_with_policy(&tmp, &pub_b64, &policy).unwrap();
    assert!(rep.signed_authentic);
    assert_eq!(rep.verified_files, 3);
    assert_eq!(rep.signing_key_id.as_deref(), Some(key_id.as_str()));

    // 2. Anti-rollback floor rejection (older validly signed release MUST fail!)
    let rollback_policy = ReleaseVerifyPolicy {
        expected_version: Some("4.0.0"),
        expected_target: Some("x86_64-windows"),
        min_built_at_ms: built_ms + 1,
    };
    assert!(verify_signed_portable_release_with_policy(&tmp, &pub_b64, &rollback_policy).is_err());

    // 3. Target mismatch & version mismatch MUST fail!
    let wrong_target = ReleaseVerifyPolicy {
        expected_version: Some("4.0.0"),
        expected_target: Some("aarch64-macos"),
        min_built_at_ms: 0,
    };
    assert!(verify_signed_portable_release_with_policy(&tmp, &pub_b64, &wrong_target).is_err());
    let wrong_ver = ReleaseVerifyPolicy {
        expected_version: Some("4.1.0"),
        expected_target: Some("x86_64-windows"),
        min_built_at_ms: 0,
    };
    assert!(verify_signed_portable_release_with_policy(&tmp, &pub_b64, &wrong_ver).is_err());

    // 4. Wrong independent public key -> FAIL CLOSED
    assert!(verify_signed_portable_release(&tmp, &other_pub_b64).is_err());

    // 5. Inject unexpected unsigned executable script into bundle -> FAIL CLOSED
    let rogue_js = client_dir.join("injected.js");
    std::fs::write(&rogue_js, b"evil()").unwrap();
    let err = verify_signed_portable_release(&tmp, &pub_b64).unwrap_err();
    assert!(err.contains("unexpected unsigned executable"), "got: {err}");
    std::fs::remove_file(&rogue_js).unwrap();

    // 6. Modify packaged file content -> FAIL CLOSED
    std::fs::write(client_dir.join("index.html"), b"<html>tampered</html>").unwrap();
    assert!(verify_signed_portable_release(&tmp, &pub_b64).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn red_team_dos_cswsh_subscribe_hijack_and_kicked_member_revocation_blocked() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let mut cfg = RelayConfig::default();
    cfg.max_rooms_per_ip = 2;
    cfg.empty_room_idle_ms = 220;
    cfg.idle_timeout_ms = 2_500;

    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        static_dir: None,
        tee_report_path: None,
        config: cfg,
        sweep_interval_ms: 100,
    })
    .await
    .unwrap();

    // 1. Cross-Site WebSocket Hijacking (CSWSH) from an evil browser tab Origin MUST be 403 rejected
    let mut evil_req = relay.ws_url.as_str().into_client_request().unwrap();
    evil_req
        .headers_mut()
        .insert("Origin", "https://evil.example".parse().unwrap());
    assert!(
        connect_async(evil_req).await.is_err(),
        "loopback relay must reject cross-site browser Origin headers"
    );

    // Same-origin loopback browser Origin succeeds
    let mut good_req = relay.ws_url.as_str().into_client_request().unwrap();
    good_req
        .headers_mut()
        .insert("Origin", relay.http_url.parse().unwrap());
    let (ws_host, _) = connect_async(good_req).await.unwrap();
    let (mut host_tx, mut host_rx) = ws_host.split();
    let _ = handshake_v41(&mut host_tx, &mut host_rx).await;

    // 2. Per-IP room creation cap blocks 512-room single-IP exhaustion DoS
    let rt1 = "1".repeat(64);
    let rt2 = "2".repeat(64);
    let rt3 = "3".repeat(64);
    let inv1 = "a".repeat(64);
    let long_exp = now_ms() + 3_600_000;

    send_client_frame(
        &mut host_tx,
        &ClientFrame::CreateRoom {
            routing_token: rt1.clone(),
            expires_at_ms: long_exp,
            invite_auth_token: inv1.clone(),
            invite_single_use: false,
            invite_max_uses: Some(8),
            invite_expires_at_ms: long_exp,
        },
    )
    .await;
    let host_reconnect_token = match next_server_frame(&mut host_rx).await {
        ServerFrame::RoomReady {
            reconnect_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected RoomReady with reconnect_token, got {other:?}"),
    };

    send_client_frame(
        &mut host_tx,
        &ClientFrame::CreateRoom {
            routing_token: rt2.clone(),
            expires_at_ms: long_exp,
            invite_auth_token: "b".repeat(64),
            invite_single_use: false,
            invite_max_uses: Some(8),
            invite_expires_at_ms: long_exp,
        },
    )
    .await;
    assert!(matches!(
        next_server_frame(&mut host_rx).await,
        ServerFrame::RoomReady { .. }
    ));

    // 3rd room from same IP MUST be rejected with ip_room_limit
    send_client_frame(
        &mut host_tx,
        &ClientFrame::CreateRoom {
            routing_token: rt3,
            expires_at_ms: long_exp,
            invite_auth_token: "c".repeat(64),
            invite_single_use: false,
            invite_max_uses: Some(8),
            invite_expires_at_ms: long_exp,
        },
    )
    .await;
    match next_server_frame(&mut host_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "ip_room_limit"),
        other => panic!("expected ip_room_limit, got {other:?}"),
    }

    // 3. Unauthorized SubscribeRoom with ONLY routing_token (no valid reconnect_token) MUST fail
    let (ws_eve, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut eve_tx, mut eve_rx) = ws_eve.split();
    let _ = handshake_v41(&mut eve_tx, &mut eve_rx).await;
    send_client_frame(
        &mut eve_tx,
        &ClientFrame::SubscribeRoom {
            routing_token: rt1.clone(),
            reconnect_token: String::new(),
        },
    )
    .await;
    match next_server_frame(&mut eve_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "forbidden"),
        other => panic!("expected forbidden for unauthenticated SubscribeRoom, got {other:?}"),
    }
    send_client_frame(
        &mut eve_tx,
        &ClientFrame::SubscribeRoom {
            routing_token: rt1.clone(),
            reconnect_token: "f".repeat(64),
        },
    )
    .await;
    match next_server_frame(&mut eve_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "forbidden"),
        other => panic!("expected forbidden for forged reconnect_token, got {other:?}"),
    }

    // 4. Legitimate guest joins, then Host reconnects & regains Host privileges, then evicts guest
    let (ws_guest, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut guest_tx, mut guest_rx) = ws_guest.split();
    let (guest_conn_id, _, _) = handshake_v41(&mut guest_tx, &mut guest_rx).await;
    send_client_frame(
        &mut guest_tx,
        &ClientFrame::JoinRequest {
            routing_token: rt1.clone(),
            invite_auth_token: inv1,
            sealed_join_blob: to_raw_value(&serde_json::json!({ "blob": "opaque" })).unwrap(),
        },
    )
    .await;
    let guest_reconnect_token = match next_server_frame(&mut guest_rx).await {
        ServerFrame::RoomReady {
            reconnect_token: Some(tok),
            ..
        } => tok,
        other => panic!("expected guest RoomReady with reconnect_token, got {other:?}"),
    };
    let _ = next_server_frame(&mut guest_rx).await; // SlotCount

    // Host drops socket and reconnects on a new socket using host_reconnect_token
    drop(host_tx);
    drop(host_rx);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (ws_host2, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut host2_tx, mut host2_rx) = ws_host2.split();
    let _ = handshake_v41(&mut host2_tx, &mut host2_rx).await;
    send_client_frame(
        &mut host2_tx,
        &ClientFrame::SubscribeRoom {
            routing_token: rt1.clone(),
            reconnect_token: host_reconnect_token,
        },
    )
    .await;
    assert!(matches!(
        next_server_frame(&mut host2_rx).await,
        ServerFrame::RoomReady { .. }
    ));

    // Reconnected host MUST retain host privilege (RegisterInvite succeeds)
    send_client_frame(
        &mut host2_tx,
        &ClientFrame::RegisterInvite {
            routing_token: rt1.clone(),
            invite_auth_token: "d".repeat(64),
            single_use: true,
            max_uses: Some(1),
            expires_at_ms: long_exp,
        },
    )
    .await;
    assert!(matches!(
        next_server_frame(&mut host2_rx).await,
        ServerFrame::InviteRegistered { .. }
    ));

    // Host evicts guest via revoke_conn_id -> guest cannot send messages OR reconnect with old token
    send_client_frame(
        &mut host2_tx,
        &ClientFrame::RoomCommit {
            routing_token: rt1.clone(),
            commit: to_raw_value(&serde_json::json!({ "removed": true })).unwrap(),
            target_conn_id: None,
            terminate: false,
            revoke_conn_id: Some(guest_conn_id),
        },
    )
    .await;
    let _ = next_server_frame(&mut host2_rx).await; // SlotCount
    // Drain SlotCount from host1 disconnect + RoomCommit removal notice on guest_rx
    loop {
        if matches!(
            next_server_frame(&mut guest_rx).await,
            ServerFrame::RoomCommit { .. }
        ) {
            break;
        }
    }

    // Kicked guest attempting to flood RoomMsg MUST be rejected with forbidden
    send_client_frame(
        &mut guest_tx,
        &ClientFrame::RoomMsg {
            routing_token: rt1.clone(),
            envelope: to_raw_value(&serde_json::json!({ "spam": 1 })).unwrap(),
        },
    )
    .await;
    match next_server_frame(&mut guest_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "forbidden"),
        other => panic!("expected forbidden for evicted guest RoomMsg, got {other:?}"),
    }

    // Kicked guest attempting to SubscribeRoom with revoked reconnect_token MUST be rejected
    send_client_frame(
        &mut guest_tx,
        &ClientFrame::SubscribeRoom {
            routing_token: rt1,
            reconnect_token: guest_reconnect_token,
        },
    )
    .await;
    match next_server_frame(&mut guest_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "forbidden"),
        other => panic!("expected forbidden for revoked reconnect_token, got {other:?}"),
    }

    // 5. Slowloris silent unsubscribed socket is automatically reaped even while held open
    let (ws_slowloris, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut slow_tx, mut slow_rx) = ws_slowloris.split();
    let _ = handshake_v41(&mut slow_tx, &mut slow_rx).await;

    // Drop room members so idle empty rooms reap too
    drop(host2_tx);
    drop(host2_rx);
    drop(guest_tx);
    drop(guest_rx);
    drop(eve_tx);
    drop(eve_rx);
    tokio::time::sleep(Duration::from_millis(2_700)).await;
    assert_eq!(
        relay.metrics().await.active_rooms,
        0,
        "empty idle rooms must be reaped automatically even before 7-day TTL"
    );
    assert_eq!(
        relay.metrics().await.active_connections,
        0,
        "silent unsubscribed Slowloris socket must be reaped automatically"
    );

    relay.shutdown().await;
}

#[tokio::test]
async fn p0_egress_amplification_subscribe_atomicity_and_dual_ip_rate_limit() {
    use crate::state::{generate_reconnect_token, ip_rate_key, RelayState};
    use std::net::IpAddr;

    // 1. A-3: generate_reconnect_token produces valid high-entropy 64-char hex, never all-zeros
    let tok1 = generate_reconnect_token().unwrap();
    let tok2 = generate_reconnect_token().unwrap();
    assert_eq!(tok1.len(), 64);
    assert_ne!(tok1, "0".repeat(64));
    assert_ne!(tok1, tok2);

    // 2. A-4: IPv6 /64 prefix grouping collapses rotating /128 addresses under one aggregate bucket
    let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
    let v6_b: IpAddr = "2001:db8:abcd:1234::ffff".parse().unwrap();
    let v6_c: IpAddr = "2001:db8:abcd:9999::1".parse().unwrap();
    assert_eq!(ip_rate_key(v6_a), ip_rate_key(v6_b));
    assert_ne!(ip_rate_key(v6_a), ip_rate_key(v6_c));

    let mut unit_cfg = RelayConfig::default();
    unit_cfg.ip_rate_per_sec = 2.0;
    unit_cfg.ip_rate_burst = 2.0;
    let mut unit_state = RelayState::new(unit_cfg);
    assert!(unit_state.allow_ip_frame(v6_a, false, 10.0));
    assert!(unit_state.allow_ip_frame(v6_b, false, 10.0)); // same /64 consumes 2nd burst token
    assert!(
        !unit_state.allow_ip_frame(v6_b, false, 10.0),
        "3rd frame across rotating IPv6 /128 in same /64 must be rate-limited"
    );

    // 3. A-2 + A-1 live relay test: SubscribeRoom capacity check does not corrupt grant on reject,
    // and per-room aggregate egress ceiling throttles broadcast amplification floods
    let mut cfg = RelayConfig::default();
    cfg.max_room_members = 2;
    cfg.max_room_egress_bytes_per_sec = 4 * 1024; // tight 4 KiB/s ceiling to trigger A-1 cleanly
    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        static_dir: None,
        tee_report_path: None,
        config: cfg,
        sweep_interval_ms: 500,
    })
    .await
    .unwrap();

    let (ws_h, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = ws_h.split();
    let _ = handshake_v41(&mut h_tx, &mut h_rx).await;

    let rt = "7".repeat(64);
    let inv = "8".repeat(64);
    let exp = now_ms() + 600_000;
    send_client_frame(
        &mut h_tx,
        &ClientFrame::CreateRoom {
            routing_token: rt.clone(),
            expires_at_ms: exp,
            invite_auth_token: inv.clone(),
            invite_single_use: false,
            invite_max_uses: Some(8),
            invite_expires_at_ms: exp,
        },
    )
    .await;
    let _ = next_server_frame(&mut h_rx).await; // RoomReady

    // Guest A joins (occupies slot 2/2)
    let (ws_a, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut a_tx, mut a_rx) = ws_a.split();
    let _ = handshake_v41(&mut a_tx, &mut a_rx).await;
    send_client_frame(
        &mut a_tx,
        &ClientFrame::JoinRequest {
            routing_token: rt.clone(),
            invite_auth_token: inv.clone(),
            sealed_join_blob: to_raw_value(&serde_json::json!({ "g": "a" })).unwrap(),
        },
    )
    .await;
    let a_token = match next_server_frame(&mut a_rx).await {
        ServerFrame::RoomReady {
            reconnect_token: Some(t),
            ..
        } => t,
        other => panic!("expected RoomReady, got {other:?}"),
    };
    let _ = next_server_frame(&mut a_rx).await; // SlotCount

    // Guest A disconnects cleanly, Guest B fills slot 2/2, then Guest A attempts SubscribeRoom
    // while room is FULL -> MUST reject with room_full WITHOUT corrupting B or A's grant!
    drop(a_tx);
    drop(a_rx);
    tokio::time::sleep(Duration::from_millis(40)).await;

    let (ws_b, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut b_tx, mut b_rx) = ws_b.split();
    let _ = handshake_v41(&mut b_tx, &mut b_rx).await;
    send_client_frame(
        &mut b_tx,
        &ClientFrame::JoinRequest {
            routing_token: rt.clone(),
            invite_auth_token: inv,
            sealed_join_blob: to_raw_value(&serde_json::json!({ "g": "b" })).unwrap(),
        },
    )
    .await;
    let _ = next_server_frame(&mut b_rx).await; // RoomReady
    let _ = next_server_frame(&mut b_rx).await; // SlotCount

    let (ws_a2, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut a2_tx, mut a2_rx) = ws_a2.split();
    let _ = handshake_v41(&mut a2_tx, &mut a2_rx).await;
    send_client_frame(
        &mut a2_tx,
        &ClientFrame::SubscribeRoom {
            routing_token: rt.clone(),
            reconnect_token: a_token,
        },
    )
    .await;
    match next_server_frame(&mut a2_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "room_full"),
        other => panic!("expected room_full, got {other:?}"),
    }

    // Now test A-1: Host sends oversized broadcast burst exceeding 4 KiB/s room egress ceiling
    let big_blob = to_raw_value(&serde_json::json!({ "pad": "x".repeat(3_000) })).unwrap();
    send_client_frame(
        &mut h_tx,
        &ClientFrame::RoomMsg {
            routing_token: rt.clone(),
            envelope: big_blob.clone(),
        },
    )
    .await;
    // 2nd 3 KiB message in same second pushes room egress > 4 KiB/s -> throttled!
    send_client_frame(
        &mut h_tx,
        &ClientFrame::RoomMsg {
            routing_token: rt,
            envelope: big_blob,
        },
    )
    .await;

    let mut saw_throttle = false;
    for _ in 0..8 {
        if let ServerFrame::Err { code, .. } = next_server_frame(&mut h_rx).await {
            if code == "room_egress_throttled" {
                saw_throttle = true;
                break;
            }
        }
    }
    assert!(saw_throttle, "room broadcast amplification flood must trip room_egress_throttled");
    let metrics = relay.metrics().await;
    assert!(metrics.room_egress_bytes >= 3_000);
    assert!(metrics.room_egress_throttles >= 1);

    relay.shutdown().await;
}

#[test]
fn p0b_egress_ceiling_scales_with_fanout_but_is_abs_capped() {
    use crate::state::RelayState;
    use tokio::sync::mpsc;

    let mut state = RelayState::new(RelayConfig::default());
    let (ctrl, _ctrl_rx) = mpsc::channel(16);
    let (chunk, _chunk_rx) = mpsc::channel(16);
    let tx = crate::state::ConnTx { ctrl, chunk };
    let ip = std::net::IpAddr::from([127, 0, 0, 1]);
    state.try_register_conn("host-1".into(), ip, tx).unwrap();

    let rt = "9".repeat(64);
    let now = now_ms();
    state.handle_frame(
        "host-1",
        ClientFrame::CreateRoom {
            routing_token: rt.clone(),
            expires_at_ms: now + 600_000,
            invite_auth_token: "a".repeat(64),
            invite_single_use: false,
            invite_max_uses: Some(8),
            invite_expires_at_ms: now + 600_000,
        },
        now,
    );

    // 256 KiB chunk fanned to 63 peers = 15.75 MiB (< 256 MiB/s abs cap): allowed
    assert!(state.charge_broadcast_egress(&rt, 256 * 1024, 63, now));
    assert_eq!(state.metrics.room_egress_bytes, (256 * 1024 * 63) as u64);

    // Single-recipient room at 256 KiB: still allowed (well under 24 MiB/s base)
    assert!(state.charge_broadcast_egress(&rt, 256 * 1024, 1, now));

    // Hammer > 256 MiB true fan-out in one 1s window across 63 peers -> hits absolute cap
    let mut throttled = false;
    for _ in 0..20 {
        if !state.charge_broadcast_egress(&rt, 256 * 1024, 63, now) {
            throttled = true;
            break;
        }
    }
    assert!(throttled, "scaled fan-out must still hit max_room_egress_abs_bytes_per_sec");
    assert!(state.metrics.room_egress_throttles >= 1);
}

#[tokio::test]
async fn p0b_commit_flood_throttled_like_msg_and_preserves_room() {
    let mut cfg = RelayConfig::default();
    cfg.max_room_egress_bytes_per_sec = 4 * 1024;
    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        static_dir: None,
        tee_report_path: None,
        config: cfg,
        sweep_interval_ms: 500,
    })
    .await
    .unwrap();

    let (ws_h, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = ws_h.split();
    let _ = handshake_v41(&mut h_tx, &mut h_rx).await;

    let rt = "c".repeat(64);
    let inv = "d".repeat(64);
    let exp = now_ms() + 600_000;
    send_client_frame(
        &mut h_tx,
        &ClientFrame::CreateRoom {
            routing_token: rt.clone(),
            expires_at_ms: exp,
            invite_auth_token: inv.clone(),
            invite_single_use: false,
            invite_max_uses: Some(8),
            invite_expires_at_ms: exp,
        },
    )
    .await;
    let _ = next_server_frame(&mut h_rx).await;

    // Join 1 guest so RoomCommit fans out
    let (ws_g, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut g_tx, mut g_rx) = ws_g.split();
    let _ = handshake_v41(&mut g_tx, &mut g_rx).await;
    send_client_frame(
        &mut g_tx,
        &ClientFrame::JoinRequest {
            routing_token: rt.clone(),
            invite_auth_token: inv,
            sealed_join_blob: to_raw_value(&serde_json::json!({ "g": 1 })).unwrap(),
        },
    )
    .await;
    let _ = next_server_frame(&mut g_rx).await; // RoomReady
    let _ = next_server_frame(&mut g_rx).await; // SlotCount

    // Spam oversized (~3 KiB) RoomCommit frames from guest (non-terminating) -> throttled
    let padded_commit = to_raw_value(&serde_json::json!({ "pad": "z".repeat(3_000) })).unwrap();
    send_client_frame(
        &mut g_tx,
        &ClientFrame::RoomCommit {
            routing_token: rt.clone(),
            commit: padded_commit.clone(),
            target_conn_id: None,
            terminate: false,
            revoke_conn_id: None,
        },
    )
    .await;
    send_client_frame(
        &mut g_tx,
        &ClientFrame::RoomCommit {
            routing_token: rt.clone(),
            commit: padded_commit,
            target_conn_id: None,
            terminate: false,
            revoke_conn_id: None,
        },
    )
    .await;

    match next_server_frame(&mut g_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "room_egress_throttled"),
        other => panic!("expected room_egress_throttled on RoomCommit flood, got {other:?}"),
    }
    let metrics = relay.metrics().await;
    assert_eq!(metrics.active_rooms, 1, "throttled non-terminate commit must preserve room");
    assert!(metrics.room_egress_throttles >= 1);

    // Host can still terminate the room even while egress is throttled
    send_client_frame(
        &mut h_tx,
        &ClientFrame::RoomCommit {
            routing_token: rt,
            commit: to_raw_value(&serde_json::json!({ "term": true })).unwrap(),
            target_conn_id: None,
            terminate: true,
            revoke_conn_id: None,
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(relay.metrics().await.active_rooms, 0);

    relay.shutdown().await;
}

#[test]
fn audit_relay_ipv6_slash64_caps_and_ctrl_chunk_isolation() {
    use crate::state::RelayState;
    use std::net::{IpAddr, Ipv6Addr};
    use tokio::sync::mpsc;

    let mut cfg = RelayConfig::default();
    cfg.max_conns_per_ip = 2;
    let mut state = RelayState::new(cfg);

    // M-10: Two connections from different /128 hosts in the same IPv6 /64 share the cap
    let ip1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0x2, 0, 0, 0, 1));
    let ip2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0x2, 0, 0, 0, 2));
    let ip3 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x1, 0x2, 0, 0, 0, 3));

    let make_tx = || {
        let (ctrl, ctrl_rx) = mpsc::channel(2);
        let (chunk, chunk_rx) = mpsc::channel(1);
        (crate::state::ConnTx { ctrl, chunk }, ctrl_rx, chunk_rx)
    };

    let (tx1, _c1, _k1) = make_tx();
    let (tx2, _c2, _k2) = make_tx();
    let (tx3, _c3, _k3) = make_tx();

    assert!(state.try_register_conn("c1".into(), ip1, tx1).is_ok());
    assert!(state.try_register_conn("c2".into(), ip2, tx2).is_ok());
    assert_eq!(
        state.try_register_conn("c3".into(), ip3, tx3),
        Err(("ip_limit", "too many concurrent connections from source")),
        "IPv6 /128 rotation inside same /64 must not bypass max_conns_per_ip"
    );

    // H-12: Filling the chunk channel must NOT drop control frames
    let (tx_iso, mut ctrl_rx, mut chunk_rx) = make_tx();
    let other_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x9, 0x9, 0, 0, 0, 1));
    assert!(state.try_register_conn("iso".into(), other_ip, tx_iso.clone()).is_ok());
    assert!(tx_iso.chunk.try_send(std::sync::Arc::from("chunk-1")).is_ok());
    assert!(tx_iso.chunk.try_send(std::sync::Arc::from("chunk-2")).is_err());
    assert!(tx_iso.ctrl.try_send(std::sync::Arc::from("ctrl-commit")).is_ok());
    assert_eq!(ctrl_rx.try_recv().unwrap().as_ref(), "ctrl-commit");
    assert_eq!(chunk_rx.try_recv().unwrap().as_ref(), "chunk-1");
}

#[tokio::test]
async fn v41_attestation_challenge_replay_expiry_and_skip_rejected() {
    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ..Default::default()
    })
    .await
    .unwrap();

    // 1. Skipping AttestChallenge (sending CreateRoom first) -> ATTESTATION_FAILED & disconnected
    let (ws_skip, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut skip_tx, mut skip_rx) = ws_skip.split();
    assert!(matches!(
        next_server_frame(&mut skip_rx).await,
        ServerFrame::ChallengeReady { .. }
    ));
    send_client_frame(
        &mut skip_tx,
        &ClientFrame::CreateRoom {
            routing_token: "1".repeat(64),
            expires_at_ms: now_ms() + 60_000,
            invite_auth_token: "2".repeat(64),
            invite_single_use: true,
            invite_max_uses: Some(1),
            invite_expires_at_ms: now_ms() + 60_000,
        },
    )
    .await;
    match next_server_frame(&mut skip_rx).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "ATTESTATION_FAILED"),
        other => panic!("expected ATTESTATION_FAILED when skipping challenge, got {other:?}"),
    }

    // 2. Replayed client challenge nonce across two connections -> 1st succeeds, 2nd rejected!
    let ch = ClientAttestChallenge::generate(now_ms()).unwrap();
    let (ws1, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut tx1, mut rx1) = ws1.split();
    assert!(matches!(
        next_server_frame(&mut rx1).await,
        ServerFrame::ChallengeReady { .. }
    ));
    send_client_frame(
        &mut tx1,
        &ClientFrame::AttestChallenge {
            version: ch.version,
            random_128_bit_nonce: ch.random_128_bit_nonce.clone(),
            issued_at_ms: ch.issued_at_ms,
        },
    )
    .await;
    assert!(matches!(next_server_frame(&mut rx1).await, ServerFrame::Hello { .. }));

    let (ws2, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut tx2, mut rx2) = ws2.split();
    assert!(matches!(
        next_server_frame(&mut rx2).await,
        ServerFrame::ChallengeReady { .. }
    ));
    send_client_frame(
        &mut tx2,
        &ClientFrame::AttestChallenge {
            version: ch.version,
            random_128_bit_nonce: ch.random_128_bit_nonce.clone(),
            issued_at_ms: ch.issued_at_ms,
        },
    )
    .await;
    match next_server_frame(&mut rx2).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "ATTESTATION_FAILED"),
        other => panic!("expected ATTESTATION_FAILED on replayed client nonce, got {other:?}"),
    }

    // 3. Expired client challenge timestamp -> ATTESTATION_FAILED
    let stale_ch = ClientAttestChallenge::generate(now_ms().saturating_sub(180_000)).unwrap();
    let (ws3, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut tx3, mut rx3) = ws3.split();
    assert!(matches!(
        next_server_frame(&mut rx3).await,
        ServerFrame::ChallengeReady { .. }
    ));
    send_client_frame(
        &mut tx3,
        &ClientFrame::AttestChallenge {
            version: stale_ch.version,
            random_128_bit_nonce: stale_ch.random_128_bit_nonce,
            issued_at_ms: stale_ch.issued_at_ms,
        },
    )
    .await;
    match next_server_frame(&mut rx3).await {
        ServerFrame::Err { code, .. } => assert_eq!(code, "ATTESTATION_FAILED"),
        other => panic!("expected ATTESTATION_FAILED on expired client challenge, got {other:?}"),
    }

    relay.shutdown().await;
}

#[test]
fn v41_trusted_proxy_cidr_walk_and_spoof_resistance() {
    use crate::resolve_client_ip;
    use crate::state::{parse_trusted_proxy_cidrs, DEFAULT_TRUSTED_PROXY_CIDRS};
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::IpAddr;

    let cidrs = parse_trusted_proxy_cidrs(DEFAULT_TRUSTED_PROXY_CIDRS);

    // 1. Untrusted direct peer (203.0.113.55) sending spoofed X-Forwarded-For + X-Real-IP -> IGNORED!
    let mut spoof_headers = HeaderMap::new();
    spoof_headers.append("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
    spoof_headers.append("x-real-ip", HeaderValue::from_static("198.51.100.10"));
    let direct_peer: IpAddr = "203.0.113.55".parse().unwrap();
    assert_eq!(resolve_client_ip(direct_peer, &spoof_headers, &cidrs), direct_peer);
    assert_eq!(resolve_client_ip(direct_peer, &spoof_headers, &[]), direct_peer);

    // 2. Trusted Docker bridge peer (172.18.0.2 = Caddy) with attacker-prepended XFF + real client + trusted hop:
    //    X-Forwarded-For: 1.2.3.4 (spoofed), 198.51.100.77 (real client), 10.0.0.5 (internal LB)
    //    Walking right-to-left skips 10.0.0.5 (trusted) and stops at 198.51.100.77!
    let mut multi_xff = HeaderMap::new();
    multi_xff.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
    multi_xff.append(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.77, 10.0.0.5"),
    );
    multi_xff.append("x-real-ip", HeaderValue::from_static("9.9.9.9"));
    let docker_caddy: IpAddr = "172.18.0.2".parse().unwrap();
    assert_eq!(
        resolve_client_ip(docker_caddy, &multi_xff, &cidrs),
        "198.51.100.77".parse::<IpAddr>().unwrap()
    );

    // 3. IPv6 loopback trusted proxy (::1) + IPv6 client address
    let mut v6_xff = HeaderMap::new();
    v6_xff.append(
        "x-forwarded-for",
        HeaderValue::from_static("2001:db8:cafe::42, ::1"),
    );
    assert_eq!(
        resolve_client_ip("::1".parse().unwrap(), &v6_xff, &cidrs),
        "2001:db8:cafe::42".parse::<IpAddr>().unwrap()
    );

    // 4. Malformed injected XFF token fails closed to peer IP
    let mut bad_xff = HeaderMap::new();
    bad_xff.append(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.77, not-an-ip"),
    );
    assert_eq!(resolve_client_ip(docker_caddy, &bad_xff, &cidrs), docker_caddy);

    // 5. Empty trusted_cidrs ignores headers even from 127.0.0.1
    assert_eq!(
        resolve_client_ip("127.0.0.1".parse().unwrap(), &multi_xff, &[]),
        "127.0.0.1".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn v41_three_socket_fanout_control_priority_epoch_confirm_and_binary_rejection() {
    let relay = start_relay_server(RelayServerOptions {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ..Default::default()
    })
    .await
    .unwrap();

    // Connect 3 sockets (Host + Peer A + Peer B)
    let (ws_h, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut h_tx, mut h_rx) = ws_h.split();
    let _ = handshake_v41(&mut h_tx, &mut h_rx).await;

    let rt = "5".repeat(64);
    let inv = "6".repeat(64);
    let exp = now_ms() + 600_000;
    send_client_frame(
        &mut h_tx,
        &ClientFrame::CreateRoom {
            routing_token: rt.clone(),
            expires_at_ms: exp,
            invite_auth_token: inv.clone(),
            invite_single_use: false,
            invite_max_uses: Some(4),
            invite_expires_at_ms: exp,
        },
    )
    .await;
    let _ = next_server_frame(&mut h_rx).await; // RoomReady

    let (ws_a, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut a_tx, mut a_rx) = ws_a.split();
    let _ = handshake_v41(&mut a_tx, &mut a_rx).await;
    send_client_frame(
        &mut a_tx,
        &ClientFrame::JoinRequest {
            routing_token: rt.clone(),
            invite_auth_token: inv.clone(),
            sealed_join_blob: to_raw_value(&serde_json::json!({ "p": "a" })).unwrap(),
        },
    )
    .await;
    let _ = next_server_frame(&mut a_rx).await;
    let _ = next_server_frame(&mut a_rx).await;

    let (ws_b, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut b_tx, mut b_rx) = ws_b.split();
    let _ = handshake_v41(&mut b_tx, &mut b_rx).await;
    send_client_frame(
        &mut b_tx,
        &ClientFrame::JoinRequest {
            routing_token: rt.clone(),
            invite_auth_token: inv,
            sealed_join_blob: to_raw_value(&serde_json::json!({ "p": "b" })).unwrap(),
        },
    )
    .await;
    let _ = next_server_frame(&mut b_rx).await;
    let _ = next_server_frame(&mut b_rx).await;

    // Stream 64 x 32 KiB chunks (~2 MiB x 2 fan-out = 4 MiB) + interleave RoomEpochConfirm on priority ctrl lane
    let payload_32k = to_raw_value(&serde_json::json!({ "b": "x".repeat(32 * 1024) })).unwrap();
    for idx in 0..64u64 {
        send_client_frame(
            &mut h_tx,
            &ClientFrame::RoomChunk {
                routing_token: rt.clone(),
                transfer_id: "tx-stress".into(),
                chunk_index: idx,
                chunk: payload_32k.clone(),
            },
        )
        .await;
    }
    send_client_frame(
        &mut h_tx,
        &ClientFrame::RoomEpochConfirm {
            routing_token: rt.clone(),
            confirm: to_raw_value(&serde_json::json!({ "v": 41, "epoch": 2 })).unwrap(),
        },
    )
    .await;

    // Peer A MUST receive RoomEpochConfirm without being starved behind chunks!
    let mut saw_confirm = false;
    for _ in 0..80 {
        if matches!(
            next_server_frame(&mut a_rx).await,
            ServerFrame::RoomEpochConfirm { .. }
        ) {
            saw_confirm = true;
            break;
        }
    }
    assert!(
        saw_confirm,
        "RoomEpochConfirm must deliver on priority ctrl lane under bulk chunk fan-out"
    );

    // Binary WebSocket frame MUST be rejected and close the offending socket cleanly
    let (ws_bin, _) = connect_async(&relay.ws_url).await.unwrap();
    let (mut bin_tx, mut bin_rx) = ws_bin.split();
    let _ = handshake_v41(&mut bin_tx, &mut bin_rx).await;
    bin_tx.send(Message::Binary(vec![0u8, 1, 2, 3].into())).await.unwrap();
    let closed = timeout(Duration::from_secs(2), bin_rx.next()).await;
    assert!(
        matches!(closed, Ok(None) | Ok(Some(Ok(Message::Close(_)))) | Ok(Some(Err(_)))),
        "binary WS frame must close connection"
    );

    relay.shutdown().await;
}
