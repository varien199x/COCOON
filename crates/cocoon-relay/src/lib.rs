#![forbid(unsafe_code)]

pub mod enclave;
pub mod state;
pub mod verify;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use cocoon_core::primitives::{b64_encode, random_bytes};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};

use crate::enclave::RelayEnclave;
use crate::state::{
    now_ms, ClientFrame, RelayConfig, RelayMetrics, RelayState, ServerFrame, TokenBucket,
    DEFAULT_CHUNK_RATE_BURST, DEFAULT_CHUNK_RATE_PER_SEC,
};

pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

pub struct AppContext {
    pub enclave: RelayEnclave,
    pub state: Mutex<RelayState>,
    pub static_dir: Option<PathBuf>,
    pub loopback_only: bool,
    pub loopback_origins: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RelayServerOptions {
    pub bind_addr: SocketAddr,
    pub static_dir: Option<PathBuf>,
    pub tee_report_path: Option<PathBuf>,
    pub config: RelayConfig,
    pub sweep_interval_ms: u64,
}

impl Default for RelayServerOptions {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8787)),
            static_dir: None,
            tee_report_path: None,
            config: RelayConfig::default(),
            sweep_interval_ms: 5_000,
        }
    }
}

pub struct RunningRelay {
    pub local_addr: SocketAddr,
    pub ws_url: String,
    pub http_url: String,
    pub ctx: Arc<AppContext>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl RunningRelay {
    pub async fn metrics(&self) -> RelayMetrics {
        self.ctx.state.lock().await.metrics.clone()
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub async fn start_relay_server(opts: RelayServerOptions) -> std::io::Result<RunningRelay> {
    let enclave = RelayEnclave::initialize(opts.tee_report_path)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    let canonical_static = opts.static_dir.and_then(|dir| {
        let idx = dir.join("index.html");
        if idx.is_file() {
            std::fs::canonicalize(dir).ok()
        } else {
            None
        }
    });

    let listener = TcpListener::bind(opts.bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let loopback_only = local_addr.ip().is_loopback();
    let loopback_origins = if loopback_only {
        let p = local_addr.port();
        vec![
            format!("http://127.0.0.1:{p}"),
            format!("http://localhost:{p}"),
            format!("http://[::1]:{p}"),
        ]
    } else {
        Vec::new()
    };

    let ctx = Arc::new(AppContext {
        enclave,
        state: Mutex::new(RelayState::new(opts.config)),
        static_dir: canonical_static,
        loopback_only,
        loopback_origins,
    });

    // Active expiration sweeper: purges expired rooms & queued ciphertext independently of user activity
    let sweep_ctx = Arc::clone(&ctx);
    let sweep_ms = opts.sweep_interval_ms.max(200);
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(sweep_ms));
        loop {
            interval.tick().await;
            let mut guard = sweep_ctx.state.lock().await;
            guard.sweep_expired(now_ms());
        }
    });

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/ws", get(ws_handler))
        .fallback(get(root_or_static_handler))
        .with_state(Arc::clone(&ctx));

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
            sweeper.abort();
        })
        .await;
    });

    let host_str = if local_addr.ip().is_unspecified() {
        "127.0.0.1".to_string()
    } else {
        local_addr.ip().to_string()
    };
    let http_url = format!("http://{host_str}:{}", local_addr.port());
    let ws_url = format!("ws://{host_str}:{}/ws", local_addr.port());

    Ok(RunningRelay {
        local_addr,
        ws_url,
        http_url,
        ctx,
        shutdown_tx: Some(shutdown_tx),
    })
}

fn apply_security_headers(headers: &mut HeaderMap, is_html: bool) {
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if is_html {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
    } else {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
}

async fn health_handler(State(ctx): State<Arc<AppContext>>) -> Response {
    let body = serde_json::json!({
        "ok": true,
        "version": cocoon_core::PROTOCOL_VERSION,
        "relay_id": ctx.enclave.relay_id,
        "claimed_mode": ctx.enclave.claimed_mode,
        "serving_app": ctx.static_dir.is_some(),
        "loopback_only": ctx.loopback_only,
    });
    let mut resp = (StatusCode::OK, axum::Json(body)).into_response();
    apply_security_headers(resp.headers_mut(), true);
    resp
}

async fn root_or_static_handler(
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    State(ctx): State<Arc<AppContext>>,
) -> Response {
    // Allow WS upgrade on `/` as well as `/ws` for single-port reverse-proxy ergonomics
    if let Ok(ws_upgrade) = ws {
        return handle_ws_upgrade(ws_upgrade, addr, headers, ctx).await;
    }

    let Some(ref static_root) = ctx.static_dir else {
        let mut resp = (
            StatusCode::OK,
            "COCOON v4 content-blind Rust relay — connect via WebSocket (/ws)\n",
        )
            .into_response();
        apply_security_headers(resp.headers_mut(), true);
        return resp;
    };

    let rel = uri.path().trim_start_matches('/');
    let rel_path = if rel.is_empty() { "index.html" } else { rel };
    if rel_path.contains("..") || rel_path.contains('\\') || rel_path.contains('\0') {
        return StatusCode::FORBIDDEN.into_response();
    }

    let candidate = static_root.join(rel_path);
    let resolved = match std::fs::canonicalize(&candidate) {
        Ok(p) if p.starts_with(static_root) && p.is_file() => p,
        _ => static_root.join("index.html"),
    };

    match std::fs::read(&resolved) {
        Ok(bytes) => {
            let mime = mime_for_path(&resolved);
            let is_html = resolved.extension().and_then(|s| s.to_str()) == Some("html");
            let mut resp = (StatusCode::OK, bytes).into_response();
            resp.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            apply_security_headers(resp.headers_mut(), is_html);
            resp
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn mime_for_path(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(ctx): State<Arc<AppContext>>,
) -> Response {
    handle_ws_upgrade(ws, addr, headers, ctx).await
}

async fn handle_ws_upgrade(
    ws: WebSocketUpgrade,
    addr: SocketAddr,
    headers: HeaderMap,
    ctx: Arc<AppContext>,
) -> Response {
    let (max_frame, client_ip) = {
        let guard = ctx.state.lock().await;
        if !guard.config.allowed_origins.is_empty() {
            let origin = headers
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !guard.config.allowed_origins.iter().any(|allowed| allowed == origin) {
                return (StatusCode::FORBIDDEN, "Origin not allowed").into_response();
            }
        } else if ctx.loopback_only {
            // Defend local portable mode against Cross-Site WebSocket Hijacking (CSWSH):
            // browsers always send an Origin header on WS upgrades; reject any cross-origin tab.
            if let Some(origin_val) = headers.get(header::ORIGIN) {
                let origin = origin_val.to_str().unwrap_or("");
                if !ctx.loopback_origins.iter().any(|allowed| allowed == origin) {
                    return (StatusCode::FORBIDDEN, "Cross-site WebSocket origin rejected")
                        .into_response();
                }
            }
        }
        let resolved_ip = if guard.config.trust_loopback_proxy && addr.ip().is_loopback() {
            // Only trust the rightmost entry of the last X-Forwarded-For header appended by
            // the loopback reverse proxy; never trust client-spoofable X-Real-IP or earlier headers.
            headers
                .get_all("x-forwarded-for")
                .iter()
                .last()
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.rsplit(',').next())
                .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
                .unwrap_or_else(|| addr.ip())
        } else {
            addr.ip()
        };
        (guard.config.max_frame_bytes, resolved_ip)
    };

    ws.max_message_size(max_frame)
        .max_frame_size(max_frame)
        .on_upgrade(move |socket| handle_socket(socket, client_ip, ctx))
}

async fn handle_socket(socket: WebSocket, client_ip: std::net::IpAddr, ctx: Arc<AppContext>) {
    let Ok(id_bytes) = random_bytes::<12>() else {
        return;
    };
    let conn_id = hex::encode(id_bytes);
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Arc<str>>(32);
    let (chunk_tx, mut chunk_rx) = mpsc::channel::<Arc<str>>(16);
    let tx = state::ConnTx {
        ctrl: ctrl_tx,
        chunk: chunk_tx,
    };
    let (ping_tx, mut ping_rx) = mpsc::channel::<()>(4);
    // Enforce global & per-IP connection caps BEFORE expensive ML-DSA-87 attestation signing
    let (rate_per_sec, rate_burst, max_frame_bytes, idle_timeout_ms) = {
        let mut guard = ctx.state.lock().await;
        if let Err((code, msg)) = guard.try_register_conn(conn_id.clone(), client_ip, tx.clone()) {
            let err_json = serde_json::to_string(&ServerFrame::Err {
                code: code.to_string(),
                error: msg.to_string(),
            })
            .unwrap_or_default();
            let (mut sink, _) = socket.split();
            let _ = sink.send(Message::Text(err_json.into())).await;
            return;
        }
        (
            guard.config.rate_per_sec,
            guard.config.rate_burst,
            guard.config.max_frame_bytes,
            guard.config.idle_timeout_ms,
        )
    };

    let Ok(nonce_bytes) = random_bytes::<32>() else {
        ctx.state.lock().await.unregister_conn(&conn_id);
        return;
    };
    let nonce = b64_encode(&nonce_bytes);
    let Ok(attestation) = ctx.enclave.issue_quote(&nonce, now_ms()) else {
        ctx.state.lock().await.unregister_conn(&conn_id);
        return;
    };

    let (mut ws_tx, mut ws_rx) = socket.split();

    let hello_json = serde_json::to_string(&ServerFrame::Hello {
        conn_id: conn_id.clone(),
        nonce,
        attestation,
    })
    .unwrap_or_default();
    if ws_tx.send(Message::Text(hello_json.into())).await.is_err() {
        ctx.state.lock().await.unregister_conn(&conn_id);
        return;
    }

    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_ctrl = ctrl_rx.recv() => {
                    let Some(msg) = maybe_ctrl else { break; };
                    if ws_tx.send(Message::Text(msg.as_ref().into())).await.is_err() {
                        break;
                    }
                }
                maybe_ping = ping_rx.recv() => {
                    if maybe_ping.is_none() { break; }
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                maybe_chunk = chunk_rx.recv() => {
                    let Some(msg) = maybe_chunk else { break; };
                    if ws_tx.send(Message::Text(msg.as_ref().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut chat_bucket = TokenBucket::new(rate_burst, now_ms() as f64 / 1000.0);
    let mut chunk_bucket =
        TokenBucket::new(DEFAULT_CHUNK_RATE_BURST, now_ms() as f64 / 1000.0);

    // Slowloris & dead-socket reaper: sends periodic RFC 6455 Ping heartbeats and closes
    // sockets that stop answering Pong OR sit unsubscribed to any room past the grace window.
    let connected_at = tokio::time::Instant::now();
    let mut last_activity = connected_at;
    let idle_timeout = Duration::from_millis(idle_timeout_ms.max(150));
    let unsubscribed_grace = Duration::from_millis((idle_timeout_ms / 2).max(100));
    let heartbeat_period = Duration::from_millis((idle_timeout_ms / 3).max(50));
    let mut heartbeat = tokio::time::interval(heartbeat_period);
    heartbeat.tick().await; // consume immediate initial tick

    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                if last_activity.elapsed() >= idle_timeout {
                    break;
                }
                if connected_at.elapsed() >= unsubscribed_grace {
                    let in_room = ctx.state.lock().await.is_conn_in_any_room(&conn_id);
                    if !in_room {
                        break;
                    }
                }
                let _ = ping_tx.try_send(());
            }
            next = ws_rx.next() => {
                let Some(Ok(msg)) = next else { break; };
                match msg {
                    Message::Text(text) => {
                        last_activity = tokio::time::Instant::now();
                        if text.len() > max_frame_bytes {
                            let _ = tx.try_send(
                                serde_json::to_string(&ServerFrame::Err {
                                    code: "frame_too_large".into(),
                                    error: "frame exceeds maximum size".into(),
                                })
                                .unwrap_or_default(),
                            );
                            break;
                        }
                        let now_s = now_ms() as f64 / 1000.0;
                        match ClientFrame::parse_json(&text) {
                            Ok(parsed) => {
                                let is_chunk = matches!(&parsed, ClientFrame::RoomChunk { .. });
                                let allowed_conn = if is_chunk {
                                    chunk_bucket.allow(
                                        DEFAULT_CHUNK_RATE_PER_SEC,
                                        DEFAULT_CHUNK_RATE_BURST,
                                        now_s,
                                    )
                                } else {
                                    chat_bucket.allow(rate_per_sec, rate_burst, now_s)
                                };
                                if !allowed_conn {
                                    let _ = tx.try_send(
                                        serde_json::to_string(&ServerFrame::Err {
                                            code: "rate_limited".into(),
                                            error: "rate limit exceeded".into(),
                                        })
                                        .unwrap_or_default(),
                                    );
                                    continue;
                                }
                                let mut guard = ctx.state.lock().await;
                                if !guard.allow_ip_frame(client_ip, is_chunk, now_s) {
                                    let _ = tx.try_send(
                                        serde_json::to_string(&ServerFrame::Err {
                                            code: "rate_limited".into(),
                                            error: "source aggregate rate limit exceeded".into(),
                                        })
                                        .unwrap_or_default(),
                                    );
                                    continue;
                                }
                                guard.handle_frame(&conn_id, parsed, now_ms());
                            }
                            Err(_) => {
                                if !chat_bucket.allow(rate_per_sec, rate_burst, now_s) {
                                    continue;
                                }
                                let mut guard = ctx.state.lock().await;
                                guard.metrics.rejected_frames += 1;
                                let _ = tx.try_send(
                                    serde_json::to_string(&ServerFrame::Err {
                                        code: "malformed_frame".into(),
                                        error: "invalid JSON protocol frame".into(),
                                    })
                                    .unwrap_or_default(),
                                );
                            }
                        }
                    }
                    Message::Close(_) => break,
                    Message::Ping(_) | Message::Pong(_) => {
                        last_activity = tokio::time::Instant::now();
                    }
                    Message::Binary(_) => {
                        let mut guard = ctx.state.lock().await;
                        guard.metrics.rejected_frames += 1;
                        break;
                    }
                }
            }
        }
    }

    writer_task.abort();
    ctx.state.lock().await.unregister_conn(&conn_id);
}
