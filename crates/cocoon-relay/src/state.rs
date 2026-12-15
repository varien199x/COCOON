use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::sync::Arc;
use tokio::sync::mpsc;

pub const DEFAULT_TRUSTED_PROXY_CIDRS: &str =
    "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";
pub const MAX_USED_ATTEST_CHALLENGES: usize = 8192;
pub const ATTEST_CHALLENGE_CACHE_TTL_MS: u64 = 120_000;

/// Pure-Rust IPv4/IPv6 CIDR matcher for trusted reverse-proxy allowlisting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let ip: IpAddr = addr_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 32,
                };
                if prefix_len > 32 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix_len)
                };
                Some(IpCidr::V4 {
                    network: u32::from(v4) & mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 128,
                };
                if prefix_len > 128 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix_len)
                };
                Some(IpCidr::V6 {
                    network: u128::from(v6) & mask,
                    prefix_len,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        match (self, normalized) {
            (IpCidr::V4 { network, prefix_len }, IpAddr::V4(v4)) => {
                let mask = if *prefix_len == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - *prefix_len)
                };
                (u32::from(v4) & mask) == *network
            }
            (IpCidr::V6 { network, prefix_len }, IpAddr::V6(v6)) => {
                let mask = if *prefix_len == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - *prefix_len)
                };
                (u128::from(v6) & mask) == *network
            }
            _ => false,
        }
    }
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so CIDR checks
/// and IP rate-limit buckets treat dual-stack sockets consistently.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub fn parse_trusted_proxy_cidrs(csv: &str) -> Vec<IpCidr> {
    if csv.trim().eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    csv.split(',')
        .filter_map(IpCidr::parse)
        .collect()
}

pub fn is_trusted_proxy_ip(ip: IpAddr, cidrs: &[IpCidr]) -> bool {
    let norm = normalize_ip(ip);
    let _ = (Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
    cidrs.iter().any(|c| c.contains(norm))
}

/// Separate bounded outbound channels per WebSocket connection:
/// - `ctrl`: control/chat frames (`RoomCommit`, `RoomMsg`, `RoomExpired`, `SlotCount`, `Err`)
/// - `chunk`: best-effort bulk `RoomChunk` traffic (cannot starve or drop control frames)
/// Payloads are shared via `Arc<str>` across fan-out recipients to avoid O(N) heap clones.
#[derive(Clone)]
pub struct ConnTx {
    pub ctrl: mpsc::Sender<Arc<str>>,
    pub chunk: mpsc::Sender<Arc<str>>,
}

impl ConnTx {
    pub fn try_send(&self, msg: String) -> Result<(), mpsc::error::TrySendError<Arc<str>>> {
        self.ctrl.try_send(Arc::from(msg))
    }
}

pub const DEFAULT_MAX_FRAME_BYTES: usize = 512 * 1024;
pub const DEFAULT_MAX_CONNECTIONS: usize = 2048;
pub const DEFAULT_MAX_CONNS_PER_IP: usize = 32;
pub const DEFAULT_MAX_ROOMS: usize = 512;
pub const DEFAULT_MAX_ROOMS_PER_IP: usize = 8;
pub const DEFAULT_MAX_ROOM_MEMBERS: usize = 64;
pub const DEFAULT_MAX_ROOM_QUEUE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_MAX_GLOBAL_QUEUE_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_ROOM_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const DEFAULT_EMPTY_ROOM_IDLE_MS: u64 = 10 * 60 * 1000;
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 120 * 1000;
pub const DEFAULT_MAX_ROOM_EGRESS_BYTES_PER_SEC: usize = 24 * 1024 * 1024;
pub const DEFAULT_MAX_ROOM_EGRESS_ABS_BYTES_PER_SEC: usize = 256 * 1024 * 1024;
pub const DEFAULT_ROOM_EGRESS_HYSTERESIS_MS: u64 = 5_000;
pub const DEFAULT_RATE_PER_SEC: f64 = 30.0;
pub const DEFAULT_RATE_BURST: f64 = 60.0;
pub const DEFAULT_IP_RATE_PER_SEC: f64 = 120.0;
pub const DEFAULT_IP_RATE_BURST: f64 = 240.0;
pub const DEFAULT_CHUNK_RATE_PER_SEC: f64 = 400.0;
pub const DEFAULT_CHUNK_RATE_BURST: f64 = 128.0;
pub const DEFAULT_IP_CHUNK_RATE_PER_SEC: f64 = 800.0;
pub const DEFAULT_IP_CHUNK_RATE_BURST: f64 = 256.0;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn is_valid_hex_token(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_frame_bytes: usize,
    pub max_connections: usize,
    pub max_conns_per_ip: usize,
    pub max_rooms: usize,
    pub max_rooms_per_ip: usize,
    pub max_room_members: usize,
    pub max_room_queue_bytes: usize,
    pub max_global_queue_bytes: usize,
    pub empty_room_idle_ms: u64,
    pub idle_timeout_ms: u64,
    pub max_room_egress_bytes_per_sec: usize,
    /// Absolute room egress ceiling regardless of fan-out scaling. Prevents the
    /// per-recipient scale factor from licensing gigabit-class floods in max-size rooms.
    pub max_room_egress_abs_bytes_per_sec: usize,
    pub rate_per_sec: f64,
    pub rate_burst: f64,
    pub ip_rate_per_sec: f64,
    pub ip_rate_burst: f64,
    pub allowed_origins: Vec<String>,
    /// Only trust X-Forwarded-For / X-Real-IP when peer socket is loopback (e.g. Caddy on VPS).
    /// Disabled by default so directly exposed relays never trust spoofed proxy headers.
    pub trust_loopback_proxy: bool,
    /// Explicit trusted reverse-proxy CIDR allowlist (e.g. `127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`).
    /// When empty and `trust_loopback_proxy` is false, all proxy forwarding headers are ignored.
    pub trusted_proxy_cidrs: Vec<IpCidr>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            max_rooms: DEFAULT_MAX_ROOMS,
            max_rooms_per_ip: DEFAULT_MAX_ROOMS_PER_IP,
            max_room_members: DEFAULT_MAX_ROOM_MEMBERS,
            max_room_queue_bytes: DEFAULT_MAX_ROOM_QUEUE_BYTES,
            max_global_queue_bytes: DEFAULT_MAX_GLOBAL_QUEUE_BYTES,
            empty_room_idle_ms: DEFAULT_EMPTY_ROOM_IDLE_MS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            max_room_egress_bytes_per_sec: DEFAULT_MAX_ROOM_EGRESS_BYTES_PER_SEC,
            max_room_egress_abs_bytes_per_sec: DEFAULT_MAX_ROOM_EGRESS_ABS_BYTES_PER_SEC,
            rate_per_sec: DEFAULT_RATE_PER_SEC,
            rate_burst: DEFAULT_RATE_BURST,
            ip_rate_per_sec: DEFAULT_IP_RATE_PER_SEC,
            ip_rate_burst: DEFAULT_IP_RATE_BURST,
            allowed_origins: Vec::new(),
            trust_loopback_proxy: false,
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

impl RelayConfig {
    pub fn effective_trusted_proxy_cidrs(&self) -> Vec<IpCidr> {
        if !self.trusted_proxy_cidrs.is_empty() {
            self.trusted_proxy_cidrs.clone()
        } else if self.trust_loopback_proxy {
            parse_trusted_proxy_cidrs(DEFAULT_TRUSTED_PROXY_CIDRS)
        } else {
            Vec::new()
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientFrame {
    /// Client-generated 128-bit single-use attestation challenge (v4.1 mandatory first frame).
    AttestChallenge {
        version: u16,
        random_128_bit_nonce: String,
        issued_at_ms: u64,
    },
    /// Host creates an opaque room slot bound to `routing_token` and `expires_at_ms`.
    CreateRoom {
        routing_token: String,
        expires_at_ms: u64,
        invite_auth_token: String,
        invite_single_use: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite_max_uses: Option<u8>,
        invite_expires_at_ms: u64,
    },
    /// Host registers an additional single-use or bounded multi-use opaque invite auth token.
    RegisterInvite {
        routing_token: String,
        invite_auth_token: String,
        single_use: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_uses: Option<u8>,
        expires_at_ms: u64,
    },
    /// Host revokes one or all active invitations on the relay.
    RevokeInvite {
        routing_token: String,
        invite_auth_token: Option<String>,
    },
    /// Joiner attaches to an opaque room slot presenting `invite_auth_token` + encrypted join blob.
    JoinRequest {
        routing_token: String,
        invite_auth_token: String,
        sealed_join_blob: Box<RawValue>,
    },
    /// Member reconnects to an active room using the per-slot `reconnect_token` issued in `RoomReady`.
    SubscribeRoom {
        routing_token: String,
        reconnect_token: String,
    },
    /// Broadcast an opaque encrypted `SealedRoomCommit` to all room connections (and optionally specific target conn).
    RoomCommit {
        routing_token: String,
        commit: Box<RawValue>,
        target_conn_id: Option<String>,
        terminate: bool,
        revoke_conn_id: Option<String>,
    },
    /// Broadcast a v4.1 fork-readable `SealedEpochConfirmV41` frame over priority control lane.
    RoomEpochConfirm {
        routing_token: String,
        confirm: Box<RawValue>,
    },
    /// Broadcast an opaque encrypted RoomMessageEnvelope to all room connections.
    RoomMsg {
        routing_token: String,
        envelope: Box<RawValue>,
    },
    /// Stream an opaque encrypted file chunk live (NEVER queued in room memory or written to disk).
    RoomChunk {
        routing_token: String,
        transfer_id: String,
        chunk_index: u64,
        chunk: Box<RawValue>,
    },
    /// Optional opt-in WebRTC P2P signaling scoped strictly within the active room.
    RoomSignal {
        routing_token: String,
        target_conn_id: String,
        signal: Box<RawValue>,
    },
    /// Leave a room slot immediately.
    LeaveRoom {
        routing_token: String,
    },
}

/// Flat zero-copy wire deserializer avoiding `serde_json::Value` heap tree amplification.
#[derive(Deserialize)]
struct WireClientFrame {
    t: String,
    version: Option<u16>,
    random_128_bit_nonce: Option<String>,
    issued_at_ms: Option<u64>,
    routing_token: Option<String>,
    expires_at_ms: Option<u64>,
    invite_auth_token: Option<String>,
    invite_single_use: Option<bool>,
    invite_max_uses: Option<u8>,
    invite_expires_at_ms: Option<u64>,
    single_use: Option<bool>,
    max_uses: Option<u8>,
    sealed_join_blob: Option<Box<RawValue>>,
    reconnect_token: Option<String>,
    commit: Option<Box<RawValue>>,
    confirm: Option<Box<RawValue>>,
    target_conn_id: Option<String>,
    terminate: Option<bool>,
    revoke_conn_id: Option<String>,
    envelope: Option<Box<RawValue>>,
    transfer_id: Option<String>,
    chunk_index: Option<u64>,
    chunk: Option<Box<RawValue>>,
    signal: Option<Box<RawValue>>,
}

impl ClientFrame {
    /// Parses a client WebSocket JSON frame without expanding opaque encrypted blobs into
    /// `serde_json::Value` DOM trees (defends against JSON memory/CPU amplification DoS).
    pub fn parse_json(raw: &str) -> Result<Self, &'static str> {
        let w: WireClientFrame = serde_json::from_str(raw).map_err(|_| "invalid JSON")?;
        match w.t.as_str() {
            "attest_challenge" => Ok(ClientFrame::AttestChallenge {
                version: w.version.ok_or("missing version")?,
                random_128_bit_nonce: w
                    .random_128_bit_nonce
                    .ok_or("missing random_128_bit_nonce")?,
                issued_at_ms: w.issued_at_ms.ok_or("missing issued_at_ms")?,
            }),
            "create_room" => Ok(ClientFrame::CreateRoom {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                expires_at_ms: w.expires_at_ms.ok_or("missing expires_at_ms")?,
                invite_auth_token: w.invite_auth_token.ok_or("missing invite_auth_token")?,
                invite_single_use: w.invite_single_use.unwrap_or(true),
                invite_max_uses: w.invite_max_uses,
                invite_expires_at_ms: w
                    .invite_expires_at_ms
                    .ok_or("missing invite_expires_at_ms")?,
            }),
            "register_invite" => Ok(ClientFrame::RegisterInvite {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                invite_auth_token: w.invite_auth_token.ok_or("missing invite_auth_token")?,
                single_use: w.single_use.unwrap_or(true),
                max_uses: w.max_uses,
                expires_at_ms: w.expires_at_ms.ok_or("missing expires_at_ms")?,
            }),
            "revoke_invite" => Ok(ClientFrame::RevokeInvite {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                invite_auth_token: w.invite_auth_token,
            }),
            "join_request" => Ok(ClientFrame::JoinRequest {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                invite_auth_token: w.invite_auth_token.ok_or("missing invite_auth_token")?,
                sealed_join_blob: w.sealed_join_blob.ok_or("missing sealed_join_blob")?,
            }),
            "subscribe_room" => Ok(ClientFrame::SubscribeRoom {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                reconnect_token: w.reconnect_token.unwrap_or_default(),
            }),
            "room_commit" => Ok(ClientFrame::RoomCommit {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                commit: w.commit.ok_or("missing commit")?,
                target_conn_id: w.target_conn_id,
                terminate: w.terminate.unwrap_or(false),
                revoke_conn_id: w.revoke_conn_id,
            }),
            "room_epoch_confirm" => Ok(ClientFrame::RoomEpochConfirm {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                confirm: w.confirm.ok_or("missing confirm")?,
            }),
            "room_msg" => Ok(ClientFrame::RoomMsg {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                envelope: w.envelope.ok_or("missing envelope")?,
            }),
            "room_chunk" => Ok(ClientFrame::RoomChunk {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                transfer_id: w.transfer_id.ok_or("missing transfer_id")?,
                chunk_index: w.chunk_index.ok_or("missing chunk_index")?,
                chunk: w.chunk.ok_or("missing chunk")?,
            }),
            "room_signal" => Ok(ClientFrame::RoomSignal {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
                target_conn_id: w.target_conn_id.ok_or("missing target_conn_id")?,
                signal: w.signal.ok_or("missing signal")?,
            }),
            "leave_room" => Ok(ClientFrame::LeaveRoom {
                routing_token: w.routing_token.ok_or("missing routing_token")?,
            }),
            _ => Err("unknown frame type"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerFrame {
    /// Sent immediately on WS open so the client can bind its fresh 128-bit `AttestChallenge`
    /// to `(conn_id, relay_protocol_version, relay_instance_id)`.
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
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
        sealed_join_blob: Box<RawValue>,
    },
    RoomCommit {
        routing_token: String,
        from_conn_id: String,
        commit: Box<RawValue>,
    },
    RoomEpochConfirm {
        routing_token: String,
        from_conn_id: String,
        confirm: Box<RawValue>,
    },
    RoomMsg {
        routing_token: String,
        from_conn_id: String,
        envelope: Box<RawValue>,
    },
    RoomChunk {
        routing_token: String,
        from_conn_id: String,
        transfer_id: String,
        chunk_index: u64,
        chunk: Box<RawValue>,
    },
    RoomSignal {
        routing_token: String,
        from_conn_id: String,
        signal: Box<RawValue>,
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

#[derive(Debug, Clone)]
pub struct InviteSlot {
    pub single_use: bool,
    pub remaining_uses: u8,
    pub expires_at_ms: u64,
    pub consumed: bool,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
struct QueuedCiphertext {
    frame_json: String,
    bytes: usize,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ReconnectGrant {
    pub conn_id: String,
    pub is_host: bool,
}

pub struct OpaqueRoom {
    pub host_conn_id: String,
    pub creator_ip: Option<IpAddr>,
    pub expires_at_ms: u64,
    pub empty_since_ms: Option<u64>,
    pub members: HashSet<String>,
    pub invites: HashMap<String, InviteSlot>,
    pub reconnect_tokens: HashMap<String, ReconnectGrant>,
    egress_window_start_ms: u64,
    egress_window_bytes: usize,
    throttled_until_ms: u64,
    queued: VecDeque<QueuedCiphertext>,
    queued_bytes: usize,
}

impl OpaqueRoom {
    fn new(host_conn_id: String, creator_ip: Option<IpAddr>, expires_at_ms: u64, now: u64) -> Self {
        let mut members = HashSet::new();
        members.insert(host_conn_id.clone());
        Self {
            host_conn_id,
            creator_ip,
            expires_at_ms,
            empty_since_ms: None,
            members,
            invites: HashMap::new(),
            reconnect_tokens: HashMap::new(),
            egress_window_start_ms: now,
            egress_window_bytes: 0,
            throttled_until_ms: 0,
            queued: VecDeque::new(),
            queued_bytes: 0,
        }
    }

    /// Sliding-window per-room aggregate egress budget with 10x hysteresis demotion
    /// to prevent single rogue members from turning 64-peer rooms into broadcast amplifiers.
    fn try_consume_egress(&mut self, bytes: usize, ceiling_bytes_per_sec: usize, now: u64) -> bool {
        if now.saturating_sub(self.egress_window_start_ms) >= 1_000 {
            self.egress_window_start_ms = now;
            self.egress_window_bytes = 0;
        }
        let effective_ceiling = if now < self.throttled_until_ms {
            (ceiling_bytes_per_sec / 10).max(64 * 1024)
        } else {
            ceiling_bytes_per_sec
        };
        if self.egress_window_bytes.saturating_add(bytes) > effective_ceiling {
            self.throttled_until_ms = now.saturating_add(DEFAULT_ROOM_EGRESS_HYSTERESIS_MS);
            return false;
        }
        self.egress_window_bytes = self.egress_window_bytes.saturating_add(bytes);
        true
    }
}

/// Fail-closed CSPRNG token minting — NEVER falls back to predictable zeros.
pub fn generate_reconnect_token() -> Result<String, &'static str> {
    cocoon_core::primitives::random_bytes::<32>()
        .map(hex::encode)
        .map_err(|_| "cryptographic entropy unavailable")
}

/// Groups IPv4 by exact host address and IPv6 by /64 prefix for aggregate rate-limiting.
pub fn ip_rate_key(ip: IpAddr) -> [u8; 8] {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [0, 0, 0, 0, o[0], o[1], o[2], o[3]]
        }
        IpAddr::V6(v6) => {
            let s = v6.octets();
            [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
        }
    }
}

pub struct TokenBucket {
    tokens: f64,
    last_sec: f64,
}

impl TokenBucket {
    pub fn new(burst: f64, now_s: f64) -> Self {
        Self {
            tokens: burst,
            last_sec: now_s,
        }
    }

    pub fn allow(&mut self, rate: f64, burst: f64, now_s: f64) -> bool {
        let elapsed = (now_s - self.last_sec).max(0.0);
        self.tokens = (self.tokens + elapsed * rate).min(burst);
        self.last_sec = now_s;
        if self.tokens < 1.0 {
            false
        } else {
            self.tokens -= 1.0;
            true
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RelayMetrics {
    pub active_connections: usize,
    pub active_rooms: usize,
    pub total_queued_bytes: usize,
    pub relayed_commits: u64,
    pub relayed_messages: u64,
    pub relayed_chunks: u64,
    pub room_egress_bytes: u64,
    pub room_egress_throttles: u64,
    pub chunk_backpressure_drops: u64,
    pub expired_rooms_purged: u64,
    pub rejected_frames: u64,
}

pub struct RelayState {
    pub config: RelayConfig,
    connections: HashMap<String, ConnTx>,
    ip_counts: HashMap<[u8; 8], usize>,
    ip_room_counts: HashMap<[u8; 8], usize>,
    ip_chat_buckets: HashMap<[u8; 8], TokenBucket>,
    ip_chunk_buckets: HashMap<[u8; 8], TokenBucket>,
    conn_ips: HashMap<String, IpAddr>,
    conn_rooms: HashMap<String, HashSet<String>>,
    rooms: HashMap<String, OpaqueRoom>,
    used_attest_challenges: HashMap<String, u64>,
    total_queued_bytes: usize,
    pub metrics: RelayMetrics,
}

impl RelayState {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            config,
            connections: HashMap::new(),
            ip_counts: HashMap::new(),
            ip_room_counts: HashMap::new(),
            ip_chat_buckets: HashMap::new(),
            ip_chunk_buckets: HashMap::new(),
            conn_ips: HashMap::new(),
            conn_rooms: HashMap::new(),
            rooms: HashMap::new(),
            used_attest_challenges: HashMap::new(),
            total_queued_bytes: 0,
            metrics: RelayMetrics::default(),
        }
    }

    /// Enforces single-use client attestation challenge nonces with bounded expiry cache.
    pub fn consume_attest_challenge(
        &mut self,
        nonce: &str,
        now: u64,
    ) -> Result<(), (&'static str, &'static str)> {
        self.used_attest_challenges.retain(|_, exp| *exp > now);
        if self.used_attest_challenges.contains_key(nonce) {
            return Err(("ATTESTATION_FAILED", "replayed client attestation challenge nonce"));
        }
        if self.used_attest_challenges.len() >= MAX_USED_ATTEST_CHALLENGES {
            // Evict oldest half when under scanner flood while keeping active entries
            self.used_attest_challenges.retain(|_, exp| *exp > now + ATTEST_CHALLENGE_CACHE_TTL_MS / 2);
            if self.used_attest_challenges.len() >= MAX_USED_ATTEST_CHALLENGES {
                self.used_attest_challenges.clear();
            }
        }
        self.used_attest_challenges
            .insert(nonce.to_string(), now.saturating_add(ATTEST_CHALLENGE_CACHE_TTL_MS));
        Ok(())
    }

    /// Dual-key aggregate rate check per IPv4 address / IPv6 /64 prefix so opening 32 sockets
    /// from one source cannot multiply relay rate budgets 32x.
    pub fn allow_ip_frame(&mut self, ip: IpAddr, is_chunk: bool, now_s: f64) -> bool {
        let key = ip_rate_key(ip);
        if is_chunk {
            let bucket = self
                .ip_chunk_buckets
                .entry(key)
                .or_insert_with(|| TokenBucket::new(DEFAULT_IP_CHUNK_RATE_BURST, now_s));
            bucket.allow(DEFAULT_IP_CHUNK_RATE_PER_SEC, DEFAULT_IP_CHUNK_RATE_BURST, now_s)
        } else {
            let rate = self.config.ip_rate_per_sec;
            let burst = self.config.ip_rate_burst;
            let bucket = self
                .ip_chat_buckets
                .entry(key)
                .or_insert_with(|| TokenBucket::new(burst, now_s));
            bucket.allow(rate, burst, now_s)
        }
    }

    /// Charges true wire fan-out bytes (`json_len * recipients_len`) against the room's
    /// sliding-window egress budget.
    ///
    /// Single accounting path for EVERY broadcast frame type (`room_msg`, `room_chunk`,
    /// `room_commit`) so no variant silently bypasses the ceiling. The ceiling scales with
    /// recipient count so legitimate 256 KiB Drop chunks fanned to 63 peers aren't penalized
    /// by a 1:1 ceiling, while clamping to `max_room_egress_abs_bytes_per_sec` so max-size
    /// rooms cannot amplify unbounded bandwidth.
    pub fn charge_broadcast_egress(
        &mut self,
        routing_token: &str,
        json_len: usize,
        recipients_len: usize,
        now: u64,
    ) -> bool {
        if recipients_len == 0 {
            return true;
        }
        let fanout_bytes = json_len.saturating_mul(recipients_len);
        let scaled = self
            .config
            .max_room_egress_bytes_per_sec
            .saturating_mul(recipients_len);
        let ceiling = scaled.min(self.config.max_room_egress_abs_bytes_per_sec);
        let allowed = self
            .rooms
            .get_mut(routing_token)
            .is_some_and(|r| r.try_consume_egress(fanout_bytes, ceiling, now));
        if allowed {
            self.metrics.room_egress_bytes = self
                .metrics
                .room_egress_bytes
                .saturating_add(fanout_bytes as u64);
        } else {
            self.metrics.room_egress_throttles =
                self.metrics.room_egress_throttles.saturating_add(1);
        }
        allowed
    }

    pub fn try_register_conn(
        &mut self,
        conn_id: String,
        ip: IpAddr,
        tx: ConnTx,
    ) -> Result<(), (&'static str, &'static str)> {
        if self.connections.len() >= self.config.max_connections {
            return Err(("server_busy", "relay connection capacity reached"));
        }
        let ip_key = ip_rate_key(ip);
        let ip_count = self.ip_counts.get(&ip_key).copied().unwrap_or(0);
        if ip_count >= self.config.max_conns_per_ip {
            return Err(("ip_limit", "too many concurrent connections from source"));
        }
        self.ip_counts.insert(ip_key, ip_count + 1);
        self.conn_ips.insert(conn_id.clone(), ip);
        self.connections.insert(conn_id.clone(), tx);
        self.conn_rooms.insert(conn_id, HashSet::new());
        self.metrics.active_connections = self.connections.len();
        Ok(())
    }

    pub fn is_conn_in_any_room(&self, conn_id: &str) -> bool {
        self.conn_rooms
            .get(conn_id)
            .is_some_and(|rooms| !rooms.is_empty())
    }

    pub fn unregister_conn(&mut self, conn_id: &str) {
        self.connections.remove(conn_id);
        if let Some(ip) = self.conn_ips.remove(conn_id) {
            let ip_key = ip_rate_key(ip);
            if let Some(c) = self.ip_counts.get_mut(&ip_key) {
                if *c <= 1 {
                    self.ip_counts.remove(&ip_key);
                } else {
                    *c -= 1;
                }
            }
        }
        if let Some(room_tokens) = self.conn_rooms.remove(conn_id) {
            for rt in room_tokens {
                let mut notify_members: Vec<String> = Vec::new();
                let mut count = 0usize;
                if let Some(room) = self.rooms.get_mut(&rt) {
                    room.members.remove(conn_id);
                    count = room.members.len();
                    if count == 0 {
                        room.empty_since_ms.get_or_insert_with(now_ms);
                    }
                    notify_members = room.members.iter().cloned().collect();
                }
                if count > 0 {
                    let frame = ServerFrame::SlotCount {
                        routing_token: rt,
                        online_slots: count,
                    };
                    if let Ok(json) = serde_json::to_string(&frame) {
                        for cid in notify_members {
                            self.send_raw(&cid, &json);
                        }
                    }
                }
            }
        }
        self.metrics.active_connections = self.connections.len();
    }

    fn send_frame(&self, conn_id: &str, frame: &ServerFrame) {
        if let Ok(json) = serde_json::to_string(frame) {
            self.send_raw(conn_id, &json);
        }
    }

    fn send_raw(&self, conn_id: &str, json: &str) {
        if let Some(tx) = self.connections.get(conn_id) {
            let shared: Arc<str> = Arc::from(json);
            let _ = tx.ctrl.try_send(shared);
        }
    }

    pub fn handle_frame(&mut self, conn_id: &str, frame: ClientFrame, now: u64) {
        match frame {
            ClientFrame::AttestChallenge { .. } => {
                self.reject(
                    conn_id,
                    "ATTESTATION_FAILED",
                    "attestation already completed for this connection",
                );
            }

            ClientFrame::CreateRoom {
                routing_token,
                expires_at_ms,
                invite_auth_token,
                invite_single_use,
                invite_max_uses,
                invite_expires_at_ms,
            } => {
                if !is_valid_hex_token(&routing_token, 64) || !is_valid_hex_token(&invite_auth_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed 32-byte routing or invite token");
                    return;
                }
                if expires_at_ms <= now || expires_at_ms.saturating_sub(now) > DEFAULT_MAX_ROOM_TTL_MS {
                    self.reject(conn_id, "invalid_ttl", "room expiration out of bounds");
                    return;
                }
                if self.rooms.contains_key(&routing_token) {
                    self.reject(conn_id, "room_exists", "opaque room token already registered");
                    return;
                }
                if self.rooms.len() >= self.config.max_rooms {
                    self.reject(conn_id, "capacity", "relay room capacity reached");
                    return;
                }
                let Ok(reconnect_token) = generate_reconnect_token() else {
                    self.reject(conn_id, "rng_error", "cryptographic entropy unavailable");
                    return;
                };
                let creator_ip = self.conn_ips.get(conn_id).copied();
                if let Some(ip) = creator_ip {
                    let ip_key = ip_rate_key(ip);
                    let count = self.ip_room_counts.get(&ip_key).copied().unwrap_or(0);
                    if count >= self.config.max_rooms_per_ip {
                        self.reject(conn_id, "ip_room_limit", "per-IP active room limit reached");
                        return;
                    }
                    self.ip_room_counts.insert(ip_key, count + 1);
                }

                let mut room = OpaqueRoom::new(conn_id.to_string(), creator_ip, expires_at_ms, now);
                room.reconnect_tokens.insert(
                    reconnect_token.clone(),
                    ReconnectGrant {
                        conn_id: conn_id.to_string(),
                        is_host: true,
                    },
                );
                let remaining_uses = if invite_single_use {
                    1
                } else {
                    invite_max_uses.unwrap_or(16).clamp(1, 16)
                };
                room.invites.insert(
                    invite_auth_token,
                    InviteSlot {
                        single_use: invite_single_use,
                        remaining_uses,
                        expires_at_ms: invite_expires_at_ms.min(expires_at_ms),
                        consumed: false,
                        revoked: false,
                    },
                );
                self.rooms.insert(routing_token.clone(), room);
                if let Some(set) = self.conn_rooms.get_mut(conn_id) {
                    set.insert(routing_token.clone());
                }
                self.metrics.active_rooms = self.rooms.len();
                self.send_frame(
                    conn_id,
                    &ServerFrame::RoomReady {
                        routing_token,
                        conn_id: conn_id.to_string(),
                        expires_at_ms,
                        online_slots: 1,
                        reconnect_token: Some(reconnect_token),
                    },
                );
            }

            ClientFrame::RegisterInvite {
                routing_token,
                invite_auth_token,
                single_use,
                max_uses,
                expires_at_ms,
            } => {
                if !is_valid_hex_token(&routing_token, 64) || !is_valid_hex_token(&invite_auth_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                let Some(room) = self.rooms.get_mut(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                if room.host_conn_id != conn_id {
                    self.reject(conn_id, "forbidden", "only room creator connection may register invites");
                    return;
                }
                if room.invites.len() >= 32 {
                    // Evict already-consumed/revoked/expired slots first before rejecting
                    room.invites
                        .retain(|_, inv| !inv.consumed && !inv.revoked && inv.expires_at_ms > now);
                }
                if room.invites.len() >= 32 {
                    self.reject(conn_id, "invite_cap", "too many active invites for room");
                    return;
                }
                let remaining_uses = if single_use {
                    1
                } else {
                    max_uses.unwrap_or(16).clamp(1, 16)
                };
                room.invites.insert(
                    invite_auth_token,
                    InviteSlot {
                        single_use,
                        remaining_uses,
                        expires_at_ms: expires_at_ms.min(room.expires_at_ms),
                        consumed: false,
                        revoked: false,
                    },
                );
                self.send_frame(conn_id, &ServerFrame::InviteRegistered { routing_token });
            }

            ClientFrame::RevokeInvite {
                routing_token,
                invite_auth_token,
            } => {
                if !is_valid_hex_token(&routing_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                let Some(room) = self.rooms.get_mut(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.host_conn_id != conn_id {
                    self.reject(conn_id, "forbidden", "only room host may revoke invites");
                    return;
                }
                if let Some(tok) = invite_auth_token {
                    if let Some(inv) = room.invites.get_mut(&tok) {
                        inv.revoked = true;
                        inv.remaining_uses = 0;
                    }
                } else {
                    for inv in room.invites.values_mut() {
                        inv.revoked = true;
                        inv.remaining_uses = 0;
                    }
                }
                self.send_frame(conn_id, &ServerFrame::InviteRevoked { routing_token });
            }

            ClientFrame::JoinRequest {
                routing_token,
                invite_auth_token,
                sealed_join_blob,
            } => {
                if !is_valid_hex_token(&routing_token, 64) || !is_valid_hex_token(&invite_auth_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                let Some(room) = self.rooms.get_mut(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                if room.members.len() >= self.config.max_room_members {
                    self.reject(conn_id, "room_full", "room participant cap reached");
                    return;
                }
                let Some(inv) = room.invites.get_mut(&invite_auth_token) else {
                    self.reject(conn_id, "INVITE_REVOKED", "invitation invalid or revoked");
                    return;
                };
                if inv.revoked {
                    self.reject(conn_id, "INVITE_REVOKED", "invitation has been revoked");
                    return;
                }
                if inv.expires_at_ms <= now {
                    self.reject(conn_id, "EXPIRED_OR_TERMINATED", "invitation has expired");
                    return;
                }
                if inv.consumed || inv.remaining_uses == 0 {
                    self.reject(conn_id, "INVITE_CONSUMED", "invitation has already been consumed");
                    return;
                }
                let Ok(reconnect_token) = generate_reconnect_token() else {
                    self.reject(conn_id, "rng_error", "cryptographic entropy unavailable");
                    return;
                };
                // Atomic consumption BEFORE forwarding join request or mutating membership
                inv.remaining_uses = inv.remaining_uses.saturating_sub(1);
                if inv.single_use || inv.remaining_uses == 0 {
                    inv.consumed = true;
                }

                room.members.insert(conn_id.to_string());
                room.empty_since_ms = None;
                // Replace any prior non-host reconnect token for this conn_id so repeated
                // JoinRequests cannot grow reconnect_tokens unboundedly.
                room.reconnect_tokens
                    .retain(|_, g| g.is_host || g.conn_id != conn_id);
                let max_tokens = self.config.max_room_members.saturating_mul(2).max(16);
                if room.reconnect_tokens.len() >= max_tokens {
                    let active_members = &room.members;
                    room.reconnect_tokens
                        .retain(|_, g| g.is_host || active_members.contains(&g.conn_id));
                }
                if room.reconnect_tokens.len() < max_tokens {
                    room.reconnect_tokens.insert(
                        reconnect_token.clone(),
                        ReconnectGrant {
                            conn_id: conn_id.to_string(),
                            is_host: false,
                        },
                    );
                }
                let host_id = room.host_conn_id.clone();
                let exp = room.expires_at_ms;
                let count = room.members.len();
                let member_list: Vec<String> = room.members.iter().cloned().collect();

                if let Some(set) = self.conn_rooms.get_mut(conn_id) {
                    set.insert(routing_token.clone());
                }

                self.send_frame(
                    conn_id,
                    &ServerFrame::RoomReady {
                        routing_token: routing_token.clone(),
                        conn_id: conn_id.to_string(),
                        expires_at_ms: exp,
                        online_slots: count,
                        reconnect_token: Some(reconnect_token),
                    },
                );

                // Forward opaque encrypted join blob to room host (or queue if host transiently reconnecting)
                let fwd = ServerFrame::JoinRequest {
                    routing_token: routing_token.clone(),
                    from_conn_id: conn_id.to_string(),
                    sealed_join_blob,
                };
                if self.connections.contains_key(&host_id) {
                    self.send_frame(&host_id, &fwd);
                } else {
                    self.enqueue_for_room(&routing_token, &fwd, exp);
                }

                let slot_frame = ServerFrame::SlotCount {
                    routing_token,
                    online_slots: count,
                };
                for cid in member_list {
                    self.send_frame(&cid, &slot_frame);
                }
            }

            ClientFrame::SubscribeRoom {
                routing_token,
                reconnect_token,
            } => {
                if !is_valid_hex_token(&routing_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                if !is_valid_hex_token(&reconnect_token, 64) {
                    self.reject(conn_id, "forbidden", "valid reconnect capability required");
                    return;
                }
                let Some(room) = self.rooms.get_mut(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                // Validate capacity BEFORE mutating grant / host_conn_id / members
                let Some((old_conn_id, is_host)) = room
                    .reconnect_tokens
                    .get(&reconnect_token)
                    .map(|g| (g.conn_id.clone(), g.is_host))
                else {
                    self.reject(conn_id, "forbidden", "invalid or revoked reconnect capability");
                    return;
                };
                let would_displace = old_conn_id != conn_id && room.members.contains(&old_conn_id);
                let would_add = !room.members.contains(conn_id);
                let projected_len = room
                    .members
                    .len()
                    .saturating_sub(usize::from(would_displace))
                    .saturating_add(usize::from(would_add));
                if projected_len > self.config.max_room_members {
                    self.reject(conn_id, "room_full", "room participant cap reached");
                    return;
                }

                // Now commit mutations atomically
                if old_conn_id != conn_id {
                    room.members.remove(&old_conn_id);
                    if let Some(grant) = room.reconnect_tokens.get_mut(&reconnect_token) {
                        grant.conn_id = conn_id.to_string();
                    }
                }
                if is_host {
                    room.host_conn_id = conn_id.to_string();
                }
                room.members.insert(conn_id.to_string());
                room.empty_since_ms = None;
                let exp = room.expires_at_ms;
                let count = room.members.len();
                let queued: Vec<String> = room
                    .queued
                    .iter()
                    .filter(|q| q.expires_at_ms > now)
                    .map(|q| q.frame_json.clone())
                    .collect();
                if would_displace {
                    if let Some(old_set) = self.conn_rooms.get_mut(&old_conn_id) {
                        old_set.remove(&routing_token);
                    }
                }
                if let Some(set) = self.conn_rooms.get_mut(conn_id) {
                    set.insert(routing_token.clone());
                }
                self.send_frame(
                    conn_id,
                    &ServerFrame::RoomReady {
                        routing_token,
                        conn_id: conn_id.to_string(),
                        expires_at_ms: exp,
                        online_slots: count,
                        reconnect_token: Some(reconnect_token),
                    },
                );
                for raw in queued {
                    self.send_raw(conn_id, &raw);
                }
            }

            ClientFrame::RoomCommit {
                routing_token,
                commit,
                target_conn_id,
                terminate,
                revoke_conn_id,
            } => {
                if !is_valid_hex_token(&routing_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                let Some(room) = self.rooms.get(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                if !room.members.contains(conn_id) {
                    self.reject(conn_id, "forbidden", "connection not subscribed to room");
                    return;
                }
                let is_host_conn = room.host_conn_id == conn_id;
                let recipients: Vec<String> = match target_conn_id {
                    Some(ref target) if room.members.contains(target) => vec![target.clone()],
                    _ => room
                        .members
                        .iter()
                        .filter(|id| id.as_str() != conn_id)
                        .cloned()
                        .collect(),
                };
                let fwd = ServerFrame::RoomCommit {
                    routing_token: routing_token.clone(),
                    from_conn_id: conn_id.to_string(),
                    commit,
                };
                self.metrics.relayed_commits += 1;
                let Ok(json) = serde_json::to_string(&fwd) else {
                    return;
                };
                // Gate BEFORE fan-out so rogue members spamming oversized commits cannot get
                // free 64x amplification. Host-initiated `terminate` always proceeds so a rogue
                // member cannot lock the Host out of shutting down a flooded room.
                if !(terminate && is_host_conn)
                    && !self.charge_broadcast_egress(&routing_token, json.len(), recipients.len(), now)
                {
                    self.reject(conn_id, "room_egress_throttled", "room bandwidth ceiling exceeded");
                    return;
                }
                for cid in recipients {
                    self.send_raw(&cid, &json);
                }
                if terminate && is_host_conn {
                    self.purge_room(&routing_token);
                } else if is_host_conn {
                    if let Some(revoked) = revoke_conn_id.filter(|id| id != conn_id) {
                        let mut notify: Vec<String> = Vec::new();
                        let mut count = 0usize;
                        if let Some(room_mut) = self.rooms.get_mut(&routing_token) {
                            room_mut.members.remove(&revoked);
                            room_mut.reconnect_tokens.retain(|_, g| g.conn_id != revoked);
                            // Mark all relay-side invites revoked so an evicted member holding any
                            // invite receives an explicit INVITE_REVOKED and cannot re-enter room.members.
                            for inv in room_mut.invites.values_mut() {
                                inv.revoked = true;
                                inv.remaining_uses = 0;
                            }
                            count = room_mut.members.len();
                            if count == 0 {
                                room_mut.empty_since_ms.get_or_insert(now);
                            }
                            notify = room_mut.members.iter().cloned().collect();
                        }
                        if let Some(set) = self.conn_rooms.get_mut(&revoked) {
                            set.remove(&routing_token);
                        }
                        let slot_frame = ServerFrame::SlotCount {
                            routing_token,
                            online_slots: count,
                        };
                        for cid in notify {
                            self.send_frame(&cid, &slot_frame);
                        }
                    }
                }
            }

            ClientFrame::RoomEpochConfirm {
                routing_token,
                confirm,
            } => {
                if !is_valid_hex_token(&routing_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                let Some(room) = self.rooms.get(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                if !room.members.contains(conn_id) {
                    self.reject(conn_id, "forbidden", "connection not subscribed to room");
                    return;
                }
                let recipients: Vec<String> = room
                    .members
                    .iter()
                    .filter(|id| id.as_str() != conn_id)
                    .cloned()
                    .collect();
                let fwd = ServerFrame::RoomEpochConfirm {
                    routing_token: routing_token.clone(),
                    from_conn_id: conn_id.to_string(),
                    confirm,
                };
                if let Ok(json) = serde_json::to_string(&fwd) {
                    if !self.charge_broadcast_egress(&routing_token, json.len(), recipients.len(), now) {
                        self.reject(conn_id, "room_egress_throttled", "room bandwidth ceiling exceeded");
                        return;
                    }
                    let shared: Arc<str> = Arc::from(json);
                    for cid in recipients {
                        if let Some(tx) = self.connections.get(&cid) {
                            let _ = tx.ctrl.try_send(Arc::clone(&shared));
                        }
                    }
                }
            }

            ClientFrame::RoomMsg {
                routing_token,
                envelope,
            } => {
                if !is_valid_hex_token(&routing_token, 64) {
                    self.reject(conn_id, "invalid_token", "malformed token");
                    return;
                }
                let Some(room) = self.rooms.get(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                if !room.members.contains(conn_id) {
                    self.reject(conn_id, "forbidden", "connection not subscribed to room");
                    return;
                }
                let recipients: Vec<String> = room
                    .members
                    .iter()
                    .filter(|id| id.as_str() != conn_id)
                    .cloned()
                    .collect();
                let exp = room.expires_at_ms;
                let fwd = ServerFrame::RoomMsg {
                    routing_token: routing_token.clone(),
                    from_conn_id: conn_id.to_string(),
                    envelope,
                };
                self.metrics.relayed_messages += 1;
                if recipients.is_empty() {
                    self.enqueue_for_room(&routing_token, &fwd, exp);
                } else if let Ok(json) = serde_json::to_string(&fwd) {
                    if !self.charge_broadcast_egress(&routing_token, json.len(), recipients.len(), now) {
                        self.reject(conn_id, "room_egress_throttled", "room bandwidth ceiling exceeded");
                        return;
                    }
                    for cid in recipients {
                        self.send_raw(&cid, &json);
                    }
                }
            }

            ClientFrame::RoomChunk {
                routing_token,
                transfer_id,
                chunk_index,
                chunk,
            } => {
                if !is_valid_hex_token(&routing_token, 64)
                    || transfer_id.is_empty()
                    || transfer_id.len() > 64
                {
                    self.reject(conn_id, "invalid_token", "malformed chunk routing token or transfer_id");
                    return;
                }
                let Some(room) = self.rooms.get(&routing_token) else {
                    self.reject(conn_id, "not_found", "room not found or expired");
                    return;
                };
                if room.expires_at_ms <= now {
                    self.purge_room(&routing_token);
                    self.reject(conn_id, "expired", "room has expired");
                    return;
                }
                if !room.members.contains(conn_id) {
                    self.reject(conn_id, "forbidden", "connection not subscribed to room");
                    return;
                }
                let recipients: Vec<String> = room
                    .members
                    .iter()
                    .filter(|id| id.as_str() != conn_id)
                    .cloned()
                    .collect();
                if recipients.is_empty() {
                    // Never accumulate file chunks in relay memory when no recipient is connected
                    self.metrics.chunk_backpressure_drops += 1;
                    return;
                }
                let fwd = ServerFrame::RoomChunk {
                    routing_token: routing_token.clone(),
                    from_conn_id: conn_id.to_string(),
                    transfer_id,
                    chunk_index,
                    chunk,
                };
                if let Ok(json) = serde_json::to_string(&fwd) {
                    if !self.charge_broadcast_egress(&routing_token, json.len(), recipients.len(), now) {
                        self.reject(
                            conn_id,
                            "room_egress_throttled",
                            "room bandwidth ceiling exceeded; retry pending",
                        );
                        self.metrics.chunk_backpressure_drops += recipients.len() as u64;
                        return;
                    }
                    self.metrics.relayed_chunks += 1;
                    let shared: Arc<str> = Arc::from(json);
                    for cid in recipients {
                        if let Some(tx) = self.connections.get(&cid) {
                            if tx.chunk.try_send(Arc::clone(&shared)).is_err() {
                                self.metrics.chunk_backpressure_drops += 1;
                            }
                        }
                    }
                }
            }

            ClientFrame::RoomSignal {
                routing_token,
                target_conn_id,
                signal,
            } => {
                let Some(room) = self.rooms.get(&routing_token) else {
                    return;
                };
                if room.expires_at_ms <= now
                    || !room.members.contains(conn_id)
                    || !room.members.contains(&target_conn_id)
                {
                    return;
                }
                let fwd = ServerFrame::RoomSignal {
                    routing_token: routing_token.clone(),
                    from_conn_id: conn_id.to_string(),
                    signal,
                };
                if let Ok(json) = serde_json::to_string(&fwd) {
                    if !self.charge_broadcast_egress(&routing_token, json.len(), 1, now) {
                        self.reject(
                            conn_id,
                            "room_egress_throttled",
                            "room bandwidth ceiling exceeded; retry pending",
                        );
                        return;
                    }
                    self.send_raw(&target_conn_id, &json);
                }
            }

            ClientFrame::LeaveRoom { routing_token } => {
                if let Some(set) = self.conn_rooms.get_mut(conn_id) {
                    set.remove(&routing_token);
                }
                if let Some(room) = self.rooms.get_mut(&routing_token) {
                    room.members.remove(conn_id);
                    room.reconnect_tokens.retain(|_, g| g.conn_id != conn_id);
                    let count = room.members.len();
                    if count == 0 {
                        room.empty_since_ms.get_or_insert(now);
                    }
                    let members: Vec<String> = room.members.iter().cloned().collect();
                    let frame = ServerFrame::SlotCount {
                        routing_token,
                        online_slots: count,
                    };
                    for cid in members {
                        self.send_frame(&cid, &frame);
                    }
                }
            }
        }
    }

    fn enqueue_for_room(&mut self, routing_token: &str, frame: &ServerFrame, expires_at_ms: u64) {
        let Ok(json) = serde_json::to_string(frame) else {
            return;
        };
        let bytes = json.len();
        if self.total_queued_bytes + bytes > self.config.max_global_queue_bytes {
            return;
        }
        if let Some(room) = self.rooms.get_mut(routing_token) {
            if room.queued_bytes + bytes > self.config.max_room_queue_bytes {
                return;
            }
            room.queued_bytes += bytes;
            self.total_queued_bytes += bytes;
            room.queued.push_back(QueuedCiphertext {
                frame_json: json,
                bytes,
                expires_at_ms,
            });
            self.metrics.total_queued_bytes = self.total_queued_bytes;
        }
    }

    pub fn sweep_expired(&mut self, now: u64) -> usize {
        let idle_ms = self.config.empty_room_idle_ms;
        let expired_tokens: Vec<String> = self
            .rooms
            .iter()
            .filter(|(_, r)| {
                r.expires_at_ms <= now
                    || r.empty_since_ms
                        .is_some_and(|since| now.saturating_sub(since) >= idle_ms)
            })
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired_tokens.len();
        for rt in expired_tokens {
            self.purge_room(&rt);
        }
        for room in self.rooms.values_mut() {
            room.invites.retain(|_, inv| inv.expires_at_ms > now);
            while let Some(front) = room.queued.front() {
                if front.expires_at_ms <= now {
                    if let Some(removed) = room.queued.pop_front() {
                        room.queued_bytes = room.queued_bytes.saturating_sub(removed.bytes);
                        self.total_queued_bytes =
                            self.total_queued_bytes.saturating_sub(removed.bytes);
                    }
                } else {
                    break;
                }
            }
        }
        self.metrics.total_queued_bytes = self.total_queued_bytes;
        self.metrics.active_rooms = self.rooms.len();
        self.used_attest_challenges.retain(|_, exp| *exp > now);
        // Age out idle IP rate buckets (>60s) first so legitimate/active penalty state
        // survives scanner bursts instead of resetting via a flush-all race.
        let now_s = now as f64 / 1000.0;
        let idle_cutoff = now_s - 60.0;
        self.ip_chat_buckets.retain(|_, b| b.last_sec >= idle_cutoff);
        self.ip_chunk_buckets.retain(|_, b| b.last_sec >= idle_cutoff);
        if self.ip_chat_buckets.len() > 4096 {
            self.ip_chat_buckets.clear();
        }
        if self.ip_chunk_buckets.len() > 4096 {
            self.ip_chunk_buckets.clear();
        }
        count
    }

    fn purge_room(&mut self, routing_token: &str) {
        if let Some(room) = self.rooms.remove(routing_token) {
            if let Some(ip) = room.creator_ip {
                let ip_key = ip_rate_key(ip);
                if let Some(c) = self.ip_room_counts.get_mut(&ip_key) {
                    if *c <= 1 {
                        self.ip_room_counts.remove(&ip_key);
                    } else {
                        *c -= 1;
                    }
                }
            }
            self.total_queued_bytes = self.total_queued_bytes.saturating_sub(room.queued_bytes);
            self.metrics.expired_rooms_purged += 1;
            let expired_frame = ServerFrame::RoomExpired {
                routing_token: routing_token.to_string(),
            };
            for cid in room.members {
                self.send_frame(&cid, &expired_frame);
                if let Some(set) = self.conn_rooms.get_mut(&cid) {
                    set.remove(routing_token);
                }
            }
        }
        self.metrics.active_rooms = self.rooms.len();
        self.metrics.total_queued_bytes = self.total_queued_bytes;
    }

    fn reject(&mut self, conn_id: &str, code: &str, error: &str) {
        self.metrics.rejected_frames += 1;
        self.send_frame(
            conn_id,
            &ServerFrame::Err {
                code: code.to_string(),
                error: error.to_string(),
            },
        );
    }
}
