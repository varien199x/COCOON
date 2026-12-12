//! Sealed-Sender Epidemic Gossip Mesh Router
//!
//! Intermediate nodes forward opaque ciphertexts by decrementing TTL and incrementing
//! hop counts without learning sender identity, plaintext, or room membership.
//! Uses room-scoped / rotating 8-byte opaque destination hints and a bounded LRU dedup table.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::primitives::{b64_decode, b64_encode, random_bytes, sha384_hex, TranscriptBuilder};
use crate::{CocoonError, Result, PROTOCOL_VERSION};

pub const DEFAULT_MESH_TTL: u8 = 4;
pub const DEFAULT_MAX_HOPS: u8 = 4;
pub const DEFAULT_SEEN_CAP: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPacket {
    pub v: u16,
    pub packet_id: String,
    /// 8-byte (16 hex chars) opaque destination/room hint
    pub dest_hint: String,
    pub ttl: u8,
    pub hop_count: u8,
    pub max_hops: u8,
    pub payload_b64: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshStats {
    pub seen_packets: usize,
    pub delivered_local: u64,
    pub forwarded_count: u64,
    pub dropped_loops: u64,
    pub dropped_ttl: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshDecision {
    DeliverLocal(Vec<u8>),
    Forward(MeshPacket),
    DropDuplicate,
    DropTtlExhausted,
    DropMalformed,
}

pub fn compute_dest_hint(routing_scope: &str) -> String {
    let mut tb = TranscriptBuilder::new(b"cocoon/v4/mesh-dest-hint");
    tb.push_str(routing_scope);
    sha384_hex(&tb.into_bytes())[..16].to_string()
}

pub struct MeshRouter {
    local_hints: Vec<String>,
    max_seen: usize,
    seen: VecDeque<String>,
    delivered_local: u64,
    forwarded_count: u64,
    dropped_loops: u64,
    dropped_ttl: u64,
}

impl MeshRouter {
    pub fn new(initial_scope: &str, max_seen: usize) -> Self {
        Self {
            local_hints: vec![compute_dest_hint(initial_scope)],
            max_seen: max_seen.max(16),
            seen: VecDeque::new(),
            delivered_local: 0,
            forwarded_count: 0,
            dropped_loops: 0,
            dropped_ttl: 0,
        }
    }

    pub fn subscribe_scope(&mut self, scope: &str) {
        let hint = compute_dest_hint(scope);
        if !self.local_hints.contains(&hint) {
            self.local_hints.push(hint);
        }
    }

    pub fn create_packet(
        &mut self,
        dest_scope: &str,
        opaque_payload: &[u8],
        ttl: u8,
        max_hops: u8,
        now_ms: u64,
    ) -> Result<MeshPacket> {
        let packet_id = hex::encode(random_bytes::<16>()?);
        self.remember(&packet_id);
        Ok(MeshPacket {
            v: PROTOCOL_VERSION,
            packet_id,
            dest_hint: compute_dest_hint(dest_scope),
            ttl: ttl.clamp(1, 12),
            hop_count: 0,
            max_hops: max_hops.clamp(1, 12),
            payload_b64: b64_encode(opaque_payload),
            created_at_ms: now_ms,
        })
    }

    pub fn ingest(&mut self, pkt: &MeshPacket) -> MeshDecision {
        if pkt.v != PROTOCOL_VERSION
            || pkt.packet_id.len() < 16
            || pkt.packet_id.len() > 64
            || pkt.dest_hint.len() != 16
            || pkt.payload_b64.is_empty()
            || pkt.max_hops == 0
            || pkt.max_hops > 12
        {
            return MeshDecision::DropMalformed;
        }
        if !self.remember(&pkt.packet_id) {
            self.dropped_loops += 1;
            return MeshDecision::DropDuplicate;
        }

        if self.local_hints.contains(&pkt.dest_hint) {
            match b64_decode(&pkt.payload_b64) {
                Ok(bytes) => {
                    self.delivered_local += 1;
                    return MeshDecision::DeliverLocal(bytes);
                }
                Err(_) => return MeshDecision::DropMalformed,
            }
        }

        if pkt.ttl <= 1 || pkt.hop_count >= pkt.max_hops {
            self.dropped_ttl += 1;
            return MeshDecision::DropTtlExhausted;
        }

        let next = MeshPacket {
            v: pkt.v,
            packet_id: pkt.packet_id.clone(),
            dest_hint: pkt.dest_hint.clone(),
            ttl: pkt.ttl - 1,
            hop_count: pkt.hop_count + 1,
            max_hops: pkt.max_hops,
            payload_b64: pkt.payload_b64.clone(),
            created_at_ms: pkt.created_at_ms,
        };
        self.forwarded_count += 1;
        MeshDecision::Forward(next)
    }

    pub fn stats(&self) -> MeshStats {
        MeshStats {
            seen_packets: self.seen.len(),
            delivered_local: self.delivered_local,
            forwarded_count: self.forwarded_count,
            dropped_loops: self.dropped_loops,
            dropped_ttl: self.dropped_ttl,
        }
    }

    fn remember(&mut self, id: &str) -> bool {
        if self.seen.iter().any(|existing| existing == id) {
            return false;
        }
        self.seen.push_back(id.to_string());
        while self.seen.len() > self.max_seen {
            self.seen.pop_front();
        }
        true
    }
}

pub fn validate_mesh_packet_size(pkt: &MeshPacket, max_payload_bytes: usize) -> Result<()> {
    if pkt.payload_b64.len() > max_payload_bytes * 2 {
        return Err(CocoonError::MalformedInput("mesh packet exceeds size cap".into()));
    }
    Ok(())
}
