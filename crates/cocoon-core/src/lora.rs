//! Compact Binary LoRa / Meshtastic 230-Byte MTU Framing + Selective ACK
//!
//! Designed for real sub-GHz radio constraints rather than desktop JSON bloat:
//! - Strictly `<= 230` bytes total per radio frame
//! - Binary 12-byte header:
//!   `[0..2]  magic = 0x43 0x4E ('CN')`
//!   `[2]     flags = version(4b) | frame_type(4b)` (`0x40` = data chunk, `0x41` = selective ACK)
//!   `[3..7]  msg_id = u32 big-endian`
//!   `[7]     chunk_idx = u8 (0..255)` (up to 55.3 KiB raw binary payload per message)
//!   `[8]     total_chunks = u8 (1..255)`
//!   `[9]     reserved = 0`
//!   `[10..12] crc16 = CRC-16/CCITT-FALSE over [0..10] || body`
//!   `[12..]  body = up to 218 bytes of opaque binary ciphertext`
//! - Includes SLIP framing for USB Serial TNC bridges and bounded out-of-order reassembly
//!   with selective-ACK bitmaps for reliable retransmission over lossy links.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::primitives::random_bytes;
use crate::{CocoonError, Result};

pub const LORA_MAX_MTU: usize = 230;
pub const LORA_HEADER_BYTES: usize = 12;
pub const LORA_MAX_BODY_BYTES: usize = LORA_MAX_MTU - LORA_HEADER_BYTES; // 218 bytes
pub const LORA_MAX_CHUNKS: usize = 255;

const MAGIC_0: u8 = 0x43; // 'C'
const MAGIC_1: u8 = 0x4E; // 'N'
const FLAG_DATA_V4: u8 = 0x40;
const FLAG_SACK_V4: u8 = 0x41;

const SLIP_END: u8 = 0xC0;
const SLIP_ESC: u8 = 0xDB;
const SLIP_ESC_END: u8 = 0xDC;
const SLIP_ESC_ESC: u8 = 0xDD;

pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn compute_frame_crc(header_10: &[u8; 10], body: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in header_10.iter().chain(body.iter()) {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoraDataFrame {
    pub msg_id: u32,
    pub chunk_idx: u8,
    pub total_chunks: u8,
    pub crc16: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoraSelectiveAck {
    pub msg_id: u32,
    pub total_chunks: u8,
    /// Bit `i` is 1 if chunk `i` has been received cleanly
    pub received_bitmap: Vec<u8>,
}

impl LoraSelectiveAck {
    pub fn missing_indices(&self) -> Vec<u8> {
        let mut missing = Vec::new();
        for idx in 0..self.total_chunks {
            let byte_idx = (idx / 8) as usize;
            let bit_idx = idx % 8;
            let present = self
                .received_bitmap
                .get(byte_idx)
                .map(|b| (b & (1 << bit_idx)) != 0)
                .unwrap_or(false);
            if !present {
                missing.push(idx);
            }
        }
        missing
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut header = [0u8; 10];
        header[0] = MAGIC_0;
        header[1] = MAGIC_1;
        header[2] = FLAG_SACK_V4;
        header[3..7].copy_from_slice(&self.msg_id.to_be_bytes());
        header[7] = 0;
        header[8] = self.total_chunks;
        header[9] = 0;
        let crc = compute_frame_crc(&header, &self.received_bitmap);
        let mut out = Vec::with_capacity(LORA_HEADER_BYTES + self.received_bitmap.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(&self.received_bitmap);
        out
    }
}

pub fn chunk_for_lora(payload: &[u8], msg_id: Option<u32>) -> Result<Vec<Vec<u8>>> {
    if payload.is_empty() {
        return Err(CocoonError::MalformedInput(
            "cannot chunk empty payload for LoRa".into(),
        ));
    }
    let total_chunks = payload.len().div_ceil(LORA_MAX_BODY_BYTES);
    if total_chunks > LORA_MAX_CHUNKS {
        return Err(CocoonError::MalformedInput(format!(
            "payload exceeds LoRa max chunks ({total_chunks} > {LORA_MAX_CHUNKS})"
        )));
    }
    let id = match msg_id {
        Some(v) => v,
        None => u32::from_be_bytes(random_bytes::<4>()?),
    };

    let mut frames = Vec::with_capacity(total_chunks);
    for (idx, chunk) in payload.chunks(LORA_MAX_BODY_BYTES).enumerate() {
        let mut header = [0u8; 10];
        header[0] = MAGIC_0;
        header[1] = MAGIC_1;
        header[2] = FLAG_DATA_V4;
        header[3..7].copy_from_slice(&id.to_be_bytes());
        header[7] = idx as u8;
        header[8] = total_chunks as u8;
        header[9] = 0;
        let crc = compute_frame_crc(&header, chunk);

        let mut frame = Vec::with_capacity(LORA_HEADER_BYTES + chunk.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&crc.to_be_bytes());
        frame.extend_from_slice(chunk);
        frames.push(frame);
    }
    Ok(frames)
}

pub fn decode_lora_frame(raw: &[u8]) -> Result<LoraDataFrame> {
    if raw.len() < LORA_HEADER_BYTES + 1 {
        return Err(CocoonError::MalformedInput("truncated LoRa frame".into()));
    }
    if raw.len() > LORA_MAX_MTU {
        return Err(CocoonError::MalformedInput("LoRa frame exceeds 230B MTU".into()));
    }
    if raw[0] != MAGIC_0 || raw[1] != MAGIC_1 || raw[2] != FLAG_DATA_V4 {
        return Err(CocoonError::MalformedInput("invalid LoRa header/magic".into()));
    }
    let msg_id = u32::from_be_bytes([raw[3], raw[4], raw[5], raw[6]]);
    let chunk_idx = raw[7];
    let total_chunks = raw[8];
    if total_chunks == 0 || chunk_idx >= total_chunks {
        return Err(CocoonError::MalformedInput("invalid LoRa chunk indices".into()));
    }
    let crc16 = u16::from_be_bytes([raw[10], raw[11]]);
    let mut header_10 = [0u8; 10];
    header_10.copy_from_slice(&raw[..10]);
    let body = &raw[LORA_HEADER_BYTES..];
    let expected = compute_frame_crc(&header_10, body);
    if crc16 != expected {
        return Err(CocoonError::CrcMismatch);
    }
    Ok(LoraDataFrame {
        msg_id,
        chunk_idx,
        total_chunks,
        crc16,
        body: body.to_vec(),
    })
}

pub fn slip_encode(frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.len() + 8);
    out.push(SLIP_END);
    for &b in frame {
        match b {
            SLIP_END => {
                out.push(SLIP_ESC);
                out.push(SLIP_ESC_END);
            }
            SLIP_ESC => {
                out.push(SLIP_ESC);
                out.push(SLIP_ESC_ESC);
            }
            _ => out.push(b),
        }
    }
    out.push(SLIP_END);
    out
}

#[derive(Default)]
pub struct SlipDecoder {
    buf: Vec<u8>,
    escaping: bool,
}

impl SlipDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut completed = Vec::new();
        for &b in bytes {
            if b == SLIP_END {
                if !self.buf.is_empty() {
                    completed.push(core::mem::take(&mut self.buf));
                }
                self.escaping = false;
            } else if self.escaping {
                self.escaping = false;
                match b {
                    SLIP_ESC_END => self.buf.push(SLIP_END),
                    SLIP_ESC_ESC => self.buf.push(SLIP_ESC),
                    _ => self.buf.push(b),
                }
            } else if b == SLIP_ESC {
                self.escaping = true;
            } else {
                self.buf.push(b);
                if self.buf.len() > LORA_MAX_MTU + 16 {
                    self.buf.clear();
                }
            }
        }
        completed
    }
}

struct PendingAssembly {
    total_chunks: u8,
    chunks: HashMap<u8, Vec<u8>>,
    updated_at_ms: u64,
}

pub struct LoraReassembler {
    pending: HashMap<u32, PendingAssembly>,
    max_pending: usize,
    ttl_ms: u64,
}

#[derive(Debug, Clone)]
pub struct LoraProgress {
    pub msg_id: u32,
    pub received_chunks: u8,
    pub total_chunks: u8,
    pub payload: Option<Vec<u8>>,
    pub sack: LoraSelectiveAck,
}

impl LoraReassembler {
    pub fn new(max_pending: usize, ttl_ms: u64) -> Self {
        Self {
            pending: HashMap::new(),
            max_pending: max_pending.max(1),
            ttl_ms,
        }
    }

    pub fn push_frame(&mut self, raw: &[u8], now_ms: u64) -> Result<LoraProgress> {
        self.prune(now_ms);
        let decoded = decode_lora_frame(raw)?;

        if !self.pending.contains_key(&decoded.msg_id) && self.pending.len() >= self.max_pending {
            if let Some(oldest_id) = self
                .pending
                .iter()
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| *k)
            {
                self.pending.remove(&oldest_id);
            }
        }

        let entry = self
            .pending
            .entry(decoded.msg_id)
            .or_insert_with(|| PendingAssembly {
                total_chunks: decoded.total_chunks,
                chunks: HashMap::new(),
                updated_at_ms: now_ms,
            });

        if entry.total_chunks != decoded.total_chunks {
            return Err(CocoonError::MalformedInput(
                "conflicting total_chunks for LoRa msg_id".into(),
            ));
        }

        entry.chunks.insert(decoded.chunk_idx, decoded.body);
        entry.updated_at_ms = now_ms;

        let bitmap_len = (entry.total_chunks as usize).div_ceil(8);
        let mut bitmap = vec![0u8; bitmap_len];
        for &idx in entry.chunks.keys() {
            bitmap[(idx / 8) as usize] |= 1 << (idx % 8);
        }
        let sack = LoraSelectiveAck {
            msg_id: decoded.msg_id,
            total_chunks: entry.total_chunks,
            received_bitmap: bitmap,
        };
        let received = entry.chunks.len() as u8;
        let total = entry.total_chunks;

        if received == total {
            let mut out = Vec::new();
            for i in 0..total {
                if let Some(part) = entry.chunks.get(&i) {
                    out.extend_from_slice(part);
                }
            }
            self.pending.remove(&decoded.msg_id);
            return Ok(LoraProgress {
                msg_id: decoded.msg_id,
                received_chunks: total,
                total_chunks: total,
                payload: Some(out),
                sack,
            });
        }

        Ok(LoraProgress {
            msg_id: decoded.msg_id,
            received_chunks: received,
            total_chunks: total,
            payload: None,
            sack,
        })
    }

    fn prune(&mut self, now_ms: u64) {
        self.pending
            .retain(|_, v| now_ms.saturating_sub(v.updated_at_ms) <= self.ttl_ms);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoraSimulationSummary {
    pub total_bytes: usize,
    pub chunk_count: usize,
    pub max_chunk_bytes: usize,
    pub crc_checks_passed: usize,
    pub corrupted_frames_dropped: usize,
    pub retransmitted_chunks: usize,
    pub airtime_estimate_ms: usize,
    pub byte_exact_match: bool,
}

/// Simulates a realistic lossy, out-of-order 230B LoRa hop with a corrupted packet
/// AND a dropped packet recovered via Selective ACK retransmission.
pub fn simulate_lora_hop(payload: &[u8]) -> Result<LoraSimulationSummary> {
    let chunks = chunk_for_lora(payload, None)?;
    let max_chunk_bytes = chunks.iter().map(|c| c.len()).max().unwrap_or(0);
    let mut order: Vec<usize> = (0..chunks.len()).collect();
    if order.len() > 1 {
        for i in (1..order.len()).rev() {
            let j = (i * 7 + 3) % (i + 1);
            order.swap(i, j);
        }
    }

    let mut reassembler = LoraReassembler::new(16, 120_000);
    let mut corrupted_dropped = 0usize;
    let mut crc_ok = 0usize;

    // Inject 1 bit-flipped chunk to prove CRC-16 rejection
    if let Some(first) = chunks.first() {
        let mut corrupt = first.clone();
        if let Some(last) = corrupt.last_mut() {
            *last ^= 0x55;
        }
        if reassembler.push_frame(&corrupt, 1_000).is_err() {
            corrupted_dropped += 1;
        }
    }

    // Simulate 1 dropped chunk if multi-chunk, then recover via SACK bitmap!
    let dropped_idx = if chunks.len() > 2 { Some(order[0]) } else { None };
    let mut last_progress = None;
    for &idx in &order {
        if Some(idx) == dropped_idx {
            continue;
        }
        let prog = reassembler.push_frame(&chunks[idx], 1_000)?;
        crc_ok += 1;
        last_progress = Some(prog);
    }

    let mut retransmitted = 0usize;
    let mut reassembled = last_progress.as_ref().and_then(|p| p.payload.clone());
    if reassembled.is_none() {
        if let Some(prog) = last_progress {
            for missing in prog.sack.missing_indices() {
                retransmitted += 1;
                let res = reassembler.push_frame(&chunks[missing as usize], 1_100)?;
                crc_ok += 1;
                if res.payload.is_some() {
                    reassembled = res.payload;
                }
            }
        }
    }

    let byte_exact_match = reassembled.as_deref() == Some(payload);
    Ok(LoraSimulationSummary {
        total_bytes: payload.len(),
        chunk_count: chunks.len(),
        max_chunk_bytes,
        crc_checks_passed: crc_ok,
        corrupted_frames_dropped: corrupted_dropped,
        retransmitted_chunks: retransmitted,
        airtime_estimate_ms: (chunks.len() + retransmitted) * 185,
        byte_exact_match,
    })
}
