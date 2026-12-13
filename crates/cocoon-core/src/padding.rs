//! Bounded bucket padding for traffic-analysis size mitigation.
//!
//! Plaintext is framed as `[4-byte big-endian plaintext_len][plaintext][random_pad]`
//! and padded up to fixed power-of-two/bucket boundaries (`256B, 512B, 1KiB, 2KiB, 4KiB,
//! 8KiB, 16KiB, 32KiB, 64KiB, 128KiB, 256KiB`). Because the entire padded buffer is
//! authenticated by XChaCha20-Poly1305, padding oracle attacks are impossible, while
//! passive network observers and relays cannot distinguish short replies like "yes"
//! from 200-byte sentences.

use crate::primitives::random_vec;
use crate::{CocoonError, Result};

pub const MIN_BUCKET_BYTES: usize = 256;
pub const MAX_PADDED_PAYLOAD_BYTES: usize = 512 * 1024;
const LEN_PREFIX_BYTES: usize = 4;

fn target_bucket_with_limit(raw_len: usize, max_padded_bytes: usize) -> Result<usize> {
    let needed = raw_len
        .checked_add(LEN_PREFIX_BYTES)
        .ok_or_else(|| CocoonError::MalformedInput("payload length overflow".into()))?;
    if needed > max_padded_bytes {
        return Err(CocoonError::MalformedInput(format!(
            "payload exceeds maximum padded size ({max_padded_bytes} bytes)"
        )));
    }
    if needed <= MAX_PADDED_PAYLOAD_BYTES {
        let mut bucket = MIN_BUCKET_BYTES;
        while bucket < needed {
            bucket = bucket.saturating_mul(2).min(MAX_PADDED_PAYLOAD_BYTES);
        }
        return Ok(bucket);
    }
    // Above 512 KiB (used for encrypted offline archives), round up to 64 KiB buckets.
    const ARCHIVE_BUCKET_STEP: usize = 64 * 1024;
    let rounded = needed
        .div_ceil(ARCHIVE_BUCKET_STEP)
        .saturating_mul(ARCHIVE_BUCKET_STEP)
        .min(max_padded_bytes);
    Ok(rounded)
}

pub fn pad_plaintext(plaintext: &[u8]) -> Result<Vec<u8>> {
    pad_plaintext_with_limit(plaintext, MAX_PADDED_PAYLOAD_BYTES)
}

pub fn pad_plaintext_with_limit(plaintext: &[u8], max_padded_bytes: usize) -> Result<Vec<u8>> {
    let bucket = target_bucket_with_limit(plaintext.len(), max_padded_bytes)?;
    let pad_len = bucket - LEN_PREFIX_BYTES - plaintext.len();
    let pad = random_vec(pad_len)?;
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out.extend_from_slice(plaintext);
    out.extend_from_slice(&pad);
    Ok(out)
}

pub fn unpad_plaintext(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < LEN_PREFIX_BYTES {
        return Err(CocoonError::MalformedInput("truncated padded payload".into()));
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = match LEN_PREFIX_BYTES.checked_add(len) {
        Some(end) if end <= padded.len() => end,
        _ => {
            return Err(CocoonError::MalformedInput(
                "invalid plaintext length inside padded payload".into(),
            ));
        }
    };
    Ok(padded[LEN_PREFIX_BYTES..end].to_vec())
}
