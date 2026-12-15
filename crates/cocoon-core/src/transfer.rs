//! COCOON Drop — Bounded-Memory Streaming Authenticated File Exchange
//!
//! Security properties:
//! - Independent randomly generated 256-bit `transfer_key` per file transfer (zeroized on
//!   completion, cancellation, error, room expiration, membership removal, or session lock).
//! - Per-chunk unique keys derived via `HKDF-SHA-384(transfer_key, transfer_id || chunk_index)`.
//! - `XChaCha20-Poly1305` (192-bit CSPRNG nonces) with canonical binary AAD binding protocol
//!   version, room ID, epoch, sender identity, transfer ID, chunk index, total chunks,
//!   total bytes, finality flag, and exact chunk length.
//! - Incremental streaming `SHA-384` verification over the complete file plaintext with zero
//!   full-file buffering inside Rust/WASM linear memory.
//! - Rejects modified, replayed, reordered, truncated, or oversized chunks deterministically.
//! - Safe filename sanitization preventing path traversal, BiDi spoofing, and reserved names.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::primitives::{
    aead_decrypt, aead_encrypt, b64_decode, b64_encode, ct_eq, hkdf_sha384, is_all_zero,
    random_bytes, TranscriptBuilder, XCHACHA_NONCE_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION};

pub const DEFAULT_DROP_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB
pub const MIN_DROP_CHUNK_BYTES: usize = 4 * 1024; // 4 KiB
pub const MAX_DROP_CHUNK_BYTES: usize = 256 * 1024; // 256 KiB
pub const MAX_DROP_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB protocol ceiling
pub const MAX_CONCURRENT_TRANSFERS: usize = 8;

const DROP_CHUNK_KEY_INFO: &[u8] = b"cocoon/v4/drop-chunk-key";
const DROP_CHUNK_AAD_DOMAIN: &[u8] = b"cocoon/v4/drop-chunk-aad";

const RESERVED_WIN_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Sanitizes an untrusted attachment or transfer filename to prevent path traversal,
/// null/control injection, Unicode BiDi right-to-left override spoofing, and reserved OS names.
pub fn sanitize_filename(raw: &str) -> String {
    // Strip any directory prefix first
    let base = raw
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("");

    let mut clean: String = base
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '/' | '\\'
                        | ':'
                        | '*'
                        | '?'
                        | '"'
                        | '<'
                        | '>'
                        | '|'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200E}'
                        | '\u{200F}'
                )
        })
        .collect();

    // Collapse repeated dots and strip leading/trailing dots or spaces
    while clean.contains("..") {
        clean = clean.replace("..", ".");
    }
    clean = clean.trim_matches(|c: char| c == '.' || c.is_whitespace()).to_string();

    if clean.len() > 120 {
        clean = clean.chars().take(120).collect();
    }

    if clean.is_empty() {
        return "cocoon-file.bin".to_string();
    }

    let stem = clean.split('.').next().unwrap_or("").to_ascii_uppercase();
    if RESERVED_WIN_NAMES.contains(&stem.as_str()) {
        clean = format!("file_{clean}");
    }

    clean
}

/// Wire frame for a single encrypted streaming file chunk.
/// Contains NO filename, MIME type, or integrity digest — only opaque chunk ciphertext.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFileChunk {
    pub v: u16,
    pub transfer_id: String,
    pub chunk_index: u64,
    pub is_final: bool,
    pub nonce_b64: String,
    pub ct_b64: String,
}

fn derive_chunk_key(transfer_key: &[u8; 32], transfer_id: &str, chunk_index: u64) -> Zeroizing<[u8; 32]> {
    let mut salt = Vec::with_capacity(transfer_id.len() + 8);
    salt.extend_from_slice(transfer_id.as_bytes());
    salt.extend_from_slice(&chunk_index.to_be_bytes());
    hkdf_sha384::<32>(transfer_key, Some(&salt), DROP_CHUNK_KEY_INFO)
}

#[allow(clippy::too_many_arguments)]
fn build_chunk_aad(
    room_id: &[u8; 16],
    epoch: u64,
    sender_member_id: &str,
    transfer_id: &str,
    chunk_index: u64,
    total_chunks: u64,
    total_bytes: u64,
    is_final: bool,
    plaintext_len: u32,
) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(DROP_CHUNK_AAD_DOMAIN);
    tb.push_u16(PROTOCOL_VERSION)
        .push_bytes(room_id)
        .push_u64(epoch)
        .push_str(sender_member_id)
        .push_str(transfer_id)
        .push_u64(chunk_index)
        .push_u64(total_chunks)
        .push_u64(total_bytes)
        .push_u16(if is_final { 1 } else { 0 })
        .push_u32(plaintext_len);
    tb.into_bytes()
}

pub fn compute_total_chunks(total_bytes: u64, chunk_size: usize) -> u64 {
    if total_bytes == 0 {
        return 1; // Explicit empty final chunk for 0-byte files
    }
    let cs = chunk_size as u64;
    total_bytes.div_ceil(cs)
}

/// Bounded-memory sender state for a single encrypted streaming file transfer.
#[derive(ZeroizeOnDrop)]
pub struct FileTransferSender {
    #[zeroize(skip)]
    pub transfer_id: String,
    #[zeroize(skip)]
    pub room_id: [u8; 16],
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub sender_member_id: String,
    #[zeroize(skip)]
    pub file_name: String,
    #[zeroize(skip)]
    pub mime: String,
    #[zeroize(skip)]
    pub total_bytes: u64,
    #[zeroize(skip)]
    pub chunk_size: usize,
    #[zeroize(skip)]
    pub total_chunks: u64,
    transfer_key: [u8; 32],
    #[zeroize(skip)]
    next_chunk: u64,
    #[zeroize(skip)]
    sent_bytes: u64,
    #[zeroize(skip)]
    hasher: Sha384,
    #[zeroize(skip)]
    finished: bool,
    #[zeroize(skip)]
    cancelled: bool,
}

impl FileTransferSender {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        room_id: [u8; 16],
        epoch: u64,
        sender_member_id: String,
        raw_file_name: &str,
        mime: &str,
        total_bytes: u64,
        requested_chunk_size: usize,
    ) -> Result<Self> {
        if total_bytes > MAX_DROP_FILE_BYTES {
            return Err(CocoonError::MalformedInput(
                "file exceeds maximum supported transfer size (4 GiB)".into(),
            ));
        }
        let chunk_size = requested_chunk_size.clamp(MIN_DROP_CHUNK_BYTES, MAX_DROP_CHUNK_BYTES);
        let total_chunks = compute_total_chunks(total_bytes, chunk_size);
        let transfer_id = hex::encode(random_bytes::<16>()?);
        let transfer_key = random_bytes::<32>()?;
        let file_name = sanitize_filename(raw_file_name);
        let clean_mime = if mime.trim().is_empty() || mime.len() > 128 {
            "application/octet-stream".to_string()
        } else {
            mime.trim().to_string()
        };

        Ok(Self {
            transfer_id,
            room_id,
            epoch,
            sender_member_id,
            file_name,
            mime: clean_mime,
            total_bytes,
            chunk_size,
            total_chunks,
            transfer_key,
            next_chunk: 0,
            sent_bytes: 0,
            hasher: Sha384::new(),
            finished: false,
            cancelled: false,
        })
    }

    pub fn transfer_key(&self) -> Result<&[u8; 32]> {
        if self.cancelled || self.finished || is_all_zero(&self.transfer_key) {
            return Err(CocoonError::TransferExpired(
                "file transfer key has been zeroized or closed".into(),
            ));
        }
        Ok(&self.transfer_key)
    }

    /// Encrypts the next sequential chunk in bounded memory and advances the streaming SHA-384.
    pub fn encrypt_next_chunk(&mut self, chunk_index: u64, plaintext: &[u8]) -> Result<EncryptedFileChunk> {
        if self.cancelled || self.finished || is_all_zero(&self.transfer_key) {
            return Err(CocoonError::TransferExpired(
                "outbound file transfer is expired, cancelled, or finished".into(),
            ));
        }
        if chunk_index != self.next_chunk || chunk_index >= self.total_chunks {
            return Err(CocoonError::MalformedInput(format!(
                "unexpected sender chunk_index={chunk_index}, expected {}",
                self.next_chunk
            )));
        }
        if plaintext.len() > self.chunk_size {
            return Err(CocoonError::MalformedInput(
                "chunk exceeds configured chunk_size".into(),
            ));
        }
        let next_sent = self
            .sent_bytes
            .checked_add(plaintext.len() as u64)
            .ok_or_else(|| CocoonError::MalformedInput("byte counter overflow".into()))?;
        if next_sent > self.total_bytes {
            return Err(CocoonError::MalformedInput(
                "chunk bytes exceed declared total_bytes".into(),
            ));
        }
        let is_final = chunk_index + 1 == self.total_chunks;
        if is_final && next_sent != self.total_bytes {
            return Err(CocoonError::MalformedInput(
                "final chunk does not match declared total_bytes".into(),
            ));
        }

        let chunk_key = derive_chunk_key(&self.transfer_key, &self.transfer_id, chunk_index);
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let aad = build_chunk_aad(
            &self.room_id,
            self.epoch,
            &self.sender_member_id,
            &self.transfer_id,
            chunk_index,
            self.total_chunks,
            self.total_bytes,
            is_final,
            plaintext.len() as u32,
        );
        let ct = aead_encrypt(&chunk_key, &nonce, &aad, plaintext)?;

        self.hasher.update(plaintext);
        self.sent_bytes = next_sent;
        self.next_chunk += 1;
        if is_final {
            self.finished = true;
        }

        Ok(EncryptedFileChunk {
            v: PROTOCOL_VERSION,
            transfer_id: self.transfer_id.clone(),
            chunk_index,
            is_final,
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
        })
    }

    /// Re-encrypts a specific chunk slice on bounded retransmission without changing file digest.
    pub fn encrypt_retransmit_chunk(
        &self,
        chunk_index: u64,
        plaintext: &[u8],
    ) -> Result<EncryptedFileChunk> {
        if self.cancelled || is_all_zero(&self.transfer_key) {
            return Err(CocoonError::TransferExpired(
                "retransmit blocked: transfer key has been zeroized or cancelled".into(),
            ));
        }
        if chunk_index >= self.next_chunk || plaintext.len() > self.chunk_size {
            return Err(CocoonError::MalformedInput("invalid retransmit chunk".into()));
        }
        let is_final = chunk_index + 1 == self.total_chunks;
        let chunk_key = derive_chunk_key(&self.transfer_key, &self.transfer_id, chunk_index);
        let nonce = random_bytes::<XCHACHA_NONCE_BYTES>()?;
        let aad = build_chunk_aad(
            &self.room_id,
            self.epoch,
            &self.sender_member_id,
            &self.transfer_id,
            chunk_index,
            self.total_chunks,
            self.total_bytes,
            is_final,
            plaintext.len() as u32,
        );
        let ct = aead_encrypt(&chunk_key, &nonce, &aad, plaintext)?;
        Ok(EncryptedFileChunk {
            v: PROTOCOL_VERSION,
            transfer_id: self.transfer_id.clone(),
            chunk_index,
            is_final,
            nonce_b64: b64_encode(&nonce),
            ct_b64: b64_encode(&ct),
        })
    }

    /// Finalizes the transfer, returns the end-to-end SHA-384 hex digest, and zeroizes `transfer_key`.
    pub fn finish_digest_hex(&mut self) -> Result<String> {
        if self.cancelled || !self.finished || self.sent_bytes != self.total_bytes {
            return Err(CocoonError::MalformedInput(
                "cannot finalize incomplete or cancelled transfer".into(),
            ));
        }
        let digest = self.hasher.clone().finalize();
        self.transfer_key.zeroize();
        Ok(hex::encode(digest))
    }

    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.transfer_key.zeroize();
    }
}

/// Bounded-memory receiver state for a single encrypted streaming file transfer.
#[derive(ZeroizeOnDrop)]
pub struct FileTransferReceiver {
    #[zeroize(skip)]
    pub transfer_id: String,
    #[zeroize(skip)]
    pub room_id: [u8; 16],
    #[zeroize(skip)]
    pub epoch: u64,
    #[zeroize(skip)]
    pub sender_member_id: String,
    #[zeroize(skip)]
    pub file_name: String,
    #[zeroize(skip)]
    pub total_bytes: u64,
    #[zeroize(skip)]
    pub chunk_size: usize,
    #[zeroize(skip)]
    pub total_chunks: u64,
    transfer_key: [u8; 32],
    #[zeroize(skip)]
    next_expected_chunk: u64,
    #[zeroize(skip)]
    received_bytes: u64,
    #[zeroize(skip)]
    hasher: Sha384,
    #[zeroize(skip)]
    saw_final: bool,
    #[zeroize(skip)]
    cancelled: bool,
}

impl FileTransferReceiver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transfer_id: String,
        room_id: [u8; 16],
        epoch: u64,
        sender_member_id: String,
        raw_file_name: &str,
        total_bytes: u64,
        chunk_size: usize,
        total_chunks: u64,
        transfer_key: [u8; 32],
    ) -> Result<Self> {
        if total_bytes > MAX_DROP_FILE_BYTES {
            return Err(CocoonError::MalformedInput(
                "offered file exceeds maximum size (4 GiB)".into(),
            ));
        }
        if !(MIN_DROP_CHUNK_BYTES..=MAX_DROP_CHUNK_BYTES).contains(&chunk_size) {
            return Err(CocoonError::MalformedInput(
                "invalid transfer chunk_size".into(),
            ));
        }
        let expected_chunks = compute_total_chunks(total_bytes, chunk_size);
        if total_chunks != expected_chunks {
            return Err(CocoonError::MalformedInput(format!(
                "total_chunks mismatch: got {total_chunks}, expected {expected_chunks}"
            )));
        }
        Ok(Self {
            transfer_id,
            room_id,
            epoch,
            sender_member_id,
            file_name: sanitize_filename(raw_file_name),
            total_bytes,
            chunk_size,
            total_chunks,
            transfer_key,
            next_expected_chunk: 0,
            received_bytes: 0,
            hasher: Sha384::new(),
            saw_final: false,
            cancelled: false,
        })
    }

    pub fn next_expected_chunk(&self) -> u64 {
        self.next_expected_chunk
    }

    pub fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    /// Authenticates and decrypts the next sequential chunk in bounded memory.
    /// Rejects replayed, reordered, modified, oversized, or prematurely final chunks without mutating state.
    pub fn decrypt_chunk(&mut self, chunk: &EncryptedFileChunk) -> Result<Vec<u8>> {
        if self.cancelled || self.saw_final || is_all_zero(&self.transfer_key) {
            return Err(CocoonError::TransferExpired(
                "inbound file transfer is expired, cancelled, or complete".into(),
            ));
        }
        if chunk.v != PROTOCOL_VERSION {
            return Err(CocoonError::DowngradeOrVersionMismatch(
                "unsupported file chunk version".into(),
            ));
        }
        if chunk.transfer_id != self.transfer_id {
            return Err(CocoonError::IdentityMismatch("chunk transfer_id mismatch".into()));
        }
        if chunk.chunk_index < self.next_expected_chunk {
            return Err(CocoonError::ReplayDetected(format!(
                "duplicate file chunk_index={}",
                chunk.chunk_index
            )));
        }
        if chunk.chunk_index > self.next_expected_chunk || chunk.chunk_index >= self.total_chunks {
            return Err(CocoonError::MalformedInput(format!(
                "out-of-order file chunk_index={}, expected {}",
                chunk.chunk_index, self.next_expected_chunk
            )));
        }
        let expected_final = chunk.chunk_index + 1 == self.total_chunks;
        if chunk.is_final != expected_final {
            return Err(CocoonError::MalformedInput(
                "file chunk finality flag mismatch".into(),
            ));
        }

        let nonce_raw = b64_decode(&chunk.nonce_b64)?;
        if nonce_raw.len() != XCHACHA_NONCE_BYTES {
            return Err(CocoonError::MalformedInput("invalid chunk nonce length".into()));
        }
        let mut nonce = [0u8; XCHACHA_NONCE_BYTES];
        nonce.copy_from_slice(&nonce_raw);

        let ct = b64_decode(&chunk.ct_b64)?;
        if ct.len() < crate::primitives::POLY1305_TAG_BYTES {
            return Err(CocoonError::AeadFailure);
        }
        let pt_len = ct.len() - crate::primitives::POLY1305_TAG_BYTES;
        if pt_len > self.chunk_size {
            return Err(CocoonError::MalformedInput(
                "decrypted chunk exceeds chunk_size".into(),
            ));
        }
        let next_total = self
            .received_bytes
            .checked_add(pt_len as u64)
            .ok_or_else(|| CocoonError::MalformedInput("byte overflow".into()))?;
        if next_total > self.total_bytes || (expected_final && next_total != self.total_bytes) {
            return Err(CocoonError::MalformedInput(
                "chunk byte count inconsistent with total_bytes".into(),
            ));
        }

        let chunk_key = derive_chunk_key(&self.transfer_key, &self.transfer_id, chunk.chunk_index);
        let aad = build_chunk_aad(
            &self.room_id,
            self.epoch,
            &self.sender_member_id,
            &self.transfer_id,
            chunk.chunk_index,
            self.total_chunks,
            self.total_bytes,
            chunk.is_final,
            pt_len as u32,
        );
        let plaintext = aead_decrypt(&chunk_key, &nonce, &aad, &ct)?;

        // Authenticated -> commit streaming state
        self.hasher.update(&plaintext);
        self.received_bytes = next_total;
        self.next_expected_chunk += 1;
        if expected_final {
            self.saw_final = true;
        }
        Ok(plaintext)
    }

    /// Verifies complete receipt and constant-time SHA-384 digest match, then zeroizes `transfer_key`.
    pub fn verify_completion(&mut self, expected_sha384_hex: &str) -> Result<()> {
        if self.cancelled || is_all_zero(&self.transfer_key) {
            return Err(CocoonError::TransferExpired(
                "cannot verify expired or cancelled file transfer".into(),
            ));
        }
        if !self.saw_final
            || self.next_expected_chunk != self.total_chunks
            || self.received_bytes != self.total_bytes
        {
            return Err(CocoonError::MalformedInput(
                "truncated transfer: missing chunks or bytes".into(),
            ));
        }
        let expected_bytes = hex::decode(expected_sha384_hex.trim())
            .map_err(|_| CocoonError::MalformedInput("invalid expected sha384 hex".into()))?;
        let actual = self.hasher.clone().finalize();
        if !ct_eq(actual.as_slice(), &expected_bytes) {
            self.cancel();
            return Err(CocoonError::AeadFailure);
        }
        self.transfer_key.zeroize();
        Ok(())
    }

    pub fn cancel(&mut self) {
        self.cancelled = true;
        self.transfer_key.zeroize();
    }
}
