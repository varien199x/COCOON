//! Honest Relay Attestation Verification
//!
//! Fixes COCOON v3's critical flaw where any relay could supply arbitrary bytes in
//! `hardwareQuoteB64` and trigger a green `HARDWARE_TEE` badge solely via its own
//! self-signed ML-DSA-87 signature.
//!
//! Trust levels are strictly separated:
//! - `SoftwareSelfSigned`: Relay signed challenge + self-reported code hash with its
//!   ephemeral ML-DSA-87 key. Useful for TOFU key pinning only; NOT hardware attestation.
//! - `HardwareReportUnverifiedChain`: Relay provided a structurally valid AMD SEV-SNP
//!   attestation report whose 64-byte `report_data` matches `SHA-384(challenge || dsa_pub || kem_pub)`
//!   with `DEBUG=0`, but the caller did not supply a manufacturer root-of-trust / VCEK
//!   verification oracle or pinned workload measurement. Never displayed as verified TEE.
//! - `HardwareTeeVerified`: Reserved exclusively when hardware report structure, `DEBUG=0`,
//!   challenge-bound `report_data`, expected workload measurement, AND manufacturer-rooted
//!   signature verification ALL succeed.

use serde::{Deserialize, Serialize};

use crate::primitives::{
    b64_decode, b64_encode, b64url_encode, ct_eq, ml_dsa87_verify, random_bytes, sha384,
    sha384_hex, DsaKeypair, TranscriptBuilder, ML_DSA_87_PUB_BYTES, ML_KEM_1024_PUB_BYTES,
};
use crate::{CocoonError, Result, PROTOCOL_VERSION, PROTOCOL_VERSION_V41};

pub const ATTESTATION_SIG_CTX: &[u8] = b"cocoon/v4/relay-attestation";
pub const ATTESTATION_V41_SIG_CTX: &[u8] = b"cocoon/v4.1/relay-attestation";
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;
pub const MAX_QUOTE_LIFETIME_MS: u64 = 600_000;
pub const MAX_CHALLENGE_AGE_MS: u64 = 60_000;
pub const CLIENT_NONCE_BYTES: usize = 16; // 128-bit minimum entropy

/// Client-generated single-use freshness challenge for COCOON v4.1 relay attestation.
/// Prevents a malicious relay from replaying a cached quote or selecting its own nonce.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientAttestChallenge {
    pub version: u16,
    pub random_128_bit_nonce: String,
    pub issued_at_ms: u64,
}

impl ClientAttestChallenge {
    pub fn generate(now_ms: u64) -> Result<Self> {
        let raw = random_bytes::<CLIENT_NONCE_BYTES>()?;
        Ok(Self {
            version: PROTOCOL_VERSION_V41,
            random_128_bit_nonce: b64url_encode(&raw),
            issued_at_ms: now_ms,
        })
    }

    pub fn validate(&self, now_ms: u64) -> Result<()> {
        if self.version != PROTOCOL_VERSION_V41 {
            return Err(CocoonError::UpgradeRequired(format!(
                "unsupported attestation challenge version {}",
                self.version
            )));
        }
        let decoded = crate::primitives::b64url_decode(&self.random_128_bit_nonce)
            .or_else(|_| hex::decode(&self.random_128_bit_nonce).map_err(|_| CocoonError::AttestationFailed("malformed client_nonce".into())))?;
        if decoded.len() < CLIENT_NONCE_BYTES {
            return Err(CocoonError::AttestationFailed(
                "client attestation nonce must carry at least 128 bits of entropy".into(),
            ));
        }
        if self.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
            || now_ms.saturating_sub(self.issued_at_ms) > MAX_CHALLENGE_AGE_MS
        {
            return Err(CocoonError::AttestationFailed(
                "client attestation challenge expired or outside clock-skew window".into(),
            ));
        }
        Ok(())
    }
}

/// AMD SEV-SNP Attestation Report v2+ binary layout constants (per AMD SEV-SNP ABI Spec).
pub const SEV_SNP_REPORT_MIN_BYTES: usize = 1184;
const SEV_SNP_POLICY_OFFSET: usize = 0x08;
const SEV_SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;
const SEV_SNP_REPORT_DATA_OFFSET: usize = 0x50;
const SEV_SNP_REPORT_DATA_LEN: usize = 64;
const SEV_SNP_MEASUREMENT_OFFSET: usize = 0x90;
const SEV_SNP_MEASUREMENT_LEN: usize = 48;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttestationTrustLevel {
    SoftwareSelfSigned,
    HardwareReportUnverifiedChain,
    HardwareTeeVerified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayAttestationQuote {
    pub v: u16,
    pub claimed_mode: String,
    pub platform: String,
    pub relay_id: String,
    pub code_measurement_sha384: String,
    pub ephemeral_kem_pub_b64: String,
    pub attestation_dsa_pub_b64: String,
    pub challenge_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conn_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_protocol_version: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_timestamp_ms: Option<u64>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sev_snp_report_b64: Option<String>,
    pub sig_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedRelay {
    pub relay_url: String,
    pub relay_id: String,
    pub attestation_dsa_pub_b64: String,
    pub code_measurement_sha384: String,
    pub pinned_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedSevSnpReport {
    pub version: u32,
    pub debug_allowed: bool,
    pub report_data_matches_challenge: bool,
    pub measurement_sha384_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationVerification {
    pub signature_valid: bool,
    pub trust_level: AttestationTrustLevel,
    pub pin_mismatch: bool,
    pub reason: String,
    pub relay_id: Option<String>,
    pub kem_digest_hex: Option<String>,
    pub sev_snp: Option<ParsedSevSnpReport>,
}

/// Computes the 64-byte `report_data` commitment that a genuine TEE hardware report
/// MUST embed to prove freshness and bind the relay's attested keys:
/// `SHA-384(domain || challenge_nonce || dsa_pub || kem_pub) || 16 zero bytes`.
pub fn expected_tee_report_data(
    challenge_nonce: &str,
    dsa_pub: &[u8],
    kem_pub: &[u8],
) -> [u8; SEV_SNP_REPORT_DATA_LEN] {
    let mut tb = TranscriptBuilder::new(b"cocoon/v4/tee-report-data");
    tb.push_str(challenge_nonce)
        .push_bytes(dsa_pub)
        .push_bytes(kem_pub);
    let digest = tb.hash_sha384();
    let mut out = [0u8; SEV_SNP_REPORT_DATA_LEN];
    out[..48].copy_from_slice(&digest);
    out
}

pub fn build_attestation_transcript(q: &RelayAttestationQuote) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(ATTESTATION_SIG_CTX);
    tb.push_u16(q.v)
        .push_str(&q.claimed_mode)
        .push_str(&q.platform)
        .push_str(&q.relay_id)
        .push_str(&q.code_measurement_sha384)
        .push_str(&q.ephemeral_kem_pub_b64)
        .push_str(&q.attestation_dsa_pub_b64)
        .push_str(&q.challenge_nonce)
        .push_u64(q.issued_at_ms)
        .push_u64(q.expires_at_ms)
        .push_str(q.sev_snp_report_b64.as_deref().unwrap_or(""));
    tb.into_bytes()
}

pub fn build_attestation_transcript_v41(q: &RelayAttestationQuote) -> Vec<u8> {
    let mut tb = TranscriptBuilder::new(ATTESTATION_V41_SIG_CTX);
    tb.push_u16(q.v)
        .push_str(&q.claimed_mode)
        .push_str(&q.platform)
        .push_str(&q.relay_id)
        .push_str(&q.code_measurement_sha384)
        .push_str(&q.ephemeral_kem_pub_b64)
        .push_str(&q.attestation_dsa_pub_b64)
        .push_str(&q.challenge_nonce)
        .push_str(q.conn_id.as_deref().unwrap_or(""))
        .push_u16(q.relay_protocol_version.unwrap_or(0))
        .push_str(q.relay_instance_id.as_deref().unwrap_or(""))
        .push_u64(q.challenge_timestamp_ms.unwrap_or(0))
        .push_u64(q.issued_at_ms)
        .push_u64(q.expires_at_ms)
        .push_str(q.sev_snp_report_b64.as_deref().unwrap_or(""));
    tb.into_bytes()
}

pub fn sign_relay_quote(
    dsa: &DsaKeypair,
    kem_pub: &[u8],
    claimed_mode: &str,
    platform: &str,
    code_measurement_sha384: &str,
    challenge_nonce: &str,
    sev_snp_report: Option<&[u8]>,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<RelayAttestationQuote> {
    let relay_id = sha384_hex(dsa.public_key())[..24].to_string();
    let mut quote = RelayAttestationQuote {
        v: PROTOCOL_VERSION,
        claimed_mode: claimed_mode.to_string(),
        platform: platform.to_string(),
        relay_id,
        code_measurement_sha384: code_measurement_sha384.to_string(),
        ephemeral_kem_pub_b64: b64_encode(kem_pub),
        attestation_dsa_pub_b64: b64_encode(dsa.public_key()),
        challenge_nonce: challenge_nonce.to_string(),
        conn_id: None,
        relay_protocol_version: Some(PROTOCOL_VERSION),
        relay_instance_id: None,
        challenge_timestamp_ms: None,
        issued_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(ttl_ms.min(MAX_QUOTE_LIFETIME_MS)),
        sev_snp_report_b64: sev_snp_report.map(b64_encode),
        sig_b64: String::new(),
    };
    let transcript = build_attestation_transcript(&quote);
    let sig = dsa.sign(&transcript, ATTESTATION_SIG_CTX)?;
    quote.sig_b64 = b64_encode(&sig);
    Ok(quote)
}

/// Signs a COCOON v4.1 client-challenge-bound relay attestation quote.
/// Commits to `client_nonce`, `conn_id`, `relay_protocol_version`, `relay_instance_id`,
/// `relay_public_identity` (`attestation_dsa_pub_b64` + `relay_id`), and `challenge_timestamp_ms`.
#[allow(clippy::too_many_arguments)]
pub fn sign_relay_quote_v41(
    dsa: &DsaKeypair,
    kem_pub: &[u8],
    claimed_mode: &str,
    platform: &str,
    code_measurement_sha384: &str,
    challenge: &ClientAttestChallenge,
    conn_id: &str,
    relay_instance_id: &str,
    sev_snp_report: Option<&[u8]>,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<RelayAttestationQuote> {
    challenge.validate(now_ms)?;
    if conn_id.trim().is_empty() || relay_instance_id.trim().is_empty() {
        return Err(CocoonError::AttestationFailed(
            "conn_id and relay_instance_id are required for v4.1 attestation".into(),
        ));
    }
    let relay_id = sha384_hex(dsa.public_key())[..24].to_string();
    let mut quote = RelayAttestationQuote {
        v: PROTOCOL_VERSION_V41,
        claimed_mode: claimed_mode.to_string(),
        platform: platform.to_string(),
        relay_id,
        code_measurement_sha384: code_measurement_sha384.to_string(),
        ephemeral_kem_pub_b64: b64_encode(kem_pub),
        attestation_dsa_pub_b64: b64_encode(dsa.public_key()),
        challenge_nonce: challenge.random_128_bit_nonce.clone(),
        conn_id: Some(conn_id.to_string()),
        relay_protocol_version: Some(PROTOCOL_VERSION_V41),
        relay_instance_id: Some(relay_instance_id.to_string()),
        challenge_timestamp_ms: Some(challenge.issued_at_ms),
        issued_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(ttl_ms.min(MAX_QUOTE_LIFETIME_MS)),
        sev_snp_report_b64: sev_snp_report.map(b64_encode),
        sig_b64: String::new(),
    };
    let transcript = build_attestation_transcript_v41(&quote);
    let sig = dsa.sign(&transcript, ATTESTATION_V41_SIG_CTX)?;
    quote.sig_b64 = b64_encode(&sig);
    Ok(quote)
}

/// Parses an AMD SEV-SNP binary attestation report and verifies structural invariants,
/// `DEBUG=0`, and challenge-bound `report_data`. Does NOT claim manufacturer PKI signature
/// verification on its own.
pub fn inspect_sev_snp_report(
    raw: &[u8],
    expected_report_data: &[u8; SEV_SNP_REPORT_DATA_LEN],
) -> Result<ParsedSevSnpReport> {
    if raw.len() < SEV_SNP_REPORT_MIN_BYTES {
        return Err(CocoonError::AttestationFailed(format!(
            "SEV-SNP report too short ({} < {SEV_SNP_REPORT_MIN_BYTES} bytes)",
            raw.len()
        )));
    }
    let version = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if version < 2 {
        return Err(CocoonError::AttestationFailed(format!(
            "unsupported SEV-SNP report version {version}"
        )));
    }
    let policy = u64::from_le_bytes([
        raw[SEV_SNP_POLICY_OFFSET],
        raw[SEV_SNP_POLICY_OFFSET + 1],
        raw[SEV_SNP_POLICY_OFFSET + 2],
        raw[SEV_SNP_POLICY_OFFSET + 3],
        raw[SEV_SNP_POLICY_OFFSET + 4],
        raw[SEV_SNP_POLICY_OFFSET + 5],
        raw[SEV_SNP_POLICY_OFFSET + 6],
        raw[SEV_SNP_POLICY_OFFSET + 7],
    ]);
    let debug_allowed = (policy & SEV_SNP_POLICY_DEBUG_BIT) != 0;
    let report_data = &raw[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + SEV_SNP_REPORT_DATA_LEN];
    let report_data_matches_challenge = ct_eq(report_data, expected_report_data);
    let measurement = &raw[SEV_SNP_MEASUREMENT_OFFSET..SEV_SNP_MEASUREMENT_OFFSET + SEV_SNP_MEASUREMENT_LEN];

    Ok(ParsedSevSnpReport {
        version,
        debug_allowed,
        report_data_matches_challenge,
        measurement_sha384_hex: hex::encode(measurement),
    })
}

/// Verifies a relay attestation quote honestly.
///
/// Notice: `verify_hardware_chain_fn` is an optional manufacturer certificate-chain +
/// silicon-signature verifier (e.g., AMD VCEK -> ASK -> ARK). Without it AND an explicit
/// `expected_tee_measurement_hex`, this function will NEVER return `HardwareTeeVerified`.
pub fn verify_relay_attestation(
    quote: &RelayAttestationQuote,
    expected_nonce: &str,
    pinned: Option<&PinnedRelay>,
    expected_tee_measurement_hex: Option<&str>,
    verify_hardware_chain_fn: Option<&dyn Fn(&[u8]) -> bool>,
    now_ms: u64,
) -> AttestationVerification {
    let fail = |reason: String, pin_mismatch: bool| AttestationVerification {
        signature_valid: false,
        trust_level: AttestationTrustLevel::SoftwareSelfSigned,
        pin_mismatch,
        reason,
        relay_id: None,
        kem_digest_hex: None,
        sev_snp: None,
    };

    if quote.v != PROTOCOL_VERSION {
        return fail(
            format!("unsupported attestation version {}", quote.v),
            false,
        );
    }
    if quote.challenge_nonce != expected_nonce || expected_nonce.len() < 16 {
        return fail("attestation challenge nonce mismatch".into(), false);
    }
    if quote.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || quote.expires_at_ms <= now_ms
        || quote.expires_at_ms.saturating_sub(quote.issued_at_ms) > MAX_QUOTE_LIFETIME_MS
    {
        return fail("attestation quote expired or outside freshness window".into(), false);
    }
    if quote.code_measurement_sha384.len() != 96
        || !quote
            .code_measurement_sha384
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return fail("malformed SHA-384 code measurement".into(), false);
    }

    let (Ok(dsa_pub), Ok(kem_pub), Ok(sig)) = (
        b64_decode(&quote.attestation_dsa_pub_b64),
        b64_decode(&quote.ephemeral_kem_pub_b64),
        b64_decode(&quote.sig_b64),
    ) else {
        return fail("invalid base64 in attestation quote".into(), false);
    };

    if dsa_pub.len() != ML_DSA_87_PUB_BYTES || kem_pub.len() != ML_KEM_1024_PUB_BYTES {
        return fail("invalid attestation key lengths".into(), false);
    }
    let expected_relay_id = sha384_hex(&dsa_pub)[..24].to_string();
    if quote.relay_id != expected_relay_id {
        return fail("relay_id does not match SHA-384(dsa_pub)".into(), false);
    }

    let transcript = build_attestation_transcript(quote);
    if ml_dsa87_verify(&dsa_pub, &transcript, ATTESTATION_SIG_CTX, &sig).is_err() {
        return fail("ML-DSA-87 relay attestation signature invalid".into(), false);
    }

    let kem_digest_hex = hex::encode(sha384(&kem_pub));

    if let Some(pin) = pinned {
        if pin.attestation_dsa_pub_b64 != quote.attestation_dsa_pub_b64 {
            return AttestationVerification {
                signature_valid: false,
                trust_level: AttestationTrustLevel::SoftwareSelfSigned,
                pin_mismatch: true,
                reason: format!(
                    "Pinned relay key changed (expected {}, got {})",
                    pin.relay_id, quote.relay_id
                ),
                relay_id: Some(quote.relay_id.clone()),
                kem_digest_hex: Some(kem_digest_hex),
                sev_snp: None,
            };
        }
        if pin.code_measurement_sha384 != quote.code_measurement_sha384 {
            return AttestationVerification {
                signature_valid: false,
                trust_level: AttestationTrustLevel::SoftwareSelfSigned,
                pin_mismatch: true,
                reason: "Pinned relay code measurement changed".into(),
                relay_id: Some(quote.relay_id.clone()),
                kem_digest_hex: Some(kem_digest_hex),
                sev_snp: None,
            };
        }
    }

    // Evaluate optional hardware report honestly: never trust relay self-claims!
    if let Some(ref snp_b64) = quote.sev_snp_report_b64 {
        let Ok(raw_report) = b64_decode(snp_b64) else {
            return fail("malformed base64 in sev_snp_report_b64".into(), false);
        };
        let expected_rd = expected_tee_report_data(expected_nonce, &dsa_pub, &kem_pub);
        match inspect_sev_snp_report(&raw_report, &expected_rd) {
            Ok(parsed) => {
                if parsed.debug_allowed {
                    return fail("SEV-SNP enclave has DEBUG policy enabled".into(), false);
                }
                if !parsed.report_data_matches_challenge {
                    return fail(
                        "SEV-SNP report_data does not match challenge + relay keys".into(),
                        false,
                    );
                }
                let chain_ok = verify_hardware_chain_fn
                    .map(|f| f(&raw_report))
                    .unwrap_or(false);
                let measurement_ok = expected_tee_measurement_hex
                    .map(|exp| ct_eq(exp.as_bytes(), parsed.measurement_sha384_hex.as_bytes()))
                    .unwrap_or(false);

                if chain_ok && measurement_ok {
                    return AttestationVerification {
                        signature_valid: true,
                        trust_level: AttestationTrustLevel::HardwareTeeVerified,
                        pin_mismatch: false,
                        reason: "Hardware SEV-SNP report, measurement, and manufacturer chain verified".into(),
                        relay_id: Some(quote.relay_id.clone()),
                        kem_digest_hex: Some(kem_digest_hex),
                        sev_snp: Some(parsed),
                    };
                }

                return AttestationVerification {
                    signature_valid: true,
                    trust_level: AttestationTrustLevel::HardwareReportUnverifiedChain,
                    pin_mismatch: false,
                    reason: "Hardware report structure and challenge binding matched, but no manufacturer root-of-trust/measurement pin is configured; treating as untrusted blind relay (E2EE still active)".into(),
                    relay_id: Some(quote.relay_id.clone()),
                    kem_digest_hex: Some(kem_digest_hex),
                    sev_snp: Some(parsed),
                };
            }
            Err(err) => {
                return fail(err.to_string(), false);
            }
        }
    }

    AttestationVerification {
        signature_valid: true,
        trust_level: AttestationTrustLevel::SoftwareSelfSigned,
        pin_mismatch: false,
        reason: "Self-signed software relay quote (no hardware TEE); message confidentiality relies on end-to-end encryption".into(),
        relay_id: Some(quote.relay_id.clone()),
        kem_digest_hex: Some(kem_digest_hex),
        sev_snp: None,
    }
}

/// Verifies a COCOON v4.1 client-challenge-bound relay attestation quote.
///
/// Rejects server-generated nonces (v4.0 quotes), replayed challenges, wrong `conn_id`,
/// mismatched `relay_instance_id`, mismatched `challenge_timestamp_ms`, expired quotes,
/// and tampered ML-DSA-87 signatures.
#[allow(clippy::too_many_arguments)]
pub fn verify_relay_attestation_v41(
    quote: &RelayAttestationQuote,
    expected_challenge: &ClientAttestChallenge,
    expected_conn_id: &str,
    expected_relay_instance_id: Option<&str>,
    pinned: Option<&PinnedRelay>,
    expected_tee_measurement_hex: Option<&str>,
    verify_hardware_chain_fn: Option<&dyn Fn(&[u8]) -> bool>,
    now_ms: u64,
) -> AttestationVerification {
    let fail = |reason: String, pin_mismatch: bool| AttestationVerification {
        signature_valid: false,
        trust_level: AttestationTrustLevel::SoftwareSelfSigned,
        pin_mismatch,
        reason,
        relay_id: None,
        kem_digest_hex: None,
        sev_snp: None,
    };

    if quote.v != PROTOCOL_VERSION_V41
        || quote.relay_protocol_version != Some(PROTOCOL_VERSION_V41)
    {
        return fail(
            format!(
                "v4.1 client-challenge attestation required (got v={})",
                quote.v
            ),
            false,
        );
    }
    if let Err(err) = expected_challenge.validate(now_ms) {
        return fail(err.to_string(), false);
    }
    if !ct_eq(
        quote.challenge_nonce.as_bytes(),
        expected_challenge.random_128_bit_nonce.as_bytes(),
    ) {
        return fail(
            "attestation client_nonce mismatch (possible replay or server-chosen nonce)".into(),
            false,
        );
    }
    if quote.conn_id.as_deref() != Some(expected_conn_id) || expected_conn_id.trim().is_empty() {
        return fail("attestation conn_id mismatch".into(), false);
    }
    let Some(ref instance_id) = quote.relay_instance_id else {
        return fail("attestation missing relay_instance_id".into(), false);
    };
    if instance_id.trim().is_empty() {
        return fail("attestation empty relay_instance_id".into(), false);
    }
    if let Some(exp_inst) = expected_relay_instance_id {
        if instance_id != exp_inst {
            return fail("attestation relay_instance_id mismatch".into(), false);
        }
    }
    if quote.challenge_timestamp_ms != Some(expected_challenge.issued_at_ms) {
        return fail("attestation challenge_timestamp_ms mismatch".into(), false);
    }
    if quote.issued_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || quote.expires_at_ms <= now_ms
        || quote.expires_at_ms.saturating_sub(quote.issued_at_ms) > MAX_QUOTE_LIFETIME_MS
    {
        return fail(
            "attestation quote expired or outside freshness window".into(),
            false,
        );
    }
    if quote.code_measurement_sha384.len() != 96
        || !quote
            .code_measurement_sha384
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return fail("malformed SHA-384 code measurement".into(), false);
    }

    let (Ok(dsa_pub), Ok(kem_pub), Ok(sig)) = (
        b64_decode(&quote.attestation_dsa_pub_b64),
        b64_decode(&quote.ephemeral_kem_pub_b64),
        b64_decode(&quote.sig_b64),
    ) else {
        return fail("invalid base64 in attestation quote".into(), false);
    };

    if dsa_pub.len() != ML_DSA_87_PUB_BYTES || kem_pub.len() != ML_KEM_1024_PUB_BYTES {
        return fail("invalid attestation key lengths".into(), false);
    }
    let expected_relay_id = sha384_hex(&dsa_pub)[..24].to_string();
    if quote.relay_id != expected_relay_id {
        return fail("relay_id does not match SHA-384(dsa_pub)".into(), false);
    }

    let transcript = build_attestation_transcript_v41(quote);
    if ml_dsa87_verify(&dsa_pub, &transcript, ATTESTATION_V41_SIG_CTX, &sig).is_err() {
        return fail(
            "ML-DSA-87 v4.1 relay attestation signature invalid".into(),
            false,
        );
    }

    let kem_digest_hex = hex::encode(sha384(&kem_pub));

    if let Some(pin) = pinned {
        if pin.attestation_dsa_pub_b64 != quote.attestation_dsa_pub_b64 {
            return AttestationVerification {
                signature_valid: false,
                trust_level: AttestationTrustLevel::SoftwareSelfSigned,
                pin_mismatch: true,
                reason: format!(
                    "Pinned relay key changed (expected {}, got {})",
                    pin.relay_id, quote.relay_id
                ),
                relay_id: Some(quote.relay_id.clone()),
                kem_digest_hex: Some(kem_digest_hex),
                sev_snp: None,
            };
        }
        if pin.code_measurement_sha384 != quote.code_measurement_sha384 {
            return AttestationVerification {
                signature_valid: false,
                trust_level: AttestationTrustLevel::SoftwareSelfSigned,
                pin_mismatch: true,
                reason: "Pinned relay code measurement changed".into(),
                relay_id: Some(quote.relay_id.clone()),
                kem_digest_hex: Some(kem_digest_hex),
                sev_snp: None,
            };
        }
    }

    if let Some(ref snp_b64) = quote.sev_snp_report_b64 {
        let Ok(raw_report) = b64_decode(snp_b64) else {
            return fail("malformed base64 in sev_snp_report_b64".into(), false);
        };
        let expected_rd = expected_tee_report_data(
            &expected_challenge.random_128_bit_nonce,
            &dsa_pub,
            &kem_pub,
        );
        match inspect_sev_snp_report(&raw_report, &expected_rd) {
            Ok(parsed) => {
                if parsed.debug_allowed {
                    return fail("SEV-SNP enclave has DEBUG policy enabled".into(), false);
                }
                if !parsed.report_data_matches_challenge {
                    return fail(
                        "SEV-SNP report_data does not match client challenge + relay keys".into(),
                        false,
                    );
                }
                let chain_ok = verify_hardware_chain_fn
                    .map(|f| f(&raw_report))
                    .unwrap_or(false);
                let measurement_ok = expected_tee_measurement_hex
                    .map(|exp| ct_eq(exp.as_bytes(), parsed.measurement_sha384_hex.as_bytes()))
                    .unwrap_or(false);

                if chain_ok && measurement_ok {
                    return AttestationVerification {
                        signature_valid: true,
                        trust_level: AttestationTrustLevel::HardwareTeeVerified,
                        pin_mismatch: false,
                        reason: "Hardware SEV-SNP report, client challenge, measurement, and manufacturer chain verified".into(),
                        relay_id: Some(quote.relay_id.clone()),
                        kem_digest_hex: Some(kem_digest_hex),
                        sev_snp: Some(parsed),
                    };
                }

                return AttestationVerification {
                    signature_valid: true,
                    trust_level: AttestationTrustLevel::HardwareReportUnverifiedChain,
                    pin_mismatch: false,
                    reason: "Hardware report structure and client challenge matched, but no manufacturer root-of-trust/measurement pin is configured; treating as untrusted blind relay (E2EE still active)".into(),
                    relay_id: Some(quote.relay_id.clone()),
                    kem_digest_hex: Some(kem_digest_hex),
                    sev_snp: Some(parsed),
                };
            }
            Err(err) => {
                return fail(err.to_string(), false);
            }
        }
    }

    AttestationVerification {
        signature_valid: true,
        trust_level: AttestationTrustLevel::SoftwareSelfSigned,
        pin_mismatch: false,
        reason: "Client-challenge ML-DSA-87 software relay quote verified (no hardware TEE; E2EE protects all room content)".into(),
        relay_id: Some(quote.relay_id.clone()),
        kem_digest_hex: Some(kem_digest_hex),
        sev_snp: None,
    }
}
