use std::path::PathBuf;

use cocoon_core::attestation::{
    sign_relay_quote, sign_relay_quote_v41, ClientAttestChallenge, RelayAttestationQuote,
};
use cocoon_core::primitives::{random_bytes, sha384_hex, DsaKeypair, MlKemKeypair};
use cocoon_core::Result;

const LINUX_TSM_PATHS: &[&str] = &[
    "/sys/kernel/config/tsm/report/cocoon/outblob",
    "/sys/kernel/config/tsm/report/outblob",
];

pub struct RelayEnclave {
    pub relay_id: String,
    pub relay_instance_id: String,
    pub claimed_mode: String,
    pub platform: String,
    pub code_measurement_sha384: String,
    dsa: DsaKeypair,
    kem: MlKemKeypair,
    sev_snp_report: Option<Vec<u8>>,
}

impl RelayEnclave {
    pub fn initialize(custom_report_path: Option<PathBuf>) -> Result<Self> {
        let dsa = DsaKeypair::generate()?;
        let kem = MlKemKeypair::generate()?;
        let relay_id = sha384_hex(dsa.public_key())[..24].to_string();
        let relay_instance_id = hex::encode(random_bytes::<16>()?);
        let code_measurement_sha384 = measure_running_binary();

        let (claimed_mode, platform, sev_snp_report) = match load_hardware_report(custom_report_path) {
            Some((bytes, plat)) => ("AMD_SEV_SNP_RAW".to_string(), plat, Some(bytes)),
            None => (
                "SOFTWARE_SELF_SIGNED".to_string(),
                format!(
                    "cocoon-rust-relay ({}/{})",
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
                None,
            ),
        };

        Ok(Self {
            relay_id,
            relay_instance_id,
            claimed_mode,
            platform,
            code_measurement_sha384,
            dsa,
            kem,
            sev_snp_report,
        })
    }

    pub fn issue_quote(&self, challenge_nonce: &str, now_ms: u64) -> Result<RelayAttestationQuote> {
        sign_relay_quote(
            &self.dsa,
            self.kem.public_key(),
            &self.claimed_mode,
            &self.platform,
            &self.code_measurement_sha384,
            challenge_nonce,
            self.sev_snp_report.as_deref(),
            now_ms,
            120_000,
        )
    }

    pub fn issue_quote_v41(
        &self,
        challenge: &ClientAttestChallenge,
        conn_id: &str,
        now_ms: u64,
    ) -> Result<RelayAttestationQuote> {
        sign_relay_quote_v41(
            &self.dsa,
            self.kem.public_key(),
            &self.claimed_mode,
            &self.platform,
            &self.code_measurement_sha384,
            challenge,
            conn_id,
            &self.relay_instance_id,
            self.sev_snp_report.as_deref(),
            now_ms,
            120_000,
        )
    }
}

fn measure_running_binary() -> String {
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(bytes) = std::fs::read(&exe) {
            return sha384_hex(&bytes);
        }
    }
    sha384_hex(
        format!(
            "cocoon-rust-relay-fallback|{}|{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
        .as_bytes(),
    )
}

fn load_hardware_report(custom: Option<PathBuf>) -> Option<(Vec<u8>, String)> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = custom {
        candidates.push(p);
    } else if let Ok(env_p) = std::env::var("COCOON_TEE_REPORT_PATH") {
        if !env_p.trim().is_empty() {
            candidates.push(PathBuf::from(env_p));
        }
    } else if cfg!(target_os = "linux") {
        for p in LINUX_TSM_PATHS {
            candidates.push(PathBuf::from(p));
        }
    }

    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path) {
            if !bytes.is_empty() {
                let lower = path.to_string_lossy().to_lowercase();
                let platform = if lower.contains("tdx") {
                    "linux-tsm-intel-tdx".to_string()
                } else if lower.contains("sev") || lower.contains("snp") {
                    "linux-tsm-amd-sev-snp".to_string()
                } else {
                    "linux-tsm-hardware-report".to_string()
                };
                return Some((bytes, platform));
            }
        }
    }
    None
}
