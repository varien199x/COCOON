//! Signed Portable Release Verification & Offline Signing
//!
//! Enforces genuine cryptographic release authenticity (Section 6):
//! - Signed `RELEASE-MANIFEST.sig.json` verified via ML-DSA-87 (NIST FIPS 204) strictly against
//!   an independently supplied public verification key (never trusting a key from the bundle).
//! - Rejects symlinks anywhere inside the portable directory (`symlink_metadata`).
//! - Enforces canonical path containment within `base_dir`.
//! - Walks the entire bundle directory and FAILS CLOSED if any unexpected executable, script,
//!   or browser asset exists outside the signed manifest.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use cocoon_core::signing::{
    sign_release_manifest, validate_manifest_path, verify_release_manifest_with_floor,
    ManifestFileEntry, ReleaseManifest, SignedReleaseManifest, RELEASE_MANIFEST_FORMAT,
};
use cocoon_core::PROTOCOL_VERSION;
use sha2::{Digest, Sha256};

pub const SIGNED_MANIFEST_FILE: &str = "RELEASE-MANIFEST.sig.json";
pub const CHECKSUMS_FILE: &str = "SHA256SUMS.txt";

const EXECUTABLE_OR_ACTIVE_EXTS: &[&str] = &[
    "exe", "dll", "com", "bat", "cmd", "ps1", "vbs", "msi", "scr", "sh", "bash", "zsh", "so",
    "dylib", "app", "js", "mjs", "cjs", "wasm", "html", "htm", "svg",
];

pub fn is_executable_or_active_path(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if EXECUTABLE_OR_ACTIVE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return true;
            }
        }
    }
    false
}

/// Recursively lists all regular files under `base_dir` while strictly rejecting ANY symlink.
fn walk_bundle_no_symlinks(base_dir: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read directory {}: {e}", dir.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("directory entry error: {e}"))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink rejected inside portable bundle: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            walk_bundle_no_symlinks(base_dir, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base_dir)
                .map_err(|_| format!("path escaped bundle root: {}", path.display()))?;
            let rel_slash = rel
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel_slash, path));
        } else {
            return Err(format!(
                "unsupported non-regular filesystem entry in bundle: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Signs all files in `base_dir` offline with a 32-byte ML-DSA-87 seed (`seed_b64`) and writes
/// `RELEASE-MANIFEST.sig.json` (plus updates `SHA256SUMS.txt`).
pub fn sign_portable_directory(
    base_dir: &Path,
    seed_b64: &str,
    version: &str,
    target: &str,
    built_at_ms: u64,
) -> Result<SignedReleaseManifest, String> {
    let canon_base = std::fs::canonicalize(base_dir)
        .map_err(|e| format!("cannot canonicalize {}: {e}", base_dir.display()))?;
    let mut found = Vec::new();
    walk_bundle_no_symlinks(&canon_base, &canon_base, &mut found)?;
    found.sort_by(|a, b| a.0.cmp(&b.0));

    let mut entries = Vec::new();
    for (rel, full) in found {
        if rel == SIGNED_MANIFEST_FILE || rel == CHECKSUMS_FILE {
            continue;
        }
        validate_manifest_path(&rel).map_err(|e| e.to_string())?;
        let bytes = std::fs::read(&full)
            .map_err(|e| format!("cannot read {rel}: {e}"))?;
        let sha256_hex = hex::encode(Sha256::digest(&bytes));
        entries.push(ManifestFileEntry {
            path: rel,
            sha256_hex,
            size_bytes: bytes.len() as u64,
            executable: is_executable_or_active_path(&full),
        });
    }

    let manifest = ReleaseManifest {
        format: RELEASE_MANIFEST_FORMAT.to_string(),
        v: PROTOCOL_VERSION,
        version: version.to_string(),
        target: target.to_string(),
        built_at_ms,
        signing_key_id: String::new(),
        files: entries,
    };

    let signed = sign_release_manifest(manifest, seed_b64).map_err(|e| e.to_string())?;
    let signed_json = serde_json::to_string_pretty(&signed)
        .map_err(|e| format!("manifest serialization error: {e}"))?;
    std::fs::write(canon_base.join(SIGNED_MANIFEST_FILE), signed_json)
        .map_err(|e| format!("cannot write {SIGNED_MANIFEST_FILE}: {e}"))?;

    Ok(signed)
}

#[derive(Debug, Clone, Default)]
pub struct ReleaseVerifyPolicy<'a> {
    pub expected_version: Option<&'a str>,
    pub expected_target: Option<&'a str>,
    pub min_built_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub signed_authentic: bool,
    pub verified_files: usize,
    pub signing_key_id: Option<String>,
    pub version: Option<String>,
    pub target: Option<String>,
    pub built_at_ms: Option<u64>,
    pub manifest_present: bool,
}

/// Verifies a signed portable release directory strictly against an independently provided
/// ML-DSA-87 public key (`trusted_pub_b64`) with default policy.
pub fn verify_signed_portable_release(
    base_dir: &Path,
    trusted_pub_b64: &str,
) -> Result<VerificationReport, String> {
    verify_signed_portable_release_with_policy(
        base_dir,
        trusted_pub_b64,
        &ReleaseVerifyPolicy::default(),
    )
}

/// Verifies a signed portable release directory strictly against an independently provided
/// ML-DSA-87 public key (`trusted_pub_b64`) and explicit version/target/anti-rollback policy:
/// 1. Parses and verifies the ML-DSA-87 signature on `RELEASE-MANIFEST.sig.json` + anti-rollback floor.
/// 2. Verifies expected release `version` and `target` when configured.
/// 3. Ensures required core runtime assets (relay binary + `client/index.html`) are covered.
/// 4. Rejects any symlink, non-regular file, or path escaping `base_dir`.
/// 5. Verifies exact size and SHA-256 of every file in the manifest.
/// 6. Scans the directory tree and fails closed if any unexpected executable/active file is present.
pub fn verify_signed_portable_release_with_policy(
    base_dir: &Path,
    trusted_pub_b64: &str,
    policy: &ReleaseVerifyPolicy<'_>,
) -> Result<VerificationReport, String> {
    let canon_base = std::fs::canonicalize(base_dir)
        .map_err(|e| format!("cannot canonicalize bundle dir: {e}"))?;
    let manifest_path = canon_base.join(SIGNED_MANIFEST_FILE);
    let manifest_meta = std::fs::symlink_metadata(&manifest_path)
        .map_err(|e| format!("missing signed release manifest {SIGNED_MANIFEST_FILE}: {e}"))?;
    if manifest_meta.file_type().is_symlink() || !manifest_meta.is_file() {
        return Err(format!("{SIGNED_MANIFEST_FILE} must be a regular file"));
    }

    let raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("cannot read {SIGNED_MANIFEST_FILE}: {e}"))?;
    let signed: SignedReleaseManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("malformed {SIGNED_MANIFEST_FILE}: {e}"))?;

    verify_release_manifest_with_floor(&signed, trusted_pub_b64, policy.min_built_at_ms)
        .map_err(|e| e.to_string())?;

    if let Some(expected_ver) = policy.expected_version {
        if signed.manifest.version != expected_ver {
            return Err(format!(
                "release version mismatch: expected {}, got {}",
                expected_ver, signed.manifest.version
            ));
        }
    }
    if let Some(expected_target) = policy.expected_target {
        if signed.manifest.target != expected_target {
            return Err(format!(
                "release target mismatch: expected {}, got {}",
                expected_target, signed.manifest.target
            ));
        }
    }

    // Walk actual disk contents (rejecting any symlink anywhere in the bundle)
    let mut disk_files = Vec::new();
    walk_bundle_no_symlinks(&canon_base, &canon_base, &mut disk_files)?;
    let disk_map: HashMap<String, PathBuf> = disk_files.into_iter().collect();

    let mut manifest_paths = HashSet::with_capacity(signed.manifest.files.len());
    let mut has_relay_bin = false;
    let mut has_index_html = false;
    for entry in &signed.manifest.files {
        validate_manifest_path(&entry.path).map_err(|e| e.to_string())?;
        if entry.path == "cocoon-relay.exe" || entry.path == "cocoon-relay" {
            has_relay_bin = true;
        }
        if entry.path == "client/index.html" {
            has_index_html = true;
        }
        let candidate = canon_base.join(&entry.path);
        let meta = std::fs::symlink_metadata(&candidate)
            .map_err(|e| format!("missing packaged file {}: {e}", entry.path))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("non-regular or symlink file rejected: {}", entry.path));
        }
        let canon_target = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("cannot resolve packaged file {}: {e}", entry.path))?;
        if !canon_target.starts_with(&canon_base) {
            return Err(format!(
                "path containment violation for {}",
                entry.path
            ));
        }
        let bytes = std::fs::read(&canon_target)
            .map_err(|e| format!("cannot read {}: {e}", entry.path))?;
        if bytes.len() as u64 != entry.size_bytes {
            return Err(format!(
                "size mismatch on {} (expected {} B, got {} B)",
                entry.path,
                entry.size_bytes,
                bytes.len()
            ));
        }
        let actual_hex = hex::encode(Sha256::digest(&bytes));
        if !actual_hex.eq_ignore_ascii_case(&entry.sha256_hex) {
            return Err(format!(
                "SHA-256 mismatch on {} (expected {}, got {})",
                entry.path, entry.sha256_hex, actual_hex
            ));
        }
        manifest_paths.insert(entry.path.clone());
    }

    if !has_relay_bin || !has_index_html {
        return Err(
            "signed manifest is incomplete: must cover relay executable and client/index.html"
                .into(),
        );
    }

    // Reject any unexpected regular file not covered by the signed manifest
    // (only the manifest itself and legacy SHA256SUMS.txt are exempted).
    for (rel, full_path) in &disk_map {
        if rel == SIGNED_MANIFEST_FILE || rel == CHECKSUMS_FILE {
            continue;
        }
        if !manifest_paths.contains(rel) {
            if is_executable_or_active_path(full_path) {
                return Err(format!(
                    "unexpected unsigned executable or active asset detected: {rel}"
                ));
            }
            return Err(format!(
                "unexpected unsigned file detected outside signed manifest: {rel}"
            ));
        }
    }

    Ok(VerificationReport {
        signed_authentic: true,
        verified_files: signed.manifest.files.len(),
        signing_key_id: Some(signed.manifest.signing_key_id),
        version: Some(signed.manifest.version),
        target: Some(signed.manifest.target),
        built_at_ms: Some(signed.manifest.built_at_ms),
        manifest_present: true,
    })
}

/// Hash-only integrity check against `SHA256SUMS.txt` (detects corruption/partial tamper,
/// enforces symlink & path containment, and warns that host authenticity requires `--verify-key`).
pub fn verify_checksums_only(base_dir: &Path) -> Result<VerificationReport, String> {
    let canon_base = std::fs::canonicalize(base_dir)
        .map_err(|e| format!("cannot canonicalize bundle dir: {e}"))?;
    let manifest = canon_base.join(CHECKSUMS_FILE);
    let raw = std::fs::read_to_string(&manifest)
        .map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;

    let mut disk_files = Vec::new();
    walk_bundle_no_symlinks(&canon_base, &canon_base, &mut disk_files)?;
    let mut listed = HashSet::new();
    let mut verified = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected_hex, rel)) = trimmed.split_once("  ") else {
            return Err(format!("malformed checksum line: {trimmed}"));
        };
        validate_manifest_path(rel).map_err(|e| e.to_string())?;
        let candidate = canon_base.join(rel);
        let meta = std::fs::symlink_metadata(&candidate)
            .map_err(|e| format!("missing packaged file {rel}: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("non-regular or symlink file rejected: {rel}"));
        }
        let canon_target = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("cannot resolve {rel}: {e}"))?;
        if !canon_target.starts_with(&canon_base) {
            return Err(format!("path containment violation: {rel}"));
        }
        let bytes = std::fs::read(&canon_target)
            .map_err(|e| format!("cannot read {rel}: {e}"))?;
        let actual_hex = hex::encode(Sha256::digest(&bytes));
        if !actual_hex.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "SHA-256 mismatch on {rel} (expected {expected_hex}, got {actual_hex})"
            ));
        }
        listed.insert(rel.to_string());
        verified += 1;
    }

    if verified == 0 {
        return Err("SHA256SUMS.txt contained no file entries".into());
    }

    for (rel, full_path) in &disk_files {
        if rel == CHECKSUMS_FILE || rel == SIGNED_MANIFEST_FILE {
            continue;
        }
        if !listed.contains(rel) && is_executable_or_active_path(full_path) {
            return Err(format!(
                "unexpected unlisted executable or active asset detected: {rel}"
            ));
        }
    }

    Ok(VerificationReport {
        signed_authentic: false,
        verified_files: verified,
        signing_key_id: None,
        version: None,
        target: None,
        built_at_ms: None,
        manifest_present: canon_base.join(SIGNED_MANIFEST_FILE).exists(),
    })
}
