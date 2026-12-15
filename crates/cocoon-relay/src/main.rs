use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::Command;

use cocoon_core::primitives::{b64_decode, sha384_hex, ML_DSA_87_PUB_BYTES};
use cocoon_core::signing::{generate_release_signing_key, release_key_id};
use cocoon_relay::state::{now_ms, RelayConfig};
use cocoon_relay::verify::{
    sign_portable_directory, verify_checksums_only, verify_signed_portable_release_with_policy,
    ReleaseVerifyPolicy,
};
use cocoon_relay::{start_relay_server, RelayServerOptions};

fn pick_available_port(host: IpAddr, preferred: u16, auto_fallback: bool) -> u16 {
    if StdTcpListener::bind(SocketAddr::from((host, preferred))).is_ok() {
        return preferred;
    }
    if auto_fallback {
        for offset in 1..=20u16 {
            let candidate = preferred.saturating_add(offset);
            if StdTcpListener::bind(SocketAddr::from((host, candidate))).is_ok() {
                return candidate;
            }
        }
        return 0; // Let the OS pick an ephemeral loopback port
    }
    preferred
}

fn open_system_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();

    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn read_key_material(path_or_b64: &str) -> Result<String, String> {
    let p = PathBuf::from(path_or_b64);
    if p.is_file() {
        std::fs::read_to_string(&p)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("cannot read key file {}: {e}", p.display()))
    } else {
        Ok(path_or_b64.trim().to_string())
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Offline release keygen: cocoon-relay --keygen-release <seed.key> <pub.key>
    if let Some(pos) = args.iter().position(|a| a == "--keygen-release") {
        let (Some(seed_out), Some(pub_out)) = (args.get(pos + 1), args.get(pos + 2)) else {
            eprintln!("Usage: cocoon-relay --keygen-release <seed_out_path> <pub_out_path>");
            std::process::exit(2);
        };
        match generate_release_signing_key() {
            Ok((seed_b64, pub_b64, key_id)) => {
                let write_seed_res: std::io::Result<()> = (|| {
                    #[cfg(unix)]
                    {
                        use std::io::Write;
                        use std::os::unix::fs::OpenOptionsExt;
                        let mut f = std::fs::OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .mode(0o600)
                            .open(seed_out)?;
                        f.write_all(format!("{seed_b64}\n").as_bytes())
                    }
                    #[cfg(not(unix))]
                    {
                        std::fs::write(seed_out, format!("{seed_b64}\n"))
                    }
                })();
                if let Err(e) = write_seed_res {
                    eprintln!("Failed writing signing seed: {e}");
                    std::process::exit(2);
                }
                if let Err(e) = std::fs::write(pub_out, format!("{pub_b64}\n")) {
                    eprintln!("Failed writing public verification key: {e}");
                    std::process::exit(2);
                }
                println!("[cocoon] Generated offline ML-DSA-87 release signing keypair (key_id={key_id}).");
                println!("  Private seed (keep OFFLINE): {seed_out}");
                println!("  Public verification key    : {pub_out}");
                return;
            }
            Err(e) => {
                eprintln!("Keygen failed: {e}");
                std::process::exit(2);
            }
        }
    }

    // Offline release signing: cocoon-relay --sign-release <bundle_dir> <seed.key> [target]
    if let Some(pos) = args.iter().position(|a| a == "--sign-release") {
        let (Some(dir), Some(seed_arg)) = (args.get(pos + 1), args.get(pos + 2)) else {
            eprintln!("Usage: cocoon-relay --sign-release <bundle_dir> <seed_path_or_b64> [target]");
            std::process::exit(2);
        };
        let target = args
            .get(pos + 3)
            .cloned()
            .unwrap_or_else(|| format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS));
        let seed_b64 = match read_key_material(seed_arg) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        };
        match sign_portable_directory(
            &PathBuf::from(dir),
            &seed_b64,
            env!("CARGO_PKG_VERSION"),
            &target,
            now_ms(),
        ) {
            Ok(signed) => {
                println!(
                    "[cocoon] Signed RELEASE-MANIFEST.sig.json ({} files, key_id={}, target={}).",
                    signed.manifest.files.len(),
                    signed.manifest.signing_key_id,
                    signed.manifest.target
                );
                return;
            }
            Err(e) => {
                eprintln!("[cocoon] Signing failed: {e}");
                std::process::exit(2);
            }
        }
    }

    // Print out-of-band release key fingerprint: cocoon-relay --print-release-key-id <pub.key>
    if let Some(pos) = args.iter().position(|a| a == "--print-release-key-id") {
        let Some(pub_arg) = args.get(pos + 1) else {
            eprintln!("Usage: cocoon-relay --print-release-key-id <pub_path_or_b64>");
            std::process::exit(2);
        };
        let pub_b64 = match read_key_material(pub_arg) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        };
        let pub_bytes = match b64_decode(&pub_b64) {
            Ok(b) if b.len() == ML_DSA_87_PUB_BYTES => b,
            _ => {
                eprintln!("Invalid ML-DSA-87 public key (expected {ML_DSA_87_PUB_BYTES} bytes base64).");
                std::process::exit(2);
            }
        };
        println!("key_id    : {}", release_key_id(&pub_bytes));
        println!("sha384    : {}", sha384_hex(&pub_bytes));
        return;
    }

    let verify_flag = args.iter().any(|a| a == "--verify");
    let verify_key_arg = arg_value(&args, "--verify-key")
        .or_else(|| std::env::var("COCOON_RELEASE_PUBKEY_FILE").ok())
        .or_else(|| std::env::var("COCOON_RELEASE_PUBKEY_B64").ok())
        .filter(|s| !s.trim().is_empty());
    let verify_only = args.iter().any(|a| a == "--verify-only");
    let expect_version = arg_value(&args, "--expect-version");
    let expect_target = arg_value(&args, "--expect-target");
    let any_target = args.iter().any(|a| a == "--any-target");
    let min_built_at_ms: u64 = arg_value(&args, "--min-build-time")
        .or_else(|| std::env::var("COCOON_MIN_BUILD_TIME_MS").ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let open_flag = args.iter().any(|a| a == "--open")
        || std::env::var("COCOON_OPEN_BROWSER").ok().as_deref() == Some("1");
    let no_browser = args.iter().any(|a| a == "--no-browser")
        || std::env::var("COCOON_NO_BROWSER").ok().as_deref() == Some("1");
    let network_flag = args.iter().any(|a| a == "--network");

    if verify_flag || verify_key_arg.is_some() || verify_only {
        let base_dir = arg_value(&args, "--bundle-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(PathBuf::from))
                    .unwrap_or_else(|| PathBuf::from("."))
            });

        let host_target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
        let default_target = if any_target {
            None
        } else {
            Some(expect_target.as_deref().unwrap_or(host_target.as_str()))
        };
        let policy = ReleaseVerifyPolicy {
            expected_version: expect_version.as_deref(),
            expected_target: default_target,
            min_built_at_ms,
        };

        let result = if let Some(ref key_src) = verify_key_arg {
            match read_key_material(key_src) {
                Ok(pub_b64) => {
                    verify_signed_portable_release_with_policy(&base_dir, &pub_b64, &policy)
                }
                Err(e) => Err(e),
            }
        } else {
            verify_checksums_only(&base_dir)
        };

        match result {
            Ok(rep) if rep.signed_authentic => {
                println!(
                    "[cocoon] AUTHENTIC RELEASE VERIFIED (ML-DSA-87 key_id={}, version={}, target={}, built_at_ms={}, {} files checked, zero unexpected executables).",
                    rep.signing_key_id.unwrap_or_default(),
                    rep.version.unwrap_or_default(),
                    rep.target.unwrap_or_default(),
                    rep.built_at_ms.unwrap_or(0),
                    rep.verified_files
                );
            }
            Ok(rep) => {
                if rep.manifest_present {
                    println!(
                        "[cocoon] INTEGRITY ONLY ({} files match SHA256SUMS.txt). WARNING: RELEASE-MANIFEST.sig.json is present but NOT authenticated because no independently trusted --verify-key was provided.",
                        rep.verified_files
                    );
                } else {
                    println!(
                        "[cocoon] INTEGRITY ONLY ({} files match SHA256SUMS.txt; local corruption check only — does not verify publisher authenticity. Supply an independently obtained --verify-key <pub.key> to verify ML-DSA-87 release signatures).",
                        rep.verified_files
                    );
                }
            }
            Err(err) => {
                eprintln!("[cocoon] VERIFICATION FAILED: {err}");
                std::process::exit(2);
            }
        }
        if verify_only {
            return;
        }
    }

    let host: IpAddr = if network_flag {
        IpAddr::from([0, 0, 0, 0])
    } else {
        std::env::var("HOST")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]))
    };

    let explicit_port = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse::<u16>().ok());
    let port = match explicit_port {
        Some(p) => pick_available_port(host, p, false),
        None => pick_available_port(host, 8787, true),
    };

    let static_dir = std::env::var("STATIC_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(PathBuf::from));
            let mut candidates = Vec::new();
            if let Some(d) = exe_dir {
                candidates.push(d.join("client"));
            }
            candidates.push(PathBuf::from("client"));
            candidates.push(PathBuf::from("app/dist"));
            candidates.into_iter().find(|p| p.join("index.html").is_file())
        });

    let allowed_origins: Vec<String> = std::env::var("COCOON_ALLOWED_ORIGINS")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut config = RelayConfig::default();
    config.allowed_origins = allowed_origins;
    config.trust_loopback_proxy =
        std::env::var("COCOON_TRUST_LOOPBACK_PROXY").ok().as_deref() == Some("1");
    if let Ok(cidrs_csv) = std::env::var("COCOON_TRUSTED_PROXY_CIDRS") {
        if !cidrs_csv.trim().is_empty() {
            config.trusted_proxy_cidrs = cocoon_relay::state::parse_trusted_proxy_cidrs(&cidrs_csv);
        }
    }

    let opts = RelayServerOptions {
        bind_addr: SocketAddr::from((host, port)),
        static_dir,
        tee_report_path: None,
        config,
        sweep_interval_ms: 5_000,
    };

    let relay = match start_relay_server(opts).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[cocoon] Could not start local server on {host}:{port}: {e}");
            std::process::exit(1);
        }
    };

    let scope_note = if relay.ctx.loopback_only {
        "Local-only (127.0.0.1 — this computer only; pass --network or HOST=0.0.0.0 to host on LAN)"
    } else {
        "Network-accessible (listening on non-loopback interface)"
    };

    println!(
        "\n  COCOON v4 — Disposable Encrypted Rooms\n  Open    : {}\n  Relay   : {}\n  Scope   : {}\n  Press Ctrl+C to stop and wipe all ephemeral memory.\n",
        relay.http_url, relay.ws_url, scope_note
    );

    if open_flag && !no_browser && relay.ctx.static_dir.is_some() {
        open_system_browser(&relay.http_url);
    }

    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    println!("\n[cocoon] Shutting down cleanly and wiping RAM state...");
    relay.shutdown().await;
}
