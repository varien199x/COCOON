use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;

use cocoon_relay::state::RelayConfig;
use cocoon_relay::{start_relay_server, RelayServerOptions};
use sha2::{Digest, Sha256};

fn verify_portable_checksums(base_dir: &Path) -> Result<usize, String> {
    let manifest = base_dir.join("SHA256SUMS.txt");
    let raw = std::fs::read_to_string(&manifest)
        .map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
    let mut verified = 0usize;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected_hex, rel)) = trimmed.split_once("  ") else {
            return Err(format!("malformed checksum line: {trimmed}"));
        };
        if rel.contains("..") || rel.starts_with('/') || rel.starts_with('\\') {
            return Err(format!("unsafe path in SHA256SUMS.txt: {rel}"));
        }
        let target = base_dir.join(rel);
        let bytes = std::fs::read(&target)
            .map_err(|e| format!("missing packaged file {rel}: {e}"))?;
        let actual_hex = hex::encode(Sha256::digest(&bytes));
        if !actual_hex.eq_ignore_ascii_case(expected_hex) {
            return Err(format!(
                "SHA-256 mismatch on {rel} (expected {expected_hex}, got {actual_hex})"
            ));
        }
        verified += 1;
    }
    if verified == 0 {
        return Err("SHA256SUMS.txt contained no file entries".into());
    }
    Ok(verified)
}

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
    let _ = Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();

    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let verify_flag = args.iter().any(|a| a == "--verify");
    let open_flag = args.iter().any(|a| a == "--open")
        || std::env::var("COCOON_OPEN_BROWSER").ok().as_deref() == Some("1");
    let no_browser = args.iter().any(|a| a == "--no-browser")
        || std::env::var("COCOON_NO_BROWSER").ok().as_deref() == Some("1");
    let network_flag = args.iter().any(|a| a == "--network");

    if verify_flag {
        let base_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("."));
        match verify_portable_checksums(&base_dir) {
            Ok(n) => println!("[cocoon] Integrity check passed ({n} packaged files verified against SHA256SUMS.txt)."),
            Err(err) => {
                eprintln!("[cocoon] INTEGRITY CHECK FAILED: {err}");
                std::process::exit(2);
            }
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
