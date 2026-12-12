use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use cocoon_relay::state::RelayConfig;
use cocoon_relay::{start_relay_server, RelayServerOptions};

#[tokio::main]
async fn main() {
    let host: IpAddr = std::env::var("HOST")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8787);

    let static_dir = std::env::var("STATIC_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            // Auto-detect portable client bundle next to executable or repo `app/dist`
            let candidates = [
                PathBuf::from("client"),
                PathBuf::from("app/dist"),
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("client")))
                    .unwrap_or_default(),
            ];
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
            eprintln!("[cocoon-relay] Failed to bind relay: {e}");
            std::process::exit(1);
        }
    };

    println!(
        "\n  COCOON v4 Zero-Knowledge Rust Relay\n  Web App : {}\n  Relay WS: {}\n  Relay ID: {} ({})\n  Storage : RAM-only opaque routing · zero PII logs\n",
        relay.http_url,
        relay.ws_url,
        relay.ctx.enclave.relay_id,
        relay.ctx.enclave.claimed_mode
    );

    let _ = tokio::signal::ctrl_c().await;
    println!("\n[cocoon-relay] Shutting down and wiping ephemeral RAM state...");
    relay.shutdown().await;
}
