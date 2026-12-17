// SPDX-License-Identifier: AGPL-3.0-only
use kodsync::config::{self, Config};
use kodsync::{AppState, events, maintenance, routes};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = Config::from_env()?;
    let addr = config.addr.clone();
    let admin_addr = config.admin_addr.clone();
    let mut gated: Vec<&str> = config.entitlement_keys.keys().map(String::as_str).collect();
    gated.sort_unstable();
    // Computed outside the macro: tracing evaluates field expressions lazily, so
    // coverage cannot see them there.
    let admin = config.admin_token_hash.is_some();
    let pool_creation = if !gated.is_empty() {
        format!("gated: {}", gated.join(","))
    } else if config.open_pool_creation {
        "open".to_owned()
    } else {
        "closed".to_owned()
    };
    tracing::info!(
        admin,
        docs = config.api_docs,
        trust_proxy = config.trust_proxy,
        peers = config.peers,
        pool_creation,
        max_pools = config.max_pools,
        "settings"
    );
    if let Some(message) = config::recovery_wait_warning(config.recovery_wait_hours) {
        tracing::warn!("{message}");
    }
    if config.backend() == kodsync::db::Backend::Sqlite && !config.binds_loopback() {
        tracing::warn!(
            addr = %addr,
            "SQLite serves a public address; run KODSYNC_DATABASE_URL=postgres:// for public deployments"
        );
    }
    if let Some(message) = config::trust_proxy_warning(&config) {
        tracing::warn!("{message}");
    }
    if !config.rate_limits {
        tracing::warn!(
            "rate limits are OFF (KODSYNC_RATE_LIMITS=off); never run this in production"
        );
    }
    let state = AppState::open(config).await?;
    events::spawn_relay(&state).await;
    tokio::spawn(maintenance::run(state.clone()));
    if let Some(admin_addr) = admin_addr {
        let bound = routes::serve_admin(state.clone(), &admin_addr).await?;
        tracing::info!(addr = %bound, "admin listening");
    }
    // Docker stops a container with SIGTERM. Without a handler, PID 1 ignores it
    // and the process is killed at the stop timeout, so the drain never runs.
    // Both handlers are installed before the server says it is listening, so a
    // stop sent as soon as it does still drains instead of killing it.
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "sync server listening");
    routes::serve(listener, routes::router(state), async {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
    .await;
    Ok(())
}
