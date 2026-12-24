// SPDX-License-Identifier: AGPL-3.0-only
use kodsync::config::{self, Config};
use kodsync::{AppState, maintenance, routes};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = Config::from_env()?;
    config::log_settings(&config);
    let addr = config.addr.clone();
    let admin_addr = config.admin_addr.clone();
    let max_connections = config.max_connections;
    let state = AppState::open(config).await?;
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
    routes::serve(listener, routes::router(state), max_connections, async {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
    .await;
    Ok(())
}
