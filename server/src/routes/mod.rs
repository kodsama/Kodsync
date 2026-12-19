// SPDX-License-Identifier: AGPL-3.0-only
//! Route table. Each feature has its own module. Every route
//! registration lives here: a test compares them with `openapi.yaml`.

pub mod admin;
pub mod blobs;
pub mod events;
pub mod files;
pub mod kits;
pub mod offers;
pub mod pools;
pub mod records;
pub mod relay;
pub mod rendezvous;
pub mod sessions;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::intake;
use crate::protocol::{
    DEPRECATIONS, PROTOCOL_MAX, PROTOCOL_MIN, PROTOCOL_RECOMMENDED, meta_notices,
};
use crate::state::AppState;

/// A request that runs longer than this is answered 408 and dropped.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The public API. The admin routes are served here only when no separate
/// admin address is configured; see `admin_router`.
pub fn router(state: AppState) -> Router {
    let docs = state.config.api_docs;
    let mut api = api_routes(state.config.peers);
    if state.config.admin_addr.is_none() {
        api = api.merge(admin_routes());
    }
    let app = if docs {
        api.merge(crate::docs::router())
    } else {
        api
    };
    layered(app, state)
}

/// The admin routes alone, for the listener `KODSYNC_ADMIN_ADDR` names. The
/// public listener never serves them then.
pub fn admin_router(state: AppState) -> Router {
    layered(
        admin_routes().fallback(|| async { ApiError::not_found() }),
        state,
    )
}

/// Serves the admin routes on `addr` in a background task and returns the
/// address bound, which differs from `addr` when its port is 0.
pub async fn serve_admin(state: AppState, addr: &str) -> std::io::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    tokio::spawn(serve(listener, admin_router(state), std::future::pending()));
    Ok(bound)
}

/// A client that has not sent a whole request head this long after the
/// connection opened, or after its last response, is dropped.
pub const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long `serve` waits for open connections after shutdown. Past it, the
/// caller returns and the runtime closes the rest.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Serves `app` on `listener` until `shutdown` resolves, then waits for open
/// connections. `axum::serve` gives hyper no timer, so hyper's header read
/// timeout never fires there and a client that trickles its headers, or idles
/// after a response, holds its socket for good.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::ServiceExt;

    // Dropping `stop` tells each connection to finish; `done` closes when the
    // last connection's receiver is gone.
    let (stop, stopped) = tokio::sync::watch::channel(());
    let (done, open) = tokio::sync::watch::channel(());
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                // Out of descriptors or similar: retrying at once would spin.
                Err(error) => {
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let app = app.clone();
        let service = hyper::service::service_fn(move |mut request: hyper::Request<_>| {
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            app.clone().oneshot(request)
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades();
        let mut stopped = stopped.clone();
        let open = open.clone();
        // A client that resets or times out is routine, not a server fault, so
        // connection errors are dropped.
        tokio::spawn(async move {
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => {}
                _ = stopped.changed() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
            drop(open);
        });
    }
    drop(listener);
    drop(stop);
    drop(open);
    // An event stream lasts until its session ends, so the wait is bounded.
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, done.closed()).await;
}

fn admin_routes() -> Router<AppState> {
    Router::new()
        .route("/admin", get(admin::page))
        .route("/admin/app.js", get(admin::script))
        .route("/admin/v1/stats", get(admin::stats))
        .route("/admin/v1/pools", get(admin::pools))
        .route(
            "/admin/v1/pools/{poolId}",
            get(admin::pool).delete(admin::delete_pool),
        )
}

/// The public routes. The peer routes exist only when `peers` is on, so with
/// it off they answer `404` like any unknown path.
fn api_routes(peers: bool) -> Router<AppState> {
    let routes = Router::new()
        .route("/healthz", get(health))
        .route("/v1/meta", get(meta))
        .route("/v1/challenges", post(sessions::challenge))
        .route("/v1/pools", post(sessions::create_pool))
        .route("/v1/feed-pools", post(sessions::create_feed_pool))
        .route("/v1/pools/{poolId}/files", get(files::list))
        .route(
            "/v1/pools/{poolId}/files/{*path}",
            get(files::get).put(files::put).delete(files::delete),
        )
        .route("/v1/sessions", post(sessions::create_session))
        .route("/v1/pools/{poolId}", get(pools::get).delete(pools::delete))
        .route(
            "/v1/pools/{poolId}/devices/{deviceId}",
            delete(pools::remove_device),
        )
        .route(
            "/v1/pools/{poolId}/devices/{deviceId}/keys",
            post(pools::rekey),
        )
        .route("/v1/pools/{poolId}/chain", get(pools::chain_entries))
        .route("/v1/pools/{poolId}/chain/head", get(pools::chain_head))
        .route("/v1/pools/{poolId}/owner", post(pools::transfer_owner))
        .route("/v1/pools/{poolId}/epochs", post(pools::rotate))
        .route("/v1/pools/{poolId}/wraps", get(pools::wraps))
        .route(
            "/v1/pools/{poolId}/epochs/{epoch}/ack",
            post(pools::ack_epoch),
        )
        .route("/v1/pools/{poolId}/epoch-acks", get(pools::epoch_acks))
        .route("/v1/pools/{poolId}/recovery", put(pools::put_recovery))
        .route("/v1/kits/{kitId}", get(kits::get))
        .route("/v1/pools/{poolId}/recover", post(sessions::recover))
        .route(
            "/v1/pools/{poolId}/recover/complete",
            post(sessions::recover_complete),
        )
        .route(
            "/v1/pools/{poolId}/recover/{deviceId}/cancel",
            post(pools::cancel_recovery),
        )
        .route(
            "/v1/offers/{offerId}",
            get(offers::get).put(offers::put).delete(offers::cancel),
        )
        .route("/v1/pools/{poolId}/offers/{offerId}", put(offers::welcome))
        .route(
            "/v1/pools/{poolId}/offers/{offerId}/answer",
            put(offers::answer),
        )
        .route("/v1/offers/{offerId}/welcome", get(offers::collect))
        .route("/v1/offers/{offerId}/reveal", put(offers::reveal))
        .route(
            "/v1/pools/{poolId}/records",
            get(records::pull).post(records::push),
        )
        .route(
            "/v1/pools/{poolId}/blobs/{blobId}",
            get(blobs::list_chunks).delete(blobs::delete_blob),
        )
        .route(
            "/v1/pools/{poolId}/blobs/{blobId}/chunks/{n}",
            get(blobs::get_chunk).put(blobs::put_chunk),
        )
        .route("/v1/pools/{poolId}/events", get(events::watch));
    let routes = if peers {
        routes
            .route(
                "/v1/rendezvous/{topic}",
                put(rendezvous::post).get(rendezvous::list),
            )
            .route("/v1/relay/{token}", get(relay::connect))
    } else {
        routes
    };
    routes.fallback(|| async { ApiError::not_found() })
}

fn layered(app: Router<AppState>, state: AppState) -> Router {
    let intake = state.clone();
    app.layer(DefaultBodyLimit::max(intake::JSON_LIMIT))
        .layer(axum::middleware::from_fn(deadline))
        .layer(axum::middleware::from_fn_with_state(intake, intake::admit))
        .layer(axum::middleware::from_fn(crate::security::headers))
        .with_state(state)
}

/// Answers 408 in the API's error shape when a handler outruns `REQUEST_TIMEOUT`.
async fn deadline(request: Request, next: Next) -> Response {
    tokio::time::timeout(REQUEST_TIMEOUT, next.run(request))
        .await
        .unwrap_or_else(|_| request_timeout())
}

pub(crate) fn request_timeout() -> Response {
    ApiError::new(
        StatusCode::REQUEST_TIMEOUT,
        "request_timeout",
        "The request did not finish in time. Send it again.",
    )
    .into_response()
}

async fn health(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    state.health.check(&state.db).await.map_err(|cause| {
        tracing::error!(%cause, "health check failed");
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unhealthy",
            "The database does not answer.",
        )
    })?;
    Ok("ok")
}

pub fn protocol_range() -> Value {
    json!({ "min": PROTOCOL_MIN, "max": PROTOCOL_MAX, "recommended": PROTOCOL_RECOMMENDED })
}

pub fn server_version() -> String {
    format!("kodsync/{}", env!("CARGO_PKG_VERSION"))
}

/// Public, so it names no version: the version is for admins, and the protocol
/// range and notices are what a client acts on.
async fn meta(State(state): State<AppState>) -> Json<Value> {
    let mut body = json!({
        "server": "kodsync",
        "api": 1,
        "protocol": protocol_range(),
        "notices": meta_notices(PROTOCOL_MIN, PROTOCOL_MAX, PROTOCOL_RECOMMENDED, DEPRECATIONS),
    });
    // Peers only ask for a relay listener when the server has one.
    if state.config.peers {
        body["relay"] = json!(true);
    }
    Json(body)
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use tower::ServiceExt;

    use super::*;

    /// Paused time: the handler never answers, and nothing waits on a socket.
    #[tokio::test(start_paused = true)]
    async fn a_handler_past_the_deadline_gets_the_api_error_shape() {
        let app = Router::new()
            .fallback(std::future::pending::<&'static str>)
            .layer(axum::middleware::from_fn(deadline));
        let answer = tokio::spawn(
            app.oneshot(
                axum::http::Request::get("/")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            ),
        );
        tokio::time::advance(REQUEST_TIMEOUT + std::time::Duration::from_secs(1)).await;
        let response = answer.await.expect("task").expect("response");
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body = String::from_utf8(bytes.to_vec()).expect("utf-8");
        assert!(body.contains("\"request_timeout\""), "{body}");
    }
}
