// SPDX-License-Identifier: AGPL-3.0-only
//! Route table. Each feature has its own module. Every route
//! registration lives here: a test compares them with `openapi.yaml`.

pub mod admin;
pub mod files;
pub mod kits;
pub mod mailbox;
pub mod membership;
pub mod pools;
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

/// The public API. The admin routes are never on it: they are served by
/// `admin_router`, on the address `KODSYNC_ADMIN_ADDR` names. Without that
/// address the admin routes do not run, so the public port cannot reach them.
pub fn router(state: AppState) -> Router {
    let docs = state.config.api_docs;
    let api = api_routes(state.config.peers);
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
    let max_connections = state.config.max_connections;
    tokio::spawn(serve(
        listener,
        admin_router(state),
        max_connections,
        std::future::pending(),
    ));
    Ok(bound)
}

/// A client that has not sent a whole request head this long after the
/// connection opened, or after its last response, is dropped.
pub const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A write the peer does not let progress for this long drops its connection.
/// A response body keeps its in-flight slot and its bytes until it is sent, and
/// hyper stops polling the body while the peer reads nothing, so only the socket
/// can notice. Thirty seconds outlasts a Wi-Fi handover or a phone's radio
/// sleep, and is short enough that stalled readers cannot hold slots for long.
pub const WRITE_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Fails a write or flush that has been pending for `WRITE_STALL_TIMEOUT`.
/// Progress is any write that completes. Reads are not timed: an idle keep-alive
/// connection is `HEADER_READ_TIMEOUT`'s business.
struct WriteStall<S> {
    inner: S,
    /// Armed by the first pending write, cleared by the next one that completes.
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S> WriteStall<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            stalled: None,
        }
    }

    fn progress<T>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        poll: std::task::Poll<std::io::Result<T>>,
    ) -> std::task::Poll<std::io::Result<T>> {
        if !poll.is_pending() {
            self.stalled = None;
            return poll;
        }
        let timer = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_STALL_TIMEOUT)));
        match timer.as_mut().poll(cx) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the peer stopped reading",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteStall<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteStall<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        this.progress(cx, poll)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_flush(cx);
        this.progress(cx, poll)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How long `serve` waits for open connections after shutdown. Past it, the
/// caller returns and the runtime closes the rest.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Serves `app` on `listener` until `shutdown` resolves, then waits for open
/// connections. `axum::serve` gives hyper no timer, so hyper's header read
/// timeout never fires there and a client that trickles its headers, or idles
/// after a response, holds its socket for good. At most `max_connections` are
/// open at once: the accept loop waits for one to close before it accepts
/// another, so the rest queue in the kernel's backlog.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    max_connections: usize,
    shutdown: impl std::future::Future<Output = ()>,
) {
    use hyper_util::rt::{TokioIo, TokioTimer};
    use tower::ServiceExt;

    // Dropping `stop` tells each connection to finish; `done` closes when the
    // last connection's receiver is gone.
    let (stop, stopped) = tokio::sync::watch::channel(());
    let (done, open) = tokio::sync::watch::channel(());
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(max_connections));
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        // Taken before the accept, so a connection is not pulled off the backlog
        // until there is a slot for it. The semaphore is never closed.
        let slot = tokio::select! {
            slot = slots.clone().acquire_owned() => {
                slot.expect("the connection semaphore is never closed")
            }
            () = &mut shutdown => break,
        };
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
            .serve_connection(TokioIo::new(WriteStall::new(stream)), service)
            .with_upgrades();
        let mut stopped = stopped.clone();
        let open = open.clone();
        // A client that resets or times out is routine, not a server fault, so
        // connection errors are dropped.
        tokio::spawn(async move {
            // The slot frees when the connection ends, whichever way it ends.
            let _slot = slot;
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
        .route("/v1/feed-pools", post(sessions::create_feed_pool))
        .route("/v1/pools/{poolId}/files", get(files::list))
        .route(
            "/v1/pools/{poolId}/files/{*path}",
            get(files::get).put(files::put).delete(files::delete),
        )
        .route("/v1/sessions", post(sessions::create_session))
        .route("/v1/kits/{kitId}", get(kits::get))
        .route("/v1/offers/{offerId}", delete(mailbox::delete))
        .route(
            "/v1/offers/{offerId}/{name}",
            get(mailbox::get).put(mailbox::put),
        );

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

    /// A peer that never reads leaves the write pending until the stall timeout.
    #[tokio::test(start_paused = true)]
    async fn a_write_its_peer_never_reads_fails_at_the_stall_timeout() {
        use tokio::io::AsyncWriteExt;
        let (_peer, side) = tokio::io::duplex(16);
        let mut stalled = WriteStall::new(side);
        let started = tokio::time::Instant::now();
        let write = tokio::spawn(async move { stalled.write_all(&[0u8; 64]).await });
        let error = write.await.expect("task").expect_err("the write fails");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= WRITE_STALL_TIMEOUT);
    }

    /// Each stall ends before the timeout, so the write finishes and is not cut.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_reads_within_each_stall_window_is_kept() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, side) = tokio::io::duplex(16);
        let mut side = WriteStall::new(side);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            for _ in 0..4 {
                tokio::time::sleep(WRITE_STALL_TIMEOUT - std::time::Duration::from_secs(10)).await;
                let mut chunk = [0u8; 16];
                peer.read_exact(&mut chunk).await.expect("read a chunk");
                got.extend_from_slice(&chunk);
            }
            got
        });
        side.write_all(&[7u8; 64])
            .await
            .expect("every stall ends in time");
        side.flush().await.expect("flush");
        side.shutdown().await.expect("shutdown");
        assert_eq!(reader.await.expect("reader task"), vec![7u8; 64]);
    }

    #[tokio::test]
    async fn reads_pass_through_the_stall_guard() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, side) = tokio::io::duplex(64);
        let mut side = WriteStall::new(side);
        peer.write_all(b"hi").await.expect("send");
        let mut got = [0u8; 2];
        side.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"hi");
    }
}
