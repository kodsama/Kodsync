// SPDX-License-Identifier: AGPL-3.0-only
//! The listener drops clients that hold a socket without sending a request.
//! Real time: paused tokio time jumps ahead while loopback bytes are in flight.

use std::net::SocketAddr;

use axum::Router;
use axum::routing::get;
use kodsync::routes::{HEADER_READ_TIMEOUT, WRITE_STALL_TIMEOUT, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn listening() -> SocketAddr {
    listening_with_cap(1024).await
}

async fn listening_with_cap(max_connections: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let app = Router::new().route("/", get(|| async { "ok" }));
    tokio::spawn(serve(
        listener,
        app,
        max_connections,
        std::future::pending(),
    ));
    addr
}

/// Sends one request on `stream` and reads until the response body arrives.
async fn get_ok(stream: &mut TcpStream) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("send a request");
    let mut response = Vec::new();
    while !response.ends_with(b"ok") {
        let mut chunk = [0u8; 256];
        let read = stream.read(&mut chunk).await.expect("read response");
        assert_ne!(read, 0, "closed before the response");
        response.extend_from_slice(&chunk[..read]);
    }
}

/// True when the server closes the socket within a margin past the header timeout.
async fn closed_by_server(stream: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(HEADER_READ_TIMEOUT * 3, stream.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn a_client_trickling_its_request_head_is_dropped() {
    let mut stream = TcpStream::connect(listening().await)
        .await
        .expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n")
        .await
        .expect("send part of a head");

    assert!(closed_by_server(&mut stream).await);
}

#[tokio::test]
async fn an_idle_keep_alive_connection_is_dropped() {
    let mut stream = TcpStream::connect(listening().await)
        .await
        .expect("connect");
    get_ok(&mut stream).await;

    assert!(closed_by_server(&mut stream).await);
}

/// At the cap, the next connection waits in the backlog until a slot frees.
#[tokio::test]
async fn a_connection_past_the_cap_waits_for_a_slot() {
    let addr = listening_with_cap(1).await;
    let mut first = TcpStream::connect(addr).await.expect("connect");
    get_ok(&mut first).await;

    let mut second = TcpStream::connect(addr).await.expect("connect");
    second
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("send a request");
    let mut chunk = [0u8; 256];
    let early = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        second.read(&mut chunk),
    )
    .await;
    assert!(early.is_err(), "answered while the cap was full");

    drop(first);
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), second.read(&mut chunk))
        .await
        .expect("answered once a slot frees")
        .expect("read response");
    assert_ne!(read, 0);
}

#[tokio::test]
async fn shutdown_closes_an_open_connection_and_returns() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let app = Router::new().route("/", get(|| async { "ok" }));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, app, 1024, async {
        let _ = stopped.await;
    }));
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("send a request");
    let mut chunk = [0u8; 256];
    assert_ne!(stream.read(&mut chunk).await.expect("read response"), 0);

    stop.send(()).expect("signal shutdown");
    tokio::time::timeout(HEADER_READ_TIMEOUT / 2, server)
        .await
        .expect("serve returns before the header timeout would close the socket")
        .expect("serve task");
    assert_eq!(
        stream.read(&mut chunk).await.expect("read after shutdown"),
        0
    );
}

/// An event stream ends only at its session's deadline, so shutdown must not
/// wait for it. The bound is the real clock with a margin over the drain grace.
#[tokio::test]
async fn shutdown_returns_while_a_stream_stays_open() {
    use axum::body::Body;
    use futures_util::StreamExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let app = Router::new().route(
        "/",
        get(|| async {
            let first = futures_util::stream::once(async {
                Ok::<_, std::convert::Infallible>(axum::body::Bytes::from_static(b"data: hi\n\n"))
            });
            Body::from_stream(first.chain(futures_util::stream::pending()))
        }),
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, app, 1024, async {
        let _ = stopped.await;
    }));
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("send a request");
    // The body is chunk-framed, so the event is found inside the bytes, not at the end.
    let mut seen = Vec::new();
    while !seen.windows(10).any(|w| w == b"data: hi\n\n") {
        let mut chunk = [0u8; 256];
        let read = stream.read(&mut chunk).await.expect("read stream");
        assert_ne!(read, 0, "closed before the first event");
        seen.extend_from_slice(&chunk[..read]);
    }

    stop.send(()).expect("signal shutdown");
    tokio::time::timeout(std::time::Duration::from_secs(20), server)
        .await
        .expect("serve returns while the stream is open")
        .expect("serve task");
}

/// A peer that stops reading a body that never ends is cut at the stall timeout,
/// so the body and its slot are freed. Small socket buffers on both ends make the
/// body block at once: loopback buffers grow far larger than a test body.
#[tokio::test]
async fn a_peer_that_stops_reading_a_body_is_dropped() {
    use axum::body::{Body, Bytes};
    use tokio::net::TcpSocket;

    let server = TcpSocket::new_v4().expect("socket");
    server.set_send_buffer_size(4096).expect("send buffer");
    server
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let listener = server.listen(16).expect("listen");
    let addr = listener.local_addr().expect("address");
    let app = Router::new().route(
        "/",
        get(|| async {
            let chunks = futures_util::stream::repeat(Ok::<_, std::convert::Infallible>(
                Bytes::from(vec![0u8; 64 * 1024]),
            ));
            Body::from_stream(chunks)
        }),
    );
    tokio::spawn(serve(listener, app, 1024, std::future::pending()));

    let client = TcpSocket::new_v4().expect("socket");
    client.set_recv_buffer_size(4096).expect("receive buffer");
    let mut stream = client.connect(addr).await.expect("connect");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .expect("send a request");

    tokio::time::sleep(WRITE_STALL_TIMEOUT + std::time::Duration::from_secs(5)).await;
    let mut cut = false;
    let mut received = 0;
    let mut chunk = vec![0u8; 64 * 1024];
    // Without the cut the body never ends, so the read stops at a byte limit.
    while received < 64 * 1024 * 1024 {
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk));
        match read.await {
            Ok(Ok(0) | Err(_)) => {
                cut = true;
                break;
            }
            Ok(Ok(read)) => received += read,
            // Silence past the deadline: the server still holds the body open.
            Err(_) => break,
        }
    }
    assert!(
        cut,
        "the server kept a body open to a peer that read nothing"
    );
}
