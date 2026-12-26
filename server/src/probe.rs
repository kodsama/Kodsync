// SPDX-License-Identifier: AGPL-3.0-only
//! The container's health check. The image has no shell and no curl, so the
//! binary asks its own health route and reports the answer in its exit code.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Longer than a healthy answer takes, shorter than Docker's check timeout, so
/// a hung server is reported as unhealthy by this probe and not by Docker.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// The health route's answer is a few bytes; anything past this is not it.
const REPLY_MAX_BYTES: u64 = 4096;
const REQUEST: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

/// The address to dial for a listen address. A wildcard listens on every
/// interface, so the probe dials loopback on its port.
pub fn dial_addr(listen: &str) -> String {
    match listen.rsplit_once(':') {
        Some(("0.0.0.0" | "[::]" | "::", port)) => format!("127.0.0.1:{port}"),
        _ => listen.to_owned(),
    }
}

/// The body `ok`, as the server sends it: whole, or as the one chunk axum
/// frames it in, which the server does on every answer it has no length for.
fn is_ok_body(body: &str) -> bool {
    body == "ok" || body == "2\r\nok\r\n0\r\n\r\n"
}

/// Asks the server listening on `listen` for `/healthz`. `Ok` only for a
/// `200` whose body is `ok`.
pub async fn check(listen: &str) -> Result<(), String> {
    let addr = dial_addr(listen);
    tokio::time::timeout(PROBE_TIMEOUT, ask(&addr))
        .await
        .map_err(|_| format!("{addr} did not answer /healthz in time"))?
}

async fn ask(addr: &str) -> Result<(), String> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let mut reply = Vec::new();
    let exchange = async {
        stream.write_all(REQUEST).await?;
        (&mut stream)
            .take(REPLY_MAX_BYTES)
            .read_to_end(&mut reply)
            .await?;
        Ok::<(), std::io::Error>(())
    };
    exchange.await.map_err(|e| format!("{addr}: {e}"))?;
    let text = String::from_utf8_lossy(&reply);
    let healthy = text.starts_with("HTTP/1.1 200 ")
        && text
            .split_once("\r\n\r\n")
            .is_some_and(|(_, body)| is_ok_body(body));
    if healthy {
        Ok(())
    } else {
        Err(format!(
            "/healthz on {addr} did not answer 200 ok: {}",
            text.lines().next().unwrap_or("no reply")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A listener that answers its first connection with `reply`, then stops.
    async fn serve_once(reply: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream.write_all(reply.as_bytes()).await.unwrap();
        });
        addr
    }

    #[test]
    fn a_wildcard_listen_address_is_dialled_on_loopback() {
        assert_eq!(dial_addr("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(dial_addr("[::]:8080"), "127.0.0.1:8080");
        assert_eq!(dial_addr("10.0.0.5:8080"), "10.0.0.5:8080");
    }

    #[tokio::test]
    async fn a_200_ok_from_the_health_route_is_healthy() {
        let addr = serve_once("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        check(&addr).await.expect("a healthy server passes");
    }

    /// The framing axum gives the health route's answer, which has no length.
    #[tokio::test]
    async fn a_chunked_200_ok_from_the_health_route_is_healthy() {
        let addr =
            serve_once("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
                .await;
        check(&addr)
            .await
            .expect("the chunked answer of a healthy server passes");
    }

    #[tokio::test]
    async fn a_503_from_the_health_route_is_unhealthy() {
        let addr = serve_once("HTTP/1.1 503 Service Unavailable\r\n\r\nunhealthy").await;
        let why = check(&addr).await.unwrap_err();
        assert!(why.contains("503"), "{why}");
    }

    #[tokio::test]
    async fn a_200_without_the_ok_body_is_unhealthy() {
        let addr = serve_once("HTTP/1.1 200 OK\r\n\r\nnot the route").await;
        assert!(check(&addr).await.is_err());
    }

    #[tokio::test]
    async fn a_server_that_never_answers_is_unhealthy_once_the_probe_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        // The accepted connection stays open while the probe waits for its answer.
        let (held, outcome) = tokio::join!(listener.accept(), check(&addr));
        let why = outcome.unwrap_err();
        assert!(why.contains("in time"), "{why}");
        drop(held);
    }

    #[tokio::test]
    async fn a_port_nobody_listens_on_is_unhealthy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        drop(listener);
        assert!(check(&addr).await.unwrap_err().contains("connect"));
    }
}
