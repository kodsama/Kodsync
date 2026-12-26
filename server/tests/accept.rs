// SPDX-License-Identifier: AGPL-3.0-only

//! A failed accept, such as a process with no descriptor left, pauses the
//! listener and does not end it. Connections made once accept works again are
//! served.
//!
//! The descriptor limit is read and set through libc: std has no wrapper for it.
#![allow(unsafe_code)]
#![cfg(unix)]

use std::time::Duration;

use axum::Router;
use axum::routing::get;
use kodsync::routes::serve;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn nofile_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit through the pointer it is given.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    limit
}

fn set_nofile_soft_limit(soft: libc::rlim_t) {
    let mut limit = nofile_limit();
    limit.rlim_cur = soft;
    // SAFETY: setrlimit reads one rlimit through the pointer it is given.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
}

#[tokio::test]
async fn a_failed_accept_pauses_the_listener_and_the_next_one_serves() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    // Nothing accepts yet, so this connection waits in the backlog and the
    // first accept meets a process with a soft limit of zero.
    let _waiting = TcpStream::connect(addr).await.expect("connect");
    let saved = nofile_limit();
    set_nofile_soft_limit(0);

    let app = Router::new().route("/", get(|| async { "ok" }));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, app, 1024, async {
        let _ = stopped.await;
    }));
    // The listener sleeps a second after a failed accept, so the limit is back
    // before its next attempt.
    tokio::time::sleep(Duration::from_millis(200)).await;
    set_nofile_soft_limit(saved.rlim_cur);

    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect once accept works again");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("send request");
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.read_to_string(&mut response),
    )
    .await
    .expect("the connection is served")
    .expect("read response");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("ok"), "{response}");
    let _ = stop.send(());
    server.await.expect("server task");
}
