// SPDX-License-Identifier: AGPL-3.0-only
//! The WebSocket relay: pairing by token, frames copied both ways, the caps
//! and the settings that switch it off. Runs over a real socket, since a
//! WebSocket upgrade does not work through the in-process router.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use kodsync::protocol::{RELAY_MAX_BYTES, RELAY_PER_ADDRESS, RELAY_WAIT_SECS};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn serve(h: &Harness) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = h.app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

/// Opens a relay socket for `role` from `ip`. A refused upgrade is an error
/// carrying the HTTP status.
async fn connect(addr: SocketAddr, token: &str, role: &str, ip: &str) -> Result<Ws, Error> {
    let mut request = format!("ws://{addr}/v1/relay/{token}?role={role}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("x-forwarded-for", ip.parse().unwrap());
    tokio_tungstenite::connect_async(request)
        .await
        .map(|(ws, _)| ws)
}

fn status_of(err: Error) -> u16 {
    match err {
        Error::Http(response) => response.status().as_u16(),
        other => panic!("expected an HTTP refusal, got {other}"),
    }
}

/// The next binary frame, or None when the socket ended first.
async fn next_binary(ws: &mut Ws) -> Option<Vec<u8>> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => return Some(bytes.to_vec()),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => return None,
        }
    }
}

fn token() -> String {
    b64u(&random::<32>())
}

#[tokio::test]
async fn a_dialer_pairs_with_the_listener_and_frames_flow_both_ways() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let t = token();
    let mut listener = connect(addr, &t, "listen", "198.51.100.1").await.unwrap();
    let mut dialer = connect(addr, &t, "dial", "198.51.100.2").await.unwrap();

    dialer
        .send(Message::Binary(b"hello".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut listener).await.unwrap(), b"hello");
    listener
        .send(Message::Binary(b"world".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut dialer).await.unwrap(), b"world");
}

#[tokio::test]
async fn a_dial_with_no_listener_is_refused() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let err = connect(addr, &token(), "dial", "198.51.100.3")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 404);
}

#[tokio::test]
async fn a_second_listener_on_a_waiting_token_is_refused() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let t = token();
    let _first = connect(addr, &t, "listen", "198.51.100.4").await.unwrap();
    let err = connect(addr, &t, "listen", "198.51.100.4")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 409);
}

#[tokio::test]
async fn a_listener_that_leaves_frees_its_token() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let t = token();
    let mut listener = connect(addr, &t, "listen", "198.51.100.5").await.unwrap();
    listener.close(None).await.unwrap();
    drop(listener);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let err = connect(addr, &t, "dial", "198.51.100.5")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 404);
}

#[tokio::test]
async fn a_bad_token_or_role_is_refused() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let bad_token = connect(addr, "short", "listen", "198.51.100.6")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(bad_token), 400);
    let bad_role = connect(addr, &token(), "both", "198.51.100.6")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(bad_role), 400);
}

#[tokio::test]
async fn the_relay_is_off_by_default() {
    let h = Harness::with_config(|c| c.peers = false).await;
    let addr = serve(&h).await;
    let err = connect(addr, &token(), "listen", "198.51.100.7")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 404);
}

#[tokio::test]
async fn an_address_holds_a_fixed_number_of_relay_sockets() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let mut held = Vec::new();
    for _ in 0..RELAY_PER_ADDRESS {
        held.push(
            connect(addr, &token(), "listen", "203.0.113.20")
                .await
                .unwrap(),
        );
    }
    let err = connect(addr, &token(), "listen", "203.0.113.20")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 503);
    connect(addr, &token(), "listen", "203.0.113.21")
        .await
        .unwrap();
}

/// A site's /64s share its relay sockets, so moving between them does not
/// get a site more waiting listeners than an address gets.
#[tokio::test]
async fn a_site_holds_the_relay_sockets_of_one_address_across_its_64s() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let mut held = Vec::new();
    for ip in [
        "2001:db8:7:1::5",
        "2001:db8:7:2::5",
        "2001:db8:7:3::5",
        "2001:db8:7:4::5",
    ] {
        held.push(connect(addr, &token(), "listen", ip).await.unwrap());
    }
    let err = connect(addr, &token(), "listen", "2001:db8:7:5::5")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 503);
    connect(addr, &token(), "listen", "2001:db8:8::5")
        .await
        .unwrap();
}

#[tokio::test]
async fn pairings_past_the_global_cap_are_refused() {
    let h = Harness::with_config(|c| {
        c.peers = true;
        c.max_relay_pairings = 1;
    })
    .await;
    let addr = serve(&h).await;
    let (t1, t2) = (token(), token());
    let mut l1 = connect(addr, &t1, "listen", "198.51.100.8").await.unwrap();
    let mut d1 = connect(addr, &t1, "dial", "198.51.100.9").await.unwrap();
    d1.send(Message::Binary(b"one".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut l1).await.unwrap(), b"one");

    connect(addr, &t2, "listen", "198.51.100.10").await.unwrap();
    // Refused before the upgrade, so the dialer gets a status and no socket.
    let err = connect(addr, &t2, "dial", "198.51.100.11")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 503);
}

/// Waiting listeners are capped apart from the pairings: four per allowed
/// pairing. The one past the cap is refused before its upgrade, so it gets a
/// status, and a listener from another source still waits once one leaves.
#[tokio::test]
async fn waiting_listeners_past_their_cap_are_refused_before_the_upgrade() {
    let h = Harness::with_config(|c| {
        c.peers = true;
        c.max_relay_pairings = 1;
    })
    .await;
    let addr = serve(&h).await;
    let mut waiting = Vec::new();
    for i in 0..4 {
        let ip = format!("198.51.100.{}", 40 + i);
        waiting.push(connect(addr, &token(), "listen", &ip).await.unwrap());
    }
    let err = connect(addr, &token(), "listen", "198.51.100.50")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 503);
    drop(waiting.pop());
    // The server frees the share when it notices the close, so the next listener
    // is refused until then.
    let mut freed = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while freed.is_none() && tokio::time::Instant::now() < deadline {
        match connect(addr, &token(), "listen", "198.51.100.51").await {
            Ok(ws) => freed = Some(ws),
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    assert!(freed.is_some(), "the closed listener's share is freed");
}

#[tokio::test]
async fn closing_one_socket_frees_one_share_of_its_address() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let ip = "203.0.113.30";
    let mut tokens = Vec::new();
    let mut held = Vec::new();
    for _ in 0..RELAY_PER_ADDRESS {
        let t = token();
        held.push(connect(addr, &t, "listen", ip).await.unwrap());
        tokens.push(t);
    }
    drop(held.remove(0));

    // The server frees the share when it notices the close.
    let mut replacement = None;
    for _ in 0..50 {
        if let Ok(ws) = connect(addr, &token(), "listen", ip).await {
            replacement = Some(ws);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(replacement.is_some(), "the closed socket's share is freed");
    let err = connect(addr, &token(), "listen", ip).await.err().unwrap();
    assert_eq!(status_of(err), 503, "only one share was freed");

    let mut dialer = connect(addr, &tokens[1], "dial", "203.0.113.31")
        .await
        .unwrap();
    dialer
        .send(Message::Binary(b"still".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut held[0]).await.unwrap(), b"still");
}

/// A paired listener and dialer from distinct addresses.
async fn pair(addr: SocketAddr, listen_ip: &str, dial_ip: &str) -> (Ws, Ws) {
    let t = token();
    let listener = connect(addr, &t, "listen", listen_ip).await.unwrap();
    let dialer = connect(addr, &t, "dial", dial_ip).await.unwrap();
    (listener, dialer)
}

#[tokio::test]
async fn a_ping_does_not_end_the_pairing() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let (mut listener, mut dialer) = pair(addr, "198.51.100.40", "198.51.100.41").await;
    dialer
        .send(Message::Ping(b"hi".to_vec().into()))
        .await
        .unwrap();
    dialer
        .send(Message::Binary(b"after".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut listener).await.unwrap(), b"after");
    listener
        .send(Message::Binary(b"back".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut dialer).await.unwrap(), b"back");
}

#[tokio::test]
async fn a_text_frame_ends_the_pairing() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let (mut listener, mut dialer) = pair(addr, "198.51.100.42", "198.51.100.43").await;
    dialer.send(Message::Text("no".into())).await.unwrap();
    assert!(next_binary(&mut listener).await.is_none());
}

#[tokio::test]
async fn a_peer_that_vanishes_ends_the_pairing() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let (listener, mut dialer) = pair(addr, "198.51.100.44", "198.51.100.45").await;
    drop(listener);
    let _ = dialer.send(Message::Binary(b"gone".to_vec().into())).await;
    assert!(next_binary(&mut dialer).await.is_none());
}

#[tokio::test]
async fn a_message_larger_than_a_peer_frame_ends_the_pairing() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let (mut listener, mut dialer) = pair(addr, "198.51.100.46", "198.51.100.47").await;
    let _ = dialer
        .send(Message::Binary(vec![0u8; 1024 * 1024].into()))
        .await;
    assert!(next_binary(&mut listener).await.is_none());
}

#[tokio::test]
async fn a_pairing_stops_after_its_byte_cap() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let t = token();
    let mut listener = connect(addr, &t, "listen", "198.51.100.12").await.unwrap();
    let mut dialer = connect(addr, &t, "dial", "198.51.100.13").await.unwrap();

    // Frames at the message cap, so the relay carries each one.
    let frame = vec![7u8; 256 * 1024];
    let frames = RELAY_MAX_BYTES as usize / frame.len() + 1;
    let sender = tokio::spawn(async move {
        for _ in 0..frames {
            if dialer
                .send(Message::Binary(frame.clone().into()))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    let mut received = 0usize;
    while next_binary(&mut listener).await.is_some() {
        received += 1;
    }
    sender.abort();
    assert_eq!(received, RELAY_MAX_BYTES as usize / (256 * 1024));
}

#[tokio::test]
async fn pings_are_not_relayed_and_a_text_frame_ends_the_pairing() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let t = token();
    let mut listener = connect(addr, &t, "listen", "198.51.100.16").await.unwrap();
    let mut dialer = connect(addr, &t, "dial", "198.51.100.17").await.unwrap();

    dialer
        .send(Message::Ping(b"hi".to_vec().into()))
        .await
        .unwrap();
    dialer
        .send(Message::Binary(b"after".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut listener).await.unwrap(), b"after");

    dialer
        .send(Message::Text("not a frame".into()))
        .await
        .unwrap();
    assert!(
        next_binary(&mut listener).await.is_none(),
        "the pairing ended, nothing was relayed"
    );
}

#[tokio::test]
async fn meta_advertises_the_relay_only_when_it_is_on() {
    let on = Harness::with_config(|c| c.peers = true).await;
    on.get("/v1/meta", None).await.expect(200);
    assert_eq!(on.get("/v1/meta", None).await.body["relay"], true);

    let off = Harness::with_config(|c| c.peers = false).await;
    let reply = off.get("/v1/meta", None).await;
    assert!(reply.body.get("relay").is_none());
}

#[tokio::test]
async fn a_listener_nobody_dials_is_closed_when_the_wait_ends() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    let t = token();
    let mut listener = connect(addr, &t, "listen", "198.51.100.14").await.unwrap();
    // Pause after the upgrade: the sockets run on real IO, the wait runs on the clock.
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(RELAY_WAIT_SECS + 1)).await;
    // Back to real time so the close frame can cross the socket.
    tokio::time::resume();
    let ended = tokio::time::timeout(Duration::from_secs(5), listener.next())
        .await
        .expect("the server closes the idle listener");
    assert!(!matches!(ended, Some(Ok(Message::Binary(_)))));
    let err = connect(addr, &t, "dial", "198.51.100.15")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 404);
}

#[tokio::test]
async fn a_site_past_its_relay_connect_budget_is_refused_before_the_upgrade() {
    let h = Harness::with_config(|c| c.peers = true).await;
    let addr = serve(&h).await;
    // Dials with no listener end at once and hold no socket, so only the
    // connect budget stops them.
    for _ in 0..60 {
        let err = connect(addr, &token(), "dial", "198.51.100.77")
            .await
            .err()
            .unwrap();
        assert_eq!(status_of(err), 404);
    }
    let err = connect(addr, &token(), "dial", "198.51.100.77")
        .await
        .err()
        .unwrap();
    assert_eq!(status_of(err), 429);
}
