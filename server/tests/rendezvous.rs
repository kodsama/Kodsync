// SPDX-License-Identifier: AGPL-3.0-only
//! Rendezvous presences: isolation, expiry, the two caps, the observed address
//! and the absence of any clock.

mod common;

use std::net::SocketAddr;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use common::*;
use kodsync::protocol::{RENDEZVOUS_PER_ADDRESS, RENDEZVOUS_PER_TOPIC};
use serde_json::{Value, json};
use tower::ServiceExt;

fn topic() -> String {
    b64u(&random::<32>())
}

fn presence() -> Value {
    json!({ "presence": b64u(&random::<40>()) })
}

/// A post from `ip`, the address the trusted proxy reports for the caller.
async fn post_from(h: &Harness, topic: &str, ip: &str) -> Reply {
    h.send(
        Method::PUT,
        &format!("/v1/rendezvous/{topic}"),
        None,
        &[("x-forwarded-for", ip)],
        Some(presence()),
    )
    .await
}

async fn list(h: &Harness, topic: &str) -> Vec<Value> {
    let reply = h.get(&format!("/v1/rendezvous/{topic}"), None).await;
    reply.expect(200);
    reply.body["presences"].as_array().unwrap().clone()
}

#[tokio::test]
async fn a_presence_is_listed_only_under_its_own_topic() {
    let h = Harness::new().await;
    let (a, b) = (topic(), topic());
    h.put(&format!("/v1/rendezvous/{a}"), None, presence())
        .await
        .expect(201);
    assert_eq!(list(&h, &a).await.len(), 1);
    assert!(list(&h, &b).await.is_empty());
}

#[tokio::test]
async fn an_expired_presence_is_hidden_and_then_swept() {
    let h = Harness::new().await;
    let t = topic();
    h.put(&format!("/v1/rendezvous/{t}"), None, presence())
        .await
        .expect(201);
    sqlx::query("UPDATE presences SET expires_at = 0")
        .execute(&h.state.db)
        .await
        .unwrap();
    assert!(
        list(&h, &t).await.is_empty(),
        "expired presences are not listed"
    );

    kodsync::maintenance::sweep(&h.state, kodsync::now())
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM presences")
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(left, 0, "maintenance deletes expired presences");
}

#[tokio::test]
async fn a_topic_holds_a_fixed_number_of_presences() {
    let h = Harness::new().await;
    let t = topic();
    for n in 0..RENDEZVOUS_PER_TOPIC {
        post_from(&h, &t, &format!("198.51.100.{}", n + 1))
            .await
            .expect(201);
    }
    post_from(&h, &t, "198.51.101.1")
        .await
        .expect_error(503, "server_busy");
    post_from(&h, &topic(), "198.51.101.2").await.expect(201);
}

#[tokio::test]
async fn an_address_holds_a_fixed_number_of_presences_across_topics() {
    let h = Harness::with_config(|c| c.rate_limits = false).await;
    for _ in 0..RENDEZVOUS_PER_ADDRESS {
        post_from(&h, &topic(), "203.0.113.5").await.expect(201);
    }
    post_from(&h, &topic(), "203.0.113.5")
        .await
        .expect_error(503, "server_busy");
    post_from(&h, &topic(), "203.0.113.6").await.expect(201);
}

#[tokio::test]
async fn posts_are_rate_limited_per_address() {
    let h = Harness::with_config(|c| c.rate_limits = true).await;
    let mut statuses = Vec::new();
    for _ in 0..31 {
        statuses.push(post_from(&h, &topic(), "203.0.113.9").await.status);
    }
    assert_eq!(statuses[29], StatusCode::CREATED);
    assert_eq!(statuses[30], StatusCode::TOO_MANY_REQUESTS);
    post_from(&h, &topic(), "203.0.113.10").await.expect(201);
}

#[tokio::test]
async fn the_observed_address_is_the_forwarded_one_behind_a_trusted_proxy() {
    let h = Harness::new().await;
    let reply = post_from(&h, &topic(), "198.51.100.7").await;
    reply.expect(201);
    assert_eq!(reply.body["observed"], "198.51.100.7");
}

#[tokio::test]
async fn the_observed_address_is_the_socket_without_a_trusted_proxy() {
    let h = Harness::with_config(|c| c.trust_proxy = false).await;
    let peer: SocketAddr = "203.0.113.9:4000".parse().unwrap();
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/rendezvous/{}", topic()))
        .header("x-forwarded-for", "198.51.100.7")
        .header("content-type", "application/json")
        .body(Body::from(presence().to_string()))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(body["observed"], "203.0.113.9");
}

#[tokio::test]
async fn the_observed_port_is_the_socket_port_without_a_trusted_proxy() {
    let h = Harness::with_config(|c| c.trust_proxy = false).await;
    let peer: SocketAddr = "203.0.113.9:4000".parse().unwrap();
    let mut request = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/rendezvous/{}", topic()))
        .header("content-type", "application/json")
        .body(Body::from(presence().to_string()))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(body["observedPort"], 4000);
}

#[tokio::test]
async fn the_observed_port_is_null_behind_a_trusted_proxy() {
    let h = Harness::new().await;
    let reply = post_from(&h, &topic(), "198.51.100.7").await;
    reply.expect(201);
    assert_eq!(reply.body.get("observedPort"), Some(&Value::Null));
}

/// Answers carry neither a timestamp nor a key: the rendezvous is only where
/// presences are posted and read.
#[tokio::test]
async fn answers_carry_no_clock() {
    let h = Harness::new().await;
    let meta = h.get("/v1/meta", None).await;
    assert!(meta.body.get("clockKey").is_none());
    let reply = post_from(&h, &topic(), "198.51.100.7").await;
    reply.expect(201);
    assert!(reply.body.get("clock").is_none());
}

#[tokio::test]
async fn the_peer_routes_answer_404_while_peers_are_off() {
    let h = Harness::with_config(|c| c.peers = false).await;
    let topic = topic();
    let post = h
        .put(&format!("/v1/rendezvous/{topic}"), None, presence())
        .await;
    assert_eq!(post.status, StatusCode::NOT_FOUND);
    let read = h.get(&format!("/v1/rendezvous/{topic}"), None).await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
}

/// The presence share is per site (IPv6: /48), so moving between the /64s of
/// one site does not buy more presences than one address would hold.
#[tokio::test]
async fn one_site_holds_one_share_of_presences_across_its_slash_64s() {
    let h = Harness::with_config(|c| c.rate_limits = false).await;
    let shared = topic();
    for i in 0..RENDEZVOUS_PER_ADDRESS {
        let ip = format!("2001:db8:1:{}::1", i % 2);
        post_from(&h, &shared, &ip).await.expect(201);
    }
    // A fresh topic, so only the site share can refuse this post.
    post_from(&h, &topic(), "2001:db8:1:2::1")
        .await
        .expect_error(503, "server_busy");
}

#[tokio::test]
async fn a_presence_that_is_empty_or_past_its_size_is_refused() {
    let h = Harness::new().await;
    let topic = b64u(&random::<32>());
    let uri = format!("/v1/rendezvous/{topic}");
    h.put(&uri, None, json!({ "presence": "" }))
        .await
        .expect_error(400, "invalid_request");
    h.put(&uri, None, json!({ "presence": b64u(&vec![1; 1025]) }))
        .await
        .expect_error(400, "invalid_request");
    h.put(&uri, None, json!({ "presence": b64u(&random::<40>()) }))
        .await
        .expect(201);
}
