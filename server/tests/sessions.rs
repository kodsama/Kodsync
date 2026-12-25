// SPDX-License-Identifier: AGPL-3.0-only
//! Meta, challenges, pool creation, sessions and the auth gates.

mod common;

use axum::http::Method;
use common::*;
use kodsync::auth::challenge_message;
use kodsync::chain::Kind;
use serde_json::json;
use sha2::{Digest, Sha512};

#[tokio::test]
async fn meta_describes_the_server() {
    let h = Harness::with_config(|c| c.peers = false).await;
    let reply = h.get("/v1/meta", None).await;
    reply.expect(200);
    assert_eq!(
        reply.body["server"], "kodsync",
        "no version on a public route"
    );
    assert_eq!(reply.body["api"], 1);
    assert_eq!(
        reply.body["protocol"],
        json!({"min": 2, "max": 2, "recommended": 2})
    );
    let keys: Vec<&str> = reply
        .body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys.len(), 4, "only what clients read: {keys:?}");
    assert_eq!(reply.body["notices"], json!([]));
}

#[tokio::test]
async fn every_response_carries_the_api_header() {
    let h = Harness::new().await;
    for uri in ["/healthz", "/v1/meta", "/v1/nothing-here"] {
        let reply = h.get(uri, None).await;
        assert_eq!(reply.headers["kodsync-api"], "1", "{uri}");
    }
    let failed = h
        .get("/v1/pools/0123456789ABCDEF/files?dir=feeds", Some("nope"))
        .await;
    failed.expect_error(401, "token_invalid");
    assert_eq!(failed.headers["kodsync-api"], "1");
}

#[tokio::test]
async fn a_genesis_entry_works_once() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let body = h.create_body(&id, "notes", &owner, &recovery).await;
    h.post("/v1/feed-pools", None, body.clone())
        .await
        .expect(201);
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(409, "pool_exists");
}

#[tokio::test]
async fn a_genesis_entry_is_bound_to_its_pool_and_app() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let mut other_pool = h.create_body(&id, "notes", &owner, &recovery).await;
    other_pool["poolId"] = json!(pool_id());
    h.post("/v1/feed-pools", None, other_pool)
        .await
        .expect_error(401, "signature_invalid");
    let mut other_app = h.create_body(&id, "notes", &owner, &recovery).await;
    other_app["app"] = json!("photos");
    h.post("/v1/feed-pools", None, other_app)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_genesis_signed_by_another_key_is_refused() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let mut body = h.create_body(&id, "notes", &owner, &recovery).await;
    let kit_box = box_pub();
    let payload = fields(&[
        owner.id.as_bytes(),
        &owner.key.public(),
        &owner.box_pub,
        &recovery.public(),
        &kit_id_for(&recovery.public()),
        &kit_package_for(&recovery.public()),
        &kit_box,
        &kit_wrap_commit(),
    ]);
    // The kit's key signs an entry that names the owner as actor.
    body["chain"] = json!(b64u(&entry(
        "notes",
        &id,
        0,
        &[0; 64],
        Kind::Genesis,
        &owner.id,
        &payload,
        &recovery,
    )));
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_genesis_must_be_well_formed() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let mut body = h.create_body(&id, "notes", &owner, &recovery).await;
    // A kit id that is not 32 bytes: the genesis payload does not parse.
    let payload = fields(&[
        owner.id.as_bytes(),
        &owner.key.public(),
        &owner.box_pub,
        &recovery.public(),
        &[3u8; 31],
        &kit_package_for(&recovery.public()),
        &box_pub(),
        &kit_wrap_commit(),
    ]);
    body["chain"] = json!(b64u(&entry(
        "notes",
        &id,
        0,
        &[0; 64],
        Kind::Genesis,
        &owner.id,
        &payload,
        &owner.key,
    )));
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn creating_a_pool_returns_the_session() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let reply = h
        .post(
            "/v1/feed-pools",
            None,
            h.create_body(&id, "notes", &owner, &recovery).await,
        )
        .await;
    reply.expect(201);
    assert!(
        reply.body.get("pool").is_none(),
        "the create reply carries the session, not a pool record"
    );
    let token = reply.body["session"]["token"].as_str().unwrap();
    h.get(&format!("/v1/pools/{id}/files?dir=feeds"), Some(token))
        .await
        .expect(200);
    // The server keeps the token's SHA-512, never the token.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(stored, Sha512::digest(token.as_bytes()).to_vec());
}

#[tokio::test]
async fn a_taken_pool_id_is_a_conflict() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    let recovery = signing_key();
    h.post(
        "/v1/feed-pools",
        None,
        h.create_body(&pool.id, "photos", &other, &recovery).await,
    )
    .await
    .expect_error(409, "pool_exists");
}

#[tokio::test]
async fn malformed_fields_are_named_in_the_error() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    type Mutate = fn(&mut serde_json::Value);
    let cases: Vec<(&str, Mutate)> = vec![
        ("poolId", |b| b["poolId"] = json!("0123-4567-89AB-CDEF")),
        ("poolId", |b| b["poolId"] = json!("0123456789abcdef")),
        ("app", |b| b["app"] = json!("Notes")),
        ("device.id", |b| b["device"]["id"] = json!("short")),
        ("device.signPub", |b| {
            b["device"]["signPub"] = json!(b64u(&[1u8; 31]))
        }),
        ("device.platform", |b| {
            b["device"]["platform"] = json!("Android")
        }),
        ("device.client", |b| b["device"]["client"] = json!("")),
        ("device.library", |b| b["device"]["library"] = json!("1 0")),
        ("device.protocolMin", |b| {
            b["device"]["protocolMin"] = json!(3)
        }),
    ];
    for (field, mutate) in cases {
        let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery).await;
        mutate(&mut body);
        let reply = h.post("/v1/feed-pools", None, body).await;
        reply.expect_error(400, "invalid_request");
        assert_eq!(reply.body["error"]["field"], field);
    }
    let reply = h
        .send(
            Method::POST,
            "/v1/feed-pools",
            None,
            &[],
            Some(json!("not an object")),
        )
        .await;
    reply.expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_protocol_the_server_lacks_is_426() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery).await;
    body["protocol"] = json!(3);
    body["device"]["protocolMax"] = json!(3);
    let reply = h.post("/v1/feed-pools", None, body).await;
    reply.expect_error(426, "protocol_unsupported");
    assert_eq!(reply.body["error"]["serverMin"], 2);
    assert_eq!(reply.body["error"]["serverMax"], 2);
}

#[tokio::test]
async fn a_body_over_one_mib_is_413() {
    let h = Harness::new().await;
    let big = "a".repeat(1024 * 1024 + 1);
    let reply = h.post("/v1/feed-pools", None, json!({"poolId": big})).await;
    reply.expect_error(413, "body_too_large");
}

#[tokio::test]
async fn sessions_need_a_known_device_and_its_own_key() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    let unknown_device = h.sign_in(&pool.id, &stranger).await;
    unknown_device.expect_error(401, "signature_invalid");
    let unknown_pool = h.sign_in("0123456789ABCDEF", &pool.owner).await;
    unknown_pool.expect_error(401, "signature_invalid");
    assert_eq!(
        unknown_device.body, unknown_pool.body,
        "unknown pool and unknown device answer alike"
    );

    let challenge = h.challenge().await;
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["signature"] = json!(stranger.sign(&pool.app, "session", &challenge, &pool.id));
    h.post("/v1/sessions", None, body)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_session_signature_for_another_app_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    // The owner's key signs a challenge for the same pool under another app.
    let other_app = challenge_message(
        "session",
        "tasks",
        &challenge,
        &pool.id,
        &pool.owner.id,
        ORIGIN,
    )
    .unwrap();
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["signature"] = json!(b64u(&pool.owner.key.sign(&other_app)));
    h.post("/v1/sessions", None, body)
        .await
        .expect_error(401, "signature_invalid");

    let challenge = h.challenge().await;
    h.post(
        "/v1/sessions",
        None,
        h.session_body(&pool.id, &pool.owner, &challenge),
    )
    .await
    .expect(200);
}

#[tokio::test]
async fn tokens_are_checked_for_existence_expiry_and_pool() {
    let h = Harness::new().await;
    let a = h.create_pool("notes").await;
    let b = h.create_pool("notes").await;
    h.get(&format!("/v1/pools/{}/files?dir=feeds", a.id), None)
        .await
        .expect_error(401, "token_invalid");
    h.get(
        &format!("/v1/pools/{}/files?dir=feeds", a.id),
        Some("bogus"),
    )
    .await
    .expect_error(401, "token_invalid");
    h.get(
        &format!("/v1/pools/{}/files?dir=feeds", a.id),
        Some(&b.token),
    )
    .await
    .expect_error(403, "pool_mismatch");
    h.get("/v1/pools/not-a-pool/files?dir=feeds", Some(&a.token))
        .await
        .expect_error(400, "invalid_request");
    sqlx::query("UPDATE sessions SET expires_at = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(
        &format!("/v1/pools/{}/files?dir=feeds", a.id),
        Some(&a.token),
    )
    .await
    .expect_error(401, "token_invalid");
}

/// Only an active device acts. Its session row can outlive a status change
/// made in the store, and that token must stop working at once.
#[tokio::test]
async fn a_token_of_a_device_that_is_no_longer_active_is_stale() {
    let h = Harness::new().await;
    let a = h.create_pool("notes").await;
    sqlx::query("UPDATE devices SET status = 'invited' WHERE pool_id = $1 AND id = $2")
        .bind(&a.id)
        .bind(&a.owner.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(
        &format!("/v1/pools/{}/files?dir=feeds", a.id),
        Some(&a.token),
    )
    .await
    .expect_error(401, "token_invalid");
}

#[tokio::test]
async fn the_challenge_route_is_rate_limited_per_address() {
    let h = Harness::new().await;
    let from = [("x-forwarded-for", "203.0.113.9")];
    for _ in 0..60 {
        h.send(Method::POST, "/v1/challenges", None, &from, Some(json!({})))
            .await
            .expect(201);
    }
    let refused = h
        .send(Method::POST, "/v1/challenges", None, &from, Some(json!({})))
        .await;
    refused.expect_error(429, "rate_limited");
    let wait: u64 = refused.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=61).contains(&wait));
    // Another address is unaffected.
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &[("x-forwarded-for", "203.0.113.10")],
        Some(json!({})),
    )
    .await
    .expect(201);
}

#[tokio::test]
async fn rate_limits_can_be_switched_off() {
    let h = Harness::with_config(|c| c.rate_limits = false).await;
    let from = [("x-forwarded-for", "203.0.113.9")];
    for _ in 0..70 {
        h.send(Method::POST, "/v1/challenges", None, &from, Some(json!({})))
            .await
            .expect(201);
    }
}

#[tokio::test]
async fn a_signature_needs_both_halves() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    let message = challenge_message(
        "session",
        &pool.app,
        &challenge,
        &pool.id,
        &pool.owner.id,
        ORIGIN,
    )
    .unwrap();
    // A key whose halves do not come from one device.
    let mut sig = pool.owner.key.sign(&message);
    let other = signing_key().sign(&message);
    sig[65..].copy_from_slice(&other[65..]);
    h.post(
        "/v1/sessions",
        None,
        json!({
            "poolId": pool.id, "deviceId": pool.owner.id, "challenge": challenge,
            "signature": b64u(&sig), "client": "testapp/1.0.0", "library": "1.0.0",
            "protocolMin": 2, "protocolMax": 2,
        }),
    )
    .await
    .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn keys_of_the_wrong_size_are_refused() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    // A signing key with a suite byte in front, and one cut short.
    let mut prefixed = vec![2u8];
    prefixed.extend(owner.key.public());
    let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery).await;
    body["device"]["signPub"] = json!(b64u(&prefixed));
    h.post("/v1/feed-pools", None, body.clone())
        .await
        .expect_error(400, "invalid_request");
    body["device"]["signPub"] = json!(b64u(&owner.key.public()[..2591]));
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(400, "invalid_request");
    // The kit's box key sits in the genesis payload; a short one is refused there.
    let id = pool_id();
    let payload = fields(&[
        owner.id.as_bytes(),
        &owner.key.public(),
        &owner.box_pub,
        &recovery.public(),
        &kit_id_for(&recovery.public()),
        &kit_package_for(&recovery.public()),
        &random::<32>(),
        &kit_wrap_commit(),
    ]);
    let mut body = h.create_body(&id, "notes", &owner, &recovery).await;
    body["chain"] = json!(b64u(&entry(
        "notes",
        &id,
        0,
        &[0; 64],
        Kind::Genesis,
        &owner.id,
        &payload,
        &owner.key,
    )));
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn a_device_holds_a_bounded_number_of_sessions() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut newest = String::new();
    for _ in 0..kodsync::protocol::SESSIONS_PER_DEVICE {
        let reply = h.sign_in(&pool.id, &pool.owner).await;
        reply.expect(200);
        newest = reply.body["session"]["token"].as_str().unwrap().to_owned();
    }
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE device_id = $1")
        .bind(&pool.owner.id)
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(live, kodsync::protocol::SESSIONS_PER_DEVICE as i64);
    h.get(
        &format!("/v1/pools/{}/files?dir=feeds", pool.id),
        Some(&newest),
    )
    .await
    .expect(200);
}

#[tokio::test]
async fn a_session_names_its_client_and_library() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["client"] = json!("");
    let reply = h.post("/v1/sessions", None, body).await;
    reply.expect_error(400, "invalid_request");
    assert_eq!(reply.body["error"]["field"], "client");
}

#[tokio::test]
async fn signing_in_needs_a_device_of_the_pool_under_that_key() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.sign_in(&pool.id, &Dev::new())
        .await
        .expect_error(401, "signature_invalid");
    // Same device id as the owner, but a key the pool never registered.
    let mut impostor = Dev::new();
    impostor.id = pool.owner.id.clone();
    h.sign_in(&pool.id, &impostor)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_genesis_device_must_speak_the_pool_protocol() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery).await;
    body["device"]["protocolMin"] = json!(1);
    body["device"]["protocolMax"] = json!(1);
    let reply = h.post("/v1/feed-pools", None, body).await;
    reply.expect_error(400, "invalid_request");
    assert_eq!(reply.body["error"]["field"], "device.protocolMin");
}

#[tokio::test]
async fn health_reports_unavailable_when_the_database_is_closed() {
    let h = Harness::new().await;
    h.state.db.close().await;
    h.get("/healthz", None).await.expect_error(503, "unhealthy");
}

#[tokio::test]
async fn a_server_at_its_pool_cap_refuses_a_new_pool() {
    let h = Harness::with_config(|c| c.max_pools = 1).await;
    h.create_pool("notes").await;
    let owner = Dev::new();
    let refused = h
        .post(
            "/v1/feed-pools",
            None,
            h.create_body(&pool_id(), "notes", &owner, &signing_key())
                .await,
        )
        .await;
    refused.expect_error(503, "server_busy");
    assert!(refused.headers.contains_key("retry-after"));
}

/// `KODSYNC_MAX_POOLS=0` is no limit: pools are created past any cap.
#[tokio::test]
async fn a_zero_pool_cap_is_no_limit() {
    let h = Harness::with_config(|c| c.max_pools = 0).await;
    h.create_pool("notes").await;
    h.create_pool("notes").await;
}

/// A sign-in signed for `origin`, sent with `host` as the Host header.
async fn sign_in_for(h: &Harness, origin: &str, host: &str) -> Reply {
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    let message = challenge_message(
        "session",
        &pool.app,
        &challenge,
        &pool.id,
        &pool.owner.id,
        origin,
    )
    .unwrap();
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["signature"] = json!(b64u(&pool.owner.key.sign(&message)));
    h.send(
        Method::POST,
        "/v1/sessions",
        None,
        &[("host", host)],
        Some(body),
    )
    .await
}

#[tokio::test]
async fn a_sign_in_bound_to_this_servers_origin_passes() {
    let h = Harness::new().await;
    sign_in_for(&h, "https://sync.example.com", "Sync.Example.com")
        .await
        .expect(200);
}

#[tokio::test]
async fn a_sign_in_bound_to_another_server_is_refused() {
    let h = Harness::new().await;
    sign_in_for(&h, "https://relay.example.net", "sync.example.com")
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_sign_in_bound_to_a_plain_http_origin_is_refused() {
    let h = Harness::new().await;
    sign_in_for(&h, "http://sync.example.com", "sync.example.com")
        .await
        .expect_error(401, "signature_invalid");
}

/// The origin is part of what a sign-in signs, so the same message without it
/// is no proof of the sign-in.
#[tokio::test]
async fn a_sign_in_signed_without_its_origin_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    let mut message = b"kodsync/2/session\n".to_vec();
    message.extend_from_slice(&(pool.app.len() as u16).to_be_bytes());
    message.extend_from_slice(pool.app.as_bytes());
    message.extend_from_slice(format!("{challenge}\n{}\n{}", pool.id, pool.owner.id).as_bytes());
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["signature"] = json!(b64u(&pool.owner.key.sign(&message)));
    h.post("/v1/sessions", None, body)
        .await
        .expect_error(401, "signature_invalid");
}

/// Without a configured origin (a loopback development server), the origin is
/// https with the Host the request names.
#[tokio::test]
async fn without_a_configured_origin_the_host_names_it() {
    let h = Harness::with_config(|c| c.public_origin = None).await;
    sign_in_for(&h, "https://sync.example.com", "sync.example.com")
        .await
        .expect(200);
    sign_in_for(&h, "https://relay.example.net", "sync.example.com")
        .await
        .expect_error(401, "signature_invalid");
}
