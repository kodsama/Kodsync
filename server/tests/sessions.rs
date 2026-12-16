// SPDX-License-Identifier: AGPL-3.0-only
//! Meta, challenges, pool creation, sessions and the auth gates.

mod common;

use axum::http::Method;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
    let failed = h.get("/v1/pools/0123456789ABCDEF", Some("nope")).await;
    failed.expect_error(401, "token_invalid");
    assert_eq!(failed.headers["kodsync-api"], "1");
}

#[tokio::test]
async fn a_genesis_entry_works_once() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let body = h.create_body(&id, "notes", &owner, &recovery);
    h.post("/v1/pools", None, body.clone()).await.expect(201);
    h.post("/v1/pools", None, body)
        .await
        .expect_error(409, "pool_exists");
}

#[tokio::test]
async fn a_genesis_entry_is_bound_to_its_pool_and_app() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let mut other_pool = h.create_body(&id, "notes", &owner, &recovery);
    other_pool["poolId"] = json!(pool_id());
    h.post("/v1/pools", None, other_pool)
        .await
        .expect_error(401, "signature_invalid");
    let mut other_app = h.create_body(&id, "notes", &owner, &recovery);
    other_app["app"] = json!("photos");
    h.post("/v1/pools", None, other_app)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_genesis_signed_by_another_key_is_refused() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let mut body = h.create_body(&id, "notes", &owner, &recovery);
    let kit_box = body["recovery"]["boxPub"].clone();
    let payload = fields(&[
        owner.id.as_bytes(),
        &owner.key.public(),
        &owner.box_pub,
        &recovery.public(),
        &kit_id_for(&recovery.public()),
        &kit_package_for(&recovery.public()),
        &URL_SAFE_NO_PAD.decode(kit_box.as_str().unwrap()).unwrap(),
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
    h.post("/v1/pools", None, body)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_genesis_must_describe_the_request() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let mut body = h.create_body(&id, "notes", &owner, &recovery);
    // Correctly signed, but the kit it names is not the one in the request.
    let payload = fields(&[
        owner.id.as_bytes(),
        &owner.key.public(),
        &owner.box_pub,
        &signing_key().public(),
        &kit_id_for(&[8u8; 4]),
        &kit_package_for(&[8u8; 4]),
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
    h.post("/v1/pools", None, body)
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn creating_a_pool_returns_the_session_and_info() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let reply = h
        .post(
            "/v1/pools",
            None,
            h.create_body(&id, "notes", &owner, &recovery),
        )
        .await;
    reply.expect(201);
    let pool = &reply.body["pool"];
    assert_eq!(pool["poolId"], id);
    assert_eq!(pool["app"], "notes");
    assert_eq!(pool["protocol"], 2);
    assert_eq!(pool["currentEpoch"], 1);
    assert_eq!(pool["rotationDue"], false);
    assert_eq!(pool["recordCount"], 0);
    assert_eq!(pool["devices"][0]["id"], owner.id);
    assert_eq!(pool["devices"][0]["status"], "active");
    assert_eq!(pool["devices"][0]["joinedProtocol"], 2);
    assert_eq!(pool["createdOn"], pool["lastWriteOn"]);
    assert_eq!(pool["notices"], json!([]));
    let token = reply.body["session"]["token"].as_str().unwrap();
    h.get(&format!("/v1/pools/{id}"), Some(token))
        .await
        .expect(200);
    // The server keeps the token's SHA-256, never the token.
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
        "/v1/pools",
        None,
        h.create_body(&pool.id, "photos", &other, &recovery),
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
        ("recovery.wraps[0].blob", |b| {
            b["recovery"]["wraps"][0]["blob"] = json!(b64u(&[0u8; 139]))
        }),
        ("recovery.wraps", |b| {
            b["recovery"]["wraps"][0]["epoch"] = json!(2)
        }),
        ("recovery.wrapCommit", |b| {
            b["recovery"]["wrapCommit"] = json!(b64u(&[0u8; 63]))
        }),
    ];
    for (field, mutate) in cases {
        let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery);
        mutate(&mut body);
        let reply = h.post("/v1/pools", None, body).await;
        reply.expect_error(400, "invalid_request");
        assert_eq!(reply.body["error"]["field"], field);
    }
    let reply = h
        .send(
            Method::POST,
            "/v1/pools",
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
    let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery);
    body["protocol"] = json!(3);
    body["device"]["protocolMax"] = json!(3);
    let reply = h.post("/v1/pools", None, body).await;
    reply.expect_error(426, "protocol_unsupported");
    assert_eq!(reply.body["error"]["serverMin"], 2);
    assert_eq!(reply.body["error"]["serverMax"], 2);
}

#[tokio::test]
async fn a_body_over_one_mib_is_413() {
    let h = Harness::new().await;
    let big = "a".repeat(1024 * 1024 + 1);
    let reply = h.post("/v1/pools", None, json!({"poolId": big})).await;
    reply.expect_error(413, "body_too_large");
}

#[tokio::test]
async fn signing_in_activates_an_invited_device_and_records_its_versions() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.invite(&pool, &device).await;
    let info = h
        .get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await;
    let listed = info.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device.id)
        .unwrap()
        .clone();
    assert_eq!(listed["status"], "invited");

    let challenge = h.challenge().await;
    let mut body = h.session_body(&pool.id, &device, &challenge);
    body["client"] = json!("testapp/2.0.0");
    body["library"] = json!("1.2.0");
    body["protocolMax"] = json!(2);
    let reply = h.post("/v1/sessions", None, body).await;
    reply.expect(200);
    assert_eq!(reply.body["status"], "active");
    assert_eq!(reply.body["poolProtocol"], 2);
    assert!(reply.body["session"]["expiresAt"].as_i64().unwrap() > 0);

    let info = h
        .get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await;
    let listed = info.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == device.id)
        .unwrap()
        .clone();
    assert_eq!(listed["status"], "active");
    assert_eq!(listed["client"], "testapp/2.0.0");
    assert_eq!(listed["library"], "1.2.0");
    assert_eq!(
        listed["joinedLibrary"], "1.0.0",
        "the join version does not move"
    );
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
    let other_app =
        challenge_message("session", "tasks", &challenge, &pool.id, &pool.owner.id).unwrap();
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
async fn an_expired_invite_cannot_sign_in() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.invite(&pool, &device).await;
    sqlx::query("UPDATE devices SET invite_expires_at = 1 WHERE id = $1")
        .bind(&device.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    h.sign_in(&pool.id, &device)
        .await
        .expect_error(410, "invite_expired");
}

#[tokio::test]
async fn tokens_are_checked_for_existence_expiry_and_pool() {
    let h = Harness::new().await;
    let a = h.create_pool("notes").await;
    let b = h.create_pool("notes").await;
    h.get(&format!("/v1/pools/{}", a.id), None)
        .await
        .expect_error(401, "token_invalid");
    h.get(&format!("/v1/pools/{}", a.id), Some("bogus"))
        .await
        .expect_error(401, "token_invalid");
    h.get(&format!("/v1/pools/{}", a.id), Some(&b.token))
        .await
        .expect_error(403, "pool_mismatch");
    h.get("/v1/pools/not-a-pool", Some(&a.token))
        .await
        .expect_error(400, "invalid_request");
    sqlx::query("UPDATE sessions SET expires_at = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(&format!("/v1/pools/{}", a.id), Some(&a.token))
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
    let message =
        challenge_message("session", &pool.app, &challenge, &pool.id, &pool.owner.id).unwrap();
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
    // A signing key with a suite byte in front, and one cut short.
    let mut prefixed = vec![2u8];
    prefixed.extend(owner.key.public());
    let mut body = h.create_body(&pool_id(), "notes", &owner, &signing_key());
    body["device"]["signPub"] = json!(b64u(&prefixed));
    h.post("/v1/pools", None, body.clone())
        .await
        .expect_error(400, "invalid_request");
    body["device"]["signPub"] = json!(b64u(&owner.key.public()[..2591]));
    h.post("/v1/pools", None, body)
        .await
        .expect_error(400, "invalid_request");
    let mut body = h.create_body(&pool_id(), "notes", &owner, &signing_key());
    body["recovery"]["boxPub"] = json!(b64u(&random::<32>()));
    h.post("/v1/pools", None, body.clone())
        .await
        .expect_error(400, "invalid_request");
    body["recovery"]["boxPub"] = json!(b64u(&random::<1569>()));
    h.post("/v1/pools", None, body)
        .await
        .expect_error(400, "invalid_request");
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
    h.get(&format!("/v1/pools/{}", pool.id), Some(&newest))
        .await
        .expect(200);
}

#[tokio::test]
async fn a_genesis_carries_exactly_one_wrap() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let none = json!([]);
    let two = json!([{"epoch": 1, "blob": wrap(1)}, {"epoch": 1, "blob": wrap(2)}]);
    for wraps in [none, two] {
        let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery);
        body["recovery"]["wraps"] = wraps;
        let reply = h.post("/v1/pools", None, body).await;
        reply.expect_error(400, "invalid_request");
        assert_eq!(reply.body["error"]["field"], "recovery.wraps");
    }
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
    let mut body = h.create_body(&pool_id(), "notes", &owner, &recovery);
    body["device"]["protocolMin"] = json!(1);
    body["device"]["protocolMax"] = json!(1);
    let reply = h.post("/v1/pools", None, body).await;
    reply.expect_error(400, "invalid_request");
    assert_eq!(reply.body["error"]["field"], "device.protocolMin");
}

#[tokio::test]
async fn health_reports_unavailable_when_the_database_is_closed() {
    let h = Harness::new().await;
    h.state.db.close().await;
    h.get("/healthz", None).await.expect_error(503, "unhealthy");
}
