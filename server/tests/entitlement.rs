// SPDX-License-Identifier: AGPL-3.0-only
//! The optional entitlement gate on pool creation, through the real router.

mod common;

use std::collections::HashMap;

use common::*;
use kodsync::entitlement::CONTEXT;

const ORIGIN: &str = "https://sync.example.com";

fn token(key: &SignKey, app: &str, pool: &str, exp: i64) -> String {
    let payload = format!(r#"{{"app":"{app}","aud":"{ORIGIN}","poolId":"{pool}","exp":{exp}}}"#);
    sign_payload(key, &payload)
}

fn sign_payload(key: &SignKey, payload: &str) -> String {
    b64u(&kodsync::cms::sign_p1(
        key,
        &[CONTEXT, payload.as_bytes()].concat(),
    ))
}

#[tokio::test]
async fn a_suite_2_backend_key_signs_the_tokens() {
    let backend = signing_key();
    let h = gated(&backend).await;
    let pool = pool_id();
    let exp = kodsync::now() + 600;
    create(
        &h,
        &pool,
        "photos",
        Some(token(&backend, "photos", &pool, exp)),
    )
    .await
    .expect(201);
    create(
        &h,
        &pool_id(),
        "photos",
        Some(token(&signing_key(), "photos", &pool_id(), exp)),
    )
    .await
    .expect_error(403, "entitlement_required");
}

async fn gated(backend: &SignKey) -> Harness {
    let key = kodsync::sign::SignPub::from_bytes(&backend.public()).unwrap();
    Harness::with_config(|c| {
        c.entitlement_keys = HashMap::from([("photos".into(), key)]);
        c.public_origin = Some(ORIGIN.into());
    })
    .await
}

async fn create(h: &Harness, pool: &str, app: &str, entitlement: Option<String>) -> Reply {
    let recovery = signing_key();
    let mut body = h.create_body(pool, app, &Dev::new(), &recovery).await;
    if let Some(t) = entitlement {
        body["entitlement"] = t.into();
    }
    h.post("/v1/feed-pools", None, body).await
}

#[tokio::test]
async fn a_gated_server_needs_a_token_for_that_pool() {
    let backend = signing_key();
    let h = gated(&backend).await;
    let pool = pool_id();
    let exp = kodsync::now() + 600;

    create(&h, &pool, "photos", None)
        .await
        .expect_error(403, "entitlement_required");
    create(
        &h,
        &pool,
        "photos",
        Some(token(&backend, "photos", &pool_id(), exp)),
    )
    .await
    .expect_error(403, "entitlement_required");
    create(
        &h,
        &pool,
        "notes",
        Some(token(&backend, "notes", &pool, exp)),
    )
    .await
    .expect_error(403, "entitlement_required");

    let good = token(&backend, "photos", &pool, exp);
    create(&h, &pool, "photos", Some(good.clone()))
        .await
        .expect(201);
    create(&h, &pool, "photos", Some(good))
        .await
        .expect_error(409, "pool_exists");
}

#[tokio::test]
async fn a_token_for_another_server_or_without_an_audience_is_refused() {
    let backend = signing_key();
    let h = gated(&backend).await;
    let pool = pool_id();
    let exp = kodsync::now() + 600;
    let elsewhere = format!(
        r#"{{"app":"photos","aud":"https://other.example.com","poolId":"{pool}","exp":{exp}}}"#
    );
    let no_aud = format!(r#"{{"app":"photos","poolId":"{pool}","exp":{exp}}}"#);
    create(
        &h,
        &pool,
        "photos",
        Some(sign_payload(&backend, &elsewhere)),
    )
    .await
    .expect_error(403, "entitlement_required");
    create(&h, &pool, "photos", Some(sign_payload(&backend, &no_aud)))
        .await
        .expect_error(403, "entitlement_required");
    create(
        &h,
        &pool,
        "photos",
        Some(token(&backend, "photos", &pool, exp)),
    )
    .await
    .expect(201);
}

#[tokio::test]
async fn a_refused_create_does_not_spend_the_challenge() {
    let backend = signing_key();
    let h = gated(&backend).await;
    let pool = pool_id();
    let recovery = signing_key();
    let owner = Dev::new();
    let mut body = h.create_body(&pool, "photos", &owner, &recovery).await;
    h.post("/v1/feed-pools", None, body.clone())
        .await
        .expect_error(403, "entitlement_required");
    body["entitlement"] = token(&backend, "photos", &pool, kodsync::now() + 600).into();
    h.post("/v1/feed-pools", None, body).await.expect(201);
}

#[tokio::test]
async fn an_open_server_ignores_the_field() {
    let h = Harness::new().await;
    create(&h, &pool_id(), "photos", Some("anything".into()))
        .await
        .expect(201);
}

/// No keys and no `KODSYNC_OPEN_POOL_CREATION`: a server nobody configured
/// refuses strangers' pools, and no token is offered, since none could pass.
#[tokio::test]
async fn pool_creation_is_closed_without_keys_unless_opened() {
    let h = Harness::with_config(|c| c.open_pool_creation = false).await;
    let body = h
        .create_body(&pool_id(), "notes", &Dev::new(), &signing_key())
        .await;
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(403, "pool_creation_closed");
}

/// A token past the size an ML-DSA-87 container can take is refused before any
/// verify, so a megabyte of junk costs no signature work.
#[tokio::test]
async fn an_oversized_entitlement_token_is_refused_before_the_verify() {
    let backend = signing_key();
    let h = gated(&backend).await;
    let pool = pool_id();
    let oversized = b64u(&[0u8; kodsync::protocol::ENTITLEMENT_MAX_BYTES + 1]);
    create(&h, &pool, "photos", Some(oversized))
        .await
        .expect_error(403, "entitlement_required");
}
