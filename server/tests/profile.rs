// SPDX-License-Identifier: AGPL-3.0-only
//! The protocol 2 profile: ML-DSA-87 signatures only, and wraps as CMS
//! envelopes to an ML-KEM-1024 key, checked for their structure.

mod common;

use common::envelope as fixtures;
use common::*;
use serde_json::json;

/// An epoch wrap: a P3 envelope under a 32-byte key id around a P2 whose
/// content is `content_len` bytes.
fn wrap(content_len: usize) -> String {
    let inner = fixtures::p2(
        &[1; 32],
        &[2; 1568],
        &[3; 40],
        &vec![4; content_len],
        &[5; 16],
    );
    b64u(&fixtures::p3(&[9; 32], &[3; 40], &inner, &[5; 16]))
}

#[tokio::test]
async fn an_ml_dsa_87_owner_creates_a_pool_and_signs_in() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.sign_in(&pool.id, &pool.owner).await.expect(200);
}

#[tokio::test]
async fn a_signature_with_another_suite_byte_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    let mut signature = base64_signature(&pool, &challenge);
    signature[0] = 1;
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["signature"] = json!(b64u(&signature));
    h.post("/v1/sessions", None, body)
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_signature_of_the_wrong_length_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let challenge = h.challenge().await;
    let mut signature = base64_signature(&pool, &challenge);
    signature.push(0);
    let mut body = h.session_body(&pool.id, &pool.owner, &challenge);
    body["signature"] = json!(b64u(&signature));
    h.post("/v1/sessions", None, body)
        .await
        .expect_error(400, "invalid_request");
}

/// The raw suite 2 signature of the session challenge, by the owner.
fn base64_signature(pool: &Pool, challenge: &str) -> Vec<u8> {
    let message =
        kodsync::auth::challenge_message("session", &pool.app, challenge, &pool.id, &pool.owner.id)
            .unwrap();
    pool.owner.key.sign(&message)
}

/// A wrap is a P3 envelope under a 32-byte key id around the 2011-byte inner
/// P2. Any other inner size, a different key id, a bare P3 or a bare P2 is refused.
#[tokio::test]
async fn a_wrap_must_be_a_p3_envelope_around_the_inner_p2() {
    let h = Harness::new().await;
    let mut body = h.create_body(&pool_id(), "notes", &Dev::new(), &signing_key());
    body["recovery"]["wraps"][0]["blob"] = json!(wrap(196));
    h.post("/v1/pools", None, body).await.expect(201);

    let inner = fixtures::p2(&[1; 32], &[2; 1568], &[3; 40], &[4; 196], &[5; 16]);
    for bad in [
        wrap(195),
        wrap(197),
        b64u(&fixtures::p3(&[9; 31], &[3; 40], &inner, &[5; 16])),
        b64u(&inner),
        b64u(&fixtures::p3(b"blob-id", &[3; 40], &[4; 196], &[5; 16])),
    ] {
        let h = Harness::new().await;
        let mut body = h.create_body(&pool_id(), "notes", &Dev::new(), &signing_key());
        body["recovery"]["wraps"][0]["blob"] = json!(bad);
        h.post("/v1/pools", None, body)
            .await
            .expect_error(400, "invalid_request");
    }
}
