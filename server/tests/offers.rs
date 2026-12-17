// SPDX-License-Identifier: AGPL-3.0-only
//! Offers and welcomes: pulling a new device into a pool.

mod common;

use common::*;
use kodsync::chain::Kind;
use kodsync::protocol::{HELLO_MAX_BYTES, WELCOME_MAX_BYTES};
use serde_json::json;

fn offer_uri(id: &str) -> String {
    format!("/v1/offers/{id}")
}

fn welcome_uri(pool: &str, offer: &str) -> String {
    format!("/v1/pools/{pool}/offers/{offer}")
}

/// A welcome for `dev`, with the add entry the owner signs for it.
async fn welcome_body(h: &Harness, pool: &Pool, dev: &Dev) -> serde_json::Value {
    let payload = fields(&[dev.id.as_bytes(), &dev.key.public(), &dev.box_pub]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Add,
            &pool.owner.id,
            &pool.owner.key,
            &payload,
        )
        .await;
    json!({"device": dev.json(2, 2), "welcome": b64u(b"sealed welcome"), "epoch": 1, "chain": chain})
}

async fn put_offer(h: &Harness, id: &str, app: &str) {
    h.put(
        &offer_uri(id),
        None,
        json!({"app": app, "hello": b64u(b"sealed hello")}),
    )
    .await
    .expect(201);
}

#[tokio::test]
async fn the_full_flow_pulls_a_device_in() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    let offer = offer_id();

    let put = h
        .put(
            &offer_uri(&offer),
            None,
            json!({"app": "notes", "hello": b64u(b"sealed hello")}),
        )
        .await;
    put.expect(201);
    let expires = put.body["expiresAt"].as_i64().unwrap();
    assert!(
        (595..=600).contains(&(expires - kodsync::now())),
        "ten minutes"
    );

    let seen = h.get(&offer_uri(&offer), None).await;
    seen.expect(200);
    assert_eq!(seen.body["app"], "notes");
    assert_eq!(seen.body["hello"], b64u(b"sealed hello"));
    assert_eq!(seen.body["state"], "waiting");

    let waiting = h.get(&format!("{}/welcome", offer_uri(&offer)), None).await;
    waiting.expect(202);
    assert_eq!(waiting.body["state"], "waiting");
    assert_eq!(waiting.body["expiresAt"], expires);

    h.confirm_offer(&pool, &offer).await;
    let confirmed = h.get(&offer_uri(&offer), None).await;
    assert_eq!(confirmed.body["state"], "waiting");
    assert_eq!(confirmed.body["answer"], b64u(b"sealed answer"));
    assert_eq!(confirmed.body["reveal"], b64u(b"sealed nonce"));

    let welcomed = h
        .put(
            &welcome_uri(&pool.id, &offer),
            Some(&pool.token),
            welcome_body(&h, &pool, &newcomer).await,
        )
        .await;
    welcomed.expect(201);
    let invite_ends = welcomed.body["inviteExpiresAt"].as_i64().unwrap();
    assert!(
        (895..=900).contains(&(invite_ends - kodsync::now())),
        "fifteen minutes"
    );
    assert_eq!(
        h.get(&offer_uri(&offer), None).await.body["state"],
        "welcomed"
    );

    let info = h
        .get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await;
    let listed = info.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == newcomer.id)
        .unwrap()
        .clone();
    assert_eq!(listed["status"], "invited");
    assert_eq!(listed["joinedProtocol"], 2);

    let got = h.get(&format!("{}/welcome", offer_uri(&offer)), None).await;
    got.expect(200);
    assert_eq!(got.body["poolId"], pool.id);
    assert_eq!(got.body["welcome"], b64u(b"sealed welcome"));
    assert_eq!(got.body["inviteExpiresAt"], invite_ends);

    h.get(&format!("{}/welcome", offer_uri(&offer)), None)
        .await
        .expect_error(404, "offer_gone");
    // Collected offers stay until they expire.
    assert_eq!(
        h.get(&offer_uri(&offer), None).await.body["state"],
        "collected"
    );
}

#[tokio::test]
async fn an_offer_id_cannot_be_reused_while_alive() {
    let h = Harness::new().await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.put(
        &offer_uri(&offer),
        None,
        json!({"app": "notes", "hello": b64u(b"x")}),
    )
    .await
    .expect_error(409, "offer_exists");
    sqlx::query("UPDATE offers SET expires_at = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    put_offer(&h, &offer, "notes").await;
}

#[tokio::test]
async fn offers_validate_their_input() {
    let h = Harness::new().await;
    let big = b64u(&vec![1u8; HELLO_MAX_BYTES + 1]);
    let reply = h
        .put(
            &offer_uri(&offer_id()),
            None,
            json!({"app": "notes", "hello": big}),
        )
        .await;
    reply.expect_error(400, "invalid_request");
    assert_eq!(reply.body["error"]["field"], "hello");
    let edge = b64u(&vec![1u8; HELLO_MAX_BYTES]);
    h.put(
        &offer_uri(&offer_id()),
        None,
        json!({"app": "notes", "hello": edge}),
    )
    .await
    .expect(201);
    h.put(
        &offer_uri(&offer_id()),
        None,
        json!({"app": "Bad App", "hello": b64u(b"x")}),
    )
    .await
    .expect_error(400, "invalid_request");
    h.put(
        &offer_uri("short"),
        None,
        json!({"app": "notes", "hello": b64u(b"x")}),
    )
    .await
    .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn cancelling_removes_the_offer_and_is_idempotent() {
    let h = Harness::new().await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.delete(&offer_uri(&offer), None).await.expect(204);
    h.get(&offer_uri(&offer), None)
        .await
        .expect_error(404, "offer_gone");
    h.delete(&offer_uri(&offer), None).await.expect(204);
    h.delete(&offer_uri(&offer_id()), None).await.expect(204);
}

#[tokio::test]
async fn an_expired_offer_is_gone_for_every_route() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    sqlx::query("UPDATE offers SET expires_at = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(&offer_uri(&offer), None)
        .await
        .expect_error(404, "offer_gone");
    h.get(&format!("{}/welcome", offer_uri(&offer)), None)
        .await
        .expect_error(404, "offer_gone");
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect_error(404, "offer_gone");
}

#[tokio::test]
async fn a_welcome_for_an_unknown_offer_is_gone() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.put(
        &welcome_uri(&pool.id, &offer_id()),
        Some(&pool.token),
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect_error(404, "offer_gone");
}

#[tokio::test]
async fn only_one_member_answers_an_offer() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.confirm_offer(&pool, &offer).await;
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect(201);
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect_error(409, "offer_taken");
}

#[tokio::test]
async fn an_offer_for_another_app_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "photos").await;
    // The answer, the member's first write, is where the app is checked.
    h.put(
        &format!("/v1/pools/{}/offers/{offer}/answer", pool.id),
        Some(&pool.token),
        json!({"answer": b64u(b"answer")}),
    )
    .await
    .expect_error(409, "app_mismatch");
    assert!(h.get(&offer_uri(&offer), None).await.body["answer"].is_null());
}

#[tokio::test]
async fn a_device_already_active_is_not_invited_again() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.confirm_offer(&pool, &offer).await;
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &pool.owner).await,
    )
    .await
    .expect_error(409, "device_exists");
    // The refused answer leaves the offer open for a real one.
    assert_eq!(
        h.get(&offer_uri(&offer), None).await.body["state"],
        "waiting"
    );
}

#[tokio::test]
async fn the_device_limit_is_enforced() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.fill_devices(&pool.id, 31).await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.confirm_offer(&pool, &offer).await;
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect_error(409, "pool_full");
}

#[tokio::test]
async fn a_device_that_cannot_speak_the_pool_protocol_is_not_invited() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.confirm_offer(&pool, &offer).await;
    let newcomer = Dev::new();
    let mut body = welcome_body(&h, &pool, &newcomer).await;
    body["device"] = newcomer.json(1, 1);
    let reply = h
        .put(&welcome_uri(&pool.id, &offer), Some(&pool.token), body)
        .await;
    reply.expect_error(409, "protocol_mismatch");
    assert_eq!(reply.body["error"]["poolProtocol"], 2);
    assert_eq!(reply.body["error"]["deviceMin"], 1);
    assert_eq!(reply.body["error"]["deviceMax"], 1);
    let rows = h
        .sql_i64("SELECT COUNT(*) FROM devices WHERE id = $1", &newcomer.id)
        .await;
    assert_eq!(rows, 0, "nothing was registered");
}

#[tokio::test]
async fn a_welcome_needs_a_token_for_that_pool_and_a_sane_size() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.put(
        &welcome_uri(&pool.id, &offer),
        None,
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect_error(401, "token_invalid");
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&other.token),
        welcome_body(&h, &pool, &Dev::new()).await,
    )
    .await
    .expect_error(403, "pool_mismatch");
    let mut big = welcome_body(&h, &pool, &Dev::new()).await;
    big["welcome"] = json!(b64u(&vec![1u8; WELCOME_MAX_BYTES + 1]));
    h.put(&welcome_uri(&pool.id, &offer), Some(&pool.token), big)
        .await
        .expect_error(400, "invalid_request");
}

/// Offers `dev` and welcomes it with the add entry the owner signs for it.
async fn welcome_now(h: &Harness, pool: &Pool, dev: &Dev) -> Reply {
    let offer = offer_id();
    put_offer(h, &offer, &pool.app).await;
    h.confirm_offer(pool, &offer).await;
    let epoch = h.info(pool).await["currentEpoch"].clone();
    let mut body = welcome_body(h, pool, dev).await;
    body["epoch"] = epoch;
    h.put(&welcome_uri(&pool.id, &offer), Some(&pool.token), body)
        .await
}

#[tokio::test]
async fn a_removed_device_is_not_admitted_again() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.join(&pool, &device).await;
    h.remove(&pool, &device.id).await.expect(204);
    let (seq, _) = h.head(&pool.id).await;
    welcome_now(&h, &pool, &device)
        .await
        .expect_error(400, "chain_invalid");
    assert_eq!(h.head(&pool.id).await.0, seq, "no entry was stored");
}

#[tokio::test]
async fn a_device_id_differing_from_a_known_one_only_by_case_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let upper = Dev {
        id: "A".repeat(22),
        ..Dev::new()
    };
    let lower = Dev {
        id: format!("a{}", "A".repeat(21)),
        ..Dev::new()
    };
    h.join(&pool, &upper).await;
    welcome_now(&h, &pool, &lower)
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn offer_reads_are_rate_limited_per_address() {
    let h = Harness::new().await;
    let from = [("x-forwarded-for", "198.51.100.7")];
    let uri = format!("{}/welcome", offer_uri(&offer_id()));
    for _ in 0..120 {
        h.send(axum::http::Method::GET, &uri, None, &from, None)
            .await
            .expect_error(404, "offer_gone");
    }
    h.send(axum::http::Method::GET, &uri, None, &from, None)
        .await
        .expect_error(429, "rate_limited");
}

#[tokio::test]
async fn only_the_offer_owner_cancels_or_collects() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    let thief = b64u(&random::<64>());
    let collect = format!("{}/welcome", offer_uri(&offer));

    // Someone who saw the code knows the offer id, but not the owner token.
    h.put(
        &offer_uri(&offer_id()),
        Some("not-base64!"),
        json!({"app": "notes", "hello": b64u(b"x")}),
    )
    .await
    .expect_error(400, "invalid_request");
    h.delete(&offer_uri(&offer), Some(&thief)).await.expect(204);
    h.get(&collect, Some(&thief))
        .await
        .expect_error(404, "offer_gone");
    h.get(&collect, None).await.expect(202);

    h.confirm_offer(&pool, &offer).await;
    let epoch = h.info(&pool).await["currentEpoch"].clone();
    let mut body = welcome_body(&h, &pool, &Dev::new()).await;
    body["epoch"] = json!(epoch);
    h.put(&welcome_uri(&pool.id, &offer), Some(&pool.token), body)
        .await
        .expect(201);
    h.get(&collect, Some(&thief))
        .await
        .expect_error(404, "offer_gone");
    h.get(&collect, None).await.expect(200);
}

#[tokio::test]
async fn posting_an_offer_needs_an_owner_token() {
    let h = Harness::new().await;
    let reply = h
        .send(
            axum::http::Method::PUT,
            "/v1/offers/AAAAAAAAAAAAAAAAAAAAAA",
            Some(""),
            &[],
            Some(json!({"app": "notes", "hello": b64u(b"x")})),
        )
        .await;
    reply.expect_error(401, "token_invalid");
}

/// The keys leave only after the digits: a member answers, the new device
/// reveals its nonce, and only then does the server take the welcome.
#[tokio::test]
async fn the_welcome_waits_for_an_answer_and_a_reveal() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    let owner = owner_token(&offer);
    let answer_uri = format!("/v1/pools/{}/offers/{offer}/answer", pool.id);
    let reveal_uri = format!("{}/reveal", offer_uri(&offer));
    let newcomer = Dev::new();

    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &newcomer).await,
    )
    .await
    .expect_error(409, "offer_unconfirmed");
    // No reveal before an answer.
    h.put(&reveal_uri, Some(&owner), json!({"reveal": b64u(b"nonce")}))
        .await
        .expect_error(404, "offer_gone");

    h.put(&answer_uri, None, json!({"answer": b64u(b"answer")}))
        .await
        .expect_error(401, "token_invalid");
    h.put(
        &answer_uri,
        Some(&pool.token),
        json!({"answer": b64u(&[1u8; 1025])}),
    )
    .await
    .expect_error(400, "invalid_request");
    h.put(
        &answer_uri,
        Some(&pool.token),
        json!({"answer": b64u(b"answer")}),
    )
    .await
    .expect(204);
    assert_eq!(
        h.get(&offer_uri(&offer), None).await.body["answer"],
        b64u(b"answer")
    );

    // Still no welcome: the new device has not revealed, so neither screen
    // could show the digits yet.
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &newcomer).await,
    )
    .await
    .expect_error(409, "offer_unconfirmed");

    let thief = b64u(&random::<64>());
    h.put(&reveal_uri, Some(&thief), json!({"reveal": b64u(b"nonce")}))
        .await
        .expect_error(404, "offer_gone");
    h.put(
        &reveal_uri,
        Some(&owner),
        json!({"reveal": b64u(&[1u8; 1025])}),
    )
    .await
    .expect_error(400, "invalid_request");
    h.put(
        &reveal_uri,
        Some(&owner),
        json!({"reveal": b64u(b"sealed nonce")}),
    )
    .await
    .expect(204);
    h.put(&reveal_uri, Some(&owner), json!({"reveal": b64u(b"again")}))
        .await
        .expect_error(404, "offer_gone");
    assert_eq!(
        h.get(&offer_uri(&offer), None).await.body["reveal"],
        b64u(b"sealed nonce")
    );

    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &newcomer).await,
    )
    .await
    .expect(201);
    h.get(&format!("{}/welcome", offer_uri(&offer)), Some(&owner))
        .await
        .expect(200);
    h.delete(&offer_uri(&offer), Some(&owner)).await.expect(204);
}

/// An offer takes one answer, and only the pool that answered may welcome.
#[tokio::test]
async fn one_pool_answers_and_only_it_welcomes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.confirm_offer(&pool, &offer).await;
    h.put(
        &format!("/v1/pools/{}/offers/{offer}/answer", other.id),
        Some(&other.token),
        json!({"answer": b64u(b"answer")}),
    )
    .await
    .expect_error(409, "offer_taken");
    h.put(
        &welcome_uri(&other.id, &offer),
        Some(&other.token),
        welcome_body(&h, &other, &Dev::new()).await,
    )
    .await
    .expect_error(409, "offer_taken");
    h.put(
        &format!("/v1/pools/{}/offers/{}/answer", pool.id, offer_id()),
        Some(&pool.token),
        json!({"answer": b64u(b"answer")}),
    )
    .await
    .expect_error(404, "offer_gone");
}

#[tokio::test]
async fn a_welcome_is_not_collected_after_the_offer_expires() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    h.confirm_offer(&pool, &offer).await;
    let newcomer = Dev::new();
    h.put(
        &welcome_uri(&pool.id, &offer),
        Some(&pool.token),
        welcome_body(&h, &pool, &newcomer).await,
    )
    .await
    .expect(201);
    sqlx::query("UPDATE offers SET expires_at = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(&format!("{}/welcome", offer_uri(&offer)), None)
        .await
        .expect_error(404, "offer_gone");
    let state: String = sqlx::query_scalar("SELECT state FROM offers WHERE id = $1")
        .bind(&offer)
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(
        state, "welcomed",
        "an expired welcome is not marked collected"
    );
}

/// A retry with the same bytes succeeds, so a lost response does not end the
/// join; different bytes are still refused.
#[tokio::test]
async fn an_answer_or_reveal_repeated_with_the_same_bytes_is_accepted() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let offer = offer_id();
    put_offer(&h, &offer, "notes").await;
    let owner = owner_token(&offer);
    let answer_uri = format!("/v1/pools/{}/offers/{offer}/answer", pool.id);
    let reveal_uri = format!("{}/reveal", offer_uri(&offer));

    for _ in 0..2 {
        h.put(
            &answer_uri,
            Some(&pool.token),
            json!({"answer": b64u(b"answer")}),
        )
        .await
        .expect(204);
    }
    h.put(
        &answer_uri,
        Some(&pool.token),
        json!({"answer": b64u(b"other")}),
    )
    .await
    .expect_error(409, "offer_taken");
    h.put(
        &format!("/v1/pools/{}/offers/{offer}/answer", other.id),
        Some(&other.token),
        json!({"answer": b64u(b"answer")}),
    )
    .await
    .expect_error(409, "offer_taken");

    for _ in 0..2 {
        h.put(&reveal_uri, Some(&owner), json!({"reveal": b64u(b"nonce")}))
            .await
            .expect(204);
    }
    h.put(
        &reveal_uri,
        Some(&owner),
        json!({"reveal": b64u(b"different")}),
    )
    .await
    .expect_error(404, "offer_gone");
    let seen = h.get(&offer_uri(&offer), None).await;
    assert_eq!(seen.body["answer"], b64u(b"answer"));
    assert_eq!(seen.body["reveal"], b64u(b"nonce"));
}
