// SPDX-License-Identifier: AGPL-3.0-only
//! The offer mailbox: the hello opens an offer, the other three files follow
//! it once each, and only the hello's owner token may close it.

mod common;

use common::*;

#[tokio::test]
async fn a_second_hello_on_a_live_offer_is_a_conflict() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"first".to_vec(),
    )
    .await
    .expect(201);
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"second".to_vec(),
    )
    .await
    .expect(409);
    assert_eq!(
        h.get_offer(&offer, "hello").await.body,
        serde_json::json!("first"),
        "the first hello stands"
    );
}

#[tokio::test]
async fn a_file_before_the_hello_finds_no_live_offer() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(&offer, "answer", None, b"a".to_vec())
        .await
        .expect_error(410, "offer_gone");
    h.get_offer(&offer, "answer")
        .await
        .expect_error(410, "offer_gone");
}

#[tokio::test]
async fn an_unwritten_file_of_a_live_offer_is_not_found_and_writes_once() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"hello".to_vec(),
    )
    .await
    .expect(201);
    h.get_offer(&offer, "answer")
        .await
        .expect_error(404, "not_found");
    h.put_offer(&offer, "answer", None, b"yes".to_vec())
        .await
        .expect(201);
    h.put_offer(&offer, "answer", None, b"no".to_vec())
        .await
        .expect(409);
    assert_eq!(
        h.get_offer(&offer, "answer").await.body,
        serde_json::json!("yes")
    );
}

#[tokio::test]
async fn the_reveal_and_welcome_follow_the_answer_within_their_sizes() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"hello".to_vec(),
    )
    .await
    .expect(201);
    h.put_offer(&offer, "reveal", None, vec![0; 1025])
        .await
        .expect_error(413, "file_too_large");
    h.put_offer(&offer, "reveal", None, vec![1; 1024])
        .await
        .expect(201);
    h.put_offer(&offer, "welcome", None, vec![0; 64 * 1024 + 1])
        .await
        .expect_error(413, "file_too_large");
    h.put_offer(&offer, "welcome", None, vec![2; 64 * 1024])
        .await
        .expect(201);
    h.get_offer(&offer, "reveal").await.expect(200);
    h.get_offer(&offer, "welcome").await.expect(200);
}

/// A token of the wrong shape gets the same refusal as a wrong one.
#[tokio::test]
async fn a_malformed_owner_token_is_refused_as_a_bad_token() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"hello".to_vec(),
    )
    .await
    .expect(201);
    h.delete_offer(&offer, "not base64url!")
        .await
        .expect_error(401, "token_invalid");
    h.delete_offer(&offer, &b64u(&random::<8>()))
        .await
        .expect_error(401, "token_invalid");
}

#[tokio::test]
async fn only_the_hello_owner_closes_an_offer() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"hello".to_vec(),
    )
    .await
    .expect(201);
    let stranger = b64u(&random::<64>());
    h.delete_offer(&offer, &stranger)
        .await
        .expect_error(401, "token_invalid");
    h.get_offer(&offer, "hello").await.expect(200);
    h.delete_offer(&offer, &owner_token(&offer))
        .await
        .expect(204);
    h.get_offer(&offer, "hello")
        .await
        .expect_error(410, "offer_gone");
}

/// A close checked against one owner's hello does not remove the hello of the
/// next owner, written while the close waited on the lock.
#[tokio::test]
async fn a_close_leaves_a_hello_another_owner_wrote_meanwhile() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.put_offer(
        &offer,
        "hello",
        Some(&owner_token(&offer)),
        b"hello".to_vec(),
    )
    .await
    .expect(201);
    let mut held = kodsync::db::begin_write(&h.state, kodsync::db::Scope::Server)
        .await
        .unwrap();
    let token = owner_token(&offer);
    let close = h.delete_offer(&offer, &token);
    let next = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        sqlx::query("UPDATE offer_files SET owner_hash = $1 WHERE offer_id = $2")
            .bind(random::<64>().to_vec())
            .bind(&offer)
            .execute(&mut *held)
            .await
            .unwrap();
        held.commit().await.unwrap();
    };
    let (reply, ()) = tokio::join!(close, next);
    reply.expect(204);
    h.get_offer(&offer, "hello").await.expect(200);
}

#[tokio::test]
async fn deleting_an_offer_that_never_existed_is_not_an_error() {
    let h = Harness::new().await;
    let offer = offer_id();
    h.delete_offer(&offer, &owner_token(&offer))
        .await
        .expect(204);
}

/// A hello's owner token is read the way every bearer is read: a token of the
/// wrong shape is `401 token_invalid`, and surrounding spaces are not part of it.
#[tokio::test]
async fn a_hello_owner_token_is_read_as_every_bearer_is_read() {
    let h = Harness::new().await;
    let offer = offer_id();
    let uri = format!("/v1/offers/{offer}/hello");
    h.send_bytes(
        axum::http::Method::PUT,
        &uri,
        Some("short"),
        &[],
        b"hello".to_vec(),
    )
    .await
    .expect_error(401, "token_invalid");
    let padded = format!(" {} ", owner_token(&offer));
    h.send_bytes(
        axum::http::Method::PUT,
        &uri,
        Some(&padded),
        &[],
        b"hello".to_vec(),
    )
    .await
    .expect(201);
}
