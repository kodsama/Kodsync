// SPDX-License-Identifier: AGPL-3.0-only
//! A pool's files: the path rules, write-once files, quota, and the checks a
//! feed segment passes before its entries apply. A removed device, a relayed
//! segment and a recovery file each take their own path through the server.

mod common;

use common::*;
use kodsync::chain::{KIT_ACTOR, Kind};
use serde_json::json;

/// A segment entry of `kind`, sealed by `signer` as `actor`.
fn chain(pool: &Pool, actor: &Dev, seq: u64, kind: Kind, payload: &[u8]) -> (u8, Vec<u8>) {
    (
        SEG_CHAIN,
        entry(
            &pool.app, &pool.id, seq, &[0; 64], kind, &actor.id, payload, &actor.key,
        ),
    )
}

/// The owner adds `member` in the chain, and the member signs in.
async fn add_member(h: &Harness, pool: &Pool, seq: u64, member: &Dev) -> String {
    h.write_segment(
        pool,
        &pool.token,
        &pool.owner,
        seq,
        &[chain(
            pool,
            &pool.owner,
            100 + seq,
            Kind::Add,
            &device_payload(member),
        )],
    )
    .await
    .expect(201);
    h.token(&pool.id, member).await
}

#[tokio::test]
async fn a_folder_lists_its_names_once_and_a_missing_one_lists_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.write_segment(&pool, &pool.token, &pool.owner, 0, &[])
        .await
        .expect(201);
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[])
        .await
        .expect(201);
    h.write_segment(&pool, &bob_token, &bob, 0, &[])
        .await
        .expect(201);

    let feeds = h.list_files(&pool.id, &pool.token, "feeds").await;
    feeds.expect(200);
    let mut both = vec![pool.owner.id.clone(), bob.id.clone()];
    both.sort();
    assert_eq!(feeds.body["names"], json!(both), "each folder once, sorted");
    let owners = h
        .list_files(&pool.id, &pool.token, &format!("feeds/{}", pool.owner.id))
        .await;
    assert_eq!(owners.body["names"], json!(["0.seg", "1.seg", "2.seg"]));
    h.list_files(&pool.id, &pool.token, "wraps")
        .await
        .expect(200)
        .body
        .eq(&json!({"names": []}))
        .then_some(())
        .expect("an empty folder lists nothing");
}

#[tokio::test]
async fn a_file_reads_back_its_bytes_with_the_store_clock() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.put_file(&pool.id, &pool.token, "blobs/one", b"hello".to_vec())
        .await
        .expect(201);
    let read = h.get_file(&pool.id, &pool.token, "blobs/one").await;
    read.expect(200);
    assert_eq!(read.body, json!("hello"));
    let written: i64 = read.headers["x-kodsync-written-ms"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(written > 0, "the store stamps each write");
    h.get_file(&pool.id, &pool.token, "blobs/missing")
        .await
        .expect_error(404, "not_found");
}

#[tokio::test]
async fn a_second_write_to_a_path_is_refused_and_the_first_bytes_stay() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.put_file(&pool.id, &pool.token, "offers/x", b"first".to_vec())
        .await
        .expect(201);
    h.put_file(&pool.id, &pool.token, "offers/x", b"second".to_vec())
        .await
        .expect_error(409, "file_exists");
    assert_eq!(
        h.get_file(&pool.id, &pool.token, "offers/x").await.body,
        json!("first")
    );
}

#[tokio::test]
async fn a_folder_delete_removes_everything_under_it() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    for name in ["blobs/dir/1", "blobs/dir/2", "blobs/other"] {
        h.put_file(&pool.id, &pool.token, name, b"x".to_vec())
            .await
            .expect(201);
    }
    h.delete_file(&pool.id, &pool.token, "blobs/dir")
        .await
        .expect(204);
    h.get_file(&pool.id, &pool.token, "blobs/dir/1")
        .await
        .expect_error(404, "not_found");
    h.get_file(&pool.id, &pool.token, "blobs/other")
        .await
        .expect(200);
}

#[tokio::test]
async fn a_pool_over_its_byte_budget_refuses_the_write() {
    let h = Harness::with_config(|c| c.pool_bytes = 3000).await;
    let pool = h.create_pool("notes").await;
    h.put_file(&pool.id, &pool.token, "blobs/a", vec![1; 1600])
        .await
        .expect(201);
    h.put_file(&pool.id, &pool.token, "blobs/b", vec![2; 1600])
        .await
        .expect_error(507, "quota_exceeded");
    h.get_file(&pool.id, &pool.token, "blobs/b")
        .await
        .expect_error(404, "not_found");
}

#[tokio::test]
async fn an_empty_file_still_costs_the_minimum_charge_until_deleted() {
    let h = Harness::with_config(|c| c.pool_bytes = 2500).await;
    let pool = h.create_pool("notes").await;
    for name in ["blobs/a", "blobs/b"] {
        h.put_file(&pool.id, &pool.token, name, Vec::new())
            .await
            .expect(201);
    }
    h.put_file(&pool.id, &pool.token, "blobs/c", Vec::new())
        .await
        .expect_error(507, "quota_exceeded");
    h.delete_file(&pool.id, &pool.token, "blobs/a")
        .await
        .expect(204);
    h.put_file(&pool.id, &pool.token, "blobs/c", Vec::new())
        .await
        .expect(201);
}

#[tokio::test]
async fn a_blob_chunk_must_be_one_p3_envelope_of_full_size() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let chunk = envelope::p3(&[7; 32], &[8; 40], &vec![0; 4 * 1024 * 1024], &[1; 16]);
    h.put_file(&pool.id, &pool.token, "blobs/b1/0.chunk", chunk)
        .await
        .expect(201);
    let short = envelope::p3(&[7; 32], &[8; 40], &[0; 1024], &[1; 16]);
    h.put_file(&pool.id, &pool.token, "blobs/b1/1.chunk", short)
        .await
        .expect_error(400, "invalid_request");
    h.put_file(&pool.id, &pool.token, "blobs/b1/2.chunk", vec![0; 64])
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_pool_file_over_eight_mebibytes_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.put_file(
        &pool.id,
        &pool.token,
        "blobs/big",
        vec![0; 8 * 1024 * 1024 + 1],
    )
    .await
    .expect_error(413, "file_too_large");
}

#[tokio::test]
async fn a_path_outside_the_pool_rules_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let token = &pool.token;
    for path in [
        "feeds/one",
        "feeds/one/two/three",
        "blobs/a%20b",
        "blobs/a..b/..",
        "feeds/AAAAAAAAAAAAAAAAAAAAAA/notaseg",
    ] {
        h.put_file(&pool.id, token, path, vec![1])
            .await
            .expect_error(400, "invalid_request");
    }
    h.list_files(&pool.id, token, "nope")
        .await
        .expect_error(400, "invalid_request");
    let too_long = format!("blobs/{}", "a".repeat(512));
    h.put_file(&pool.id, token, &too_long, vec![1])
        .await
        .expect_error(400, "invalid_request");
}

/// A body whose length nobody declared is read up to the limit, and the route
/// refuses it there. Nothing is stored.
#[tokio::test]
async fn an_undeclared_pool_file_past_eight_mebibytes_is_refused_and_not_stored() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let chunks =
        (0..9).map(|_| Ok::<_, std::io::Error>(axum::body::Bytes::from(vec![0u8; 1 << 20])));
    let request = axum::http::Request::put(format!("/v1/pools/{}/files/blobs/big", pool.id))
        .header("authorization", format!("Bearer {}", pool.token))
        .body(axum::body::Body::from_stream(futures_util::stream::iter(
            chunks,
        )))
        .unwrap();
    let response = tower::ServiceExt::oneshot(h.app.clone(), request)
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or_default();
    Reply {
        status,
        headers,
        body,
    }
    .expect_error(413, "file_too_large");
    h.get_file(&pool.id, &pool.token, "blobs/big")
        .await
        .expect(404);
}

#[tokio::test]
async fn a_segment_must_name_its_own_pool_device_and_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let writer = &pool.owner;
    // Signed for another pool.
    let foreign = segment("notes", &other.id, &writer.id, &writer.key, 0, &[]);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/0.seg", writer.id),
        foreign,
    )
    .await
    .expect_error(400, "invalid_request");
    // Named 1.seg but signed as seq 0.
    let body = segment("notes", &pool.id, &writer.id, &writer.key, 0, &[]);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/1.seg", writer.id),
        body,
    )
    .await
    .expect_error(400, "invalid_request");
    // A signature by another device's key.
    let stranger = Dev::new();
    let forged = segment("notes", &pool.id, &writer.id, &stranger.key, 0, &[]);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/0.seg", writer.id),
        forged,
    )
    .await
    .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_writer_outside_the_chain_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    let bytes = segment("notes", &pool.id, &stranger.id, &stranger.key, 0, &[]);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/0.seg", stranger.id),
        bytes,
    )
    .await
    .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn another_member_may_relay_a_segment() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let carol_token = add_member(&h, &pool, 2, &carol).await;
    // Carol's session carries Bob's segment to the store.
    h.write_segment(&pool, &carol_token, &bob, 0, &[])
        .await
        .expect(201);
    h.get_file(&pool.id, &pool.token, &format!("feeds/{}/0.seg", bob.id))
        .await
        .expect(200);
}

#[tokio::test]
async fn the_kit_writes_only_recovery_and_clock_and_deletes_only_clock() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let kit = h.kit_session(&pool).await;
    h.put_file(&pool.id, &kit, "clock/probe", b"t".to_vec())
        .await
        .expect(201);
    h.put_file(&pool.id, &kit, "blobs/kit", b"t".to_vec())
        .await
        .expect_error(403, "not_permitted");
    h.put_file(
        &pool.id,
        &kit,
        &format!("feeds/{}/0.seg", pool.owner.id),
        vec![1],
    )
    .await
    .expect_error(403, "not_permitted");
    h.delete_file(&pool.id, &kit, "clock/probe")
        .await
        .expect(204);
    h.put_file(&pool.id, &pool.token, "blobs/keep", b"k".to_vec())
        .await
        .expect(201);
    h.delete_file(&pool.id, &kit, "blobs/keep")
        .await
        .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn a_removed_members_segment_is_refused_even_when_relayed() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let carol_token = add_member(&h, &pool, 2, &carol).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    // Bob's entry, signed after his removal, is relayed by Carol. Bob's feed is
    // refused, so the entry never applies.
    let stranger = Dev::new();
    h.write_segment(
        &pool,
        &carol_token,
        &bob,
        0,
        &[chain(&pool, &bob, 4, Kind::Add, &device_payload(&stranger))],
    )
    .await
    .expect_error(403, "not_permitted");
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
    h.sign_in(&pool.id, &bob)
        .await
        .expect_error(410, "device_removed");
}

#[tokio::test]
async fn a_rekey_moves_the_device_to_its_new_keys() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let fresh = Dev::new();
    let payload = rekey_payload(&fresh.key.public(), &fresh.box_pub);
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        0,
        &[(
            SEG_CHAIN,
            entry(
                &pool.app,
                &pool.id,
                2,
                &[0; 64],
                Kind::Rekey,
                &bob.id,
                &payload,
                &bob.key,
            ),
        )],
    )
    .await
    .expect(201);
    let rekeyed = Dev {
        key: fresh.key,
        id: bob.id.clone(),
        box_pub: fresh.box_pub.clone(),
    };
    h.sign_in(&pool.id, &bob)
        .await
        .expect_error(401, "signature_invalid");
    let rekeyed_token = h.token(&pool.id, &rekeyed).await;
    // A repair republishes the segment the old key signed: the path holds it,
    // so the answer is the 409 a device expects, not a signature refusal.
    h.write_segment(&pool, &rekeyed_token, &bob, 0, &[])
        .await
        .expect_error(409, "file_exists");
}

#[tokio::test]
async fn an_owner_entry_naming_no_live_device_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let ghost = Dev::new();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[chain(
            &pool,
            &pool.owner,
            2,
            Kind::Owner,
            &remove_payload(&ghost.id),
        )],
    )
    .await
    .expect(201);
    // The owner still deletes its own feed; the ghost did not take over.
    h.delete_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/1.seg", pool.owner.id),
    )
    .await
    .expect(204);
}

#[tokio::test]
async fn a_recovery_start_admits_nothing_and_its_complete_admits_the_device() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let start = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::RecoverStart,
        KIT_ACTOR,
        &device_payload(&lost),
        &pool.recovery,
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
    let complete = entry(
        &pool.app,
        &pool.id,
        2,
        &[0; 64],
        Kind::RecoverComplete,
        KIT_ACTOR,
        &remove_payload(&lost.id),
        &pool.recovery,
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

#[tokio::test]
async fn a_recovery_file_that_is_not_a_kit_entry_is_stored_and_ignored() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    // Signed by a device, not the kit: the entry is not applied.
    let device_signed = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::RecoverStart,
        &pool.owner.id,
        &device_payload(&stranger),
        &pool.owner.key,
    );
    h.write_recovery(&pool, "forged.start", device_signed)
        .await
        .expect(201);
    h.write_recovery(&pool, "junk.complete", b"not an entry".to_vec())
        .await
        .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn an_entry_with_the_wrong_app_is_stored_and_ignored() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    let wrong_app = entry(
        "photos",
        &pool.id,
        1,
        &[0; 64],
        Kind::Add,
        &pool.owner.id,
        &device_payload(&stranger),
        &pool.owner.key,
    );
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[(SEG_CHAIN, wrong_app)],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_segment_of_another_app_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bytes = segment("photos", &pool.id, &pool.owner.id, &pool.owner.key, 5, &[]);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/5.seg", pool.owner.id),
        bytes,
    )
    .await
    .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_segment_for_the_kit_device_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bytes = segment("notes", &pool.id, KIT_DEVICE, &pool.recovery, 0, &[]);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{KIT_DEVICE}/0.seg"),
        bytes,
    )
    .await
    .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn an_entry_whose_payload_does_not_parse_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    // A device's add with bytes after its fields: the entry is sealed, but its payload is not an add.
    let mut payload = device_payload(&stranger);
    payload.push(0);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[chain(&pool, &pool.owner, 2, Kind::Add, &payload)],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_recovery_complete_with_no_start_admits_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    let complete = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::RecoverComplete,
        KIT_ACTOR,
        &remove_payload(&stranger.id),
        &pool.recovery,
    );
    h.write_recovery(&pool, "never.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_genesis_entry_inside_a_segment_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let genesis = genesis_entry(&pool.app, &pool.id, &pool.owner, &pool.recovery);
    h.write_segment(&pool, &pool.token, &pool.owner, 1, &[(SEG_CHAIN, genesis)])
        .await
        .expect(201);
    h.delete_file(
        &pool.id,
        &pool.token,
        &format!("feeds/{}/1.seg", pool.owner.id),
    )
    .await
    .expect(204);
}

#[tokio::test]
async fn a_device_marked_removed_in_the_store_loses_its_session_without_a_proof() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    // No removal entry exists, so the refusal carries no `removal` to prove it with.
    sqlx::query("UPDATE devices SET status = 'removed' WHERE pool_id = $1 AND id = $2")
        .bind(&pool.id)
        .bind(&bob.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    let refused = h.get_file(&pool.id, &bob_token, "blobs/x").await;
    refused.expect_error(410, "device_removed");
    assert!(
        refused.body["error"].get("removal").is_none(),
        "no removal entry was stored"
    );
    h.sign_in(&pool.id, &bob)
        .await
        .expect_error(410, "device_removed");
}
