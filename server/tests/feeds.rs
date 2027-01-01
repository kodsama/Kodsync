// SPDX-License-Identifier: AGPL-3.0-only
//! A pool's files: the path rules, write-once files, quota, and the checks a
//! feed segment passes before its entries apply. A removed device, a relayed
//! segment and a recovery file each take their own path through the server.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use kodsync::auth::sha512;
use kodsync::chain::{KIT_ACTOR, Kind, recover_attest_message};
use kodsync::cms::sign_p1;
use kodsync::protocol::CHAIN_ENTRY_MAX_BYTES;
use kodsync::ratelimit::Clock;
use kodsync::routes::files::{KIT_DEVICE, KIT_RECOVER_FILES_MAX, LIST_NAMES_MAX};
use kodsync::sign::SignKey;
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
    // Writes without chain entries stop at three quarters of the pool's limit:
    // the rest is kept for chain entries.
    let h = Harness::with_config(|c| c.pool_bytes = 40 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.put_file(&pool.id, &bob_token, "blobs/a", vec![1; 16 * 1024])
        .await
        .expect(201);
    let used = h
        .sql_i64("SELECT bytes FROM pools WHERE id = $1", &pool.id)
        .await;
    let over = 30 * 1024 - used + 1;
    h.put_file(&pool.id, &pool.token, "blobs/b", vec![2; over as usize])
        .await
        .expect_error(507, "quota_exceeded");
    h.get_file(&pool.id, &pool.token, "blobs/b")
        .await
        .expect_error(404, "not_found");
}

#[tokio::test]
async fn an_empty_file_still_costs_the_minimum_charge_until_deleted() {
    // Four empty files fill the device's half of an 8 KiB pool, one charge each.
    let h = Harness::with_config(|c| c.pool_bytes = 8 * 1024).await;
    let pool = h.create_pool("notes").await;
    for name in ["blobs/a", "blobs/b", "blobs/c", "blobs/d"] {
        h.put_file(&pool.id, &pool.token, name, Vec::new())
            .await
            .expect(201);
    }
    h.put_file(&pool.id, &pool.token, "blobs/e", Vec::new())
        .await
        .expect_error(507, "device_quota_exceeded");
    h.delete_file(&pool.id, &pool.token, "blobs/a")
        .await
        .expect(204);
    h.put_file(&pool.id, &pool.token, "blobs/e", Vec::new())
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

/// A name Windows cannot keep as a file is refused: one ending in a dot, or one
/// whose stem is a reserved device name. A reserved name only as a part of a
/// longer stem, or after an extension, is kept.
#[tokio::test]
async fn a_name_windows_cannot_keep_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let token = &pool.token;
    for path in [
        "wraps/CON",
        "wraps/nul.txt",
        "wraps/Com1.bin",
        "wraps/lpt9.tar.gz",
        "wraps/name.",
        "wraps/name...",
        "wraps/...",
    ] {
        h.put_file(&pool.id, token, path, vec![1])
            .await
            .expect_error(400, "invalid_request");
    }
    for path in [
        "wraps/CONSOLE",
        "wraps/NULL",
        "wraps/COM10",
        "wraps/a.NUL",
        "wraps/.name",
    ] {
        h.put_file(&pool.id, token, path, vec![1]).await.expect(201);
    }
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
    let message = kodsync::chain::rekey_message(
        &pool.app,
        &pool.id,
        2,
        &[0; 64],
        &bob.id,
        &fresh.key.public(),
        &fresh.box_pub,
        1,
    )
    .unwrap();
    let signed = kodsync::cms::sign_p1(&fresh.key, &message);
    let payload = rekey_payload(&fresh.key.public(), &fresh.box_pub, 1, &signed);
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
    // The session the old key opened ends with the rekey.
    h.get_file(&pool.id, &bob_token, "wraps/any")
        .await
        .expect_error(401, "token_invalid");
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

/// A rekey the device's old key signs, not the new one, is stored but changes
/// nothing: the device keeps the key it held.
#[tokio::test]
async fn a_rekey_the_new_key_did_not_sign_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let fresh = Dev::new();
    let message = kodsync::chain::rekey_message(
        &pool.app,
        &pool.id,
        2,
        &[0; 64],
        &bob.id,
        &fresh.key.public(),
        &fresh.box_pub,
        1,
    )
    .unwrap();
    let signed_by_old = kodsync::cms::sign_p1(&bob.key, &message);
    let payload = rekey_payload(&fresh.key.public(), &fresh.box_pub, 1, &signed_by_old);
    h.write_segment(
        &pool,
        &h.token(&pool.id, &bob).await,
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
    h.token(&pool.id, &bob).await;
}

/// A rekey may not take the keys of a removed device: the rekeying device would
/// sign in under its own id with a key another device held.
#[tokio::test]
async fn a_rekey_cannot_take_the_keys_of_a_removed_device() {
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
            103,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    let message = kodsync::chain::rekey_message(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        &carol.id,
        &bob.key.public(),
        &bob.box_pub,
        1,
    )
    .unwrap();
    let signed = kodsync::cms::sign_p1(&bob.key, &message);
    let payload = rekey_payload(&bob.key.public(), &bob.box_pub, 1, &signed);
    h.write_segment(
        &pool,
        &carol_token,
        &carol,
        0,
        &[(
            SEG_CHAIN,
            entry(
                &pool.app,
                &pool.id,
                1,
                &[0; 64],
                Kind::Rekey,
                &carol.id,
                &payload,
                &carol.key,
            ),
        )],
    )
    .await
    .expect(201);
    let as_bob_keys = Dev {
        key: bob.key,
        id: carol.id.clone(),
        box_pub: bob.box_pub.clone(),
    };
    h.sign_in(&pool.id, &as_bob_keys)
        .await
        .expect_error(401, "signature_invalid");
    h.sign_in(&pool.id, &carol).await.expect(200);
}

/// A folder lists the names one level below it, a name once even when a file
/// and a folder share it, and a folder past the name cap is refused.
#[tokio::test]
async fn a_listing_names_one_level_and_refuses_a_folder_past_the_cap() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.put_file(&pool.id, &pool.token, "clock/a", b"file".to_vec())
        .await
        .expect(201);
    h.put_file(&pool.id, &pool.token, "clock/a/b", b"nested".to_vec())
        .await
        .expect(201);
    let listed = h
        .get(
            &format!("/v1/pools/{}/files?dir=clock", pool.id),
            Some(&pool.token),
        )
        .await;
    listed.expect(200);
    assert_eq!(listed.body, json!({ "names": ["a"] }));

    let dev = "AAAAAAAAAAAAAAAAAAAAAA";
    let mut tx = h.state.db.begin().await.unwrap();
    for i in 0..=kodsync::routes::files::LIST_NAMES_MAX {
        sqlx::query(
            "INSERT INTO pool_files (pool_id, path, data, written_ms, charged_to)
             VALUES ($1, $2, $3, 0, '')",
        )
        .bind(&pool.id)
        .bind(format!("feeds/{dev}/{i}.seg"))
        .bind(Vec::<u8>::new())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let uri = format!("/v1/pools/{}/files?dir=feeds/{dev}", pool.id);
    h.get(&uri, Some(&pool.token))
        .await
        .expect_error(413, "listing_too_large");
    sqlx::query("DELETE FROM pool_files WHERE pool_id = $1 AND path = $2")
        .bind(&pool.id)
        .bind(format!("feeds/{dev}/0.seg"))
        .execute(&h.state.db)
        .await
        .unwrap();
    let names = h.get(&uri, Some(&pool.token)).await;
    names.expect(200);
    assert_eq!(
        names.body["names"].as_array().unwrap().len(),
        kodsync::routes::files::LIST_NAMES_MAX
    );
}

/// A recovery file is named for the chain entry or countersign it holds, so a
/// member cannot write a name a legitimate write needs.
#[tokio::test]
async fn a_member_cannot_squat_a_recovery_name_it_does_not_hold() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let start = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::RecoverStart,
        KIT_ACTOR,
        &device_payload(&bob),
        &pool.recovery,
    );
    let name = format!("{}.start", b64u(&kodsync::auth::sha512(&start)));
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("recover/{name}"),
        b"junk".to_vec(),
    )
    .await
    .expect_error(400, "invalid_request");
    h.put_file(
        &pool.id,
        &pool.token,
        "recover/nested/x.start",
        b"junk".to_vec(),
    )
    .await
    .expect_error(400, "invalid_request");
    h.write_recovery(&pool, "squat.start", start)
        .await
        .expect(201);
}

/// A countersign is written by the member it names, under the name its own
/// signature hashes to.
#[tokio::test]
async fn a_countersign_is_written_only_by_the_member_it_names() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let carol = Dev::new();
    add_member(&h, &pool, 2, &carol).await;
    let recovery = b64u(&random::<64>());
    let signature = b"countersign".to_vec();
    let name = format!(
        "recover/{recovery}.attest.{}.{}",
        carol.id,
        b64u(&kodsync::auth::sha512(&signature))
    );
    h.put_file(&pool.id, &bob_token, &name, signature.clone())
        .await
        .expect_error(400, "invalid_request");
    let own = format!(
        "recover/{recovery}.attest.{}.{}",
        bob.id,
        b64u(&kodsync::auth::sha512(&signature))
    );
    h.put_file(&pool.id, &bob_token, &own, signature)
        .await
        .expect(201);
}

/// The store time a timed test starts at, in milliseconds.
const START_MS: u64 = 1_800_000_000_000;
const WAIT_MS: u64 = 72 * 60 * 60 * 1000;

/// A server whose clock the test moves: the recovery wait and the store times
/// read it. The rate limiters read it too, so no window ends mid-test.
async fn timed() -> (Harness, Arc<AtomicU64>) {
    let now = Arc::new(AtomicU64::new(START_MS));
    let read = now.clone();
    let clock: Clock = Arc::new(move || Duration::from_millis(read.load(Ordering::SeqCst)));
    (Harness::with_clock(clock).await, now)
}

fn at(now: &AtomicU64, ms: u64) {
    now.store(ms, Ordering::SeqCst);
}

/// A chain entry the kit signs, as a recovery file or a segment carries it.
fn kit_entry(pool: &Pool, key: &SignKey, seq: u64, kind: Kind, payload: &[u8]) -> Vec<u8> {
    entry(
        &pool.app, &pool.id, seq, &[0; 64], kind, KIT_ACTOR, payload, key,
    )
}

/// A token for the kit signing in with `key`, whatever the pool holds.
async fn kit_token(h: &Harness, pool: &Pool, key: &SignKey) -> String {
    let challenge = h.challenge().await;
    let signature = sign_with(key, &pool.app, "session", &challenge, &pool.id, KIT_DEVICE);
    let reply = h
        .post(
            "/v1/sessions",
            None,
            json!({
                "poolId": pool.id,
                "deviceId": KIT_DEVICE,
                "challenge": challenge,
                "signature": signature,
                "client": "kit/1.0.0",
                "library": "1.0.0",
                "protocolMin": 2,
                "protocolMax": 2,
            }),
        )
        .await;
    reply.expect(200);
    reply.body["session"]["token"].as_str().unwrap().to_owned()
}

/// A recovery is contested by the member writes stamped after its start, and
/// a complete counts its wait to its own stamp. Each stamp is read under the
/// pool's write lock, so a write that waited on the lock is not stamped before
/// a write that held it and committed first.
#[tokio::test]
async fn a_write_is_stamped_when_it_takes_the_pool_lock() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let held = kodsync::db::begin_write(&h.state, kodsync::db::Scope::Pool(&pool.id))
        .await
        .unwrap();
    let write = h.put_file(&pool.id, &pool.token, "blobs/one", b"hello".to_vec());
    let later = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        at(&now, START_MS + 1000);
        drop(held);
    };
    let (reply, ()) = tokio::join!(write, later);
    reply.expect(201);
    let read = h.get_file(&pool.id, &pool.token, "blobs/one").await;
    let written: u64 = read.headers["x-kodsync-written-ms"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(written, START_MS + 1000);
}

#[tokio::test]
async fn a_recovery_start_admits_nothing_and_its_complete_admits_the_device() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

/// An add under another id with the keys of an open recovery would take them,
/// and the complete could then admit nothing. It is refused, and the recovery
/// completes.
#[tokio::test]
async fn an_add_cannot_take_the_keys_of_an_open_recovery() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let seed = random::<32>();
    let lost = Dev::new();
    let lost = Dev {
        key: SignKey::from_seed(&seed),
        ..lost
    };
    let twin = Dev {
        key: SignKey::from_seed(&seed),
        id: Dev::new().id,
        box_pub: lost.box_pub.clone(),
    };
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        0,
        &[chain(
            &pool,
            &pool.owner,
            1,
            Kind::Add,
            &device_payload(&twin),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &twin)
        .await
        .expect_error(401, "signature_invalid");
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

/// A member that rekeys onto the box key of an open recovery takes nothing:
/// the complete still admits the recovered device.
#[tokio::test]
async fn a_rekey_cannot_take_the_keys_of_an_open_recovery() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = keyed(&Dev::new().id, &random::<32>(), &Dev::new().box_pub);
    let token = add_member(&h, &pool, 1, &bob).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    let onto = keyed(&bob.id, &random::<32>(), &lost.box_pub);
    h.write_segment(
        &pool,
        &token,
        &bob,
        0,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 3, &bob, &onto, 1))],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &onto)
        .await
        .expect_error(401, "signature_invalid");
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

#[tokio::test]
async fn a_recovery_completes_only_once_the_wait_has_passed_on_the_store_clock() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS - 1000);
    let early = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "early.complete", early)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
    at(&now, START_MS + WAIT_MS);
    let late = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "late.complete", late)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

#[tokio::test]
async fn a_countersigned_complete_waits_the_same_as_an_uncountersigned_one() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    let mut payload = remove_payload(&lost.id);
    payload.extend(fields(&[b"member", &[1u8; 64]]));
    at(&now, START_MS + WAIT_MS - 1000);
    let early = kit_entry(&pool, &pool.recovery, 2, Kind::RecoverComplete, &payload);
    h.write_recovery(&pool, "early.complete", early)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
    at(&now, START_MS + WAIT_MS);
    let late = kit_entry(&pool, &pool.recovery, 3, Kind::RecoverComplete, &payload);
    h.write_recovery(&pool, "late.complete", late)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

#[tokio::test]
async fn a_recovery_start_counts_only_as_the_kits_file() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_segment(&pool, &bob_token, &bob, 0, &[(SEG_CHAIN, start)])
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_spent_kit_starts_no_second_recovery() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let other = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);

    let second = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverStart,
        &device_payload(&other),
    );
    h.write_recovery(&pool, "other.start", second)
        .await
        .expect(201);
    at(&now, START_MS + 2 * WAIT_MS);
    let finish = kit_entry(
        &pool,
        &pool.recovery,
        4,
        Kind::RecoverComplete,
        &remove_payload(&other.id),
    );
    h.write_recovery(&pool, "other.complete", finish)
        .await
        .expect(201);
    h.sign_in(&pool.id, &other)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_second_start_waits_while_a_recovery_is_open() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let other = Dev::new();
    let first = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", first)
        .await
        .expect(201);
    let second = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverStart,
        &device_payload(&other),
    );
    h.write_recovery(&pool, "other.start", second)
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let finish = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverComplete,
        &remove_payload(&other.id),
    );
    h.write_recovery(&pool, "other.complete", finish)
        .await
        .expect(201);
    h.sign_in(&pool.id, &other)
        .await
        .expect_error(401, "signature_invalid");
    let lost_complete = kit_entry(
        &pool,
        &pool.recovery,
        4,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", lost_complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

#[tokio::test]
async fn a_member_cancel_closes_the_recovery_and_spends_the_kit() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        0,
        &[chain(
            &pool,
            &bob,
            1,
            Kind::RecoverCancel,
            &remove_payload(&lost.id),
        )],
    )
    .await
    .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
    let again = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "again.start", again)
        .await
        .expect(201);
    at(&now, START_MS + 2 * WAIT_MS);
    let after = kit_entry(
        &pool,
        &pool.recovery,
        4,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "after.complete", after)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_cancel_naming_another_device_closes_nothing() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        0,
        &[chain(
            &pool,
            &bob,
            1,
            Kind::RecoverCancel,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

#[tokio::test]
async fn a_new_kit_closes_the_open_recovery_and_unspends_the_kit() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let other = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    let new_kit = signing_key();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        11,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Kit,
            &kit_payload(&new_kit, &kit_id_for(&new_kit.public()), &box_pub()),
        )],
    )
    .await
    .expect(201);
    let token = kit_token(&h, &pool, &new_kit).await;
    let second = kit_entry(
        &pool,
        &new_kit,
        4,
        Kind::RecoverStart,
        &device_payload(&other),
    );
    h.put_file(
        &pool.id,
        &token,
        &format!("recover/{}.start", b64u(&kodsync::auth::sha512(&second))),
        second,
    )
    .await
    .expect(201);
    at(&now, START_MS + WAIT_MS);
    let finish = kit_entry(
        &pool,
        &new_kit,
        5,
        Kind::RecoverComplete,
        &remove_payload(&other.id),
    );
    h.put_file(
        &pool.id,
        &token,
        &format!("recover/{}.complete", b64u(&kodsync::auth::sha512(&finish))),
        finish,
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &other).await.expect(200);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_recovery_file_is_at_most_one_chain_entry() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.write_recovery(&pool, "big.start", vec![0; CHAIN_ENTRY_MAX_BYTES + 1])
        .await
        .expect_error(413, "file_too_large");
    h.write_recovery(&pool, "fits.start", vec![0; CHAIN_ENTRY_MAX_BYTES])
        .await
        .expect(201);
}

#[tokio::test]
async fn a_device_holds_half_the_pool_on_the_shared_paths_and_a_delete_frees_it() {
    let h = Harness::with_config(|c| c.pool_bytes = 64 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    // The owner's own segments count against its half too, so fill until refused.
    let mut written = 0;
    loop {
        let reply = h
            .put_file(
                &pool.id,
                &pool.token,
                &format!("wraps/{written}"),
                vec![0; 4096],
            )
            .await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        written += 1;
    }
    assert!(written > 0, "the owner writes before its half is full");
    h.put_file(&pool.id, &bob_token, "wraps/bob", vec![0; 4096])
        .await
        .expect(201);
    h.delete_file(&pool.id, &pool.token, "wraps/0")
        .await
        .expect(204);
    h.put_file(
        &pool.id,
        &pool.token,
        &format!("wraps/{written}"),
        vec![0; 4096],
    )
    .await
    .expect(201);
}

#[tokio::test]
async fn a_feed_counts_against_its_writers_budget_and_a_relay_does_not_move_it() {
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    // Bob fills his half with empty segments. The owner relays one of them and
    // it still counts against Bob, so the owner's own budget is untouched.
    let mut seq = 0;
    loop {
        let reply = h.write_segment(&pool, &bob_token, &bob, seq, &[]).await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    assert!(seq > 0, "Bob writes before his half is full");
    h.write_segment(&pool, &pool.token, &bob, seq, &[])
        .await
        .expect_error(507, "device_quota_exceeded");
    h.put_file(&pool.id, &pool.token, "wraps/owner", vec![0; 4096])
        .await
        .expect(201);
}

#[tokio::test]
async fn a_removal_is_not_refused_for_quota_while_others_fill_the_pool() {
    // Bob fills his half of the pool with segments, and Carol fills wraps until
    // the pool is past the limit writes without chain entries may reach. The
    // owner's removal still goes in.
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let carol_token = add_member(&h, &pool, 2, &carol).await;
    let mut seq = 0;
    loop {
        let reply = h.write_segment(&pool, &bob_token, &bob, seq, &[]).await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    let mut i = 0;
    loop {
        let reply = h
            .put_file(&pool.id, &carol_token, &format!("wraps/{i}"), vec![0; 4096])
            .await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "quota_exceeded");
            break;
        }
        i += 1;
    }
    h.put_file(&pool.id, &pool.token, "blobs/plain", vec![0; 8192])
        .await
        .expect_error(507, "quota_exceeded");
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        &[chain(
            &pool,
            &pool.owner,
            103,
            Kind::Remove,
            &remove_payload(&carol.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(410, "device_removed");
}

#[tokio::test]
async fn a_copied_removal_already_applied_earns_no_exemption() {
    // The owner removes Carol. Bob then fills his half, and a segment of his
    // that carries a copy of that old removal is refused like any other: only
    // a removal of a device still in the pool may pass the budget.
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    add_member(&h, &pool, 2, &carol).await;
    let removal = chain(
        &pool,
        &pool.owner,
        103,
        Kind::Remove,
        &remove_payload(&carol.id),
    );
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        std::slice::from_ref(&removal),
    )
    .await
    .expect(201);
    let mut seq = 0;
    loop {
        let reply = h.write_segment(&pool, &bob_token, &bob, seq, &[]).await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    h.write_segment(&pool, &bob_token, &bob, seq, &[removal])
        .await
        .expect_error(507, "device_quota_exceeded");
}

#[tokio::test]
async fn a_removal_by_a_device_at_its_budget_is_accepted() {
    // The owner fills its own half with segments; its removal still goes in.
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let mut seq = 2;
    loop {
        let reply = h
            .write_segment(&pool, &pool.token, &pool.owner, seq, &[])
            .await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        seq,
        &[chain(
            &pool,
            &pool.owner,
            1000 + seq,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &bob)
        .await
        .expect_error(410, "device_removed");
}

#[tokio::test]
async fn a_listing_names_each_folder_once_even_with_a_sibling_between_it_and_its_file() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    for path in ["wraps/one", "wraps/one-x", "wraps/one/x"] {
        h.put_file(&pool.id, &pool.token, path, b"a".to_vec())
            .await
            .expect(201);
    }
    h.list_files(&pool.id, &pool.token, "wraps")
        .await
        .expect(200)
        .body
        .eq(&json!({"names": ["one", "one-x"]}))
        .then_some(())
        .expect("each name once, in order");
}

#[tokio::test]
async fn a_device_past_its_read_budget_is_refused_and_another_device_is_not() {
    // The clock stays put. On Postgres each read is a round trip, so this loop can
    // outlast a wall-clock minute and restart the window it is counting in.
    let (h, _) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.put_file(&pool.id, &pool.token, "wraps/0", vec![1])
        .await
        .expect(201);
    let owner_key = format!("{}/{}", pool.id, pool.owner.id);
    let mut refused = None;
    // Past the 20,000 a minute the budget allows, whatever its exact edge.
    for _ in 0..25_000 {
        if let Err(error) = h.state.limits.device_reads.check(&owner_key).await {
            refused = Some(error.code);
            break;
        }
    }
    assert_eq!(
        refused,
        Some("rate_limited"),
        "the owner's reads have a budget"
    );
    h.get_file(&pool.id, &pool.token, "wraps/0")
        .await
        .expect_error(429, "rate_limited");
    h.get_file(&pool.id, &bob_token, "wraps/0")
        .await
        .expect(200);
}

/// The byte budget counts KiB, 128 MiB a minute: the owner's reads are refused
/// once it is spent, and another device's are not.
#[tokio::test]
async fn a_device_past_its_byte_budget_is_refused_and_another_device_is_not() {
    let (h, _) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.put_file(&pool.id, &pool.token, "wraps/small", vec![1])
        .await
        .expect(201);
    let owner_key = format!("{}/{}", pool.id, pool.owner.id);
    h.state
        .limits
        .device_read_kib
        .check_n(&owner_key, 128 * 1024)
        .await
        .expect("the budget has room to spend");
    h.get_file(&pool.id, &pool.token, "wraps/small")
        .await
        .expect_error(429, "rate_limited");
    h.get_file(&pool.id, &bob_token, "wraps/small")
        .await
        .expect(200);
}

/// A read costs the file's size: with 1000 KiB left, a one-byte file, which
/// costs one KiB, is read, and a 1 MiB file is refused. The small read goes first:
/// a shared limiter counts a refused read too.
#[tokio::test]
async fn a_read_is_charged_the_size_of_the_file() {
    let (h, _) = timed().await;
    let pool = h.create_pool("notes").await;
    h.put_file(&pool.id, &pool.token, "wraps/small", vec![1])
        .await
        .expect(201);
    h.put_file(&pool.id, &pool.token, "wraps/big", vec![1; 1 << 20])
        .await
        .expect(201);
    let owner_key = format!("{}/{}", pool.id, pool.owner.id);
    h.state
        .limits
        .device_read_kib
        .check_n(&owner_key, 128 * 1024 - 1000)
        .await
        .expect("the budget has room to spend");
    h.get_file(&pool.id, &pool.token, "wraps/small")
        .await
        .expect(200);
    h.get_file(&pool.id, &pool.token, "wraps/big")
        .await
        .expect_error(429, "rate_limited");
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

/// A removed device, still holding the words, starts and completes a recovery.
/// The complete admits nothing: the removal is a proof it keeps.
#[tokio::test]
async fn a_removed_device_holding_the_words_is_not_admitted() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    add_member(&h, &pool, 1, &lost).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            102,
            Kind::Remove,
            &remove_payload(&lost.id),
        )],
    )
    .await
    .expect(201);
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(410, "device_removed");
}

/// A recovery names a device the pool already knows. The start is refused, so
/// the complete admits nothing and the member keeps its session.
#[tokio::test]
async fn a_recovery_for_a_known_member_admits_nothing() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    add_member(&h, &pool, 1, &member).await;
    let start = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverStart,
        &device_payload(&member),
    );
    h.write_recovery(&pool, "member.start", start)
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverComplete,
        &remove_payload(&member.id),
    );
    h.write_recovery(&pool, "member.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &member).await.expect(200);
}

/// A device whose keys a removed device held cannot be admitted under them.
#[tokio::test]
async fn a_new_device_cannot_take_the_keys_of_a_removed_one() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            102,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    let impostor = Dev::new().id;
    let payload = fields(&[impostor.as_bytes(), &bob.key.public(), &bob.box_pub]);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        &[chain(&pool, &pool.owner, 103, Kind::Add, &payload)],
    )
    .await
    .expect(201);
    let known = h
        .sql_i64("SELECT COUNT(*) FROM devices WHERE id = $1", &impostor)
        .await;
    assert_eq!(known, 0, "the removed device's keys admit nobody");
}

/// A segment's junk chain entry earns the same write limit as no entry: the
/// pool's last quarter stays for writes that apply chain entries.
#[tokio::test]
async fn a_junk_chain_entry_earns_no_chain_limit() {
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    add_member(&h, &pool, 2, &carol).await;
    let mut seq = 0;
    loop {
        let reply = h.write_segment(&pool, &bob_token, &bob, seq, &[]).await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    let carol_token = h.token(&pool.id, &carol).await;
    let mut i = 0;
    loop {
        let reply = h
            .put_file(&pool.id, &carol_token, &format!("wraps/{i}"), vec![0; 1024])
            .await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "quota_exceeded");
            break;
        }
        i += 1;
    }
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        7,
        &[(SEG_CHAIN, b"junk".to_vec())],
    )
    .await
    .expect_error(507, "quota_exceeded");
}

/// An entry that verifies but changes nothing earns no chain limit, nor does a
/// junk recovery file. Past the plain limit both are refused, while a removal
/// that applies still gets the pool's last quarter.
#[tokio::test]
async fn an_entry_that_changes_nothing_earns_no_chain_limit() {
    let h = Harness::with_config(|c| c.pool_bytes = 64 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let carol_token = add_member(&h, &pool, 2, &carol).await;
    // Carol adds dave, so the owner's budget, spent on the first two adds, is not the one
    // that refuses him.
    let dave = Dev::new();
    h.write_segment(
        &pool,
        &carol_token,
        &carol,
        1,
        &[chain(&pool, &carol, 101, Kind::Add, &device_payload(&dave))],
    )
    .await
    .expect(201);
    let dave_token = h.token(&pool.id, &dave).await;
    // Each member fills until a refusal: its own budget or the pool's plain limit,
    // whichever the pool's size reaches first.
    for (token, tag) in [(&bob_token, "b"), (&carol_token, "c")] {
        let mut i = 0;
        loop {
            let reply = h
                .put_file(&pool.id, token, &format!("wraps/{tag}{i}"), vec![0; 1024])
                .await;
            if reply.status.as_u16() == 201 {
                i += 1;
                continue;
            }
            assert!(
                matches!(reply.code(), "device_quota_exceeded" | "quota_exceeded"),
                "body: {}",
                reply.body
            );
            break;
        }
    }
    let bytes = h
        .sql_i64("SELECT bytes FROM pools WHERE id = $1", &pool.id)
        .await;
    assert!(
        bytes + 1024 > 48 * 1024,
        "the pool is filled past its plain limit"
    );
    // Dave writes with a budget of his own left, so only the pool's limit can refuse.
    let ghost = Dev::new().id;
    h.write_segment(
        &pool,
        &dave_token,
        &dave,
        1,
        &[chain(
            &pool,
            &dave,
            201,
            Kind::Remove,
            &remove_payload(&ghost),
        )],
    )
    .await
    .expect_error(507, "quota_exceeded");
    h.write_recovery(&pool, "junk.start", b"junk".to_vec())
        .await
        .expect_error(507, "quota_exceeded");
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        4,
        &[chain(
            &pool,
            &pool.owner,
            104,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    let removed = h
        .sql_i64(
            "SELECT COUNT(*) FROM devices WHERE id = $1 AND status = 'removed'",
            &bob.id,
        )
        .await;
    assert_eq!(removed, 1, "the removal that applies still goes through");
}

/// Members may add devices only up to the pool's cap. A device past it gets
/// no key, so it cannot sign in and holds no budget.
#[tokio::test]
async fn a_member_cannot_add_devices_past_the_cap() {
    let h = Harness::with_config(|c| c.max_devices_per_pool = 4).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let dave = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        2,
        &[
            chain(&pool, &bob, 201, Kind::Add, &device_payload(&carol)),
            chain(&pool, &bob, 202, Kind::Add, &device_payload(&dave)),
        ],
    )
    .await
    .expect(201);
    let devices = h
        .sql_i64(
            "SELECT COUNT(*) FROM devices WHERE pool_id = $1 AND status <> 'removed'",
            &pool.id,
        )
        .await;
    assert_eq!(
        devices, 4,
        "owner, kit, bob and carol: dave is past the cap"
    );
    h.token(&pool.id, &carol).await;
    h.sign_in(&pool.id, &dave)
        .await
        .expect_error(401, "signature_invalid");
}

/// A full pool starts no recovery, so kit after kit cannot grow it past its
/// cap; and an open recovery holds the slot of the device it would admit.
#[tokio::test]
async fn a_recovery_counts_against_the_device_cap() {
    let h = Harness::with_config(|c| c.max_devices_per_pool = 3).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    // The file is kept as any file is; the start applies nothing.
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM recovering WHERE pool_id = $1",
            &pool.id
        )
        .await,
        0,
        "owner, kit and bob fill the pool"
    );

    // Owner, kit and the open recovery fill a pool of three.
    let h = Harness::with_config(|c| c.max_devices_per_pool = 3).await;
    let pool = h.create_pool("notes").await;
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    let carol = Dev::new();
    let carol_add = chain(&pool, &pool.owner, 2, Kind::Add, &device_payload(&carol));
    h.write_segment(&pool, &pool.token, &pool.owner, 0, &[carol_add])
        .await
        .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(401, "signature_invalid");
}

/// A removed device that holds no bytes no longer counts, so the owner can admit
/// another device in its place once the pool is at its cap.
#[tokio::test]
async fn a_removed_device_frees_its_slot_under_the_cap() {
    let h = Harness::with_config(|c| c.max_devices_per_pool = 3).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            102,
            Kind::Add,
            &device_payload(&carol),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(401, "signature_invalid");
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        &[chain(
            &pool,
            &pool.owner,
            103,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        4,
        &[chain(
            &pool,
            &pool.owner,
            104,
            Kind::Add,
            &device_payload(&carol),
        )],
    )
    .await
    .expect(201);
    h.token(&pool.id, &carol).await;
}

/// A removed device whose files are still stored keeps its slot, so adds and
/// removals in turn cannot mint a fresh device budget each time.
#[tokio::test]
async fn a_removed_device_that_holds_bytes_keeps_its_slot() {
    let h = Harness::with_config(|c| c.max_devices_per_pool = 3).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.write_segment(&pool, &bob_token, &bob, 0, &[(SEG_RECORD, vec![7; 4096])])
        .await
        .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            2,
            Kind::Add,
            &device_payload(&carol),
        )],
    )
    .await
    .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        &[chain(
            &pool,
            &pool.owner,
            2,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        4,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Add,
            &device_payload(&carol),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(401, "signature_invalid");
}

/// A device that has filled its budget and then removes itself pays the budget
/// like any write, so a sybil cannot exempt itself from it.
#[tokio::test]
async fn a_self_removal_at_the_budget_is_refused() {
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let mut seq = 0;
    loop {
        let reply = h.write_segment(&pool, &bob_token, &bob, seq, &[]).await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        seq,
        &[chain(
            &pool,
            &bob,
            1000 + seq,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect_error(507, "device_quota_exceeded");
}

/// A member's removal of another device is not refused for the remover's own
/// budget, as the creator's removal is not.
#[tokio::test]
async fn a_members_removal_of_another_passes_when_its_budget_is_full() {
    let h = Harness::with_config(|c| c.pool_bytes = 256 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    add_member(&h, &pool, 2, &carol).await;
    let mut seq = 0;
    loop {
        let reply = h.write_segment(&pool, &bob_token, &bob, seq, &[]).await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        seq,
        &[chain(
            &pool,
            &bob,
            1000 + seq,
            Kind::Remove,
            &remove_payload(&carol.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(410, "device_removed");
}

/// Any member may remove another member's feed: a pool's delete removes every
/// device's feed, and a member runs it.
#[tokio::test]
async fn a_member_removes_another_members_feed() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let carol_token = add_member(&h, &pool, 2, &carol).await;
    h.write_segment(&pool, &carol_token, &carol, 0, &[])
        .await
        .expect(201);
    h.delete_file(&pool.id, &bob_token, &format!("feeds/{}/0.seg", carol.id))
        .await
        .expect(204);
    h.get_file(&pool.id, &pool.token, &format!("feeds/{}/0.seg", carol.id))
        .await
        .expect_error(404, "not_found");
}

/// The creator's removal still passes when the pool is at its device cap and
/// the creator's own budget is full.
#[tokio::test]
async fn a_creators_removal_passes_when_the_pool_is_full() {
    let h = Harness::with_config(|c| {
        c.pool_bytes = 256 * 1024;
        c.max_devices_per_pool = 3;
    })
    .await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let mut seq = 2;
    loop {
        let reply = h
            .write_segment(&pool, &pool.token, &pool.owner, seq, &[])
            .await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        seq,
        &[chain(
            &pool,
            &pool.owner,
            1000 + seq,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &bob)
        .await
        .expect_error(410, "device_removed");
}

/// A member's removal exempts only its own bytes from the device budget. The
/// records a write carries past the budget are refused, and the removal with them.
#[tokio::test]
async fn a_removal_does_not_exempt_the_records_it_carries() {
    let h = Harness::with_config(|c| c.pool_bytes = 1024 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[
            chain(
                &pool,
                &pool.owner,
                2,
                Kind::Remove,
                &remove_payload(&bob.id),
            ),
            (SEG_RECORD, vec![7; 600_000]),
        ],
    )
    .await
    .expect_error(507, "device_quota_exceeded");
    h.sign_in(&pool.id, &bob).await.expect(200);
}

/// Only one removal of a device is exempt from the budget: copies of it in
/// the same segment pay, so they cannot carry a write past the budget.
#[tokio::test]
async fn copies_of_one_removal_in_a_segment_pay_the_budget() {
    let h = Harness::with_config(|c| c.pool_bytes = 1024 * 1024).await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_member(&h, &pool, 1, &bob).await;
    let mut seq = 2;
    loop {
        let reply = h
            .write_segment(&pool, &pool.token, &pool.owner, seq, &[])
            .await;
        if reply.status.as_u16() != 201 {
            reply.expect_error(507, "device_quota_exceeded");
            break;
        }
        seq += 1;
    }
    let removal = chain(
        &pool,
        &pool.owner,
        2,
        Kind::Remove,
        &remove_payload(&bob.id),
    );
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        seq,
        &vec![removal.clone(); 40],
    )
    .await
    .expect_error(507, "device_quota_exceeded");
    h.write_segment(&pool, &pool.token, &pool.owner, seq, &[removal])
        .await
        .expect(201);
}

/// A device's rekey to `to` at chain seq `seq`, signed by its key `from`.
/// A rekey of `from` onto `to`'s keys whose new key signs from `from_seq` on.
fn rekey_entry_from(pool: &Pool, seq: u64, from: &Dev, to: &Dev, from_seq: u64) -> Vec<u8> {
    let message = kodsync::chain::rekey_message(
        &pool.app,
        &pool.id,
        seq,
        &[0; 64],
        &from.id,
        &to.key.public(),
        &to.box_pub,
        from_seq,
    )
    .unwrap();
    let signed = kodsync::cms::sign_p1(&to.key, &message);
    let payload = rekey_payload(&to.key.public(), &to.box_pub, from_seq, &signed);
    entry(
        &pool.app,
        &pool.id,
        seq,
        &[0; 64],
        Kind::Rekey,
        &from.id,
        &payload,
        &from.key,
    )
}

/// One device id under the key a seed names.
fn keyed(id: &str, seed: &[u8; 32], box_pub: &[u8]) -> Dev {
    Dev {
        key: SignKey::from_seed(seed),
        id: id.to_owned(),
        box_pub: box_pub.to_vec(),
    }
}

/// After a rekey, a segment of the device's old era still reaches a route
/// that lacks it, under the old key. Each key signs only the seqs of its era.
#[tokio::test]
async fn a_segment_from_before_a_rekey_is_taken_under_the_key_of_its_era() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let id = Dev::new().id;
    let old = keyed(&id, &random::<32>(), &Dev::new().box_pub);
    let new = keyed(&id, &random::<32>(), &Dev::new().box_pub);
    let token = add_member(&h, &pool, 1, &old).await;
    h.write_segment(
        &pool,
        &token,
        &old,
        1,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 2, &old, &new, 2))],
    )
    .await
    .expect(201);
    let token = h.token(&pool.id, &new).await;
    h.write_segment(&pool, &token, &new, 2, &[])
        .await
        .expect(201);
    h.write_segment(&pool, &token, &old, 0, &[])
        .await
        .expect(201);
    h.write_segment(&pool, &token, &new, 3, &[])
        .await
        .expect(201);
    h.write_segment(&pool, &token, &old, 4, &[])
        .await
        .expect_error(400, "invalid_request");
}

/// A rekey whose new key would start before the current one changes nothing,
/// so a later key cannot take over seqs an earlier rekey gave up.
#[tokio::test]
async fn a_rekey_cannot_move_its_from_seq_back() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let id = Dev::new().id;
    let k1 = keyed(&id, &random::<32>(), &Dev::new().box_pub);
    let k2 = keyed(&id, &random::<32>(), &Dev::new().box_pub);
    let k3 = keyed(&id, &random::<32>(), &Dev::new().box_pub);
    let token = add_member(&h, &pool, 1, &k1).await;
    h.write_segment(
        &pool,
        &token,
        &k1,
        2,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 2, &k1, &k2, 3))],
    )
    .await
    .expect(201);
    let token = h.token(&pool.id, &k2).await;
    h.write_segment(
        &pool,
        &token,
        &k2,
        3,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 3, &k2, &k3, 1))],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &k2).await.expect(200);
    h.sign_in(&pool.id, &k3)
        .await
        .expect_error(401, "signature_invalid");
    // Nor may it start where the current key starts: that era would be empty.
    h.write_segment(
        &pool,
        &token,
        &k2,
        4,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 4, &k2, &k3, 3))],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &k2).await.expect(200);
    h.sign_in(&pool.id, &k3)
        .await
        .expect_error(401, "signature_invalid");
}

/// A device's older rekey, relayed again after later ones, does not roll its
/// keys back: a rekey applies only past the seq of the last one applied.
#[tokio::test]
async fn an_older_rekey_relayed_later_does_not_roll_the_keys_back() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (s1, s2, s3) = (random::<32>(), random::<32>(), random::<32>());
    let (b1, b2, b3) = (Dev::new().box_pub, Dev::new().box_pub, Dev::new().box_pub);
    let id = Dev::new().id;
    let k1 = keyed(&id, &s1, &b1);
    let k2 = keyed(&id, &s2, &b2);
    let k3 = keyed(&id, &s3, &b3);
    let token = add_member(&h, &pool, 1, &k1).await;
    let first = rekey_entry_from(&pool, 2, &k1, &k2, 1);
    h.write_segment(&pool, &token, &k1, 0, &[(SEG_CHAIN, first.clone())])
        .await
        .expect(201);
    let token = h.token(&pool.id, &k2).await;
    h.write_segment(
        &pool,
        &token,
        &k2,
        1,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 3, &k2, &k3, 2))],
    )
    .await
    .expect(201);
    let token = h.token(&pool.id, &k3).await;
    h.write_segment(
        &pool,
        &token,
        &k3,
        2,
        &[(SEG_CHAIN, rekey_entry_from(&pool, 4, &k3, &k1, 3))],
    )
    .await
    .expect(201);
    let token = h.token(&pool.id, &k1).await;
    h.write_segment(&pool, &token, &k1, 3, &[(SEG_CHAIN, first)])
        .await
        .expect(201);
    h.sign_in(&pool.id, &k1).await.expect(200);
    h.sign_in(&pool.id, &k2)
        .await
        .expect_error(401, "signature_invalid");
}

/// A listing is charged its size, as a file read is: with one KiB of the
/// byte budget left, a folder of long names is refused.
#[tokio::test]
async fn a_listing_is_charged_the_size_of_its_names() {
    let (h, _) = timed().await;
    let pool = h.create_pool("notes").await;
    for i in 0..8 {
        h.put_file(
            &pool.id,
            &pool.token,
            &format!("wraps/{i}{}", "n".repeat(400)),
            vec![1],
        )
        .await
        .expect(201);
    }
    let owner_key = format!("{}/{}", pool.id, pool.owner.id);
    h.state
        .limits
        .device_read_kib
        .check_n(&owner_key, 128 * 1024 - 1)
        .await
        .expect("the budget has room to spend");
    h.list_files(&pool.id, &pool.token, "wraps")
        .await
        .expect_error(429, "rate_limited");
}

/// The kit is no member, so it countersigns nothing.
#[tokio::test]
async fn the_kit_writes_no_countersign() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let kit = h.kit_session(&pool).await;
    let junk = b"junk".to_vec();
    let digest = b64u(&kodsync::auth::sha512(&junk));
    h.put_file(
        &pool.id,
        &kit,
        &format!("recover/{}.attest.{}.{digest}", b64u(&[7; 64]), KIT_DEVICE),
        junk,
    )
    .await
    .expect_error(403, "not_permitted");
}

/// Files the kit names by their bytes stop at half of what a listing returns,
/// so members can still list `recover/` and see the start they may veto.
#[tokio::test]
async fn the_kit_stops_adding_recovery_files_while_members_can_still_list_them() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let kit = h.kit_session(&pool).await;
    let mut tx = h.state.db.begin().await.unwrap();
    for i in 0..KIT_RECOVER_FILES_MAX {
        sqlx::query(
            "INSERT INTO pool_files (pool_id, path, data, written_ms, charged_to)
             VALUES ($1, $2, $3, 0, $4)",
        )
        .bind(&pool.id)
        .bind(format!("recover/{i}.start"))
        .bind(Vec::<u8>::new())
        .bind(KIT_DEVICE)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let junk = b"one more".to_vec();
    let name = b64u(&kodsync::auth::sha512(&junk));
    h.put_file(&pool.id, &kit, &format!("recover/{name}.start"), junk)
        .await
        .expect_error(507, "recovery_folder_full");
    h.list_files(&pool.id, &pool.token, "recover")
        .await
        .expect(200);
}

/// A member names its countersigns by their bytes too, so it may not take
/// `recover/` past what a listing returns: the other members could no longer
/// list it and see a start to veto.
#[tokio::test]
async fn a_member_cannot_fill_the_recovery_folder_past_a_listing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut tx = h.state.db.begin().await.unwrap();
    for i in 1..LIST_NAMES_MAX {
        sqlx::query(
            "INSERT INTO pool_files (pool_id, path, data, written_ms, charged_to)
             VALUES ($1, $2, $3, 0, $4)",
        )
        .bind(&pool.id)
        .bind(format!("recover/{i}.start"))
        .bind(Vec::<u8>::new())
        .bind(&pool.owner.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let attest = |bytes: &[u8]| {
        format!(
            "recover/{}.attest.{}.{}",
            b64u(&[7; 64]),
            pool.owner.id,
            b64u(&sha512(bytes))
        )
    };
    h.put_file(&pool.id, &pool.token, &attest(b"last"), b"last".to_vec())
        .await
        .expect(201);
    h.put_file(
        &pool.id,
        &pool.token,
        &attest(b"one more"),
        b"one more".to_vec(),
    )
    .await
    .expect_error(507, "recovery_folder_full");
    h.list_files(&pool.id, &pool.token, "recover")
        .await
        .expect(200);
}

/// A listing refused as too large still costs its reader the names it counted,
/// so a loop of refused listings spends the byte budget as full ones do.
#[tokio::test]
async fn a_refused_listing_is_charged_its_names() {
    let (h, _) = timed().await;
    let pool = h.create_pool("notes").await;
    let dev = "AAAAAAAAAAAAAAAAAAAAAA";
    let mut tx = h.state.db.begin().await.unwrap();
    for i in 0..=LIST_NAMES_MAX {
        sqlx::query(
            "INSERT INTO pool_files (pool_id, path, data, written_ms, charged_to)
             VALUES ($1, $2, $3, 0, '')",
        )
        .bind(&pool.id)
        .bind(format!("feeds/{dev}/{i}.seg"))
        .bind(Vec::<u8>::new())
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    // Leave less than the listing's names cost: some 160 KiB.
    let owner_key = format!("{}/{}", pool.id, pool.owner.id);
    h.state
        .limits
        .device_read_kib
        .check_n(&owner_key, 128 * 1024 - 100)
        .await
        .expect("the budget has room to spend");
    h.list_files(&pool.id, &pool.token, &format!("feeds/{dev}"))
        .await
        .expect_error(429, "rate_limited");
}

/// A kit entry that states a spent kit's keys again does not arm it: the
/// words that recovered the pool once recover nothing more.
#[tokio::test]
async fn a_kit_entry_does_not_arm_a_spent_kit_again() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let lost = Dev::new();
    let other = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start)
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);

    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        11,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Kit,
            &kit_payload(
                &pool.recovery,
                &kit_id_for(&pool.recovery.public()),
                &box_pub(),
            ),
        )],
    )
    .await
    .expect(201);
    let second = kit_entry(
        &pool,
        &pool.recovery,
        4,
        Kind::RecoverStart,
        &device_payload(&other),
    );
    h.write_recovery(&pool, "other.start", second)
        .await
        .expect(201);
    at(&now, START_MS + 2 * WAIT_MS);
    let finish = kit_entry(
        &pool,
        &pool.recovery,
        5,
        Kind::RecoverComplete,
        &remove_payload(&other.id),
    );
    h.write_recovery(&pool, "other.complete", finish)
        .await
        .expect(201);
    h.sign_in(&pool.id, &other)
        .await
        .expect_error(401, "signature_invalid");
}

/// A member that wrote while a recovery waited was there to veto it, so the
/// server's clock alone admits nothing, as on the clients. A countersign by
/// an active member of this recovery's start does.
#[tokio::test]
async fn a_member_write_in_the_window_leaves_the_recovery_to_a_countersign() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start.clone())
        .await
        .expect(201);
    at(&now, START_MS + 1000);
    h.write_segment(&pool, &bob_token, &bob, 0, &[])
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let bare = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &remove_payload(&lost.id),
    );
    h.write_recovery(&pool, "lost.complete", bare)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");

    let message = recover_attest_message(&pool.app, &pool.id, &lost.id, &sha512(&start)).unwrap();
    let forged = sign_p1(&lost.key, &message);
    let by_lost = kit_entry(
        &pool,
        &pool.recovery,
        3,
        Kind::RecoverComplete,
        &fields(&[lost.id.as_bytes(), bob.id.as_bytes(), &forged]),
    );
    h.write_recovery(&pool, "forged.complete", by_lost)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");

    let countersign = sign_p1(&bob.key, &message);
    let signed = kit_entry(
        &pool,
        &pool.recovery,
        4,
        Kind::RecoverComplete,
        &fields(&[lost.id.as_bytes(), bob.id.as_bytes(), &countersign]),
    );
    h.write_recovery(&pool, "signed.complete", signed)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost).await.expect(200);
}

/// The kit's own row is active on the server, but the kit is the party that
/// waits: its signature over the start is no member's countersign.
#[tokio::test]
async fn the_kit_cannot_countersign_its_own_contested_recovery() {
    let (h, now) = timed().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_member(&h, &pool, 1, &bob).await;
    h.kit_session(&pool).await;
    let lost = Dev::new();
    let start = kit_entry(
        &pool,
        &pool.recovery,
        1,
        Kind::RecoverStart,
        &device_payload(&lost),
    );
    h.write_recovery(&pool, "lost.start", start.clone())
        .await
        .expect(201);
    at(&now, START_MS + 1000);
    h.write_segment(&pool, &bob_token, &bob, 0, &[])
        .await
        .expect(201);
    at(&now, START_MS + WAIT_MS);
    let message = recover_attest_message(&pool.app, &pool.id, &lost.id, &sha512(&start)).unwrap();
    let by_kit = sign_p1(&pool.recovery, &message);
    let complete = kit_entry(
        &pool,
        &pool.recovery,
        2,
        Kind::RecoverComplete,
        &fields(&[lost.id.as_bytes(), KIT_DEVICE.as_bytes(), &by_kit]),
    );
    h.write_recovery(&pool, "lost.complete", complete)
        .await
        .expect(201);
    h.sign_in(&pool.id, &lost)
        .await
        .expect_error(401, "signature_invalid");
}
