// SPDX-License-Identifier: AGPL-3.0-only
//! Record push and pull.

mod common;

use std::sync::Arc;

use axum::http::Method;
use common::*;
use kodsync::protocol::RECORD_MIN_BYTES;
use serde_json::{Value, json};

fn rec(id: &str, base_rev: i64, size: usize) -> Value {
    json!({"id": id, "baseRev": base_rev, "deleted": false, "data": data(size)})
}

fn records_uri(pool: &str) -> String {
    format!("/v1/pools/{pool}/records")
}

async fn pull(h: &Harness, pool: &Pool, query: &str) -> Value {
    let reply = h
        .get(
            &format!("{}?{query}", records_uri(&pool.id)),
            Some(&pool.token),
        )
        .await;
    reply.expect(200);
    reply.body
}

#[tokio::test]
async fn new_records_get_rev_one_and_rising_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (a, b) = (offer_id(), offer_id());
    let reply = h
        .push(
            &pool.id,
            &pool.token,
            json!([rec(&a, 0, RECORD_MIN_BYTES), rec(&b, 0, RECORD_MIN_BYTES)]),
        )
        .await;
    reply.expect(200);
    assert_eq!(
        reply.body["accepted"],
        json!([{"id": a, "rev": 1, "seq": 1}, {"id": b, "rev": 1, "seq": 2}])
    );
    assert_eq!(reply.body["conflicts"], json!([]));

    let pulled = pull(&h, &pool, "").await;
    assert_eq!(pulled["records"].as_array().unwrap().len(), 2);
    assert_eq!(
        pulled["records"][0],
        json!({"id": a, "rev": 1, "seq": 1, "deleted": false, "data": data(RECORD_MIN_BYTES)})
    );
    assert_eq!(pulled["cursor"], 2);
    assert_eq!(pulled["more"], false);

    let info = h
        .get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await;
    assert_eq!(info.body["recordCount"], 2);
    assert_eq!(info.body["bytes"], 2 * RECORD_MIN_BYTES);
}

#[tokio::test]
async fn an_update_needs_the_current_rev_and_gets_a_new_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let id = offer_id();
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&id, 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    let updated = h
        .push(
            &pool.id,
            &pool.token,
            json!([rec(&id, 1, RECORD_MIN_BYTES)]),
        )
        .await;
    assert_eq!(
        updated.body["accepted"],
        json!([{"id": id, "rev": 2, "seq": 2}])
    );

    let pulled = pull(&h, &pool, "").await;
    assert_eq!(
        pulled["records"].as_array().unwrap().len(),
        1,
        "an update replaces the old seq"
    );
    assert_eq!(pulled["records"][0]["seq"], 2);
    let info = h
        .get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await;
    assert_eq!(
        (
            info.body["recordCount"].as_i64(),
            info.body["bytes"].as_i64()
        ),
        (Some(1), Some(RECORD_MIN_BYTES as i64))
    );
}

#[tokio::test]
async fn stale_and_impossible_base_revs_are_conflicts_with_the_current_record() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (existing, missing, fresh) = (offer_id(), offer_id(), offer_id());
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&existing, 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&existing, 1, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);

    let reply = h
        .push(
            &pool.id,
            &pool.token,
            json!([
                rec(&existing, 1, RECORD_MIN_BYTES),
                rec(&missing, 5, RECORD_MIN_BYTES),
                rec(&fresh, 0, RECORD_MIN_BYTES)
            ]),
        )
        .await;
    reply.expect(200);
    let conflicts = reply.body["conflicts"].as_array().unwrap();
    assert_eq!(conflicts.len(), 2);
    assert_eq!(conflicts[0]["id"], existing);
    assert_eq!(
        conflicts[0]["current"],
        json!({"id": existing, "rev": 2, "seq": 2, "deleted": false, "data": data(RECORD_MIN_BYTES)})
    );
    assert_eq!(conflicts[1], json!({"id": missing, "current": null}));
    let accepted: Vec<&str> = reply.body["accepted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert!(
        accepted.contains(&fresh.as_str()),
        "a conflict does not block the rest of the batch"
    );
    // Nothing of a conflicting record was written.
    assert_eq!(
        pull(&h, &pool, "").await["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["id"] == existing)
            .count(),
        1
    );
    assert_eq!(
        h.sql_i64("SELECT rev FROM records WHERE id = $1", &existing)
            .await,
        2
    );
}

#[tokio::test]
async fn baserev_zero_on_an_existing_record_is_a_conflict() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let id = offer_id();
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&id, 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    let reply = h
        .push(
            &pool.id,
            &pool.token,
            json!([rec(&id, 0, RECORD_MIN_BYTES)]),
        )
        .await;
    assert_eq!(reply.body["accepted"], json!([]));
    assert_eq!(reply.body["conflicts"][0]["current"]["rev"], 1);
}

#[tokio::test]
async fn a_tombstone_keeps_its_sealed_data() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let id = offer_id();
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&id, 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    let tomb =
        json!({"id": id, "baseRev": 1, "deleted": true, "data": envelope(2, RECORD_MIN_BYTES)});
    h.push(&pool.id, &pool.token, json!([tomb]))
        .await
        .expect(200);
    let pulled = pull(&h, &pool, "").await;
    assert_eq!(
        pulled["records"][0],
        json!({"id": id, "rev": 2, "seq": 2, "deleted": true, "data": envelope(2, RECORD_MIN_BYTES)})
    );
}

#[tokio::test]
async fn bad_batches_are_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let id = offer_id();

    let dup = h
        .push(
            &pool.id,
            &pool.token,
            json!([rec(&id, 0, RECORD_MIN_BYTES), rec(&id, 0, RECORD_MIN_BYTES)]),
        )
        .await;
    dup.expect_error(400, "invalid_request");
    assert_eq!(dup.body["error"]["field"], "records[1].id");
    h.push(&pool.id, &pool.token, json!([]))
        .await
        .expect_error(400, "invalid_request");
    h.push(
        &pool.id,
        &pool.token,
        json!([rec("short", 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect_error(400, "invalid_request");
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&id, -1, RECORD_MIN_BYTES)]),
    )
    .await
    .expect_error(400, "invalid_request");
    let bad_data = json!([{"id": id, "baseRev": 0, "deleted": false, "data": "not base64!"}]);
    h.push(&pool.id, &pool.token, bad_data)
        .await
        .expect_error(400, "invalid_request");

    let many: Vec<Value> = (0..201)
        .map(|_| rec(&offer_id(), 0, RECORD_MIN_BYTES))
        .collect();
    h.push(&pool.id, &pool.token, json!(many))
        .await
        .expect_error(413, "batch_too_large");
    let edge: Vec<Value> = (0..200)
        .map(|_| rec(&offer_id(), 0, RECORD_MIN_BYTES))
        .collect();
    h.push(&pool.id, &pool.token, json!(edge)).await.expect(200);
}

#[tokio::test]
async fn record_data_must_be_330_to_262144_bytes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&offer_id(), 0, RECORD_MIN_BYTES - 1)]),
    )
    .await
    .expect_error(400, "invalid_request");
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&offer_id(), 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    h.push(&pool.id, &pool.token, json!([rec(&offer_id(), 0, 262_144)]))
        .await
        .expect(200);
    let reply = h
        .push(&pool.id, &pool.token, json!([rec(&offer_id(), 0, 262_145)]))
        .await;
    reply.expect_error(413, "record_too_large");
}

#[tokio::test]
async fn the_protocol_header_must_match_the_pool() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let body = json!({"records": [rec(&offer_id(), 0, RECORD_MIN_BYTES)]});
    let uri = records_uri(&pool.id);
    let send = |headers: &'static [(&'static str, &'static str)]| {
        h.send(
            Method::POST,
            &uri,
            Some(&pool.token),
            headers,
            Some(body.clone()),
        )
    };
    send(&[]).await.expect_error(400, "invalid_request");
    send(&[("Kodsync-Protocol", "one")])
        .await
        .expect_error(400, "invalid_request");
    let reply = send(&[("Kodsync-Protocol", "1")]).await;
    reply.expect_error(409, "protocol_mismatch");
    assert_eq!(reply.body["error"]["poolProtocol"], 2);
    send(&[("Kodsync-Protocol", "2")]).await.expect(200);
}

#[tokio::test]
async fn a_device_that_cannot_speak_the_pool_protocol_cannot_use_records() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    sqlx::query("UPDATE devices SET protocol_min = 1, protocol_max = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    let pushed = h
        .push(
            &pool.id,
            &pool.token,
            json!([rec(&offer_id(), 0, RECORD_MIN_BYTES)]),
        )
        .await;
    pushed.expect_error(426, "protocol_unsupported");
    assert_eq!(pushed.body["error"]["poolProtocol"], 2);
    assert_eq!(pushed.body["error"]["serverMin"], 2);
    assert_eq!(pushed.body["error"]["serverMax"], 2);
    h.get(&records_uri(&pool.id), Some(&pool.token))
        .await
        .expect_error(426, "protocol_unsupported");
    // Pool info and sessions stay open so the app can say what is wrong.
    h.get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await
        .expect(200);
    h.sign_in(&pool.id, &pool.owner).await.expect(200);
}

#[tokio::test]
async fn the_record_routes_need_a_token_for_the_pool() {
    let h = Harness::new().await;
    let a = h.create_pool("notes").await;
    let b = h.create_pool("notes").await;
    h.get(&records_uri(&a.id), None)
        .await
        .expect_error(401, "token_invalid");
    h.get(&records_uri(&a.id), Some(&b.token))
        .await
        .expect_error(403, "pool_mismatch");
    h.push(
        &a.id,
        &b.token,
        json!([rec(&offer_id(), 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect_error(403, "pool_mismatch");
}

#[tokio::test]
async fn pull_pages_by_seq_with_a_cursor() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let batch: Vec<Value> = (0..5)
        .map(|_| rec(&offer_id(), 0, RECORD_MIN_BYTES))
        .collect();
    h.push(&pool.id, &pool.token, json!(batch))
        .await
        .expect(200);

    let first = pull(&h, &pool, "limit=2").await;
    assert_eq!(first["records"].as_array().unwrap().len(), 2);
    assert_eq!(
        (first["cursor"].as_i64(), first["more"].as_bool()),
        (Some(2), Some(true))
    );
    let second = pull(&h, &pool, "after=2&limit=2").await;
    assert_eq!(second["records"][0]["seq"], 3);
    assert_eq!(
        (second["cursor"].as_i64(), second["more"].as_bool()),
        (Some(4), Some(true))
    );
    let last = pull(&h, &pool, "after=4&limit=2").await;
    assert_eq!(last["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        (last["cursor"].as_i64(), last["more"].as_bool()),
        (Some(5), Some(false))
    );
    let exact = pull(&h, &pool, "after=3&limit=2").await;
    assert_eq!(exact["more"], false, "exactly a page is not more");
    let empty = pull(&h, &pool, "after=9").await;
    assert_eq!(
        (
            empty["records"].as_array().unwrap().len(),
            empty["cursor"].as_i64()
        ),
        (0, Some(9))
    );

    for bad in ["limit=0", "limit=1001", "limit=x", "after=-1"] {
        h.get(
            &format!("{}?{bad}", records_uri(&pool.id)),
            Some(&pool.token),
        )
        .await
        .expect_error(400, "invalid_request");
    }
}

#[tokio::test]
async fn quotas_refuse_the_whole_batch() {
    let h = Harness::with_config(|c| {
        c.pool_records = 3;
        c.pool_bytes = 100_000;
    })
    .await;
    let pool = h.create_pool("notes").await;
    let existing = offer_id();
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&existing, 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);

    // Too many records: the valid first record is not written either.
    let over = h
        .push(
            &pool.id,
            &pool.token,
            json!([
                rec(&offer_id(), 0, RECORD_MIN_BYTES),
                rec(&offer_id(), 0, RECORD_MIN_BYTES),
                rec(&offer_id(), 0, RECORD_MIN_BYTES)
            ]),
        )
        .await;
    over.expect_error(507, "quota_exceeded");
    assert_eq!(over.body["error"]["limit"], 3);
    assert_eq!(
        pull(&h, &pool, "").await["records"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// A batch that takes the pool past its byte limit is refused whole. At the
/// limit, replacing a record with one of the same size works, and so does
/// filling up to exactly the limit.
#[tokio::test]
async fn quotas_refuse_a_batch_past_the_byte_limit() {
    let h = Harness::with_config(|c| c.pool_bytes = 1_000).await;
    let pool = h.create_pool("notes").await;
    let existing = offer_id();
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&existing, 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    let big = h
        .push(&pool.id, &pool.token, json!([rec(&offer_id(), 0, 1_000)]))
        .await;
    big.expect_error(507, "quota_exceeded");
    assert_eq!(big.body["error"]["limit"], 1_000);

    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&existing, 1, RECORD_MIN_BYTES)]),
    )
    .await
    .expect(200);
    h.push(
        &pool.id,
        &pool.token,
        json!([
            rec(&offer_id(), 0, RECORD_MIN_BYTES),
            rec(&offer_id(), 0, RECORD_MIN_BYTES)
        ]),
    )
    .await
    .expect(200);
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&offer_id(), 0, RECORD_MIN_BYTES)]),
    )
    .await
    .expect_error(507, "quota_exceeded");
}

#[tokio::test]
async fn concurrent_pushes_never_share_a_seq() {
    let h = Arc::new(Harness::new().await);
    let pool = h.create_pool("notes").await;
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let (h, id, token) = (h.clone(), pool.id.clone(), pool.token.clone());
        tasks.push(tokio::spawn(async move {
            let reply = h
                .push(
                    &id,
                    &token,
                    json!([
                        rec(&offer_id(), 0, RECORD_MIN_BYTES),
                        rec(&offer_id(), 0, RECORD_MIN_BYTES)
                    ]),
                )
                .await;
            reply.expect(200);
            reply.body["accepted"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["seq"].as_i64().unwrap())
                .collect::<Vec<_>>()
        }));
    }
    let mut seqs = Vec::new();
    for task in tasks {
        seqs.extend(task.await.unwrap());
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=48).collect::<Vec<i64>>());
}

#[tokio::test]
async fn an_envelope_no_device_could_read_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let with = |version: u8, flags: u8, deleted: bool| {
        // At the minimum size, so the envelope is checked rather than the length.
        let mut bytes = vec![7u8; 140];
        bytes[0] = version;
        bytes[1] = flags;
        json!([{"id": offer_id(), "baseRev": 0, "deleted": deleted, "data": b64u(&bytes)}])
    };
    for (records, what) in [
        (with(2, 0, false), "a version that is not the pool's"),
        (with(1, 8, false), "a flag the protocol does not define"),
        (with(1, 0, true), "no tombstone flag on a deleted record"),
        (with(1, 2, false), "a tombstone flag on a live record"),
    ] {
        let reply = h.push(&pool.id, &pool.token, records).await;
        reply.expect_error(400, "invalid_request");
        assert_eq!(reply.body["error"]["field"], "records[0].data", "{what}");
    }
    let stored = h
        .sql_i64("SELECT COUNT(*) FROM records WHERE pool_id = $1", &pool.id)
        .await;
    assert_eq!(stored, 0, "nothing is written when a batch is refused");
}

#[tokio::test]
async fn the_high_sensitivity_flag_is_accepted() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut bytes = vec![7u8; RECORD_MIN_BYTES];
    bytes[0] = 2;
    bytes[1] = 4;
    bytes[2..6].copy_from_slice(&1u32.to_be_bytes());
    let records = json!([{"id": offer_id(), "baseRev": 0, "deleted": false, "data": b64u(&bytes)}]);
    h.push(&pool.id, &pool.token, records).await.expect(200);
}

#[tokio::test]
async fn records_under_an_epoch_the_pool_has_not_reached_are_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let sealed_under = |epoch: u32| {
        let mut bytes = vec![7u8; RECORD_MIN_BYTES];
        bytes[0] = 2;
        bytes[1] = 0;
        bytes[2..6].copy_from_slice(&epoch.to_be_bytes());
        json!({"id": offer_id(), "baseRev": 0, "deleted": false, "data": b64u(&bytes)})
    };
    let reply = h
        .push(&pool.id, &pool.token, json!([sealed_under(2)]))
        .await;
    reply.expect_error(409, "epoch_conflict");
    assert_eq!(reply.body["error"]["currentEpoch"], 1);
    h.push(&pool.id, &pool.token, json!([sealed_under(1)]))
        .await
        .expect(200);
}

// Stale writes return the stored copies, but a batch that would return more
// than the pull budget leaves the rest out: the client pushes them on its next
// sync. Without the budget a stale batch could return an unbounded reply.
#[tokio::test]
async fn stale_writes_stop_returning_copies_past_the_pull_budget() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    // Each stored copy is the largest record, so 34 of them pass the 8 MiB
    // budget. Two per push keep each request under the 1 MiB body limit.
    let ids: Vec<String> = (0..34).map(|_| offer_id()).collect();
    for pair in ids.chunks(2) {
        let batch: Vec<Value> = pair
            .iter()
            .map(|id| json!({"id": id, "baseRev": 0, "deleted": false, "data": data(262_144)}))
            .collect();
        h.push(&pool.id, &pool.token, json!(batch))
            .await
            .expect(200);
    }
    // Every record is stale (baseRev 0 on an existing record), so each one is a
    // conflict until the budget runs out.
    let stale: Vec<Value> = ids
        .iter()
        .map(|id| json!({"id": id, "baseRev": 0, "deleted": false, "data": data(RECORD_MIN_BYTES)}))
        .collect();
    let reply = h.push(&pool.id, &pool.token, json!(stale)).await;
    reply.expect(200);
    assert_eq!(reply.body["conflicts"].as_array().unwrap().len(), 32);
    assert_eq!(reply.body["accepted"], json!([]));
}

/// The envelope header is checked against the pool's protocol, its defined
/// flags, and the record's tombstone flag.
#[tokio::test]
async fn the_envelope_header_is_checked_against_the_pool() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let with_header = |version: u8, flags: u8| {
        let mut bytes = vec![7u8; RECORD_MIN_BYTES];
        bytes[0] = version;
        bytes[1] = flags;
        bytes[2..6].copy_from_slice(&1u32.to_be_bytes());
        b64u(&bytes)
    };
    for (version, flags, deleted) in [
        (1u8, 0u8, false),
        (2, 0x08, false),
        (2, 2, false),
        (2, 0, true),
    ] {
        h.push(
            &pool.id,
            &pool.token,
            json!([{"id": offer_id(), "baseRev": 0, "deleted": deleted, "data": with_header(version, flags)}]),
        )
        .await
        .expect_error(400, "invalid_request");
    }
}
