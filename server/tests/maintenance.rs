// SPDX-License-Identifier: AGPL-3.0-only
//! The sweep: expiries and tombstone collection.

mod common;

use common::*;
use kodsync::db::Backend;
use kodsync::maintenance::{run, sweep};
use kodsync::protocol::RECORD_MIN_BYTES;
use kodsync::{day, now};
use serde_json::{Value, json};
use std::time::Duration;

const DAY: i64 = 86_400;

fn rec(id: &str, base_rev: i64, deleted: bool) -> Value {
    let flags = if deleted { 2 } else { 0 };
    json!({"id": id, "baseRev": base_rev, "deleted": deleted, "data": envelope(flags, RECORD_MIN_BYTES)})
}

async fn pull_after(h: &Harness, pool: &str, token: &str, after: i64) {
    h.get(
        &format!("/v1/pools/{pool}/records?after={after}"),
        Some(token),
    )
    .await
    .expect(200);
}

async fn count(h: &Harness, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn expired_challenges_sessions_and_offers_go() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.challenge().await;
    h.put(
        &format!("/v1/offers/{}", offer_id()),
        None,
        json!({"app": "notes", "hello": b64u(b"x")}),
    )
    .await
    .expect(201);
    assert_eq!(
        (
            count(&h, "SELECT COUNT(*) FROM challenges").await,
            count(&h, "SELECT COUNT(*) FROM sessions").await
        ),
        (1, 1)
    );

    // Right now nothing has expired.
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(count(&h, "SELECT COUNT(*) FROM offers").await, 1);
    assert_eq!(count(&h, "SELECT COUNT(*) FROM sessions").await, 1);

    // Challenges (60 s) and sessions (1 h) are past their expiry. A waiting offer
    // (10 min) goes at its expiry; the rest of the offer lifetime is kept.
    sweep(&h.state, now() + 2 * 3600).await.unwrap();
    assert_eq!(count(&h, "SELECT COUNT(*) FROM challenges").await, 0);
    assert_eq!(count(&h, "SELECT COUNT(*) FROM sessions").await, 0);
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM offers").await,
        0,
        "a waiting offer goes at its expiry"
    );
    sweep(&h.state, now() + DAY + 3600).await.unwrap();
    assert_eq!(count(&h, "SELECT COUNT(*) FROM offers").await, 0);
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM pools").await,
        1,
        "the pool is not touched"
    );
    let _ = pool;
}

#[tokio::test]
async fn a_lapsed_invite_is_dropped_and_asks_for_a_rotation() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let invited = Dev::new();
    h.invite(&pool, &invited).await;

    sweep(&h.state, now()).await.unwrap();
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM devices WHERE id = $1", &invited.id)
            .await,
        1,
        "still inside the 15 minutes"
    );

    sweep(&h.state, now() + 16 * 60).await.unwrap();
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM devices WHERE id = $1", &invited.id)
            .await,
        0
    );
    assert_eq!(
        h.sql_i64("SELECT rotation_due FROM pools WHERE id = $1", &pool.id)
            .await,
        1
    );
    h.sign_in(&pool.id, &invited)
        .await
        .expect_error(401, "signature_invalid");
}

/// The sweep deletes the invite's row, so only the chain says whether the owner may still
/// remove it: once, to record the removal; never again.
#[tokio::test]
async fn a_lapsed_invite_may_be_removed_once_by_the_chain() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let invited = Dev::new();
    h.invite(&pool, &invited).await;
    sweep(&h.state, now() + 16 * 60).await.unwrap();

    let (seq, _) = h.head(&pool.id).await;
    h.remove(&pool, &invited.id).await.expect(204);
    assert_eq!(h.head(&pool.id).await.0, seq + 1, "the removal is recorded");
    h.remove(&pool, &invited.id)
        .await
        .expect_error(404, "device_not_found");
    assert_eq!(h.head(&pool.id).await.0, seq + 1, "no second entry");
}

#[tokio::test]
async fn removed_devices_are_kept_ninety_days() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.join(&pool, &device).await;
    h.remove(&pool, &device.id).await.expect(204);

    sweep(&h.state, now() + 80 * DAY).await.unwrap();
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM devices WHERE id = $1", &device.id)
            .await,
        1
    );
    sweep(&h.state, now() + 91 * DAY).await.unwrap();
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM devices WHERE id = $1", &device.id)
            .await,
        0
    );
    assert_eq!(day(now() + 91 * DAY).len(), 10);
}

#[tokio::test]
async fn tombstones_go_once_every_active_device_has_read_past_them() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let second = Dev::new();
    let second_token = h.join(&pool, &second).await;
    let (dead, alive) = (offer_id(), offer_id());
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&dead, 0, false), rec(&alive, 0, false)]),
    )
    .await
    .expect(200);
    h.push(&pool.id, &pool.token, json!([rec(&dead, 1, true)]))
        .await
        .expect(200); // seq 3
    let late = h
        .push(&pool.id, &pool.token, json!([rec(&offer_id(), 0, true)]))
        .await; // seq 4
    assert_eq!(late.body["accepted"][0]["seq"], 4);

    // A device that has not read yet keeps every tombstone.
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM records WHERE deleted = 1").await,
        2
    );

    pull_after(&h, &pool.id, &pool.token, 4).await;
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM records WHERE deleted = 1").await,
        2,
        "the second device still lags"
    );

    // An invited device does not hold tombstones back; an active one at seq 3 frees seq 3 only.
    let invited = Dev::new();
    h.invite(&pool, &invited).await;
    pull_after(&h, &pool.id, &second_token, 3).await;
    sweep(&h.state, now()).await.unwrap();
    let left: Vec<i64> = sqlx::query_scalar("SELECT seq FROM records WHERE deleted = 1")
        .fetch_all(&h.state.db)
        .await
        .unwrap();
    assert_eq!(left, [4]);
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM records WHERE deleted = 0").await,
        1,
        "live records stay"
    );

    pull_after(&h, &pool.id, &second_token, 4).await;
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM records WHERE deleted = 1").await,
        0
    );

    // The pool's counters follow the collection.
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
async fn read_position_never_moves_back() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    pull_after(&h, &pool.id, &pool.token, 9).await;
    pull_after(&h, &pool.id, &pool.token, 2).await;
    assert_eq!(
        h.sql_i64("SELECT read_seq FROM devices WHERE pool_id = $1", &pool.id)
            .await,
        9
    );
}

#[tokio::test]
async fn a_pool_with_no_active_device_keeps_its_tombstones() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.push(&pool.id, &pool.token, json!([rec(&offer_id(), 0, true)]))
        .await
        .expect(200);
    h.remove(&pool, &pool.owner.id).await.expect(204);
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(count(&h, "SELECT COUNT(*) FROM records").await, 1);
}

#[tokio::test]
async fn expiry_indexes_exist_for_the_sweep() {
    let h = Harness::new().await;
    for table in ["challenges", "sessions", "offers"] {
        let name = format!("{table}_by_expiry");
        let sql = match h.state.backend {
            Backend::Sqlite => {
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = $1"
            }
            Backend::Postgres => "SELECT COUNT(*) FROM pg_indexes WHERE indexname = $1",
        };
        assert_eq!(h.sql_i64(sql, &name).await, 1, "{name}");
    }
}

#[tokio::test]
async fn a_sweep_clears_more_than_one_batch_and_keeps_live_rows() {
    let h = Harness::new().await;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
         INSERT INTO challenges (challenge, expires_at) SELECT 'c' || i, 1 FROM n",
    )
    .execute(&h.state.db)
    .await
    .unwrap();
    h.challenge().await;
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(count(&h, "SELECT COUNT(*) FROM challenges").await, 1);
}

/// The timer, not a caller, runs the sweep: an expired challenge goes with no
/// request made.
#[tokio::test]
async fn the_timer_runs_a_sweep_on_its_own() {
    let h = Harness::new().await;
    h.challenge().await;
    sqlx::query("UPDATE challenges SET expires_at = 0")
        .execute(&h.state.db)
        .await
        .unwrap();
    let timer = tokio::spawn(run(h.state.clone()));
    let swept = tokio::time::timeout(Duration::from_secs(5), async {
        while count(&h, "SELECT COUNT(*) FROM challenges").await > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    timer.abort();
    assert!(swept.is_ok(), "the timer swept the expired challenge");
}

/// A failed sweep is logged and the timer keeps running: one bad round must not end
/// maintenance for the life of the process.
#[tokio::test]
async fn a_failed_sweep_does_not_stop_the_timer() {
    let h = Harness::new().await;
    sqlx::query("ALTER TABLE challenges RENAME TO challenges_away")
        .execute(&h.state.db)
        .await
        .unwrap();
    assert!(sweep(&h.state, now()).await.is_err());
    let timer = tokio::spawn(run(h.state.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let alive = !timer.is_finished();
    timer.abort();
    assert!(alive, "the timer survived the failed first round");
}

/// More tombstones than one batch: every batch runs, the live row stays, and
/// the pool's counters drop by exactly what was removed.
#[tokio::test]
async fn tombstones_past_one_batch_are_all_removed() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut tx = h.state.db.begin().await.unwrap();
    for seq in 1..=5_001_i64 {
        sqlx::query(
            "INSERT INTO records (pool_id, id, rev, seq, deleted, data) VALUES ($1, $2, 1, $3, 1, $4)",
        )
        .bind(&pool.id)
        .bind(format!("gone{seq}"))
        .bind(seq)
        .bind(vec![0u8])
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO records (pool_id, id, rev, seq, deleted, data) VALUES ($1, 'live', 1, 5002, 0, $2)",
    )
    .bind(&pool.id)
    .bind(vec![0u8])
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("UPDATE pools SET record_count = 5002, bytes = 5002 WHERE id = $1")
        .bind(&pool.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE devices SET read_seq = 5001 WHERE pool_id = $1 AND status = 'active'")
        .bind(&pool.id)
        .execute(&h.state.db)
        .await
        .unwrap();

    sweep(&h.state, now()).await.unwrap();

    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM records WHERE deleted = 1").await,
        0,
        "every tombstone read past is gone"
    );
    assert_eq!(count(&h, "SELECT COUNT(*) FROM records").await, 1);
    let counted: i64 = sqlx::query_scalar("SELECT record_count FROM pools WHERE id = $1")
        .bind(&pool.id)
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(counted, 1, "the pool counts only the live record");
}

/// A sweep that fails is logged and the timer lives on to try again.
#[tokio::test]
async fn a_failing_sweep_does_not_stop_the_timer() {
    let h = Harness::new().await;
    sqlx::query("DROP TABLE challenges")
        .execute(&h.state.db)
        .await
        .unwrap();
    assert!(sweep(&h.state, now()).await.is_err());
    let timer = tokio::spawn(run(h.state.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!timer.is_finished());
    timer.abort();
}

/// A waiting offer goes at its expiry. One a device has welcomed stays a day
/// more, for the device that is still reading it.
#[tokio::test]
async fn a_waiting_offer_goes_at_expiry_and_a_welcomed_one_stays_a_day() {
    let h = Harness::new().await;
    for id in [offer_id(), offer_id()] {
        h.put(
            &format!("/v1/offers/{id}"),
            None,
            json!({"app": "notes", "hello": b64u(b"x")}),
        )
        .await
        .expect(201);
    }
    sqlx::query("UPDATE offers SET expires_at = $1 - 1, state = CASE WHEN id = (SELECT MIN(id) FROM offers) THEN 'welcomed' ELSE 'waiting' END")
        .bind(now())
        .execute(&h.state.db)
        .await
        .unwrap();
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM offers WHERE state = 'waiting'").await,
        0
    );
    assert_eq!(count(&h, "SELECT COUNT(*) FROM offers").await, 1);
}
