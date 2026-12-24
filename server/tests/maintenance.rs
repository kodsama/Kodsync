// SPDX-License-Identifier: AGPL-3.0-only
//! The sweep: expiries, lapsed invites and removed-device rows.

mod common;

use common::*;
use kodsync::db::Backend;
use kodsync::maintenance::{run, sweep};
use kodsync::now;
use std::time::Duration;

async fn count(h: &Harness, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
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

/// Postgres keeps rate counters in a table and the sweep drops the expired
/// ones, batch after batch, until none is left past the longest window.
#[tokio::test]
async fn a_sweep_drops_every_expired_rate_counter_on_postgres() {
    if backend_under_test() != Backend::Postgres {
        return;
    }
    let h = Harness::new().await;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
         INSERT INTO rate_windows (limiter, bucket, started_at, hits)
         SELECT 'test', 'b' || i, 0, 1 FROM n",
    )
    .execute(&h.state.db)
    .await
    .unwrap();
    sweep(&h.state, now()).await.unwrap();
    assert_eq!(count(&h, "SELECT COUNT(*) FROM rate_windows").await, 0);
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
