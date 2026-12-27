// SPDX-License-Identifier: AGPL-3.0-only
//! What holds only when several app instances share one Postgres database:
//! chain appends are race-free, rate limits count across instances, a change
//! on one instance wakes a stream on another, and a sweep runs in one process
//! at a time. Each test needs `KODSYNC_TEST_POSTGRES_URL`; without it the test
//! prints a skip line and passes, and `tool/test-postgres.sh` reports whether
//! the Postgres leg ran at all.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::http::Method;
use common::*;
use kodsync::maintenance::{SWEEP_LOCK, sweep};
use kodsync::now;
use kodsync::ratelimit::{Clock, RateLimiter};
use serde_json::json;
use sqlx::Connection;

/// Two app instances, each with its own state, hub and rate limiters, on one
/// fresh database. `None` when no Postgres server is configured.
async fn two_instances() -> Option<(Harness, Harness, Arc<TestDatabase>)> {
    let Some(server) = postgres_url() else {
        eprintln!("SKIP: KODSYNC_TEST_POSTGRES_URL is not set; a multi-instance test did not run");
        return None;
    };
    let db = TestDatabase::postgres_on(&server).await;
    let a = Harness::on(db.clone(), |_| {}).await;
    let b = Harness::on(db.clone(), |_| {}).await;
    Some((a, b, db))
}

/// Rate-limit rows key clients by an HMAC, so no row holds the address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limit_rows_never_hold_a_client_address() {
    let Some((a, _b, _db)) = two_instances().await else {
        return;
    };
    let reply = a
        .send(
            Method::POST,
            "/v1/challenges",
            None,
            &[("x-forwarded-for", "203.0.113.77")],
            Some(json!({})),
        )
        .await;
    reply.expect(201);
    let rows: Vec<String> = sqlx::query_scalar("SELECT limiter || ' ' || bucket FROM rate_windows")
        .fetch_all(&a.state.db)
        .await
        .unwrap();
    assert!(!rows.is_empty(), "the request was counted");
    for row in rows {
        assert!(!row.contains("203.0.113.77"), "row holds an address: {row}");
    }
}

/// Both instances see one client address, so they share one window of 60
/// challenges a minute. Counting per process would admit 70.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limits_count_requests_across_instances() {
    let Some((a, b, _db)) = two_instances().await else {
        return;
    };
    let from = [("x-forwarded-for", "203.0.113.50")];
    let mut admitted = 0;
    for i in 0..70 {
        let instance = if i % 2 == 0 { &a } else { &b };
        let reply = instance
            .send(Method::POST, "/v1/challenges", None, &from, Some(json!({})))
            .await;
        if reply.status.as_u16() == 201 {
            admitted += 1;
        } else {
            reply.expect_error(429, "rate_limited");
        }
    }
    assert_eq!(admitted, 60, "the window admits 60 across both instances");
}

/// A sweep that finds another process sweeping does nothing and reports
/// success; the round runs once that process lets go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_yields_to_a_sweep_already_running_elsewhere() {
    let Some((a, b, db)) = two_instances().await else {
        return;
    };
    a.challenge().await;
    // Advisory locks belong to one database, so the other process is on this one.
    let mut other = <sqlx::AnyConnection as Connection>::connect(db.url())
        .await
        .unwrap();
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(SWEEP_LOCK)
        .fetch_one(&mut other)
        .await
        .unwrap();
    assert!(got, "the test holds the sweep lock");

    // Well past the challenge's expiry, so only a real sweep removes it.
    sweep(&b.state, now() + 3600).await.unwrap();
    assert_eq!(challenges(&b).await, 1, "the sweep yielded");

    // Unlocked explicitly: on close the server frees the lock only once its
    // backend exits, after close returns, so the next sweep could still see it.
    let freed: bool = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
        .bind(SWEEP_LOCK)
        .fetch_one(&mut other)
        .await
        .unwrap();
    assert!(freed, "the test let go of the sweep lock");
    other.close().await.unwrap();
    sweep(&b.state, now() + 3600).await.unwrap();
    assert_eq!(
        challenges(&b).await,
        0,
        "the round runs once the lock is free"
    );
}

/// A finished sweep must free the lock before it returns. Dropping the session
/// leaves the lock held until the server notices, so the next round could skip.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_finished_sweep_frees_its_lock_at_once() {
    let Some((a, _b, db)) = two_instances().await else {
        return;
    };
    let mut other = <sqlx::AnyConnection as Connection>::connect(db.url())
        .await
        .unwrap();
    // The release race shows within a few hundred rounds; fewer let it pass.
    for _ in 0..500 {
        sweep(&a.state, now()).await.unwrap();
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(SWEEP_LOCK)
            .fetch_one(&mut other)
            .await
            .unwrap();
        assert!(got, "the sweep lock is free once the sweep returns");
        let _: bool = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
            .bind(SWEEP_LOCK)
            .fetch_one(&mut other)
            .await
            .unwrap();
    }
    other.close().await.unwrap();
}

/// A shared window admits its limit, refuses the next request with the seconds
/// left, and starts again once the window has run out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_window_restarts_once_it_has_run_out() {
    let Some((_a, _b, db)) = two_instances().await else {
        return;
    };
    let clock_secs = Arc::new(AtomicU64::new(1_000));
    let reading = Arc::clone(&clock_secs);
    let clock: Clock = Arc::new(move || Duration::from_secs(reading.load(Ordering::SeqCst)));
    let pool = sqlx::AnyPool::connect(db.url()).await.unwrap();
    let limiter = RateLimiter::shared(
        "probe",
        pool,
        b"test secret".to_vec(),
        2,
        Duration::from_secs(60),
    )
    .with_clock(clock);
    assert!(limiter.check("client").await.is_ok());
    assert!(limiter.check("client").await.is_ok());
    let refused = limiter.check("client").await.unwrap_err();
    assert_eq!(refused.retry_after, Some(61), "60 seconds left, plus one");
    assert!(limiter.check("other").await.is_ok(), "keys count apart");

    clock_secs.store(1_060, Ordering::SeqCst);
    assert!(limiter.check("client").await.is_ok(), "a new window opened");
}

/// A sweep drops rate counters past the longest window and keeps the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_drops_rate_counters_past_the_longest_window() {
    let Some((a, _b, _db)) = two_instances().await else {
        return;
    };
    let t = now();
    sqlx::query(
        "INSERT INTO rate_windows (limiter, bucket, started_at, hits)
         VALUES ('probe', 'old', $1, 1), ('probe', 'live', $2, 1)",
    )
    .bind(t - 2 * 86_400)
    .bind(t)
    .execute(&a.state.db)
    .await
    .unwrap();
    sweep(&a.state, t).await.unwrap();
    let left: Vec<String> =
        sqlx::query_scalar("SELECT bucket FROM rate_windows WHERE limiter = 'probe'")
            .fetch_all(&a.state.db)
            .await
            .unwrap();
    assert_eq!(left, vec!["live".to_owned()]);
}

async fn challenges(h: &Harness) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM challenges")
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

/// A sweep whose lock session dies mid-round still finishes, and the next round runs: the dead
/// session is closed rather than pooled, and the lock went with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_that_loses_its_lock_session_still_finishes_and_the_next_round_runs() {
    let Some((a, _b, db)) = two_instances().await else {
        return;
    };
    let mut control = <sqlx::AnyConnection as Connection>::connect(db.url())
        .await
        .unwrap();
    sqlx::query("BEGIN").execute(&mut control).await.unwrap();
    sqlx::query("LOCK TABLE challenges IN ACCESS EXCLUSIVE MODE")
        .execute(&mut control)
        .await
        .unwrap();
    let state = a.state.clone();
    let sweeping = tokio::spawn(async move { sweep(&state, now()).await });
    // The sweep holds its lock on one connection while its work waits on the table on another.
    // Losing the lock holder makes the unlock fail, and the round must still finish.
    let mut killed = 0;
    for _ in 0..200 {
        killed = sqlx::query(
            "SELECT pg_terminate_backend(l.pid) FROM pg_locks l
             JOIN pg_database d ON d.oid = l.database
             WHERE l.locktype = 'advisory' AND l.granted AND d.datname = current_database()",
        )
        .execute(&mut control)
        .await
        .unwrap()
        .rows_affected();
        if killed > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(killed > 0, "the sweep held its lock");
    sqlx::query("ROLLBACK").execute(&mut control).await.unwrap();
    sweeping.await.unwrap().unwrap();
    sweep(&a.state, now()).await.unwrap();
}

/// A day-long counter survives a sweep until its day is up: a sweep that drops
/// it after an hour would reset the daily limits on Postgres.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sweep_keeps_a_daily_counter_for_its_whole_day() {
    let Some((a, _b, _db)) = two_instances().await else {
        return;
    };
    let t = now();
    sqlx::query(
        "INSERT INTO rate_windows (limiter, bucket, started_at, hits)
         VALUES ('probe_day', 'kept', $1, 1)",
    )
    .bind(t - 7200)
    .execute(&a.state.db)
    .await
    .unwrap();
    sweep(&a.state, t).await.unwrap();
    let left: Vec<String> =
        sqlx::query_scalar("SELECT bucket FROM rate_windows WHERE limiter = 'probe_day'")
            .fetch_all(&a.state.db)
            .await
            .unwrap();
    assert_eq!(left, vec!["kept".to_owned()]);
}

/// A shared window dated after the clock, because the wall clock stepped back
/// since it opened, restarts. Refusing until the clock caught up would lock the
/// client out for the whole step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_window_dated_after_a_clock_step_back_restarts() {
    let Some((_a, _b, db)) = two_instances().await else {
        return;
    };
    let clock_secs = Arc::new(AtomicU64::new(1_000));
    let reading = Arc::clone(&clock_secs);
    let clock: Clock = Arc::new(move || Duration::from_secs(reading.load(Ordering::SeqCst)));
    let pool = sqlx::AnyPool::connect(db.url()).await.unwrap();
    let limiter = RateLimiter::shared(
        "stepped",
        pool,
        b"test secret".to_vec(),
        1,
        Duration::from_secs(60),
    )
    .with_clock(clock);
    assert!(limiter.check("client").await.is_ok());
    assert!(limiter.check("client").await.is_err());
    clock_secs.store(500, Ordering::SeqCst);
    assert!(
        limiter.check("client").await.is_ok(),
        "a window dated after the clock restarts"
    );
}
