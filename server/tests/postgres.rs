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
use kodsync::protocol::RECORD_MIN_BYTES;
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

fn record(id: &str, base_rev: i64) -> serde_json::Value {
    json!({"id": id, "baseRev": base_rev, "deleted": false, "data": data(RECORD_MIN_BYTES)})
}

/// Two removals built against the same chain head, sent to two instances at
/// once. Only one may extend the head: the other must see `chain_conflict`,
/// never a server error from a duplicate sequence number.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_chain_appends_leave_one_winner_per_head() {
    let Some((a, b, _db)) = two_instances().await else {
        return;
    };
    let pool = a.create_pool("notes").await;
    for _round in 0..6 {
        let (x, y) = (Dev::new(), Dev::new());
        a.join(&pool, &x).await;
        a.join(&pool, &y).await;
        let body_x = a.remove_body(&pool, &pool.owner, &pool.owner, &x.id).await;
        let body_y = b.remove_body(&pool, &pool.owner, &pool.owner, &y.id).await;
        let uri_x = format!("/v1/pools/{}/devices/{}", pool.id, x.id);
        let uri_y = format!("/v1/pools/{}/devices/{}", pool.id, y.id);
        let (first, second) = tokio::join!(
            a.send(Method::DELETE, &uri_x, Some(&pool.token), &[], Some(body_x)),
            b.send(Method::DELETE, &uri_y, Some(&pool.token), &[], Some(body_y)),
        );
        let mut outcomes = [first.status.as_u16(), second.status.as_u16()];
        outcomes.sort_unstable();
        assert_eq!(
            outcomes,
            [204, 409],
            "one append wins, the other sees the new head: {:?} {:?}",
            first.body,
            second.body
        );
        let loser = if first.status.as_u16() == 409 {
            &first
        } else {
            &second
        };
        assert_eq!(loser.body["error"]["code"], "chain_conflict");
    }
}

/// A write transaction on one pool holds that pool's lock only. Writes to
/// another pool go through meanwhile; a write to the same pool waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_to_different_pools_run_in_parallel() {
    let Some((a, b, _db)) = two_instances().await else {
        return;
    };
    let busy = a.create_pool("notes").await;
    let other = a.create_pool("notes").await;
    let held = kodsync::db::begin_write(&a.state, kodsync::db::Scope::Pool(&busy.id))
        .await
        .unwrap();

    let elsewhere = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        b.push(&other.id, &other.token, json!([record(&offer_id(), 0)])),
    )
    .await
    .expect("a write to another pool does not wait for this pool's lock");
    elsewhere.expect(200);

    let same_pool = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        b.push(&busy.id, &busy.token, json!([record(&offer_id(), 0)])),
    )
    .await;
    assert!(
        same_pool.is_err(),
        "a write to the locked pool waits for it"
    );
    held.rollback().await.unwrap();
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

/// A record written through one instance wakes a stream open on the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_on_one_instance_reaches_a_stream_on_the_other() {
    let Some((a, b, _db)) = two_instances().await else {
        return;
    };
    let pool = a.create_pool("notes").await;
    b.push(&pool.id, &pool.token, json!([record(&offer_id(), 0)]))
        .await
        .expect(200);
    let mut feed = a.events(&pool.id, &pool.token).await;
    b.push(&pool.id, &pool.token, json!([record(&offer_id(), 0)]))
        .await
        .expect(200);
    assert_eq!(feed.next_data().await.unwrap(), json!({"seq": 2}));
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

/// A process that loses its LISTEN connection must tell its streams to resync,
/// since notices sent while it was away are gone. sqlx reconnects on its own,
/// so the relay has to notice the reconnect rather than wait for an error. A
/// change made after the reconnect must arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_resyncs_streams_when_its_listener_is_lost() {
    let Some((a, b, db)) = two_instances().await else {
        return;
    };
    let pool = a.create_pool("notes").await;
    let mut feed = a.events(&pool.id, &pool.token).await;
    let mut control = <sqlx::AnyConnection as Connection>::connect(db.url())
        .await
        .unwrap();
    let killed = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = current_database() AND query ILIKE 'LISTEN%'",
    )
    .execute(&mut control)
    .await
    .unwrap()
    .rows_affected();
    assert!(killed >= 1, "a LISTEN connection was there to lose");
    assert_eq!(feed.next_data().await.unwrap(), json!({"resync": true}));

    b.push(&pool.id, &pool.token, json!([record(&offer_id(), 0)]))
        .await
        .expect(200);
    assert_eq!(feed.next_data().await.unwrap(), json!({"seq": 1}));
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

/// A relay that cannot reach its database must not hold the server back past the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_never_listens_lets_the_server_start() {
    let Some((a, _b, _db)) = two_instances().await else {
        return;
    };
    let mut state = a.state.clone();
    let mut config = (*state.config).clone();
    config.database_url = "not a url".to_owned();
    state.config = Arc::new(config);
    kodsync::events::spawn_relay(&state).await;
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

/// A listener that cannot get its connection back tells its streams to resync, keeps retrying,
/// and delivers again once the database takes connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_keeps_retrying_while_the_database_refuses_connections() {
    let Some((a, b, db)) = two_instances().await else {
        return;
    };
    let pool = a.create_pool("notes").await;
    let mut feed = a.events(&pool.id, &pool.token).await;
    // A database cannot ban its own connections, so the control connection is on the server's.
    let mut control = <sqlx::AnyConnection as Connection>::connect(&postgres_url().unwrap())
        .await
        .unwrap();
    let mut inside = <sqlx::AnyConnection as Connection>::connect(db.url())
        .await
        .unwrap();
    let name: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&mut inside)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS false"
    )))
    .execute(&mut control)
    .await
    .unwrap();
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = $1 AND query ILIKE 'LISTEN%'",
    )
    .bind(&name)
    .execute(&mut control)
    .await
    .unwrap();
    assert_eq!(feed.next_data().await.unwrap(), json!({"resync": true}));
    // The relay has failed to reconnect at least once by now, so lift the ban.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER DATABASE \"{name}\" ALLOW_CONNECTIONS true"
    )))
    .execute(&mut control)
    .await
    .unwrap();
    // Let the next attempt succeed, then drop the resyncs the retries sent.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    while tokio::time::timeout(Duration::from_millis(500), feed.next_data())
        .await
        .is_ok()
    {}
    b.push(&pool.id, &pool.token, json!([record(&offer_id(), 0)]))
        .await
        .expect(200);
    assert_eq!(feed.next_data().await.unwrap(), json!({"seq": 1}));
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
