// SPDX-License-Identifier: AGPL-3.0-only
//! Work that runs on a timer. `sweep` takes `now` so tests can pass a later time.

use std::time::Duration;

use sqlx::Connection;

use crate::db::{Backend, Scope, begin_write};
use crate::error::ApiError;
use crate::protocol::{OFFER_KEEP_SECS, REMOVED_KEEP_DAYS};
use crate::state::AppState;

pub const INTERVAL: Duration = Duration::from_secs(10 * 60);

/// Rows one statement deletes. Each batch runs in its own short write
/// transaction, so a sweep never holds the write lock for long.
const BATCH: i64 = 5000;

/// Runs `sweep` every ten minutes, for the life of the process.
pub async fn run(state: AppState) {
    let mut ticker = tokio::time::interval(INTERVAL);
    // A sweep that overruns its interval is not followed by a burst of catch-up sweeps.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(cause) = sweep(&state, crate::now()).await {
            tracing::error!(?cause, "maintenance sweep failed");
        }
    }
}

/// Held for the length of a sweep on Postgres, so only one process sweeps a
/// round and the others skip it. Session-scoped: it ends with its connection.
pub const SWEEP_LOCK: i64 = 0x6b6f_6473_7765_6570;

/// The longest rate-limit window, a day (pool creation per day, rekeys per day). A
/// counter older than this has expired for every limiter, so it can be deleted.
const LONGEST_WINDOW_SECS: i64 = 86_400;

pub async fn sweep(state: &AppState, now: i64) -> Result<(), ApiError> {
    if state.backend == Backend::Sqlite {
        return sweep_all(state, now).await;
    }
    let mut conn = state.db.acquire().await?;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(SWEEP_LOCK)
        .fetch_one(&mut *conn)
        .await?;
    if !got {
        return Ok(());
    }
    let result = sweep_all(state, now).await;
    // Unlock explicitly: a dropped session keeps the lock until the server
    // notices the disconnect, and the next round would skip meanwhile. If the
    // unlock fails, the connection is closed instead of pooled, which ends
    // the session and its lock.
    let unlocked: Result<bool, _> = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
        .bind(SWEEP_LOCK)
        .fetch_one(&mut *conn)
        .await;
    if !matches!(unlocked, Ok(true)) {
        let _ = conn.detach().close().await;
    }
    result
}

async fn sweep_all(state: &AppState, now: i64) -> Result<(), ApiError> {
    // A collected or cancelled offer is already gone; an uncollected one lingers a day.
    purge_expired(state, "challenges", "challenge", now, "").await?;
    purge_expired(state, "sessions", "token_hash", now, "").await?;
    // A waiting offer is no use past its expiry, so it goes then. A welcomed or
    // collected one is kept a day more, for the device that is still reading it.
    purge_expired(state, "offers", "id", now, "AND state = 'waiting'").await?;
    purge_expired(state, "offer_files", "offer_id, name", now, "").await?;
    purge_expired(state, "offers", "id", now - OFFER_KEEP_SECS, "").await?;
    purge_expired(state, "presences", "id", now, "").await?;

    // An invite that nobody took up leaves a device the pool may have sealed
    // keys for, so the remaining members must rotate. Each pool's change is made
    // under that pool's lock, and re-checks the invite there: a device that
    // joined since the read is not invited any more and stays.
    let lapsed: Vec<(String, String)> = sqlx::query_as(
        "SELECT pool_id, id FROM devices WHERE status = 'invited' AND invite_expires_at <= $1",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    for (pool_id, device_id) in &lapsed {
        let mut tx = begin_write(state, Scope::Pool(pool_id)).await?;
        let deleted = sqlx::query(
            "DELETE FROM devices WHERE pool_id = $1 AND id = $2
             AND status = 'invited' AND invite_expires_at <= $3",
        )
        .bind(pool_id)
        .bind(device_id)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        // A device that joined since the read is still there, so its wraps stay
        // and the pool is not marked for rotation on its account.
        sqlx::query(
            "DELETE FROM wraps WHERE pool_id = $1 AND recipient = $2
             AND NOT EXISTS (SELECT 1 FROM devices WHERE pool_id = $1 AND id = $2)",
        )
        .bind(pool_id)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
        // A sweep that finds the invite already gone has marked the pool already.
        if deleted > 0 {
            sqlx::query(
                "UPDATE pools SET rotation_due = 1 WHERE id = $1
                 AND EXISTS (SELECT 1 FROM devices WHERE pool_id = $1 AND status IN ('active', 'invited'))",
            )
            .bind(pool_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
    }

    let mut tx = begin_write(state, Scope::Rows).await?;
    sqlx::query("DELETE FROM devices WHERE status = 'removed' AND removed_on <= $1")
        .bind(crate::day(now - REMOVED_KEEP_DAYS * 86_400))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    // A tombstone goes once every active device has read past it. A pool with
    // no active device keeps its tombstones: a recovering device may need them.
    let pools: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT pool_id FROM records WHERE deleted = 1")
            .fetch_all(&state.db)
            .await?;
    for pool_id in pools {
        purge_tombstones(state, &pool_id).await?;
    }

    if state.backend == Backend::Postgres {
        purge_rate_windows(state, now).await?;
    }
    Ok(())
}

/// Deletes rows of `table` whose `expires_at` is at or before `cutoff`, `BATCH`
/// at a time. Each batch is a separate transaction, and the loop ends on the
/// first short batch.
async fn purge_expired(
    state: &AppState,
    table: &str,
    key: &str,
    cutoff: i64,
    filter: &str,
) -> Result<(), ApiError> {
    // `table`, `key` and `filter` are fixed text above, never input from a client.
    let sql = format!(
        "DELETE FROM {table} WHERE ({key}) IN
         (SELECT {key} FROM {table} WHERE expires_at <= $1 {filter} LIMIT {BATCH})"
    );
    loop {
        let mut tx = begin_write(state, Scope::Rows).await?;
        let deleted = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(cutoff)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        if (deleted as i64) < BATCH {
            return Ok(());
        }
    }
}

/// Removes one pool's tombstones that every active device has read past, in
/// batches. The pool's counters drop by exactly what each batch removed.
async fn purge_tombstones(state: &AppState, pool_id: &str) -> Result<(), ApiError> {
    // Most pools with tombstones keep them, because a device has not read past
    // them yet. Checking first, without the pool's lock, spares those pools a
    // write transaction each round.
    let purgeable = sqlx::query(
        "SELECT 1 FROM records WHERE pool_id = $1 AND deleted = 1
         AND seq <= (SELECT MIN(read_seq) FROM devices WHERE pool_id = $2 AND status = 'active')
         LIMIT 1",
    )
    .bind(pool_id)
    .bind(pool_id)
    .fetch_optional(&state.db)
    .await?;
    if purgeable.is_none() {
        return Ok(());
    }
    loop {
        let mut tx = begin_write(state, Scope::Pool(pool_id)).await?;
        // A pool with no active device has no floor, so the subquery is NULL and
        // nothing matches: its tombstones stay.
        let removed: Vec<(i64,)> = sqlx::query_as(
            "DELETE FROM records WHERE (pool_id, id) IN
             (SELECT pool_id, id FROM records WHERE pool_id = $1 AND deleted = 1
              AND seq <= (SELECT MIN(read_seq) FROM devices WHERE pool_id = $2 AND status = 'active')
              LIMIT $3)
             RETURNING length(data)",
        )
        .bind(pool_id)
        .bind(pool_id)
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await?;
        if !removed.is_empty() {
            let bytes: i64 = removed.iter().map(|(len,)| len).sum();
            sqlx::query(
                "UPDATE pools SET record_count = record_count - $1, bytes = bytes - $2 WHERE id = $3",
            )
            .bind(removed.len() as i64)
            .bind(bytes)
            .bind(pool_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        if (removed.len() as i64) < BATCH {
            return Ok(());
        }
    }
}

/// Drops Postgres rate counters past the longest window. A dropped counter
/// starts again at its next request, exactly as an expired window does.
async fn purge_rate_windows(state: &AppState, now: i64) -> Result<(), ApiError> {
    loop {
        let mut tx = begin_write(state, Scope::Rows).await?;
        let deleted = sqlx::query(
            "DELETE FROM rate_windows WHERE (limiter, bucket) IN
             (SELECT limiter, bucket FROM rate_windows WHERE started_at <= $1 LIMIT $2)",
        )
        .bind(now - LONGEST_WINDOW_SECS)
        .bind(BATCH)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        if (deleted as i64) < BATCH {
            return Ok(());
        }
    }
}
