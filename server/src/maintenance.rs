// SPDX-License-Identifier: AGPL-3.0-only
//! Work that runs on a timer. `sweep` takes `now` so tests can pass a later time.

use std::time::Duration;

use sqlx::Connection;

use crate::db::{Backend, Scope, begin_write};
use crate::error::ApiError;
use crate::protocol::REMOVED_KEEP_DAYS;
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

/// The longest rate-limit window, a day (pool creation per day). A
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
    // A challenge, a session and a presence are no use past their expiry.
    purge_expired(state, "challenges", "challenge", now).await?;
    purge_expired(state, "sessions", "token_hash", now).await?;
    purge_expired(state, "presences", "id", now).await?;
    // An offer's files expire together with its hello.
    purge_expired(state, "offer_files", "offer_id, name", now).await?;
    let mut tx = begin_write(state, Scope::Rows).await?;
    // A removed device keeps its row, and its slot under the device cap, while
    // it still holds bytes: dropping it would let adds and removals mint fresh
    // device budgets. Once a member deletes its files, the next sweep drops it.
    let gone = crate::day(now - REMOVED_KEEP_DAYS * 86_400);
    sqlx::query(
        "DELETE FROM device_bytes WHERE bytes = 0 AND (pool_id, device_id) IN
         (SELECT pool_id, id FROM devices WHERE status = 'removed' AND removed_on <= $1)",
    )
    .bind(&gone)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM devices WHERE status = 'removed' AND removed_on <= $1
         AND NOT EXISTS (SELECT 1 FROM device_bytes b
                         WHERE b.pool_id = devices.pool_id AND b.device_id = devices.id)",
    )
    .bind(&gone)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    purge_deleted_pools(state, now).await?;
    if state.backend == Backend::Postgres {
        purge_rate_windows(state, now).await?;
    }
    Ok(())
}

/// Deletes one pool row, and with it the pool's files, devices and keys, in a
/// transaction of its own. Returns whether a row went. An admin's delete and the
/// purge both delete this way: a pool's files cascade with it, and a batch of
/// pools would hold the pool locks of all of them at once.
pub async fn delete_pool_row(state: &AppState, pool_id: &str) -> Result<bool, ApiError> {
    let mut tx = begin_write(state, Scope::Pool(pool_id)).await?;
    let deleted = sqlx::query("DELETE FROM pools WHERE id = $1")
        .bind(pool_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(deleted > 0)
}

/// Purges a pool a delete entry ended, with its files, devices and keys, once
/// its keep window has passed. Its id stays retired, as an admin's delete
/// leaves it. One pool goes per transaction.
async fn purge_deleted_pools(state: &AppState, now: i64) -> Result<(), ApiError> {
    let gone = crate::day(now - REMOVED_KEEP_DAYS * 86_400);
    loop {
        let due: Option<String> =
            sqlx::query_scalar("SELECT id FROM pools WHERE deleted_on <= $1 LIMIT 1")
                .bind(&gone)
                .fetch_optional(&state.db)
                .await?;
        let Some(pool_id) = due else {
            return Ok(());
        };
        delete_pool_row(state, &pool_id).await?;
    }
}

/// Deletes rows of `table` whose `expires_at` is at or before `cutoff`, `BATCH`
/// at a time. Each batch is a separate transaction, and the loop ends on the
/// first short batch.
async fn purge_expired(
    state: &AppState,
    table: &str,
    key: &str,
    cutoff: i64,
) -> Result<(), ApiError> {
    // `table` and `key` are fixed text above, never input from a client.
    let sql = format!(
        "DELETE FROM {table} WHERE ({key}) IN
         (SELECT {key} FROM {table} WHERE expires_at <= $1 LIMIT {BATCH})"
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
