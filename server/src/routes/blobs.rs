// SPDX-License-Identifier: AGPL-3.0-only
//! Blob chunks: files too large for a record, stored as fixed-size sealed
//! chunks under a random blob id. The server never sees a key or a file size,
//! only the chunk count and the full size of each chunk.

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::cms;
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::protocol::{
    BLOB_CHUNK_BYTES, BLOB_MAX_CHUNKS, BLOB_SEALED_BYTES, DEPRECATIONS, check_not_retired,
};
use crate::routes::pools::fetch_pool;
use crate::routes::records::sent_protocol;
use crate::state::AppState;
use crate::wire::check_id22;

/// Every blob route: the token must belong to the pool in the path, the
/// device must speak the pool's protocol, and the blob id must be well formed.
fn check_route(auth: &Auth, pool_id: &str, blob_id: &str) -> Result<(), ApiError> {
    auth.for_pool(pool_id)?;
    auth.require_protocol_range()?;
    check_id22("blobId", blob_id)
}

/// Chunk numbers are canonical decimals, so `007` and `7` cannot name two rows.
fn chunk_number(text: &str) -> Result<i64, ApiError> {
    text.parse::<u32>()
        .ok()
        .filter(|n| *n < BLOB_MAX_CHUNKS && n.to_string() == text)
        .map(i64::from)
        .ok_or_else(|| {
            ApiError::invalid(
                "n",
                format!(
                    "A chunk number is a whole number from 0 to {}.",
                    BLOB_MAX_CHUNKS - 1
                ),
            )
        })
}

pub async fn put_chunk(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, blob_id, n)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, ApiError> {
    check_route(&auth, &pool_id, &blob_id)?;
    let index = chunk_number(&n)?;
    let sent = sent_protocol(&headers)?;

    // Read at most one chunk past the limit, so an oversized body is refused
    // before it is buffered. The limit is per route: the API-wide JSON limit
    // is far below one chunk.
    let data = axum::body::to_bytes(body, BLOB_SEALED_BYTES)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "chunk_too_large",
                "A chunk is a CMS envelope of at most 4198400 bytes.",
            )
        })?;
    // Every chunk carries a full block of content, the last one included: a
    // shorter one would tell the server how long the file is.
    if !cms::check_p3(&data, BLOB_CHUNK_BYTES) {
        return Err(ApiError::invalid(
            "body",
            "A chunk is a CMS envelope under a symmetric key, with 4194304 bytes of content.",
        ));
    }

    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    let protocol = pool.protocol as u16;
    if sent != protocol {
        return Err(ApiError::conflict(
            "protocol_mismatch",
            "The write is at a protocol the pool is not on.",
        )
        .with("poolProtocol", protocol));
    }
    check_not_retired(protocol, DEPRECATIONS, &crate::day(crate::now()))?;

    // A chunk is replaced in place, so a retried upload is harmless. Only the
    // growth counts against the quota.
    let old: Option<i64> = sqlx::query_scalar(
        "SELECT length(data) FROM blob_chunks WHERE pool_id = $1 AND blob_id = $2 AND idx = $3",
    )
    .bind(&pool_id)
    .bind(&blob_id)
    .bind(index)
    .fetch_optional(&mut *tx)
    .await?;
    let delta = data.len() as i64 - old.unwrap_or(0);
    if delta > 0 && pool.bytes + delta > state.config.pool_bytes {
        return Err(ApiError::pool_quota(state.config.pool_bytes));
    }

    sqlx::query(
        "INSERT INTO blob_chunks (pool_id, blob_id, idx, data) VALUES ($1, $2, $3, $4)
         ON CONFLICT (pool_id, blob_id, idx) DO UPDATE SET data = excluded.data",
    )
    .bind(&pool_id)
    .bind(&blob_id)
    .bind(index)
    .bind(data.as_ref())
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE pools SET bytes = bytes + $1, last_write_on = $2 WHERE id = $3")
        .bind(delta)
        .bind(crate::day(crate::now()))
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_chunk(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, blob_id, n)): Path<(String, String, String)>,
) -> Result<Response, ApiError> {
    check_route(&auth, &pool_id, &blob_id)?;
    let index = chunk_number(&n)?;
    let data: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT data FROM blob_chunks WHERE pool_id = $1 AND blob_id = $2 AND idx = $3",
    )
    .bind(&pool_id)
    .bind(&blob_id)
    .bind(index)
    .fetch_optional(&state.db)
    .await?;
    let data = data
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "chunk_not_found", "No such chunk."))?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

/// The chunk numbers the server holds for a blob. A resuming upload asks this
/// before sending, so it sends only the chunks that are missing.
pub async fn list_chunks(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, blob_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    check_route(&auth, &pool_id, &blob_id)?;
    let chunks: Vec<i64> = sqlx::query_scalar(
        "SELECT idx FROM blob_chunks WHERE pool_id = $1 AND blob_id = $2 ORDER BY idx",
    )
    .bind(&pool_id)
    .bind(&blob_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(json!({ "chunks": chunks })))
}

/// Idempotent: a blob that is already gone answers the same as one removed now.
pub async fn delete_blob(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, blob_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    check_route(&auth, &pool_id, &blob_id)?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let freed: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(length(data)), 0) AS BIGINT) FROM blob_chunks WHERE pool_id = $1 AND blob_id = $2",
    )
    .bind(&pool_id)
    .bind(&blob_id)
    .fetch_one(&mut *tx)
    .await?;
    if freed > 0 {
        sqlx::query("DELETE FROM blob_chunks WHERE pool_id = $1 AND blob_id = $2")
            .bind(&pool_id)
            .bind(&blob_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE pools SET bytes = bytes - $1, last_write_on = $2 WHERE id = $3")
            .bind(freed)
            .bind(crate::day(crate::now()))
            .bind(&pool_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
