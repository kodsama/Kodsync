// SPDX-License-Identifier: AGPL-3.0-only
//! The admin API and its one-page dashboard. Off (404) unless an admin token
//! is configured. Nothing here reads keys, only counts and versions.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use sqlx::FromRow;

use crate::auth::Admin;
use crate::db::Backend;
use crate::error::ApiError;
use crate::events::Notice;
use crate::routes::pools::{DeviceRow, fetch_pool};
use crate::routes::{protocol_range, server_version};
use crate::state::AppState;
use crate::wire::check_pool_id;

const PAGE: &str = include_str!("../admin/index.html");
const SCRIPT: &str = include_str!("../admin/app.js");

/// Inline CSS is the one inline thing; the script is served from /admin/app.js.
pub const ADMIN_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; \
     connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The shared WHERE of the list and its count; each filter is a pair of binds,
/// the second to test for NULL (no filter).
macro_rules! filter {
    () => {
        "(CAST($1 AS TEXT) IS NULL OR p.app = $2) AND (CAST($3 AS BIGINT) IS NULL OR p.protocol = $4)
         AND (CAST($5 AS TEXT) IS NULL OR CASE WHEN p.last_write_on >= p.last_session_on THEN p.last_write_on ELSE p.last_session_on END <= $6)"
    };
}

fn require_enabled(state: &AppState) -> Result<(), ApiError> {
    if state.config.admin_token_hash.is_some() {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

pub async fn page(State(state): State<AppState>) -> Result<Response, ApiError> {
    require_enabled(&state)?;
    Ok((
        [
            (CONTENT_TYPE, "text/html; charset=utf-8"),
            (CONTENT_SECURITY_POLICY, ADMIN_CSP),
            (CACHE_CONTROL, "no-store"),
        ],
        PAGE,
    )
        .into_response())
}

pub async fn script(State(state): State<AppState>) -> Result<Response, ApiError> {
    require_enabled(&state)?;
    Ok(([(CONTENT_TYPE, "text/javascript; charset=utf-8")], SCRIPT).into_response())
}

/// The later of a pool's last write and last session day.
const LAST_ACTIVE: &str = "CASE WHEN p.last_write_on >= p.last_session_on
    THEN p.last_write_on ELSE p.last_session_on END";

fn days_ago(days: i64) -> Result<String, ApiError> {
    let at = days
        .checked_mul(86_400)
        .and_then(|secs| crate::now().checked_sub(secs))
        .ok_or_else(|| ApiError::invalid("inactiveDays", "Must be a whole number of days."))?;
    Ok(crate::day(at))
}

pub async fn stats(State(state): State<AppState>, _admin: Admin) -> Result<Json<Value>, ApiError> {
    let db = &state.db;
    let (pools, records, bytes, rotation_due): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), CAST(COALESCE(SUM(record_count), 0) AS BIGINT),
                CAST(COALESCE(SUM(bytes), 0) AS BIGINT),
                CAST(COALESCE(SUM(rotation_due), 0) AS BIGINT) FROM pools",
    )
    .fetch_one(db)
    .await?;
    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE status != 'removed'")
        .fetch_one(db)
        .await?;
    let by_protocol: Vec<(i64, i64)> =
        sqlx::query_as("SELECT protocol, COUNT(*) FROM pools GROUP BY protocol ORDER BY protocol")
            .fetch_all(db)
            .await?;
    let by_app: Vec<(String, i64)> =
        sqlx::query_as("SELECT app, COUNT(*) FROM pools GROUP BY app ORDER BY app")
            .fetch_all(db)
            .await?;
    let by_library: Vec<(String, i64)> = sqlx::query_as(
        "SELECT library, COUNT(*) FROM devices WHERE status != 'removed' GROUP BY library ORDER BY library",
    )
    .fetch_all(db)
    .await?;
    let mut inactive = serde_json::Map::new();
    for (name, days) in [("d30", 30), ("d180", 180), ("d365", 365)] {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pools WHERE CASE WHEN last_write_on >= last_session_on
                THEN last_write_on ELSE last_session_on END <= $1",
        )
        .bind(days_ago(days)?)
        .fetch_one(db)
        .await?;
        inactive.insert(name.into(), json!(count));
    }
    let offers_open: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM offers WHERE expires_at > $1")
        .bind(crate::now())
        .fetch_one(db)
        .await?;
    Ok(Json(json!({
        "pools": pools,
        "devices": devices,
        "records": records,
        "bytes": bytes,
        "byProtocol": by_protocol.into_iter().map(|(p, n)| json!({"protocol": p, "pools": n})).collect::<Vec<_>>(),
        "byApp": by_app.into_iter().map(|(a, n)| json!({"app": a, "pools": n})).collect::<Vec<_>>(),
        "byLibrary": by_library.into_iter().map(|(l, n)| json!({"library": l, "devices": n})).collect::<Vec<_>>(),
        "inactive": inactive,
        "rotationDue": rotation_due,
        "offersOpen": offers_open,
        "server": server_version(),
        "protocol": protocol_range(),
    })))
}

#[derive(FromRow)]
struct PoolSummary {
    id: String,
    app: String,
    protocol: i64,
    created_on: String,
    last_activity: String,
    last_write_on: String,
    record_count: i64,
    bytes: i64,
    rotation_due: i64,
    devices: i64,
    min_protocol_max: Option<i64>,
    libraries: Option<String>,
}

pub async fn pools(
    State(state): State<AppState>,
    _admin: Admin,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let number = |name: &str| -> Result<Option<i64>, ApiError> {
        query
            .get(name)
            .map(|v| {
                v.parse::<i64>()
                    .ok()
                    .filter(|n| *n >= 0)
                    .ok_or_else(|| ApiError::invalid(name, "Must be a whole number, 0 or more."))
            })
            .transpose()
    };
    let app = query.get("app").filter(|a| !a.is_empty()).cloned();
    let protocol = number("protocol")?;
    let cutoff = number("inactiveDays")?.map(days_ago).transpose()?;
    let limit = number("limit")?.unwrap_or(100);
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::invalid("limit", "Must be 1 to 1000."));
    }
    let offset = number("offset")?.unwrap_or(0);
    let total: i64 = sqlx::query_scalar(concat!("SELECT COUNT(*) FROM pools p WHERE ", filter!()))
        .bind(&app)
        .bind(&app)
        .bind(protocol)
        .bind(protocol)
        .bind(&cutoff)
        .bind(&cutoff)
        .fetch_one(&state.db)
        .await?;
    // SQLite and Postgres spell the list of distinct values differently.
    let libraries = match state.backend {
        Backend::Sqlite => "group_concat(DISTINCT d.library)",
        Backend::Postgres => "string_agg(DISTINCT d.library, ',')",
    };
    let sql = format!(
        "SELECT p.id, p.app, p.protocol, p.created_on,
                {last_active} AS last_activity, p.last_write_on,
                p.record_count, p.bytes, p.rotation_due,
                (SELECT COUNT(*) FROM devices d WHERE d.pool_id = p.id AND d.status != 'removed') AS devices,
                (SELECT MIN(d.protocol_max) FROM devices d WHERE d.pool_id = p.id AND d.status != 'removed') AS min_protocol_max,
                (SELECT {libraries} FROM devices d WHERE d.pool_id = p.id AND d.status != 'removed') AS libraries
         FROM pools p WHERE {filter} ORDER BY last_activity, p.id LIMIT $7 OFFSET $8",
        filter = filter!(),
        last_active = LAST_ACTIVE,
    );
    let rows: Vec<PoolSummary> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&app)
        .bind(&app)
        .bind(protocol)
        .bind(protocol)
        .bind(&cutoff)
        .bind(&cutoff)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?;
    let pools: Vec<Value> = rows
        .into_iter()
        .map(|p| {
            let mut libraries: Vec<&str> = p
                .libraries
                .as_deref()
                .unwrap_or("")
                .split(',')
                .filter(|l| !l.is_empty())
                .collect();
            libraries.sort_unstable();
            json!({
                "poolId": p.id,
                "app": p.app,
                "protocol": p.protocol,
                "createdOn": p.created_on,
                "lastActivityOn": p.last_activity,
                "lastWriteOn": p.last_write_on,
                "devices": p.devices,
                "records": p.record_count,
                "bytes": p.bytes,
                "rotationDue": p.rotation_due != 0,
                "minProtocolMax": p.min_protocol_max,
                "libraries": libraries,
            })
        })
        .collect();
    Ok(Json(json!({ "pools": pools, "total": total })))
}

pub async fn pool(
    State(state): State<AppState>,
    _admin: Admin,
    Path(pool_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    check_pool_id("poolId", &pool_id)?;
    let mut conn = state.db.acquire().await?;
    let p = fetch_pool(&mut conn, &pool_id).await?;
    let devices: Vec<Value> = sqlx::query_as::<_, DeviceRow>(
        "SELECT * FROM devices WHERE pool_id = $1 ORDER BY joined_on, id",
    )
    .bind(&pool_id)
    .fetch_all(&mut *conn)
    .await?
    .iter()
    .map(|d| d.to_json(false))
    .collect();
    Ok(Json(json!({
        "poolId": p.id,
        "app": p.app,
        "protocol": p.protocol,
        "currentEpoch": p.current_epoch,
        "rotationDue": p.rotation_due != 0,
        "createdOn": p.created_on,
        "lastActivityOn": p.last_write_on.clone().max(p.last_session_on),
        "lastWriteOn": p.last_write_on,
        "recordCount": p.record_count,
        "bytes": p.bytes,
        "devices": devices,
    })))
}

pub async fn delete_pool(
    State(state): State<AppState>,
    _admin: Admin,
    Path(pool_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    check_pool_id("poolId", &pool_id)?;
    let deleted = sqlx::query("DELETE FROM pools WHERE id = $1")
        .bind(&pool_id)
        .execute(&state.db)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::pool_not_found());
    }
    state.hub.publish(&pool_id, Notice::Gone(None)).await;
    Ok(StatusCode::NO_CONTENT)
}
