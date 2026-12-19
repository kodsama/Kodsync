// SPDX-License-Identifier: AGPL-3.0-only
//! A feed pool's files: the server as one route among a pool's routes. It
//! stores what members write, write-once, and reads back what they ask for.
//! It opens nothing. It checks only who may write: a segment goes into a
//! feed only when that feed's device signed it with its current key, whoever
//! relays it, and the chain entries in those feeds tell the server which
//! devices are members, so a removed device stops writing.

use axum::Json;
use axum::body::Body as RawBody;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::AnyConnection;

use crate::auth::Auth;
use crate::chain::{self, Entry, KIT_ACTOR, Payload};
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::events::Notice;
use crate::feed::{SEGMENT_MAX_BYTES, Segment, segment_seq};
use crate::routes::pools::{PoolRow, fetch_pool};
use crate::state::AppState;

/// The roots a pool's files live under. Anything else is refused.
const ROOTS: [&str; 6] = ["feeds", "wraps", "recover", "offers", "clock", "blobs"];
const PATH_MAX_BYTES: usize = 512;
const PATH_DEPTH_MAX: usize = 6;
/// The device id a pool's recovery kit signs in as. Its key is the kit's sign
/// key; a recovering device uses it to read the pool and to write its
/// recovery files before it is a member. No device draws this id: theirs are
/// random.
pub const KIT_DEVICE: &str = "kodsyncRecoveryKitAAAA";

/// The header a read carries the store's write time in, in milliseconds.
pub const WRITTEN_HEADER: &str = "x-kodsync-written-ms";

fn bad_path() -> ApiError {
    ApiError::invalid("path", "A pool file path is a known root and safe names.")
}

/// Splits a relative path into safe names under a known root.
fn check_path(path: &str) -> Result<Vec<&str>, ApiError> {
    if path.is_empty() || path.len() > PATH_MAX_BYTES {
        return Err(bad_path());
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() > PATH_DEPTH_MAX || !ROOTS.contains(&parts[0]) {
        return Err(bad_path());
    }
    let safe = |p: &&str| {
        !p.is_empty()
            && *p != "."
            && *p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !parts.iter().all(safe) {
        return Err(bad_path());
    }
    Ok(parts)
}

#[derive(Deserialize)]
pub struct ListQuery {
    dir: String,
}

/// The names one level below `dir`, files and folders alike.
pub async fn list(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    check_path(&q.dir)?;
    let prefix = format!("{}/", q.dir);
    let paths: Vec<String> = sqlx::query_scalar(
        "SELECT path FROM pool_files WHERE pool_id = $1 AND substr(path, 1, $2) = $3 ORDER BY path",
    )
    .bind(&pool_id)
    .bind(prefix.len() as i64)
    .bind(&prefix)
    .fetch_all(&state.db)
    .await?;
    let mut names: Vec<&str> = paths
        .iter()
        .filter_map(|p| p[prefix.len()..].split('/').next())
        .collect();
    names.dedup();
    Ok(Json(json!({ "names": names })))
}

/// One file's bytes, with the store's write time.
pub async fn get(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, path)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    auth.for_pool(&pool_id)?;
    check_path(&path)?;
    let row: Option<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT data, written_ms FROM pool_files WHERE pool_id = $1 AND path = $2",
    )
    .bind(&pool_id)
    .bind(&path)
    .fetch_optional(&state.db)
    .await?;
    let Some((data, written_ms)) = row else {
        return Err(ApiError::not_found());
    };
    let mut response = data.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(WRITTEN_HEADER, HeaderValue::from(written_ms));
    Ok(response)
}

/// Writes a file once. `201` when written, `409` when the path holds a file
/// already, which the device then reads and compares, as with any folder.
pub async fn put(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, path)): Path<(String, String)>,
    body: RawBody,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let parts = check_path(&path)?;
    let data = axum::body::to_bytes(body, SEGMENT_MAX_BYTES)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "file_too_large",
                "A pool file is at most 8 MiB.",
            )
        })?;
    // The kit writes only what a recovery writes: its recovery files and the
    // probes that read the store's clock.
    if auth.device_id == KIT_DEVICE && !matches!(parts[0], "recover" | "clock") {
        return Err(chain::not_permitted());
    }
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    let held: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM pool_files WHERE pool_id = $1 AND path = $2")
            .bind(&pool_id)
            .bind(&path)
            .fetch_optional(&mut *tx)
            .await?;
    if held.is_some() {
        return Err(ApiError::conflict("file_exists", "The path holds a file."));
    }
    if parts[0] == "feeds" {
        check_segment(&mut tx, &pool, &parts, &data).await?;
    }
    // A recovery's start and complete are kit-signed chain entries kept as
    // files: the start names the recovering device, the complete lets it in.
    if parts[0] == "recover"
        && parts
            .last()
            .is_some_and(|n| n.ends_with(".start") || n.ends_with(".complete"))
    {
        apply_entry(&mut tx, &pool, &data).await?;
    }
    let size = data.len() as i64;
    if pool.bytes + size > state.config.pool_bytes {
        return Err(ApiError::pool_quota(state.config.pool_bytes));
    }
    sqlx::query(
        "INSERT INTO pool_files (pool_id, path, data, written_ms) VALUES ($1, $2, $3, $4)",
    )
    .bind(&pool_id)
    .bind(&path)
    .bind(data.as_ref())
    .bind(crate::now_ms())
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE pools SET bytes = bytes + $1, last_write_on = $2 WHERE id = $3")
        .bind(size)
        .bind(crate::day(crate::now()))
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state.hub.publish(&pool_id, Notice::Resync).await;
    Ok(StatusCode::CREATED)
}

/// Removes a file, or a folder with everything in it. A feed is removed by
/// its own device, or by the owner deleting the pool; other paths by any
/// member.
pub async fn delete(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, path)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let parts = check_path(&path)?;
    if auth.device_id == KIT_DEVICE && parts[0] != "clock" {
        return Err(chain::not_permitted());
    }
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    // A device removes its own feed's segments; only the owner, deleting the
    // pool, removes another's.
    if parts[0] == "feeds" && parts.get(1).is_some_and(|d| *d != auth.device_id) {
        let owner = fetch_pool(&mut tx, &pool_id).await?.owner_id;
        if owner != auth.device_id {
            return Err(chain::not_permitted());
        }
    }
    let prefix = format!("{path}/");
    let freed: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(length(data)), 0) AS BIGINT) FROM pool_files
         WHERE pool_id = $1 AND (path = $2 OR substr(path, 1, $3) = $4)",
    )
    .bind(&pool_id)
    .bind(&path)
    .bind(prefix.len() as i64)
    .bind(&prefix)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM pool_files WHERE pool_id = $1 AND (path = $2 OR substr(path, 1, $3) = $4)",
    )
    .bind(&pool_id)
    .bind(&path)
    .bind(prefix.len() as i64)
    .bind(&prefix)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE pools SET bytes = bytes - $1 WHERE id = $2")
        .bind(freed)
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A segment goes only into the feed of the device that signed it, under its
/// seq, signed with that device's current key. Any member may relay it: a
/// route that missed a segment gets it from whichever device holds it. Its
/// chain entries then update which devices the server lets write.
async fn check_segment(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    parts: &[&str],
    data: &[u8],
) -> Result<(), ApiError> {
    let invalid = |why: &'static str| ApiError::invalid("body", why);
    let [_, writer, name] = parts else {
        return Err(bad_path());
    };
    let writer = *writer;
    if writer == KIT_DEVICE {
        return Err(chain::not_permitted());
    }
    let seq = segment_seq(name).ok_or_else(bad_path)?;
    let segment = Segment::parse(data).map_err(invalid)?;
    if segment.app != pool.app
        || segment.pool_id != pool.id
        || segment.device_id != writer
        || segment.seq != seq
    {
        return Err(invalid("the segment names another pool, device or seq"));
    }
    let key = device_key(conn, &pool.id, writer)
        .await?
        .ok_or_else(chain::not_permitted)?;
    if !segment.verify(&key) {
        return Err(invalid("the segment is not signed by its device"));
    }
    for raw in segment.chain_entries() {
        apply_entry(conn, pool, raw).await?;
    }
    Ok(())
}

async fn device_key(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<Option<Vec<u8>>, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT sign_pub FROM devices WHERE pool_id = $1 AND id = $2 AND status <> 'removed'",
    )
    .bind(pool_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await?)
}

/// Applies one chain entry to the devices the server lets write. Entries are
/// taken in any order and forks are not settled here: the devices decide the
/// chain. An entry that does not parse or verify changes nothing.
async fn apply_entry(conn: &mut AnyConnection, pool: &PoolRow, raw: &[u8]) -> Result<(), ApiError> {
    let Ok(entry) = Entry::parse(raw) else {
        return Ok(());
    };
    let key = if entry.actor == KIT_ACTOR {
        Some(pool.recovery_sign_pub.clone())
    } else {
        device_key(conn, &pool.id, &entry.actor).await?
    };
    let Some(key) = key else { return Ok(()) };
    if !chain::verify_entry(&entry, &pool.app, &pool.id, &key) {
        return Ok(());
    }
    let Ok(payload) = Payload::parse(entry.kind, &entry.payload) else {
        return Ok(());
    };
    let now = crate::now();
    match payload {
        Payload::Add {
            device_id,
            sign_pub,
            box_pub,
        } => {
            invite(conn, pool, &device_id, &sign_pub, &box_pub, now).await?;
        }
        Payload::RecoverStart {
            device_id,
            sign_pub,
            box_pub,
        } => {
            sqlx::query(
                "INSERT INTO recovering (pool_id, device_id, sign_pub, box_pub)
                 VALUES ($1, $2, $3, $4) ON CONFLICT (pool_id, device_id) DO NOTHING",
            )
            .bind(&pool.id)
            .bind(&device_id)
            .bind(sign_pub)
            .bind(box_pub)
            .execute(&mut *conn)
            .await?;
        }
        Payload::RecoverComplete { device_id } => {
            let keys: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
                "SELECT sign_pub, box_pub FROM recovering WHERE pool_id = $1 AND device_id = $2",
            )
            .bind(&pool.id)
            .bind(&device_id)
            .fetch_optional(&mut *conn)
            .await?;
            if let Some((sign_pub, box_pub)) = keys {
                invite(conn, pool, &device_id, &sign_pub, &box_pub, now).await?;
                sqlx::query("DELETE FROM recovering WHERE pool_id = $1 AND device_id = $2")
                    .bind(&pool.id)
                    .bind(&device_id)
                    .execute(&mut *conn)
                    .await?;
            }
        }
        Payload::Remove { device_id } => {
            sqlx::query(
                "INSERT INTO removals (pool_id, device_id, entry) VALUES ($1, $2, $3)
                 ON CONFLICT (pool_id, device_id) DO NOTHING",
            )
            .bind(&pool.id)
            .bind(&device_id)
            .bind(raw)
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "UPDATE devices SET status = 'removed', removed_on = $1
                 WHERE pool_id = $2 AND id = $3",
            )
            .bind(crate::day(now))
            .bind(&pool.id)
            .bind(&device_id)
            .execute(&mut *conn)
            .await?;
            sqlx::query("DELETE FROM sessions WHERE pool_id = $1 AND device_id = $2")
                .bind(&pool.id)
                .bind(&device_id)
                .execute(&mut *conn)
                .await?;
        }
        Payload::Rekey {
            sign_pub, box_pub, ..
        } => {
            sqlx::query(
                "UPDATE devices SET sign_pub = $1, box_pub = $2 WHERE pool_id = $3 AND id = $4",
            )
            .bind(sign_pub)
            .bind(box_pub)
            .bind(&pool.id)
            .bind(&entry.actor)
            .execute(&mut *conn)
            .await?;
        }
        Payload::Owner { device_id } => {
            sqlx::query("UPDATE pools SET owner_id = $1 WHERE id = $2")
                .bind(&device_id)
                .bind(&pool.id)
                .execute(&mut *conn)
                .await?;
        }
        Payload::Kit {
            sign_pub,
            box_pub,
            kit_id,
            kit_package,
            ..
        } => {
            crate::routes::kits::replace(conn, &pool.id, &crate::wire::b64u(&kit_id), &kit_package)
                .await?;
            sqlx::query(
                "UPDATE pools SET recovery_sign_pub = $1, recovery_box_pub = $2 WHERE id = $3",
            )
            .bind(&sign_pub)
            .bind(&box_pub)
            .bind(&pool.id)
            .execute(&mut *conn)
            .await?;
            // The old kit's sessions end with it: its words no longer recover.
            sqlx::query("UPDATE devices SET sign_pub = $1, box_pub = $2 WHERE pool_id = $3 AND id = $4")
                .bind(sign_pub)
                .bind(box_pub)
                .bind(&pool.id)
                .bind(KIT_DEVICE)
                .execute(&mut *conn)
                .await?;
            sqlx::query("DELETE FROM sessions WHERE pool_id = $1 AND device_id = $2")
                .bind(&pool.id)
                .bind(KIT_DEVICE)
                .execute(&mut *conn)
                .await?;
        }
        _ => {}
    }
    Ok(())
}

/// Lets a device the chain admitted sign in: it is invited until its first
/// session makes it active.
async fn invite(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    device_id: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
    now: i64,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO devices
         (pool_id, id, status, sign_pub, box_pub, platform, client, library, protocol_min,
          protocol_max, joined_on, joined_protocol, joined_library, last_seen_on, read_seq,
          invite_expires_at, removed_on)
         VALUES ($1, $2, 'invited', $3, $4, '', '', '', $5, $5, $6, $5, '', $6, 0, NULL, NULL)
         ON CONFLICT (pool_id, id) DO NOTHING",
    )
    .bind(&pool.id)
    .bind(device_id)
    .bind(sign_pub)
    .bind(box_pub)
    .bind(pool.protocol)
    .bind(crate::day(now))
    .execute(conn)
    .await?;
    Ok(())
}
