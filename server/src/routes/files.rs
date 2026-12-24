// SPDX-License-Identifier: AGPL-3.0-only
//! A feed pool's files: the server as one route among a pool's routes. It
//! stores what members write, write-once, and reads back what they ask for.
//! It opens nothing. It checks only who may write: a segment goes into a
//! feed only when that feed's device signed it with its current key, whoever
//! relays it, and the chain entries in those feeds tell the server which
//! devices are members, so a removed device stops writing.

use std::collections::BTreeSet;

use axum::Json;
use axum::body::Body as RawBody;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{AnyConnection, FromRow};

use crate::auth::Auth;
use crate::chain::{self, Entry, KIT_ACTOR, Kind, Payload};
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::feed::{SEGMENT_MAX_BYTES, Segment, segment_seq};
use crate::protocol::{CHAIN_ENTRY_MAX_BYTES, DEPRECATIONS, check_not_retired};
use crate::routes::pools::{PoolRow, fetch_pool};
use crate::state::AppState;

/// The roots a pool's files live under. Anything else is refused.
const ROOTS: [&str; 6] = ["feeds", "wraps", "recover", "offers", "clock", "blobs"];
/// The roots whose files count against the writing device's budget. Any
/// member writes them, so one device could otherwise fill the pool's quota.
/// A feed is a device's own and every segment in it is signed, so it stays
/// under the pool quota alone.
const BUDGETED_ROOTS: [&str; 5] = ["wraps", "offers", "clock", "recover", "blobs"];
/// The shortest wait between a recovery's start and its complete. Clients hold
/// the same 72 hours (`kRecoveryMinWait` in `kodsync/lib/src/chain_state.dart`).
pub const RECOVERY_MIN_WAIT_MS: i64 = 72 * 60 * 60 * 1000;
const PATH_MAX_BYTES: usize = 512;
const PATH_DEPTH_MAX: usize = 6;
/// Every blob chunk is sealed padded to this size, the last one included, so
/// the server can check its envelope without opening it.
pub const BLOB_CHUNK_CONTENT_BYTES: usize = 4 * 1024 * 1024;

/// `blobs/<blobId>/<index>.chunk`, the only file a blob is made of.
fn is_blob_chunk(parts: &[&str]) -> bool {
    matches!(parts, ["blobs", _, name] if name.ends_with(".chunk"))
}

/// The least a file costs against the pool's bytes. Without it empty files
/// would be free, and one member could fill the store with rows.
pub const FILE_CHARGE_MIN: i64 = 1024;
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

/// The paths under `prefix`, which ends in `/`, as a half-open range. Every
/// path that starts with the prefix sorts from it up to the prefix with its
/// `/` read as `0`, so the primary key answers the range without a scan.
fn prefix_range(prefix: &str) -> (String, String) {
    let mut high = prefix.to_owned();
    high.pop();
    high.push('0');
    (prefix.to_owned(), high)
}

/// Charges a read to the reader's device, so one device cannot hold the
/// database connections with reads.
async fn charge_read(state: &AppState, auth: &Auth) -> Result<(), ApiError> {
    state
        .limits
        .device_reads
        .check(&format!("{}/{}", auth.pool_id, auth.device_id))
        .await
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
    charge_read(&state, &auth).await?;
    let prefix = format!("{}/", q.dir);
    let (low, high) = prefix_range(&prefix);
    let paths: Vec<String> = sqlx::query_scalar(
        "SELECT path FROM pool_files WHERE pool_id = $1 AND path >= $2 AND path < $3",
    )
    .bind(&pool_id)
    .bind(&low)
    .bind(&high)
    .fetch_all(&state.db)
    .await?;
    // A file `a` and a folder `a` can sit apart in path order, with `a-b`
    // between them, so names are gathered into a set rather than deduplicated
    // as they come.
    let names: BTreeSet<&str> = paths
        .iter()
        .filter_map(|p| p.strip_prefix(prefix.as_str())?.split('/').next())
        .collect();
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
    charge_read(&state, &auth).await?;
    let row: Option<(Vec<u8>, i64)> =
        sqlx::query_as("SELECT data, written_ms FROM pool_files WHERE pool_id = $1 AND path = $2")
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
    // A recovery file is a chain entry or a member's countersign, and neither
    // is longer than a chain entry may be.
    if parts[0] == "recover" && data.len() > CHAIN_ENTRY_MAX_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            "A recovery file is at most 20 KB.",
        ));
    }
    let now_ms = state.now_ms();
    // ML-DSA checks run before the write lock, against the keys a plain read
    // sees, so one large segment does not stall every writer of the pool.
    // Under the lock a key that changed meanwhile is checked again.
    // A path that holds a file answers 409 before any check: a device that
    // rekeyed republishes its old segments, which its new key did not sign.
    let checked = if parts[0] == "feeds" {
        let mut conn = state.db.acquire().await?;
        if file_held(&mut conn, &pool_id, &path).await? {
            return Err(file_exists());
        }
        let pool = fetch_pool(&mut conn, &pool_id).await?;
        Some(precheck_segment(&mut conn, &pool, &parts, &data).await?)
    } else {
        None
    };
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    check_not_retired(
        u16::try_from(pool.protocol).unwrap_or(u16::MAX),
        DEPRECATIONS,
        &crate::day(crate::now()),
    )?;
    if file_held(&mut tx, &pool_id, &path).await? {
        return Err(file_exists());
    }
    if let Some(checked) = checked {
        apply_segment(&mut tx, &pool, &data, checked, now_ms).await?;
    }
    if is_blob_chunk(&parts) && !crate::cms::check_p3(&data, BLOB_CHUNK_CONTENT_BYTES) {
        return Err(ApiError::invalid(
            "body",
            "A blob chunk is one P3 envelope of 4 MiB content.",
        ));
    }
    // A recovery's start and complete are kit-signed chain entries kept as
    // files: the start names the recovering device, the complete lets it in.
    if parts[0] == "recover"
        && parts
            .last()
            .is_some_and(|n| n.ends_with(".start") || n.ends_with(".complete"))
    {
        apply_entry(&mut tx, &pool, &data, None, now_ms, true).await?;
    }
    let size = (data.len() as i64).max(FILE_CHARGE_MIN);
    if pool.bytes + size > state.config.pool_bytes {
        return Err(ApiError::pool_quota(state.config.pool_bytes));
    }
    let charged_to = if BUDGETED_ROOTS.contains(&parts[0]) {
        auth.device_id.as_str()
    } else {
        ""
    };
    if !charged_to.is_empty() {
        let budget = device_budget(state.config.pool_bytes);
        let held = device_bytes(&mut tx, &pool_id, charged_to).await?;
        if held + size > budget {
            return Err(ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "device_quota_exceeded",
                "A device may hold half the pool's byte limit on shared paths.",
            )
            .with("limit", budget));
        }
        sqlx::query(
            "INSERT INTO device_bytes (pool_id, device_id, bytes) VALUES ($1, $2, $3)
             ON CONFLICT (pool_id, device_id) DO UPDATE SET bytes = device_bytes.bytes + excluded.bytes",
        )
        .bind(&pool_id)
        .bind(charged_to)
        .bind(size)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "INSERT INTO pool_files (pool_id, path, data, written_ms, charged_to)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&pool_id)
    .bind(&path)
    .bind(data.as_ref())
    .bind(now_ms)
    .bind(charged_to)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE pools SET bytes = bytes + $1, last_write_on = $2 WHERE id = $3")
        .bind(size)
        .bind(crate::day(crate::now()))
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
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
    // pool, removes another's, or the whole `feeds` folder with every feed.
    if parts[0] == "feeds" && parts.get(1).is_none_or(|d| *d != auth.device_id) {
        let owner = fetch_pool(&mut tx, &pool_id).await?.owner_id;
        if owner != auth.device_id {
            return Err(chain::not_permitted());
        }
    }
    let (low, high) = prefix_range(&format!("{path}/"));
    // What each file was charged, at least `FILE_CHARGE_MIN`, grouped by the
    // device it counts against.
    let charges: Vec<(String, i64)> = sqlx::query_as(
        "SELECT charged_to, CAST(SUM(CASE WHEN length(data) < 1024 THEN 1024 ELSE length(data) END)
         AS BIGINT) FROM pool_files
         WHERE pool_id = $1 AND (path = $2 OR (path >= $3 AND path < $4)) GROUP BY charged_to",
    )
    .bind(&pool_id)
    .bind(&path)
    .bind(&low)
    .bind(&high)
    .fetch_all(&mut *tx)
    .await?;
    let freed: i64 = charges.iter().map(|(_, bytes)| bytes).sum();
    sqlx::query(
        "DELETE FROM pool_files WHERE pool_id = $1 AND (path = $2 OR (path >= $3 AND path < $4))",
    )
    .bind(&pool_id)
    .bind(&path)
    .bind(&low)
    .bind(&high)
    .execute(&mut *tx)
    .await?;
    for (device, bytes) in charges.iter().filter(|(device, _)| !device.is_empty()) {
        sqlx::query(
            "UPDATE device_bytes SET bytes = CASE WHEN bytes < $1 THEN 0 ELSE bytes - $1 END
             WHERE pool_id = $2 AND device_id = $3",
        )
        .bind(bytes)
        .bind(&pool_id)
        .bind(device)
        .execute(&mut *tx)
        .await?;
    }
    // Files written before the minimum charge cost less than they now free.
    sqlx::query(
        "UPDATE pools SET bytes = CASE WHEN bytes < $1 THEN 0 ELSE bytes - $1 END WHERE id = $2",
    )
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
struct Checked {
    writer_key: Vec<u8>,
    /// For each chain entry, the key it verified under, if any.
    entry_keys: Vec<Option<Vec<u8>>>,
}

async fn precheck_segment(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    parts: &[&str],
    data: &[u8],
) -> Result<Checked, ApiError> {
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
    let writer_key = device_key(conn, &pool.id, writer)
        .await?
        .ok_or_else(chain::not_permitted)?;
    if !segment.verify(&writer_key) {
        return Err(invalid("the segment is not signed by its device"));
    }
    let mut entry_keys = Vec::new();
    for raw in segment.chain_entries() {
        let key = match Entry::parse(raw) {
            Ok(entry) => match entry_key(conn, pool, &entry).await? {
                Some(key) if chain::verify_entry(&entry, &pool.app, &pool.id, &key) => Some(key),
                _ => None,
            },
            Err(_) => None,
        };
        entry_keys.push(key);
    }
    Ok(Checked {
        writer_key,
        entry_keys,
    })
}

/// A segment checked before the write lock stands while its device holds the
/// key it was checked under. A key that changed since must sign it again, so
/// an old segment is never applied under a new key it does not carry.
fn still_signed(
    checked_key: &[u8],
    key: &[u8],
    verify: impl FnOnce(&[u8]) -> bool,
) -> Result<(), ApiError> {
    if key == checked_key || verify(key) {
        return Ok(());
    }
    Err(ApiError::invalid(
        "body",
        "the segment is not signed by its device",
    ))
}

async fn apply_segment(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    data: &[u8],
    checked: Checked,
    now_ms: i64,
) -> Result<(), ApiError> {
    let segment = Segment::parse(data).map_err(|why| ApiError::invalid("body", why))?;
    let key = device_key(conn, &pool.id, &segment.device_id)
        .await?
        .ok_or_else(chain::not_permitted)?;
    still_signed(&checked.writer_key, &key, |key| segment.verify(key))?;
    for (raw, verified) in segment.chain_entries().zip(checked.entry_keys) {
        apply_entry(conn, pool, raw, verified.as_deref(), now_ms, false).await?;
    }
    Ok(())
}

/// The bytes a device holds on the budgeted paths of a pool.
async fn device_bytes(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<i64, ApiError> {
    let held: Option<i64> =
        sqlx::query_scalar("SELECT bytes FROM device_bytes WHERE pool_id = $1 AND device_id = $2")
            .bind(pool_id)
            .bind(device_id)
            .fetch_optional(conn)
            .await?;
    Ok(held.unwrap_or(0))
}

/// What a device may hold on the budgeted paths of a pool. Half the pool's
/// byte limit, so no device can fill the pool alone while two can still share it.
fn device_budget(pool_bytes: i64) -> i64 {
    pool_bytes / 2
}

/// A recovery the pool has open: the recovering device's keys, and the store
/// time its start was filed at.
#[derive(FromRow)]
struct OpenRecovery {
    device_id: String,
    sign_pub: Vec<u8>,
    box_pub: Vec<u8>,
    started_ms: i64,
}

async fn open_recovery(
    conn: &mut AnyConnection,
    pool_id: &str,
) -> Result<Option<OpenRecovery>, ApiError> {
    Ok(sqlx::query_as(
        "SELECT device_id, sign_pub, box_pub, started_ms FROM recovering WHERE pool_id = $1",
    )
    .bind(pool_id)
    .fetch_optional(conn)
    .await?)
}

/// Closes the pool's open recovery and spends its kit: its words recover no
/// other device until a kit entry replaces them. A completed recovery and a
/// cancelled one both end this way.
async fn spend_kit(conn: &mut AnyConnection, pool_id: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM recovering WHERE pool_id = $1")
        .bind(pool_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE pools SET kit_spent = 1 WHERE id = $1")
        .bind(pool_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn file_held(conn: &mut AnyConnection, pool_id: &str, path: &str) -> Result<bool, ApiError> {
    let held: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM pool_files WHERE pool_id = $1 AND path = $2")
            .bind(pool_id)
            .bind(path)
            .fetch_optional(conn)
            .await?;
    Ok(held.is_some())
}

fn file_exists() -> ApiError {
    ApiError::conflict("file_exists", "The path holds a file.")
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

/// The key an entry must verify under. Recovery entries come from the kit
/// alone, and only the kit signs them. Every other entry comes from a device
/// the pool still holds.
async fn entry_key(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    entry: &Entry,
) -> Result<Option<Vec<u8>>, ApiError> {
    let recovery = matches!(entry.kind, Kind::RecoverStart | Kind::RecoverComplete);
    match (entry.actor == KIT_ACTOR, recovery) {
        (true, true) => Ok(Some(
            sqlx::query_scalar("SELECT recovery_sign_pub FROM pools WHERE id = $1")
                .bind(&pool.id)
                .fetch_one(&mut *conn)
                .await?,
        )),
        (false, false) => device_key(conn, &pool.id, &entry.actor).await,
        _ => Ok(None),
    }
}

/// Applies one chain entry to the devices the server lets write. Entries are
/// taken in any order and forks are not settled here: the devices decide the
/// chain. An entry that does not parse, verify or hold the authority its kind
/// needs changes nothing and is not an error: the segment is still stored, and
/// the devices judge the chain. `verified` is the key the entry already
/// verified under outside the lock; the check runs again only if that changed.
/// `anchored` is true when the entry arrives as a file under `recover/`: only
/// such a start counts, because its wait is timed from the file's store time.
pub(crate) async fn apply_entry(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    raw: &[u8],
    verified: Option<&[u8]>,
    now_ms: i64,
    anchored: bool,
) -> Result<(), ApiError> {
    let Ok(entry) = Entry::parse(raw) else {
        return Ok(());
    };
    let Ok(payload) = Payload::parse(entry.kind, &entry.payload) else {
        return Ok(());
    };
    let Some(key) = entry_key(conn, pool, &entry).await? else {
        return Ok(());
    };
    if verified != Some(key.as_slice()) && !chain::verify_entry(&entry, &pool.app, &pool.id, &key) {
        return Ok(());
    }
    let (owner, kit_seq, owner_seq, kit_spent): (String, i64, i64, i64) =
        sqlx::query_as("SELECT owner_id, kit_seq, owner_seq, kit_spent FROM pools WHERE id = $1")
            .bind(&pool.id)
            .fetch_one(&mut *conn)
            .await?;
    if !authorized(conn, pool, &entry, &owner, &payload).await? {
        return Ok(());
    }
    // A signed entry stays valid forever and snapshots carry old ones again:
    // an older kit or owner entry must not undo a later one.
    let seq = i64::try_from(entry.seq).unwrap_or(i64::MAX);
    match payload {
        Payload::Kit { .. } if seq <= kit_seq => return Ok(()),
        Payload::Owner { .. } if seq <= owner_seq => return Ok(()),
        _ => {}
    }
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
            // Refused while the kit is spent or another recovery is open: the
            // pool holds one recovery at a time, and a spent kit starts none.
            if anchored && kit_spent == 0 && open_recovery(conn, &pool.id).await?.is_none() {
                sqlx::query(
                    "INSERT INTO recovering (pool_id, device_id, sign_pub, box_pub, started_ms)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(&pool.id)
                .bind(&device_id)
                .bind(sign_pub)
                .bind(box_pub)
                .bind(now_ms)
                .execute(&mut *conn)
                .await?;
            }
        }
        Payload::RecoverCancel { device_id } => {
            if open_recovery(conn, &pool.id)
                .await?
                .is_some_and(|open| open.device_id == device_id)
            {
                spend_kit(conn, &pool.id).await?;
            }
        }
        Payload::RecoverComplete { device_id } => {
            // The wait runs from the start's store time to this complete's
            // application, so a complete filed early applies nothing.
            if let Some(open) = open_recovery(conn, &pool.id).await?
                && open.device_id == device_id
                && now_ms - open.started_ms >= RECOVERY_MIN_WAIT_MS
            {
                invite(
                    conn,
                    pool,
                    &open.device_id,
                    &open.sign_pub,
                    &open.box_pub,
                    now,
                )
                .await?;
                spend_kit(conn, &pool.id).await?;
                // The chain makes the recovered device the owner, since the
                // lost one may have been; the server follows, or it would
                // refuse that owner's kit, owner and delete-pool entries.
                sqlx::query("UPDATE pools SET owner_id = $1, owner_seq = $2 WHERE id = $3")
                    .bind(&open.device_id)
                    .bind(seq)
                    .bind(&pool.id)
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
            sqlx::query("UPDATE pools SET owner_id = $1, owner_seq = $2 WHERE id = $3")
                .bind(&device_id)
                .bind(seq)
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
                "UPDATE pools SET recovery_sign_pub = $1, recovery_box_pub = $2, kit_seq = $3,
                 kit_spent = 0 WHERE id = $4",
            )
            .bind(&sign_pub)
            .bind(&box_pub)
            .bind(seq)
            .bind(&pool.id)
            .execute(&mut *conn)
            .await?;
            // A recovery the old kit left open is void: its start was signed by
            // that kit, and no complete under the new kit may admit it.
            sqlx::query("DELETE FROM recovering WHERE pool_id = $1")
                .bind(&pool.id)
                .execute(&mut *conn)
                .await?;
            // The old kit's sessions end with it: its words no longer recover.
            sqlx::query(
                "UPDATE devices SET sign_pub = $1, box_pub = $2 WHERE pool_id = $3 AND id = $4",
            )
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
    }
    Ok(())
}

/// The authority each kind needs. Owner, kit and removal of another device
/// are the owner's alone; a device may remove itself, add a member, rekey
/// its own keys; recovery entries came from the kit already.
async fn authorized(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    entry: &Entry,
    owner: &str,
    payload: &Payload,
) -> Result<bool, ApiError> {
    let by_owner = entry.actor == owner;
    Ok(match payload {
        Payload::Add { .. } | Payload::Rekey { .. } => true,
        Payload::RecoverStart { .. } | Payload::RecoverComplete { .. } => true,
        // A member's cancel; `entry_key` already refused a removed or unknown actor.
        Payload::RecoverCancel { .. } => true,
        // The owner leaving with members left would strand the pool: nobody
        // could pass the owner check again. It transfers ownership first.
        Payload::Remove { device_id } if *device_id == owner => {
            by_owner && !others_live(conn, &pool.id, owner).await?
        }
        Payload::Remove { device_id } => by_owner || *device_id == entry.actor,
        Payload::Kit { .. } => by_owner,
        Payload::Owner { device_id } => {
            by_owner && device_id != owner && device_live(conn, &pool.id, device_id).await?
        }
    })
}

async fn device_live(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    Ok(device_key(conn, pool_id, device_id).await?.is_some())
}

/// Whether a device other than `owner` and the kit is still in the pool.
async fn others_live(
    conn: &mut AnyConnection,
    pool_id: &str,
    owner: &str,
) -> Result<bool, ApiError> {
    let other: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM devices WHERE pool_id = $1 AND id <> $2 AND id <> $3
         AND status <> 'removed' LIMIT 1",
    )
    .bind(pool_id)
    .bind(owner)
    .bind(KIT_DEVICE)
    .fetch_optional(conn)
    .await?;
    Ok(other.is_some())
}

/// Lets a device the chain admitted sign in: it is invited until its first
/// session makes it active. A removed id never comes back: its device row
/// goes after a while, but the removal stays, and an old signed add replayed
/// after that would otherwise let the device in again.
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
         SELECT $1, $2, 'invited', $3, $4, '', '', '', $5, $5, $6, $5, '', $6, 0, NULL, NULL
         WHERE NOT EXISTS (SELECT 1 FROM removals WHERE pool_id = $1 AND device_id = $2)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_segment_checked_under_the_key_the_device_still_holds_is_not_verified_again() {
        let stood = still_signed(b"key", b"key", |_| panic!("verified under the same key"));
        assert!(stood.is_ok());
    }

    #[test]
    fn a_segment_of_a_rekeyed_device_must_carry_the_new_key() {
        let refused = still_signed(b"old", b"new", |_| false).unwrap_err();
        assert_eq!(refused.code, "invalid_request");
        assert!(
            refused.message.contains("not signed by its device"),
            "{}",
            refused.message
        );
        assert!(still_signed(b"old", b"new", |_| true).is_ok());
    }
}
