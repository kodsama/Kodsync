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

use crate::auth::{Auth, sha512};
use crate::chain;
use crate::db::{Backend, Scope, begin_write};
use crate::error::ApiError;
use crate::feed::{SEGMENT_MAX_BYTES, Segment};
use crate::protocol::{CHAIN_ENTRY_MAX_BYTES, DEPRECATIONS, check_not_retired};
use crate::routes::membership::{Outcome, apply_entry, apply_segment, precheck_segment};
use crate::routes::pools::fetch_pool;
use crate::state::AppState;
use crate::wire;

/// The roots a pool's files live under. Anything else is refused.
const ROOTS: [&str; 6] = ["feeds", "wraps", "recover", "offers", "clock", "blobs"];
/// The shortest wait between a recovery's start and its complete. Clients hold
/// the same 72 hours (`kRecoveryMinWait` in `kodsync/lib/src/chain_state.dart`).
pub const RECOVERY_MIN_WAIT_MS: i64 = 72 * 60 * 60 * 1000;
const PATH_MAX_BYTES: usize = 512;
/// The bytes of a SHA-512 digest, which a recovery file names.
const HASH_BYTES: usize = 64;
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

pub(crate) fn bad_path() -> ApiError {
    ApiError::invalid("path", "A pool file path is a known root and safe names.")
}

/// The device names Windows reserves. It refuses a file of one of these names
/// whatever its extension, so a client on Windows could not keep such a file.
const WINDOWS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Whether Windows can hold `name` as a file: it may not end in a dot, which
/// also refuses `.` and `..`, and its stem may not be a reserved device name.
fn windows_holds(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default();
    !name.ends_with('.')
        && !WINDOWS_RESERVED
            .iter()
            .any(|r| r.eq_ignore_ascii_case(stem))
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
            && windows_holds(p)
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
    state.limits.device_reads.check(&read_key(auth)).await
}

fn read_key(auth: &Auth) -> String {
    format!("{}/{}", auth.pool_id, auth.device_id)
}

/// Charges a file's size to the reader's device. It runs before the file is
/// loaded, so a refused read costs the server a length and no file bytes.
async fn charge_bytes(state: &AppState, auth: &Auth, len: i64) -> Result<(), ApiError> {
    let kib = u32::try_from(len / 1024 + 1).unwrap_or(u32::MAX);
    state
        .limits
        .device_read_kib
        .check_n(&read_key(auth), kib)
        .await
}

/// The most names one listing returns. A folder past it answers
/// `413 listing_too_large`, so a listing's size is bounded by the server, not
/// by how many files a pool holds. Clients list one device's feed, whose names
/// grow by one a segment, far below this.
pub const LIST_NAMES_MAX: usize = 16_384;

/// The most files `recover/` may hold for the kit to add one. Half of what a
/// listing returns, so members can still list the folder the kit filled.
pub const KIT_RECOVER_FILES_MAX: usize = LIST_NAMES_MAX / 2;

/// The first path segment after the prefix of `len` bytes, computed in the
/// database so only names cross the wire. Paths are ASCII, as `check_path`
/// keeps them, so bytes and characters agree.
fn name_sql(backend: Backend, len: usize) -> String {
    let find = match backend {
        Backend::Postgres => "STRPOS",
        Backend::Sqlite => "INSTR",
    };
    let rest = format!("SUBSTR(path, {})", len + 1);
    format!(
        "CASE WHEN {find}({rest}, '/') = 0 THEN {rest} ELSE SUBSTR({rest}, 1, {find}({rest}, '/') - 1) END"
    )
}

/// The names one level below `dir`, files and folders alike. A file `a` and a
/// folder `a` are one name, which `DISTINCT` gives once.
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
    let distinct = format!(
        "SELECT DISTINCT {} AS name FROM pool_files WHERE pool_id = $1 AND {} LIMIT {}",
        name_sql(state.backend, prefix.len()),
        in_range(state.backend, 2, 3),
        LIST_NAMES_MAX + 1,
    );
    // A listing is up to 16384 names of up to 512 bytes. Its size is counted
    // and charged to the reader's byte budget first, as a file read is, so
    // repeated listings of a full folder cannot hold megabytes per call.
    let (count, bytes): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT CAST(COUNT(*) AS BIGINT), CAST(COALESCE(SUM(LENGTH(name)), 0) AS BIGINT) FROM ({distinct}) AS listed"
    )))
    .bind(&pool_id)
    .bind(&low)
    .bind(&high)
    .fetch_one(&state.db)
    .await?;
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "listing_too_large",
            "A folder lists at most 16384 names.",
        )
    };
    // Each name also costs its quotes and comma in the reply. A refused listing
    // pays too: its count scanned as many rows as a full one reads.
    charge_bytes(&state, &auth, bytes + 3 * count).await?;
    if count > LIST_NAMES_MAX as i64 {
        return Err(too_large());
    }
    let mut names: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(distinct))
        .bind(&pool_id)
        .bind(&low)
        .bind(&high)
        .fetch_all(&state.db)
        .await?;
    // Files written between the two reads may push it past the cap.
    if names.len() > LIST_NAMES_MAX {
        return Err(too_large());
    }
    names.sort();
    Ok(Json(json!({ "names": names })))
}

/// A recovery file's name says what it holds, so a member cannot write a name
/// a legitimate write needs. `<h>.start` and `<h>.complete` are the chain entry
/// whose SHA-512 is `<h>`. `<k>.attest.<device>.<h>` is a countersign that
/// `device` writes, whose SHA-512 is `<h>`, under the recovery `<k>`. Only the
/// countersigning member writes its own attest.
fn check_recover_name(name: &str, data: &[u8], writer: &str) -> Result<(), ApiError> {
    let digest = wire::b64u(&sha512(data));
    let refused = || {
        ApiError::invalid(
            "path",
            "A recovery file is named for its chain entry or its countersign.",
        )
    };
    if let Some(hash) = name
        .strip_suffix(".start")
        .or_else(|| name.strip_suffix(".complete"))
    {
        return if hash == digest {
            Ok(())
        } else {
            Err(refused())
        };
    }
    let (start, rest) = name.split_once(".attest.").ok_or_else(refused)?;
    let (device, hash) = rest.split_once('.').ok_or_else(refused)?;
    if device == writer
        && hash == digest
        && wire::decode_exact::<HASH_BYTES>("start", start).is_ok()
    {
        Ok(())
    } else {
        Err(refused())
    }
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
    let sized: Option<(i64, i64)> = sqlx::query_as(
        "SELECT CAST(LENGTH(data) AS BIGINT), written_ms FROM pool_files WHERE pool_id = $1 AND path = $2",
    )
    .bind(&pool_id)
    .bind(&path)
    .fetch_optional(&state.db)
    .await?;
    let Some((len, written_ms)) = sized else {
        return Err(ApiError::not_found());
    };
    charge_bytes(&state, &auth, len).await?;
    let data: Vec<u8> =
        sqlx::query_scalar("SELECT data FROM pool_files WHERE pool_id = $1 AND path = $2")
            .bind(&pool_id)
            .bind(&path)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(ApiError::not_found)?;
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
    if parts[0] == "recover" {
        let ["recover", name] = parts[..] else {
            return Err(bad_path());
        };
        check_recover_name(name, &data, &auth.device_id)?;
        // The kit is no member, so it countersigns nothing.
        if auth.device_id == KIT_DEVICE
            && !(name.ends_with(".start") || name.ends_with(".complete"))
        {
            return Err(chain::not_permitted());
        }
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
    // ML-DSA checks run before the write lock, against the keys a plain read
    // sees, so one large segment does not stall every writer of the pool.
    // Under the lock a key that changed meanwhile is checked again.
    // A path that holds a file answers 409 before any check: a device that
    // rekeyed republishes its old segments, which its new key did not sign.
    // It is also answered before the write lock, so a loop of writes to one
    // held path does not hold that lock from every other writer.
    let mut conn = state.db.acquire().await?;
    if file_held(&mut conn, &pool_id, &path).await? {
        return Err(file_exists());
    }
    let checked = if parts[0] == "feeds" {
        // Each chain entry is verified, so each costs its writer one write, as a
        // request does. The entries of a segment cannot outrun the device's budget.
        let chain_entries = Segment::parse(&data).map_or(0, |s| s.chain_entries().count());
        state
            .limits
            .device_writes
            .check_n(
                &format!("{}/{}", auth.pool_id, auth.device_id),
                chain_entries as u32,
            )
            .await?;
        let pool = fetch_pool(&mut conn, &pool_id).await?;
        Some(precheck_segment(&mut conn, &pool, &parts, &data).await?)
    } else {
        None
    };
    drop(conn);
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    // The store time is read under the lock: a recovery's wait and its contest
    // compare the stamps of writes in the order they commit, so a write that
    // waited on the lock must not carry a time before the one that held it.
    let now_ms = state.now_ms();
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    // The write that carries a delete passes this check: the pool is marked only
    // when that write applies it. Every write after it is refused.
    if pool.deleted_on.is_some() {
        return Err(ApiError::pool_deleted());
    }
    check_not_retired(
        u16::try_from(pool.protocol).unwrap_or(u16::MAX),
        DEPRECATIONS,
        &crate::day(crate::now()),
    )?;
    if file_held(&mut tx, &pool_id, &path).await? {
        return Err(file_exists());
    }
    // A recovery file's start or complete is a chain entry too.
    let recovery_entry = parts[0] == "recover"
        && parts
            .last()
            .is_some_and(|n| n.ends_with(".start") || n.ends_with(".complete"));
    // Writes that change the chain may use the whole pool limit. Only entries
    // that applied count: an entry that verifies but changes nothing earns the
    // same limit as no entry. A member's removal of another device, and the
    // segment around it, are exempt from the device budget, so a member can
    // remove a device while others fill the pool; its other entries still pay.
    let exempt_charge = checked.as_ref().and_then(|c| c.charged);
    let segment_applied = match checked {
        Some(checked) => {
            apply_segment(
                &mut tx,
                &pool,
                &data,
                checked,
                now_ms,
                state.config.max_devices_per_pool,
            )
            .await?
        }
        None => false,
    };
    if is_blob_chunk(&parts) && !crate::cms::check_p3(&data, BLOB_CHUNK_CONTENT_BYTES) {
        return Err(ApiError::invalid(
            "body",
            "A blob chunk is one P3 envelope of 4 MiB content.",
        ));
    }
    // A recovery's start and complete are kit-signed chain entries kept as
    // files: the start names the recovering device, the complete lets it in.
    let recovery_applied = recovery_entry
        && apply_entry(
            &mut tx,
            &pool,
            &data,
            None,
            now_ms,
            true,
            state.config.max_devices_per_pool,
        )
        .await?
            != Outcome::Ignored;
    // Files under `recover/` are named freely by their bytes. Past what a
    // listing returns, members could no longer see a start to veto, so no
    // writer may take the folder there. The kit stops well short of it, so
    // members keep room for their countersigns.
    if parts[0] == "recover" {
        let cap = if auth.device_id == KIT_DEVICE {
            KIT_RECOVER_FILES_MAX
        } else {
            LIST_NAMES_MAX
        };
        let (low, high) = prefix_range("recover/");
        let held: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT CAST(COUNT(*) AS BIGINT) FROM (SELECT 1 FROM pool_files WHERE pool_id = $1 AND {} LIMIT {}) AS held",
            in_range(state.backend, 2, 3),
            cap,
        )))
        .bind(&pool_id)
        .bind(&low)
        .bind(&high)
        .fetch_one(&mut *tx)
        .await?;
        if held >= cap as i64 {
            return Err(ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "recovery_folder_full",
                "The recovery folder holds as many files as this writer may add to.",
            ));
        }
    }
    let size = (data.len() as i64).max(FILE_CHARGE_MIN);
    let charged = exempt_charge.unwrap_or(size);
    let limit = if segment_applied || recovery_applied {
        state.config.pool_bytes
    } else {
        plain_limit(state.config.pool_bytes)
    };
    if pool.bytes + size > limit {
        return Err(ApiError::pool_quota(limit));
    }
    // Every file counts against its writer, who may be another device relaying
    // a segment. A removal is not refused for the budget.
    let charged_to = if parts[0] == "feeds" {
        parts[1]
    } else {
        auth.device_id.as_str()
    };
    let budget = device_budget(state.config.pool_bytes);
    let held = device_bytes(&mut tx, &pool_id, charged_to).await?;
    if held + charged > budget {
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

/// Removes a file, or a folder with everything in it, by any member. Deleting a
/// pool removes every feed, so any member may remove another's feed.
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
    let (low, high) = prefix_range(&format!("{path}/"));
    let within = format!("path = $2 OR ({})", in_range(state.backend, 3, 4));
    // What each file was charged, at least `FILE_CHARGE_MIN`, grouped by the
    // device it counts against.
    let charges_sql = format!(
        "SELECT charged_to, CAST(SUM(CASE WHEN length(data) < 1024 THEN 1024 ELSE length(data) END)
         AS BIGINT) FROM pool_files WHERE pool_id = $1 AND ({within}) GROUP BY charged_to"
    );
    let charges: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(charges_sql))
        .bind(&pool_id)
        .bind(&path)
        .bind(&low)
        .bind(&high)
        .fetch_all(&mut *tx)
        .await?;
    let freed: i64 = charges.iter().map(|(_, bytes)| bytes).sum();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM pool_files WHERE pool_id = $1 AND ({within})"
    )))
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

/// The most a write without chain entries may bring the pool to. The rest of
/// the limit is kept for chain entries, so a removal is not refused for quota
/// while other writes fill the pool.
fn plain_limit(pool_bytes: i64) -> i64 {
    pool_bytes - pool_bytes / 4
}

/// `path` compared against a folder's range, with placeholders `low` and
/// `high`. Postgres compares text in the column's collation, which can order
/// a folder's children outside its range. The range is compared in byte order
/// here, the order `pool_files_path_c` keeps. SQLite already compares bytes.
fn in_range(backend: Backend, low: u8, high: u8) -> String {
    match backend {
        Backend::Postgres => {
            format!("path COLLATE \"C\" >= ${low} AND path COLLATE \"C\" < ${high}")
        }
        Backend::Sqlite => format!("path >= ${low} AND path < ${high}"),
    }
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
