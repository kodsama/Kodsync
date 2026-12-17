// SPDX-License-Identifier: AGPL-3.0-only
//! Sealed records: push in atomic batches, pull by sequence number.

use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::db::{Scope, begin_read, begin_write};
use crate::error::ApiError;
use crate::events::Notice;
use crate::json::Body;
use crate::protocol::{
    BATCH_MAX_RECORDS, DEPRECATIONS, PULL_SOFT_BYTES, RECORD_MAX_BYTES, RECORD_MIN_BYTES,
    check_not_retired,
};
use crate::routes::pools::fetch_pool;
use crate::state::AppState;
use crate::wire::{b64u, check_id22, decode_b64u};

const PROTOCOL_HEADER: &str = "Kodsync-Protocol";

/// The `Kodsync-Protocol` header every write carries: the protocol the writer
/// encoded for. The pool's own protocol is checked against it.
pub fn sent_protocol(headers: &HeaderMap) -> Result<u16, ApiError> {
    headers
        .get(PROTOCOL_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| {
            ApiError::invalid(PROTOCOL_HEADER, "The Kodsync-Protocol header is required.")
        })
}

/// Envelope flag bits the format defines (protocol.md, "Record envelope").
const FLAG_DEFLATE: u8 = 1;
const FLAG_TOMBSTONE: u8 = 2;
/// The record was sealed as high sensitivity: its padding is power-of-two, and
/// a re-seal must keep that class.
const FLAG_HIGH: u8 = 4;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushRecord {
    id: String,
    base_rev: i64,
    deleted: bool,
    data: String,
}

#[derive(Deserialize)]
pub struct PushBody {
    records: Vec<PushRecord>,
}

struct Checked {
    id: String,
    base_rev: i64,
    deleted: bool,
    data: Vec<u8>,
}

fn check_batch(body: PushBody) -> Result<Vec<Checked>, ApiError> {
    if body.records.is_empty() {
        return Err(ApiError::invalid("records", "Push 1 to 200 records."));
    }
    if body.records.len() > BATCH_MAX_RECORDS {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "batch_too_large",
            "A batch holds at most 200 records.",
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(body.records.len());
    for (i, r) in body.records.into_iter().enumerate() {
        check_id22(&format!("records[{i}].id"), &r.id)?;
        if !seen.insert(r.id.clone()) {
            return Err(ApiError::invalid(
                &format!("records[{i}].id"),
                "Duplicate id in one batch.",
            ));
        }
        if r.base_rev < 0 {
            return Err(ApiError::invalid(
                &format!("records[{i}].baseRev"),
                "Must be 0 or more.",
            ));
        }
        let data = decode_b64u(&format!("records[{i}].data"), &r.data)?;
        if data.len() > RECORD_MAX_BYTES {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "record_too_large",
                "A record's data is at most 262144 bytes.",
            )
            .with("field", format!("records[{i}].data")));
        }
        if data.len() < RECORD_MIN_BYTES {
            return Err(ApiError::invalid(
                &format!("records[{i}].data"),
                "A record is at least 330 bytes: a 78-byte header and a sealed envelope of at least 252.",
            ));
        }
        out.push(Checked {
            id: r.id,
            base_rev: r.base_rev,
            deleted: r.deleted,
            data,
        });
    }
    Ok(out)
}

/// The envelope's first two bytes stay in clear, so the server can refuse what
/// no device could read: a version other than the pool's protocol, a flag the
/// format does not define, or a tombstone flag that disagrees with `deleted`.
/// The epoch in a record's envelope prefix, which the envelope keeps in clear.
/// Callers have already checked the length.
fn epoch_of(data: &[u8]) -> i64 {
    i64::from(u32::from_be_bytes([data[2], data[3], data[4], data[5]]))
}

fn check_envelope(i: usize, protocol: u16, record: &Checked) -> Result<(), ApiError> {
    let field = format!("records[{i}].data");
    let (version, flags) = (record.data[0], record.data[1]);
    if u16::from(version) != protocol {
        return Err(ApiError::invalid(
            &field,
            "The envelope version is not the pool's protocol.",
        ));
    }
    if flags & !(FLAG_DEFLATE | FLAG_TOMBSTONE | FLAG_HIGH) != 0 {
        return Err(ApiError::invalid(
            &field,
            "The envelope sets a flag the protocol does not define.",
        ));
    }
    if (flags & FLAG_TOMBSTONE != 0) != record.deleted {
        return Err(ApiError::invalid(
            &field,
            "The envelope's tombstone flag must match deleted.",
        ));
    }
    Ok(())
}

fn record_json(id: &str, rev: i64, seq: i64, deleted: bool, data: &[u8]) -> Value {
    json!({ "id": id, "rev": rev, "seq": seq, "deleted": deleted, "data": b64u(data) })
}

pub async fn push(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    headers: HeaderMap,
    Body(body): Body<PushBody>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    auth.require_protocol_range()?;
    let sent = sent_protocol(&headers)?;
    let records = check_batch(body)?;
    let now = crate::now();
    let today = crate::day(now);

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
    check_not_retired(protocol, DEPRECATIONS, &today)?;

    for (i, record) in records.iter().enumerate() {
        check_envelope(i, protocol, record)?;
        // A device can only seal under an epoch the pool has reached. Above it,
        // the record is from a rotation the server has not recorded yet.
        if epoch_of(&record.data) > pool.current_epoch {
            return Err(ApiError::conflict(
                "epoch_conflict",
                "The record is sealed under an epoch the pool has not reached. Read the pool and write again.",
            )
            .with("field", format!("records[{i}].data"))
            .with("currentEpoch", pool.current_epoch));
        }
    }
    // Past the grace period a write under an epoch whose keys the devices have
    // dropped can only come from a device that has not caught up, or from a
    // server-side replay. Refuse it so no old key is needed again.
    if now >= pool.record_floor_at {
        for (i, record) in records.iter().enumerate() {
            if epoch_of(&record.data) < pool.record_floor {
                return Err(ApiError::conflict(
                    "epoch_retired",
                    "The record is sealed under an epoch the pool no longer keeps. Sync, re-seal and write again.",
                )
                .with("field", format!("records[{i}].data"))
                .with("recordFloor", pool.record_floor));
            }
        }
    }

    let mut next_seq = pool.next_seq;
    let (mut created, mut byte_delta) = (0i64, 0i64);
    let mut accepted = Vec::new();
    let mut conflicts = Vec::new();
    let mut conflict_bytes = 0usize;
    let ids: Vec<&str> = records.iter().map(|r| r.id.as_str()).collect();
    let heads = stored_heads(&mut tx, &pool_id, &ids).await?;
    let mut conflicting = Vec::new();
    let mut writes = Vec::new();
    for r in &records {
        let current = heads.get(r.id.as_str()).copied();
        let rev = match current {
            None if r.base_rev == 0 => 1,
            Some((rev, _)) if rev == r.base_rev => rev + 1,
            _ => {
                // Stale writes cost the server their stored copies. Past the
                // budget a record is left out of both lists, and the client
                // pushes it again on its next sync.
                let len = current.map_or(0, |(_, len)| len as usize);
                if !conflicting.is_empty() && conflict_bytes + len > PULL_SOFT_BYTES {
                    continue;
                }
                conflict_bytes += len;
                conflicting.push(r.id.as_str());
                continue;
            }
        };
        created += i64::from(current.is_none());
        byte_delta += r.data.len() as i64 - current.map_or(0, |(_, len)| len);
        accepted.push(json!({ "id": r.id, "rev": rev, "seq": next_seq }));
        writes.push((r, rev, next_seq));
        next_seq += 1;
    }

    let (new_count, new_bytes) = (pool.record_count + created, pool.bytes + byte_delta);
    let over = if byte_delta > 0 && new_bytes > state.config.pool_bytes {
        Some(state.config.pool_bytes)
    } else if created > 0 && new_count > state.config.pool_records {
        Some(state.config.pool_records)
    } else {
        None
    };
    if let Some(limit) = over {
        return Err(ApiError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "quota_exceeded",
            "The pool's byte or record limit is reached.",
        )
        .with("limit", limit));
    }

    let mut stored = if conflicting.is_empty() {
        HashMap::new()
    } else {
        fetch_records(&mut tx, &pool_id, &conflicting).await?
    };
    for id in conflicting {
        let current = stored.remove(id).unwrap_or(Value::Null);
        conflicts.push(json!({ "id": id, "current": current }));
    }

    let latest_seq = next_seq - 1;
    let wrote = !writes.is_empty();
    if wrote {
        insert_records(&mut tx, &pool_id, &writes).await?;
        sqlx::query(
            "UPDATE pools SET next_seq = $1, record_count = $2, bytes = $3, last_write_on = $4 WHERE id = $5",
        )
        .bind(next_seq)
        .bind(new_count)
        .bind(new_bytes)
        .bind(&today)
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    if wrote {
        state
            .hub
            .publish(&pool_id, Notice::Records(latest_seq))
            .await;
    }
    Ok(Json(
        json!({ "accepted": accepted, "conflicts": conflicts }),
    ))
}

/// The `$1, $2, ...` list a batch query binds: the pool, then one id each.
fn id_list(first: usize, count: usize) -> String {
    (first..first + count)
        .map(|n| format!("${n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The stored revision and sealed length of each of `ids` the pool holds, in
/// one query.
async fn stored_heads(
    conn: &mut sqlx::AnyConnection,
    pool_id: &str,
    ids: &[&str],
) -> Result<HashMap<String, (i64, i64)>, ApiError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let sql = format!(
        "SELECT id, rev, length(data) FROM records WHERE pool_id = $1 AND id IN ({})",
        id_list(2, ids.len())
    );
    let mut query =
        sqlx::query_as::<_, (String, i64, i64)>(sqlx::AssertSqlSafe(sql.as_str())).bind(pool_id);
    for id in ids {
        query = query.bind(*id);
    }
    Ok(query
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|(id, rev, len)| (id, (rev, len)))
        .collect())
}

/// The stored record of each of `ids` the pool holds, as the conflict answers
/// show it, in one query.
async fn fetch_records(
    conn: &mut sqlx::AnyConnection,
    pool_id: &str,
    ids: &[&str],
) -> Result<HashMap<String, Value>, ApiError> {
    let sql = format!(
        "SELECT id, rev, seq, deleted, data FROM records WHERE pool_id = $1 AND id IN ({})",
        id_list(2, ids.len())
    );
    let mut query =
        sqlx::query_as::<_, (String, i64, i64, i64, Vec<u8>)>(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(pool_id);
    for id in ids {
        query = query.bind(*id);
    }
    Ok(query
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|(id, rev, seq, deleted, data)| {
            let json = record_json(&id, rev, seq, deleted != 0, &data);
            (id, json)
        })
        .collect())
}

/// Writes the accepted records in one statement, each at its revision and seq.
async fn insert_records(
    conn: &mut sqlx::AnyConnection,
    pool_id: &str,
    writes: &[(&Checked, i64, i64)],
) -> Result<(), ApiError> {
    let rows: Vec<String> = (0..writes.len())
        .map(|row| {
            let at = row * 5 + 2;
            format!(
                "($1, ${}, ${}, ${}, ${}, ${})",
                at,
                at + 1,
                at + 2,
                at + 3,
                at + 4
            )
        })
        .collect();
    let sql = format!(
        "INSERT INTO records (pool_id, id, rev, seq, deleted, data) VALUES {}
         ON CONFLICT (pool_id, id) DO UPDATE
         SET rev = excluded.rev, seq = excluded.seq, deleted = excluded.deleted, data = excluded.data",
        rows.join(", ")
    );
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(pool_id);
    for (r, rev, seq) in writes {
        query = query
            .bind(&r.id)
            .bind(*rev)
            .bind(*seq)
            .bind(i64::from(r.deleted))
            .bind(&r.data);
    }
    query.execute(&mut *conn).await?;
    Ok(())
}

pub async fn pull(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    auth.require_protocol_range()?;
    let number = |name: &str, default: i64| -> Result<i64, ApiError> {
        match query.get(name) {
            None => Ok(default),
            Some(v) => v
                .parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)
                .ok_or_else(|| ApiError::invalid(name, "Must be a whole number, 0 or more.")),
        }
    };
    let after = number("after", 0)?;
    let limit = number("limit", 500)?;
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::invalid("limit", "Must be 1 to 1000."));
    }

    // Sizes first, so no more than the byte budget is ever loaded. One read
    // transaction keeps both queries on the same snapshot.
    let mut read = begin_read(&state).await?;
    let sizes: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT seq, length(data) FROM records
         WHERE pool_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(&pool_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&mut *read)
    .await?;
    let mut more = sizes.len() as i64 > limit;
    let (mut last, mut bytes) = (after, 0usize);
    for (i, (seq, len)) in sizes.iter().take(limit as usize).enumerate() {
        let len = *len as usize;
        if i > 0 && bytes + len > PULL_SOFT_BYTES {
            more = true;
            break;
        }
        bytes += len;
        last = *seq;
    }
    let rows: Vec<(String, i64, i64, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT id, rev, seq, deleted, data FROM records
         WHERE pool_id = $1 AND seq > $2 AND seq <= $3 ORDER BY seq",
    )
    .bind(&pool_id)
    .bind(after)
    .bind(last)
    .fetch_all(&mut *read)
    .await?;
    read.commit().await?;
    let cursor = rows.last().map_or(after, |r| r.2);
    let records: Vec<Value> = rows
        .iter()
        .map(|(id, rev, seq, deleted, data)| record_json(id, *rev, *seq, *deleted != 0, data))
        .collect();
    // What the client sends as `after` is what it has already stored. A pull that
    // does not move the cursor writes nothing: an UPDATE would take SQLite's
    // writer lock even when it changes no row.
    let stored: i64 =
        sqlx::query_scalar("SELECT read_seq FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(&pool_id)
            .bind(&auth.device_id)
            .fetch_one(&state.db)
            .await?;
    if after > stored {
        sqlx::query(
            "UPDATE devices SET read_seq = $1 WHERE pool_id = $2 AND id = $3 AND read_seq < $1",
        )
        .bind(after)
        .bind(&pool_id)
        .bind(&auth.device_id)
        .execute(&state.db)
        .await?;
    }
    Ok(Json(
        json!({ "records": records, "cursor": cursor, "more": more }),
    ))
}
