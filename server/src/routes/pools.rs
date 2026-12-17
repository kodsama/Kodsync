// SPDX-License-Identifier: AGPL-3.0-only
//! Pool info, deletion, device removal, key rotation and recovery kit.

use std::collections::{BTreeSet, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::AnyConnection;
use sqlx::FromRow;

use crate::auth::{Auth, KeyAuth, Proof};
use crate::chain::{self, Actor, HASH_BYTES, Kind, Payload};
use crate::config::Config;
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::events::Notice;
use crate::json::Body;
use crate::protocol::{
    BATCH_MAX_RECORDS, DEPRECATIONS, POOL_DEVICES_MAX, PROTOCOL_RECOMMENDED, RECORD_MAX_BYTES,
    ROTATION_BACKLOG_MAX, notices_for,
};
use crate::ratelimit::{Admit, ChainHeadGet};
use crate::sign::SignPub;
use crate::state::AppState;
use crate::wire::{
    Device, b64u, check_id22, check_pool_id, decode_b64u, decode_blob, decode_box_pub,
    decode_sign_pub, decode_wrap,
};

pub fn limits_json(config: &Config) -> Value {
    json!({
        "poolBytes": config.pool_bytes,
        "poolRecords": config.pool_records,
        "poolDevices": POOL_DEVICES_MAX,
        "recordBytes": RECORD_MAX_BYTES,
        "batchRecords": BATCH_MAX_RECORDS,
    })
}

#[derive(FromRow)]
pub struct PoolRow {
    pub id: String,
    pub app: String,
    pub owner_id: String,
    pub protocol: i64,
    pub current_epoch: i64,
    pub rotation_due: i64,
    /// The device whose removal or key change made the pool due. Only it and the
    /// owner may rotate. `None` when the sweep made the pool due.
    pub rotation_due_by: Option<String>,
    pub recovery_sign_pub: Vec<u8>,
    pub recovery_box_pub: Vec<u8>,
    pub created_on: String,
    pub last_write_on: String,
    pub last_session_on: String,
    pub record_count: i64,
    pub bytes: i64,
    pub next_seq: i64,
    pub record_floor: i64,
    pub record_floor_at: i64,
}

#[derive(FromRow)]
pub struct DeviceRow {
    pub id: String,
    pub status: String,
    pub sign_pub: Vec<u8>,
    pub box_pub: Vec<u8>,
    pub platform: String,
    pub client: String,
    pub library: String,
    pub protocol_min: i64,
    pub protocol_max: i64,
    pub joined_on: String,
    pub joined_protocol: i64,
    pub joined_library: String,
    pub last_seen_on: String,
}

impl DeviceRow {
    /// `keys` includes the public keys; the admin view leaves them out.
    pub fn to_json(&self, keys: bool) -> Value {
        let mut device = json!({
            "id": self.id,
            "status": self.status,
            "platform": self.platform,
            "client": self.client,
            "library": self.library,
            "protocolMin": self.protocol_min,
            "protocolMax": self.protocol_max,
            "joinedOn": self.joined_on,
            "joinedProtocol": self.joined_protocol,
            "joinedLibrary": self.joined_library,
            "lastSeenOn": self.last_seen_on,
        });
        if keys && let Value::Object(map) = &mut device {
            map.insert("signPub".into(), json!(b64u(&self.sign_pub)));
            map.insert("boxPub".into(), json!(b64u(&self.box_pub)));
        }
        device
    }
}

pub async fn fetch_pool(conn: &mut AnyConnection, id: &str) -> Result<PoolRow, ApiError> {
    sqlx::query_as("SELECT * FROM pools WHERE id = $1")
        .bind(id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(ApiError::pool_not_found)
}

/// Devices that count toward the limit and the rotation recipients.
pub async fn live_device_ids(
    conn: &mut AnyConnection,
    pool_id: &str,
) -> Result<Vec<String>, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM devices WHERE pool_id = $1 AND status IN ('active', 'invited') ORDER BY id",
    )
    .bind(pool_id)
    .fetch_all(conn)
    .await?)
}

/// Registers or re-registers a device. A leftover row of the same id (invited,
/// removed) goes, with the wraps sealed to its old keys.
pub async fn put_device(
    conn: &mut AnyConnection,
    pool_id: &str,
    device: &Device,
    status: &str,
    joined_protocol: u16,
    invite_expires_at: Option<i64>,
    now: i64,
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM wraps WHERE pool_id = $1 AND recipient = $2")
        .bind(pool_id)
        .bind(&device.id)
        .execute(&mut *conn)
        .await?;
    let today = crate::day(now);
    sqlx::query(
        "INSERT INTO devices
         (pool_id, id, status, sign_pub, box_pub, platform, client, library, protocol_min,
          protocol_max, joined_on, joined_protocol, joined_library, last_seen_on, read_seq,
          invite_expires_at, removed_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 0, $15, NULL)
         ON CONFLICT (pool_id, id) DO UPDATE SET status = excluded.status,
           sign_pub = excluded.sign_pub, box_pub = excluded.box_pub,
           platform = excluded.platform, client = excluded.client, library = excluded.library,
           protocol_min = excluded.protocol_min, protocol_max = excluded.protocol_max,
           joined_on = excluded.joined_on, joined_protocol = excluded.joined_protocol,
           joined_library = excluded.joined_library, last_seen_on = excluded.last_seen_on,
           read_seq = excluded.read_seq, invite_expires_at = excluded.invite_expires_at,
           removed_on = excluded.removed_on",
    )
    .bind(pool_id)
    .bind(&device.id)
    .bind(status)
    .bind(device.sign_pub.to_vec())
    .bind(device.box_pub.to_vec())
    .bind(&device.platform)
    .bind(&device.client)
    .bind(&device.library)
    .bind(i64::from(device.protocol_min))
    .bind(i64::from(device.protocol_max))
    .bind(&today)
    .bind(i64::from(joined_protocol))
    .bind(&device.library)
    .bind(&today)
    .bind(invite_expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Active and invited devices other than `except`, for the device limit.
pub async fn count_other_live_devices(
    conn: &mut AnyConnection,
    pool_id: &str,
    except: &str,
) -> Result<i64, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM devices
         WHERE pool_id = $1 AND status IN ('active', 'invited') AND id != $2",
    )
    .bind(pool_id)
    .bind(except)
    .fetch_one(conn)
    .await?)
}

/// A recoveries row, columns in the order `open_recovery` reads them.
type OpenRow = (
    String,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    String,
    i64,
    i64,
    i64,
);

/// The pool's open recovery: the device waiting to complete it, and when it
/// started by server time.
pub struct OpenRecovery {
    pub device: Device,
    pub started_at: i64,
}

pub async fn open_recovery(
    conn: &mut AnyConnection,
    pool_id: &str,
) -> Result<Option<OpenRecovery>, ApiError> {
    let row: Option<OpenRow> = sqlx::query_as(
        "SELECT device_id, sign_pub, box_pub, platform, client, library,
                    protocol_min, protocol_max, started_at
             FROM recoveries WHERE pool_id = $1",
    )
    .bind(pool_id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(id, sign_pub, box_pub, platform, client, library, min, max, started_at)| OpenRecovery {
            device: Device {
                id,
                sign_pub,
                box_pub,
                platform,
                client,
                library,
                protocol_min: min as u16,
                protocol_max: max as u16,
            },
            started_at,
        },
    ))
}

/// What members see of an open recovery. The wait is the server's, so
/// `completesAt` is the time the device may complete, not a client estimate.
pub fn attempt_json(open: &OpenRecovery, wait_hours: i64) -> Value {
    json!({
        "deviceId": open.device.id,
        "client": open.device.client,
        "platform": open.device.platform,
        "startedAt": open.started_at,
        "completesAt": open.started_at + wait_hours * 3600,
    })
}

pub async fn pool_info(
    conn: &mut AnyConnection,
    config: &Config,
    pool_id: &str,
) -> Result<Value, ApiError> {
    let pool = fetch_pool(conn, pool_id).await?;
    let attempt = match open_recovery(conn, pool_id).await? {
        Some(open) => attempt_json(&open, config.recovery_wait_hours),
        None => Value::Null,
    };
    let devices: Vec<Value> = sqlx::query_as::<_, DeviceRow>(
        "SELECT * FROM devices WHERE pool_id = $1 AND status != 'removed' ORDER BY joined_on, id",
    )
    .bind(pool_id)
    .fetch_all(&mut *conn)
    .await?
    .iter()
    .map(|d| d.to_json(true))
    .collect();
    Ok(json!({
        "poolId": pool.id,
        "app": pool.app,
        "protocol": pool.protocol,
        "currentEpoch": pool.current_epoch,
        "recordFloor": pool.record_floor,
        "rotationDue": pool.rotation_due != 0,
        // The device that may rotate while the pool is due, besides the owner. Null
        // when the owner alone may rotate.
        "rotationDueBy": pool.rotation_due_by,
        // The newest record seq the server holds. A device that has seen a
        // higher one refuses this answer as a rollback.
        "recordHead": pool.next_seq - 1,
        "createdOn": pool.created_on,
        "lastWriteOn": pool.last_write_on,
        "recordCount": pool.record_count,
        "bytes": pool.bytes,
        "recovery": {
            "signPub": b64u(&pool.recovery_sign_pub),
            "boxPub": b64u(&pool.recovery_box_pub),
        },
        "recoveryAttempt": attempt,
        "ownerId": pool.owner_id,
        "devices": devices,
        "limits": limits_json(config),
        "notices": notices_for(pool.protocol as u16, PROTOCOL_RECOMMENDED, DEPRECATIONS),
    }))
}

pub async fn get(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    let mut conn = state.db.acquire().await?;
    Ok(Json(pool_info(&mut conn, &state.config, &pool_id).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Body(proof): Body<Proof>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let verified = auth
        .check_confirm(&state.db, "delete-pool", &auth.device_id, &proof)
        .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    auth.confirm(&mut tx, &proof, verified).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    if auth.device_id != pool.owner_id {
        return Err(chain::not_permitted());
    }
    sqlx::query("DELETE FROM pools WHERE id = $1")
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state.hub.publish(&pool_id, Notice::Gone(None)).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The body of the calls whose whole authority is one chain entry.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainIn {
    pub chain: String,
}

pub async fn remove_device(
    State(state): State<AppState>,
    auth: KeyAuth,
    Path((pool_id, device_id)): Path<(String, String)>,
    Body(body): Body<ChainIn>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    check_id22("deviceId", &device_id)?;
    state
        .limits
        .key_writes
        .check(&format!("{pool_id}/{}", auth.device_id))
        .await?;
    // A repeat removal writes nothing, so it is answered before the entry is
    // checked: a retry after a lost answer must not fail on the entry it sent.
    let mut conn = state.db.acquire().await?;
    auth.recheck(&mut conn).await?;
    let known: Option<(String, String)> = sqlx::query_as(
        "SELECT d.status, p.owner_id FROM devices d JOIN pools p ON p.id = d.pool_id
         WHERE d.pool_id = $1 AND d.id = $2",
    )
    .bind(&pool_id)
    .bind(&device_id)
    .fetch_optional(&mut *conn)
    .await?;
    drop(conn);
    if let Some((status, owner_id)) = known
        && status == "removed"
    {
        if auth.device_id != owner_id && auth.device_id != device_id {
            return Err(chain::not_permitted());
        }
        return Ok(StatusCode::NO_CONTENT);
    }
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::Remove,
        Actor::Device(&auth.device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(&pool_id)
            .bind(&device_id)
            .fetch_optional(&mut *tx)
            .await?;
    let status = match status {
        Some(s) => s,
        // The sweep deleted an invite that was never taken up. Its remove is
        // allowed only when the chain admitted the device and has not removed it.
        None => {
            if !chain::admitted_and_not_removed(&mut tx, &pool_id, &device_id).await? {
                return Err(ApiError::device_not_found());
            }
            "invited".to_owned()
        }
    };
    // Only the owner removes another device; any device may leave.
    if auth.device_id != pool.owner_id && auth.device_id != device_id {
        return Err(chain::not_permitted());
    }
    // Removing twice is not an error: a retry after a lost answer succeeds,
    // and writes no second entry.
    if status == "removed" {
        return Ok(StatusCode::NO_CONTENT);
    }
    // The owner alone cannot leave while others remain: the pool would be left
    // with no one who may delete it, replace its kit or remove a device.
    if auth.device_id == pool.owner_id
        && device_id == auth.device_id
        && count_other_live_devices(&mut tx, &pool_id, &device_id).await? > 0
    {
        return Err(ApiError::conflict(
            "owner_transfer_first",
            "Transfer ownership before leaving: other devices remain in the pool.",
        ));
    }
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    if chain::payload_of(&entry)?
        != (Payload::Remove {
            device_id: device_id.clone(),
        })
    {
        return Err(chain::payload_mismatch());
    }
    chain::append(&mut tx, &pool_id, &entry).await?;
    sqlx::query("UPDATE devices SET status = 'removed', removed_on = $1, invite_expires_at = NULL WHERE pool_id = $2 AND id = $3")
        .bind(crate::day(crate::now()))
        .bind(&pool_id)
        .bind(&device_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE pool_id = $1 AND device_id = $2")
        .bind(&pool_id)
        .bind(&device_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM wraps WHERE pool_id = $1 AND recipient = $2")
        .bind(&pool_id)
        .bind(&device_id)
        .execute(&mut *tx)
        .await?;
    // The device left the ack set. When the rest have acknowledged the current
    // epoch, the floor rises now, so the backlog it may have held does not
    // outlive it.
    raise_floor_if_acked(&mut tx, &state.config, &pool_id, pool.current_epoch).await?;
    if count_other_live_devices(&mut tx, &pool_id, &device_id).await? > 0 {
        // A device that leaves cannot rotate, so its own removal hands the rotation
        // to no one: the owner may still rotate.
        let due_by = (auth.device_id != device_id).then(|| auth.device_id.clone());
        sqlx::query("UPDATE pools SET rotation_due = 1, rotation_due_by = $1 WHERE id = $2")
            .bind(due_by)
            .bind(&pool_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    state
        .hub
        .publish(&pool_id, Notice::Gone(Some(device_id.clone())))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// An active member vetoes the open recovery of `device_id`. The device is
/// refused, the pool's kit is due for replacement, and no recovery starts until
/// a new kit is in place.
pub async fn cancel_recovery(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, device_id)): Path<(String, String)>,
    Body(body): Body<ChainIn>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    check_id22("deviceId", &device_id)?;
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::RecoverCancel,
        Actor::Device(&auth.device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    if chain::payload_of(&entry)?
        != (Payload::RecoverCancel {
            device_id: device_id.clone(),
        })
    {
        return Err(chain::payload_mismatch());
    }
    let open = open_recovery(&mut tx, &pool_id).await?;
    if open.map(|o| o.device.id) != Some(device_id.clone()) {
        return Err(ApiError::conflict(
            "no_recovery",
            "No recovery of this device is open.",
        ));
    }
    sqlx::query("DELETE FROM recoveries WHERE pool_id = $1")
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    chain::append(&mut tx, &pool_id, &entry).await?;
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// A device replaces its own keys: after
/// a suspected key leak. The entry carries the new keys. The old key signs the
/// entry, the new key signs its position, so both must hold. Old keys may have
/// leaked, so the pool rotates.
pub async fn rekey(
    State(state): State<AppState>,
    auth: KeyAuth,
    Path((pool_id, device_id)): Path<(String, String)>,
    Body(body): Body<ChainIn>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    check_id22("deviceId", &device_id)?;
    if device_id != auth.device_id {
        return Err(ApiError::invalid(
            "deviceId",
            "A device can only replace its own keys.",
        ));
    }
    state
        .limits
        .rekey
        .check(&format!("{pool_id}/{device_id}"))
        .await?;
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::Rekey,
        Actor::Device(&device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    // Only rekeys wait on the backlog. A rotation carries no backlog check, so a
    // full backlog never holds up the rotation that revokes a removed device.
    if pool.current_epoch - pool.record_floor >= ROTATION_BACKLOG_MAX {
        return Err(ApiError::conflict(
            "rotation_pending",
            "Too many epochs are not acknowledged yet. Wait for the devices to acknowledge.",
        )
        .with("recordFloor", pool.record_floor));
    }
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    let (sign_pub, box_pub, from_seq, new_signature) = chain::expect_payload!(
        &entry,
        Payload::Rekey { sign_pub, box_pub, from_seq, new_signature } => (sign_pub, box_pub, from_seq, new_signature)
    );
    // Hosted pools keep no feed segments for a new key to fence, so a rekey
    // names fromSeq 0 (docs/protocol.md).
    if from_seq != 0 {
        return Err(chain::invalid_entry(
            "A hosted pool's rekey names fromSeq 0.",
        ));
    }
    chain::check_keys(&sign_pub, &box_pub)?;
    let message = chain::rekey_message(
        &pool.app,
        &pool_id,
        entry.seq,
        &entry.prev,
        &entry.actor,
        &sign_pub,
        &box_pub,
        from_seq,
    )?;
    let new_ok = SignPub::cached(&sign_pub).is_some_and(|k| k.verify(&message, &new_signature));
    if !new_ok {
        return Err(ApiError::signature_invalid());
    }
    chain::append(&mut tx, &pool_id, &entry).await?;
    // An ack signed by the old key proves nothing about the new one, so the
    // device must acknowledge again under its new key.
    sqlx::query(
        "UPDATE devices SET sign_pub = $1, box_pub = $2, acked_epoch = 0, ack_sig = NULL
         WHERE pool_id = $3 AND id = $4",
    )
    .bind(&sign_pub)
    .bind(&box_pub)
    .bind(&pool_id)
    .bind(&device_id)
    .execute(&mut *tx)
    .await?;
    // Tokens issued under the old keys end now, not an hour from now. The
    // session that rekeyed stays, so the device keeps going without a sign-in.
    sqlx::query("DELETE FROM sessions WHERE pool_id = $1 AND device_id = $2 AND token_hash <> $3")
        .bind(&pool_id)
        .bind(&device_id)
        .bind(&auth.token_hash)
        .execute(&mut *tx)
        .await?;
    if count_other_live_devices(&mut tx, &pool_id, &device_id).await? > 0 {
        sqlx::query("UPDATE pools SET rotation_due = 1, rotation_due_by = $1 WHERE id = $2")
            .bind(&device_id)
            .bind(&pool_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RotateBody {
    epoch: i64,
    wraps: Vec<RecipientWrap>,
    /// The recovery key the `recovery` wrap is sealed to. A new kit since the
    /// caller read it would otherwise never open this epoch.
    recovery_box_pub: String,
    chain: String,
}

#[derive(Deserialize)]
pub struct RecipientWrap {
    recipient: String,
    blob: String,
}

/// Who may start a rotation, and when. A removal or a key change makes the pool
/// due, and the device that did it or the owner rotates. Any other member
/// could otherwise post wraps that the honest devices cannot open.
fn rotation_allowed(
    pool: &PoolRow,
    device_id: &str,
    epoch: i64,
    recovery_box: &[u8],
) -> Result<(), ApiError> {
    if device_id != pool.owner_id && pool.rotation_due_by.as_deref() != Some(device_id) {
        return Err(chain::not_permitted());
    }
    if epoch != pool.current_epoch + 1 {
        return Err(ApiError::conflict(
            "epoch_conflict",
            "The rotation is not based on the current epoch.",
        )
        .with("currentEpoch", pool.current_epoch));
    }
    if pool.rotation_due == 0 {
        return Err(ApiError::conflict(
            "rotation_not_due",
            "The pool has no removal or key change to rotate for.",
        ));
    }
    if recovery_box != pool.recovery_box_pub.as_slice() {
        return Err(ApiError::conflict(
            "recovery_changed",
            "The recovery kit changed. Read the pool again and wrap for the new kit.",
        ));
    }
    Ok(())
}

/// A new epoch. Only a pool that is due takes one, and only the owner or the
/// device that made it due may start it. A rotation is never refused by the
/// backlog or the byte budget, so the rotation that revokes a removed device
/// always lands.
pub async fn rotate(
    State(state): State<AppState>,
    auth: KeyAuth,
    Path(pool_id): Path<String>,
    Body(body): Body<RotateBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.for_pool(&pool_id)?;
    state
        .limits
        .key_writes
        .check(&format!("{pool_id}/{}", auth.device_id))
        .await?;
    let mut wraps = Vec::with_capacity(body.wraps.len());
    for (i, w) in body.wraps.iter().enumerate() {
        let blob = decode_wrap(&format!("wraps[{i}].blob"), &w.blob)?;
        wraps.push((w.recipient.clone(), blob));
    }
    let recovery_box = decode_box_pub("recoveryBoxPub", &body.recovery_box_pub)?;
    // A refusal that needs no signature is answered before the verify, so a
    // rotation that may not run costs no ML-DSA work.
    {
        let mut conn = state.db.acquire().await?;
        auth.recheck(&mut conn).await?;
        let pool = fetch_pool(&mut conn, &pool_id).await?;
        rotation_allowed(&pool, &auth.device_id, body.epoch, recovery_box.as_slice())?;
    }
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::Rotate,
        Actor::Device(&auth.device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    rotation_allowed(&pool, &auth.device_id, body.epoch, recovery_box.as_slice())?;
    // A spent kit gets no new epoch keys: its wrap is neither required nor taken.
    let spent = chain::kit_spent(&mut tx, &pool_id).await?;
    let mut expected: BTreeSet<String> = live_device_ids(&mut tx, &pool_id)
        .await?
        .into_iter()
        .collect();
    if !spent {
        expected.insert("recovery".into());
    }
    let given: BTreeSet<&str> = wraps.iter().map(|(r, _)| r.as_str()).collect();
    let exact = given.len() == wraps.len()
        && given.len() == expected.len()
        && expected.iter().all(|r| given.contains(r.as_str()));
    if !exact {
        return Err(ApiError::conflict(
            "recipients_mismatch",
            "The wraps do not cover exactly the active and invited devices and recovery.",
        )
        .with("expected", expected.into_iter().collect::<Vec<_>>()));
    }
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    let epoch = chain::expect_payload!(&entry, Payload::Rotate { epoch, .. } => epoch);
    if i64::from(epoch) != body.epoch {
        return Err(chain::payload_mismatch());
    }
    chain::append(&mut tx, &pool_id, &entry).await?;
    for (recipient, blob) in &wraps {
        sqlx::query("INSERT INTO wraps (pool_id, recipient, epoch, blob) VALUES ($1, $2, $3, $4)")
            .bind(&pool_id)
            .bind(recipient)
            .bind(body.epoch)
            .bind(blob)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "UPDATE pools SET current_epoch = $1, rotation_due = 0, rotation_due_by = NULL WHERE id = $2",
    )
        .bind(body.epoch)
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "currentEpoch": body.epoch })),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AckBody {
    signature: String,
}

fn ack_is_current(pool: &PoolRow, epoch: i64) -> Result<(), ApiError> {
    if epoch != pool.current_epoch {
        return Err(ApiError::conflict(
            "epoch_conflict",
            "Only the current epoch is acknowledged.",
        )
        .with("currentEpoch", pool.current_epoch));
    }
    Ok(())
}

/// A device's acknowledgement that it has re-sealed its records under [epoch]
/// and dropped its older keys. The device signs it with its chain key, so
/// clients can check the floor it helps raise. When every active device has
/// acknowledged the current epoch, the pool raises its record floor (writes
/// under older epochs are refused after the grace period) and deletes the
/// devices' older wraps.
pub async fn ack_epoch(
    State(state): State<AppState>,
    auth: KeyAuth,
    Path((pool_id, epoch)): Path<(String, String)>,
    Body(body): Body<AckBody>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let epoch = canonical_number(&epoch)
        .filter(|n| *n >= 1)
        .ok_or_else(|| ApiError::invalid("epoch", "Must be a whole number, 1 or more."))?;
    state
        .limits
        .key_writes
        .check(&format!("{pool_id}/{}", auth.device_id))
        .await?;
    let signature = decode_b64u("signature", &body.signature)?;
    // The signature is checked before the writer lock, so a bad ack holds no
    // lock. The lock then rechecks the epoch and the device.
    let mut conn = state.db.acquire().await?;
    auth.recheck(&mut conn).await?;
    let pool = fetch_pool(&mut conn, &pool_id).await?;
    ack_is_current(&pool, epoch)?;
    let (sign_pub,): (Vec<u8>,) =
        sqlx::query_as("SELECT sign_pub FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(&pool_id)
            .bind(&auth.device_id)
            .fetch_one(&mut *conn)
            .await?;
    let epoch_u32 = u32::try_from(epoch)
        .map_err(|_| ApiError::invalid("epoch", "Epoch is too large to acknowledge."))?;
    let message = chain::epoch_ack_message(&pool.app, &pool_id, &auth.device_id, epoch_u32)?;
    if !SignPub::cached(&sign_pub).is_some_and(|k| k.verify(&message, &signature)) {
        return Err(ApiError::signature_invalid());
    }
    drop(conn);
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    ack_is_current(&fetch_pool(&mut tx, &pool_id).await?, epoch)?;
    sqlx::query(
        "UPDATE devices SET acked_epoch = $1, ack_sig = $2 WHERE pool_id = $3 AND id = $4 AND acked_epoch < $1",
    )
    .bind(epoch)
    .bind(&signature)
    .bind(&pool_id)
    .bind(&auth.device_id)
    .execute(&mut *tx)
    .await?;
    raise_floor_if_acked(&mut tx, &state.config, &pool_id, epoch).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Raises the record floor to [epoch] once every active device has acknowledged
/// it, and drops the wraps under it. Called wherever the ack set changes: an
/// ack, and a removal that leaves the active devices all acknowledged.
async fn raise_floor_if_acked(
    conn: &mut AnyConnection,
    config: &Config,
    pool_id: &str,
    epoch: i64,
) -> Result<(), ApiError> {
    let (behind,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM devices WHERE pool_id = $1 AND status = 'active' AND acked_epoch < $2",
    )
    .bind(pool_id)
    .bind(epoch)
    .fetch_one(&mut *conn)
    .await?;
    if behind > 0 {
        return Ok(());
    }
    let refuse_at = crate::now() + config.epoch_grace_hours * 3600;
    let raised = sqlx::query(
        "UPDATE pools SET record_floor = $1, record_floor_at = $2 WHERE id = $3 AND record_floor < $1",
    )
    .bind(epoch)
    .bind(refuse_at)
    .bind(pool_id)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if raised > 0 {
        sqlx::query("DELETE FROM wraps WHERE pool_id = $1 AND epoch < $2")
            .bind(pool_id)
            .bind(epoch)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// The signed acknowledgements of the active devices. A client raises its
/// keys' floor only on a floor these prove.
pub async fn epoch_acks(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    let rows: Vec<(String, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT id, acked_epoch, ack_sig FROM devices WHERE pool_id = $1 AND status = 'active' AND ack_sig IS NOT NULL ORDER BY id",
    )
    .bind(&pool_id)
    .fetch_all(&state.db)
    .await?;
    let acks: Vec<Value> = rows
        .into_iter()
        .map(|(id, epoch, sig)| json!({"deviceId": id, "epoch": epoch, "signature": b64u(&sig)}))
        .collect();
    Ok(Json(json!({ "acks": acks })))
}

pub async fn wraps(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    let after = match query.get("after") {
        None => 0,
        Some(v) => canonical_number(v)
            .filter(|n| *n >= 0)
            .ok_or_else(|| ApiError::invalid("after", "Must be a whole number, 0 or more."))?,
    };
    // The device that completed a recovery also reads the kit's wraps, so a
    // device whose admission reply was lost can fetch them again. The grant is
    // read from the newest chain entry, so only that device gets it.
    let kit =
        chain::recovery_completed_by(&mut *state.db.acquire().await?, &pool_id, &auth.device_id)
            .await?;
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT epoch, blob FROM wraps WHERE pool_id = $1
         AND (recipient = $2 OR (recipient = 'recovery' AND $3 = 1)) AND epoch > $4 ORDER BY epoch",
    )
    .bind(&pool_id)
    .bind(&auth.device_id)
    .bind(i64::from(kit))
    .bind(after)
    .fetch_all(&state.db)
    .await?;
    let wraps: Vec<Value> = rows
        .into_iter()
        .map(|(epoch, blob)| json!({ "epoch": epoch, "blob": b64u(&blob) }))
        .collect();
    Ok(Json(json!({ "wraps": wraps })))
}

/// The head, public so a device that holds only the recovery kit can extend
/// the chain. The chain carries no secret: each entry is signed.
pub async fn chain_head(
    State(state): State<AppState>,
    _by_address: Admit<ChainHeadGet>,
    Path(pool_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    check_pool_id("poolId", &pool_id)?;
    let mut conn = state.db.acquire().await?;
    fetch_pool(&mut conn, &pool_id).await?;
    let head = chain::head(&mut conn, &pool_id)
        .await?
        .ok_or_else(|| ApiError::internal("a pool has no chain"))?;
    Ok(Json(json!({ "seq": head.seq, "hash": b64u(&head.hash) })))
}

/// Entries per page when a read names no limit, and the most one read returns.
const CHAIN_PAGE_DEFAULT: i64 = 20;
const CHAIN_PAGE_MAX: i64 = 50;

/// A whole number in its one spelling. `+5` and `007` name the same number
/// as `5` and `7`, so they are refused the way a non-canonical id is.
fn canonical_number(text: &str) -> Option<i64> {
    text.parse::<i64>().ok().filter(|n| n.to_string() == text)
}

/// One page of entries after `after` (from genesis when absent), in order, with
/// the head they lead to. `more` says whether entries follow the page. Members
/// only: the chain names who is in the pool.
pub async fn chain_entries(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    auth.for_pool(&pool_id)?;
    let after = match query.get("after") {
        None => -1,
        Some(v) => canonical_number(v)
            .filter(|n| *n >= 0)
            .ok_or_else(|| ApiError::invalid("after", "Must be a whole number, 0 or more."))?,
    };
    let limit = match query.get("limit") {
        None => CHAIN_PAGE_DEFAULT,
        Some(v) => canonical_number(v)
            .filter(|n| (1..=CHAIN_PAGE_MAX).contains(n))
            .ok_or_else(|| ApiError::invalid("limit", "Must be a whole number from 1 to 50."))?,
    };
    let mut conn = state.db.acquire().await?;
    // One row past the limit tells whether another page follows.
    let mut rows: Vec<(i64, Vec<u8>, Option<i64>)> = sqlx::query_as(
        "SELECT seq, raw, received_at FROM chain_entries
         WHERE pool_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(&pool_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&mut *conn)
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let head = chain::head(&mut conn, &pool_id)
        .await?
        .ok_or_else(|| ApiError::internal("a pool has no chain"))?;
    let entries: Vec<Value> = rows
        .into_iter()
        .map(|(seq, raw, received_at)| {
            // Clients measure a recovery's wait by these times, so they travel
            // with the entry. Null only for entries stored before they existed.
            json!({ "seq": seq, "entry": b64u(&raw), "receivedAt": received_at })
        })
        .collect();
    Ok(Json(json!({
        "entries": entries,
        "head": { "seq": head.seq, "hash": b64u(&head.hash) },
        "more": more,
    })))
}

/// Hands the owner role to another active device. The owner entry names the
/// new owner; the owner projection moves in the same transaction.
pub async fn transfer_owner(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Body(body): Body<ChainIn>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::Owner,
        Actor::Device(&auth.device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    if auth.device_id != pool.owner_id {
        return Err(chain::not_permitted());
    }
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    let new_owner = chain::expect_payload!(&entry, Payload::Owner { device_id } => device_id);
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(&pool_id)
            .bind(&new_owner)
            .fetch_optional(&mut *tx)
            .await?;
    if new_owner == auth.device_id || status.as_deref() != Some("active") {
        return Err(ApiError::conflict(
            "owner_target_invalid",
            "The new owner must be another active device.",
        ));
    }
    chain::append(&mut tx, &pool_id, &entry).await?;
    sqlx::query("UPDATE pools SET owner_id = $1 WHERE id = $2")
        .bind(&new_owner)
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryBody {
    sign_pub: String,
    box_pub: String,
    wrap_commit: String,
    wraps: Vec<EpochWrap>,
    chain: String,
}

#[derive(Deserialize)]
pub struct EpochWrap {
    pub epoch: i64,
    pub blob: String,
}

pub async fn put_recovery(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    Body(body): Body<RecoveryBody>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let sign_pub = decode_sign_pub("signPub", &body.sign_pub)?;
    let box_pub = decode_box_pub("boxPub", &body.box_pub)?;
    let wrap_commit = decode_blob("wrapCommit", &body.wrap_commit, HASH_BYTES)?;
    let mut wraps = Vec::with_capacity(body.wraps.len());
    for (i, w) in body.wraps.iter().enumerate() {
        wraps.push((w.epoch, decode_wrap(&format!("wraps[{i}].blob"), &w.blob)?));
    }
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::Kit,
        Actor::Device(&auth.device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    // A kit is the pool's way back in, so only the owner replaces it, spent or
    // not. A member that could replace a spent kit could start a recovery of a
    // device it controls and take ownership.
    if auth.device_id != pool.owner_id {
        return Err(chain::not_permitted());
    }
    let given: BTreeSet<i64> = wraps.iter().map(|(e, _)| *e).collect();
    // The kit covers every epoch from the record floor up. Older epochs are
    // gone from the server, and the devices that hold the floor's keys still
    // drop them only once the floor has risen past them.
    let expected: Vec<i64> = (pool.record_floor..=pool.current_epoch).collect();
    if given.len() != wraps.len() || given.into_iter().collect::<Vec<_>>() != expected {
        return Err(ApiError::conflict(
            "recipients_mismatch",
            "The recovery wraps must cover exactly one per epoch from the record floor up.",
        )
        .with("expected", expected));
    }
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    let (kit_id, kit_package) = match chain::payload_of(&entry)? {
        Payload::Kit {
            sign_pub: s,
            kit_id,
            kit_package,
            box_pub: b,
            wrap_commit: w,
        } if s == sign_pub.to_vec() && b == box_pub.to_vec() && w == wrap_commit => {
            (kit_id, kit_package)
        }
        _ => return Err(chain::payload_mismatch()),
    };
    crate::routes::kits::replace(&mut tx, &pool_id, &b64u(&kit_id), &kit_package).await?;
    chain::append(&mut tx, &pool_id, &entry).await?;
    // A recovery the old kit started cannot finish under the new one, and
    // would block every recovery until a member vetoed it.
    sqlx::query("DELETE FROM recoveries WHERE pool_id = $1")
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE pools SET recovery_sign_pub = $1, recovery_box_pub = $2 WHERE id = $3")
        .bind(sign_pub.to_vec())
        .bind(box_pub.to_vec())
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM wraps WHERE pool_id = $1 AND recipient = 'recovery'")
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    for (epoch, blob) in &wraps {
        sqlx::query(
            "INSERT INTO wraps (pool_id, recipient, epoch, blob) VALUES ($1, 'recovery', $2, $3)",
        )
        .bind(&pool_id)
        .bind(epoch)
        .bind(blob)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok(StatusCode::NO_CONTENT)
}
