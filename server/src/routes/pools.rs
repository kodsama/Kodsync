// SPDX-License-Identifier: AGPL-3.0-only
//! A pool's row, its device rows and its deletion. Membership, keys and files
//! are the feed's, see `routes::files`; the server keeps only what those need.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use sqlx::AnyConnection;
use sqlx::FromRow;

use crate::auth::{Auth, Proof};
use crate::chain;
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::json::Body;
use crate::state::AppState;
use crate::wire::Device;

#[derive(FromRow)]
pub struct PoolRow {
    pub id: String,
    pub app: String,
    pub owner_id: String,
    pub protocol: i64,
    pub recovery_sign_pub: Vec<u8>,
    pub recovery_box_pub: Vec<u8>,
    pub created_on: String,
    pub last_write_on: String,
    pub last_session_on: String,
    pub bytes: i64,
}

#[derive(FromRow)]
pub struct DeviceRow {
    pub id: String,
    pub status: String,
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
    pub fn to_json(&self) -> Value {
        json!({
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
        })
    }
}

pub async fn fetch_pool(conn: &mut AnyConnection, id: &str) -> Result<PoolRow, ApiError> {
    sqlx::query_as(
        "SELECT id, app, owner_id, protocol, recovery_sign_pub, recovery_box_pub, created_on,
                last_write_on, last_session_on, bytes
         FROM pools WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(ApiError::pool_not_found)
}

/// Registers a device of a pool, or re-registers one: a leftover row of the same
/// id (invited, removed) is replaced.
pub async fn put_device(
    conn: &mut AnyConnection,
    pool_id: &str,
    device: &Device,
    status: &str,
    joined_protocol: u16,
    now: i64,
) -> Result<(), ApiError> {
    let today = crate::day(now);
    sqlx::query(
        "INSERT INTO devices
         (pool_id, id, status, sign_pub, box_pub, platform, client, library, protocol_min,
          protocol_max, joined_on, joined_protocol, joined_library, last_seen_on, read_seq,
          invite_expires_at, removed_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 0, NULL, NULL)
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
    .execute(conn)
    .await?;
    Ok(())
}

pub async fn delete(
    State(state): State<AppState>,
    auth: Auth,
    Path(pool_id): Path<String>,
    headers: HeaderMap,
    Body(proof): Body<Proof>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    let origin = crate::auth::sign_in_origin(state.config.public_origin.as_deref(), &headers);
    let verified = auth
        .check_confirm(&state.db, "delete-pool", &auth.device_id, &origin, &proof)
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
    Ok(StatusCode::NO_CONTENT)
}
