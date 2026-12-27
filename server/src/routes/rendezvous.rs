// SPDX-License-Identifier: AGPL-3.0-only
//! Rendezvous: where the devices of a peer pool post presences so the others
//! can find their addresses. Topics and presences are opaque. The client derives
//! the topic from the pool key, so the server cannot tell which pool or device
//! a post belongs to.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::json::Body;
use crate::protocol::{
    BUSY_RETRY_SECS, RENDEZVOUS_MAX_BYTES, RENDEZVOUS_MAX_LIVE, RENDEZVOUS_PER_ADDRESS,
    RENDEZVOUS_PER_TOPIC, RENDEZVOUS_TOPIC_BYTES, RENDEZVOUS_TTL_SECS,
};
use crate::ratelimit::{Admit, ClientIp, ObservedAddr, RendezvousGet, RendezvousPut};
use crate::state::{AppState, check_share};
use crate::wire::{b64u, decode_exact, decode_sealed};

const PRESENCES_HELD: &str = "SELECT COUNT(*) FROM presences WHERE source = $1 AND expires_at > $2";
const PRESENCES_ON_TOPIC: &str =
    "SELECT COUNT(*) FROM presences WHERE topic = $1 AND expires_at > $2";

#[derive(Deserialize)]
pub struct PostPresence {
    presence: String,
}

pub async fn post(
    State(state): State<AppState>,
    _gate: Admit<RendezvousPut>,
    ObservedAddr(observed, observed_port): ObservedAddr,
    ClientIp(ip): ClientIp,
    Path(topic): Path<String>,
    Body(body): Body<PostPresence>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    decode_exact::<RENDEZVOUS_TOPIC_BYTES>("topic", &topic)?;
    let presence = decode_sealed("presence", &body.presence, RENDEZVOUS_MAX_BYTES)?;
    let source = state.site_of(&ip);
    check_share(&state.db, PRESENCES_HELD, &source, RENDEZVOUS_PER_ADDRESS).await?;
    // The slot is given back when the presence is not stored, so a topic that is
    // full or a failed write holds no slot of the table.
    let slot = state
        .gauges
        .presences
        .admit(&state.db, RENDEZVOUS_MAX_LIVE)
        .await?;
    let expires_at = match store_presence(&state, &topic, &presence, &source).await {
        Ok(expires_at) => expires_at,
        Err(error) => {
            state.gauges.presences.release(slot).await;
            return Err(error);
        }
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "expiresAt": expires_at,
            "observed": observed.map(|ip| ip.to_string()),
            "observedPort": observed_port,
        })),
    ))
}

/// Stores a presence on its topic, unless the topic holds its share already.
/// Returns the time the presence expires.
async fn store_presence(
    state: &AppState,
    topic: &str,
    presence: &[u8],
    source: &str,
) -> Result<i64, ApiError> {
    let now = crate::now();
    let expires_at = now + RENDEZVOUS_TTL_SECS;
    // The topic lock makes the per-topic count exact across processes.
    let mut tx = begin_write(state, Scope::Topic(topic)).await?;
    let held: i64 = sqlx::query_scalar(PRESENCES_ON_TOPIC)
        .bind(topic)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
    if held >= RENDEZVOUS_PER_TOPIC {
        return Err(ApiError::server_busy(BUSY_RETRY_SECS));
    }
    sqlx::query(
        "INSERT INTO presences (id, topic, presence, source, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(b64u(&crate::random_bytes::<16>()))
    .bind(topic)
    .bind(presence)
    .bind(source)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(expires_at)
}

pub async fn list(
    State(state): State<AppState>,
    _gate: Admit<RendezvousGet>,
    Path(topic): Path<String>,
) -> Result<Json<Value>, ApiError> {
    decode_exact::<RENDEZVOUS_TOPIC_BYTES>("topic", &topic)?;
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT presence, expires_at FROM presences
         WHERE topic = $1 AND expires_at > $2 ORDER BY expires_at, id",
    )
    .bind(&topic)
    .bind(crate::now())
    .fetch_all(&state.db)
    .await?;
    let presences: Vec<Value> = rows
        .into_iter()
        .map(|(bytes, expires_at)| json!({ "presence": b64u(&bytes), "expiresAt": expires_at }))
        .collect();
    Ok(Json(json!({ "presences": presences })))
}
