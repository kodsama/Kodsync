// SPDX-License-Identifier: AGPL-3.0-only
//! Offers: how a new device is pulled into a pool. The server sees an offer id
//! and sealed bytes, never the secret, so it cannot open the hello or the welcome.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{Auth, OfferOwner};
use crate::chain::{self, Actor, Kind, Payload};
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::events::Notice;
use crate::json::Body;
use crate::protocol::{
    HELLO_MAX_BYTES, INVITE_TTL_SECS, OFFER_TTL_SECS, POOL_DEVICES_MAX, REVEAL_MAX_BYTES,
    WELCOME_MAX_BYTES,
};
use crate::ratelimit::{Admit, ClientIp, OfferGet, OfferPut, WelcomeGet};
use crate::routes::pools::{count_other_live_devices, fetch_pool, put_device};
use crate::state::{AppState, check_share};
use crate::wire::{DeviceIn, b64u, check_app, check_id22, decode_sealed};

#[derive(Deserialize)]
pub struct PutOffer {
    app: String,
    hello: String,
}

/// Live offers one source may hold. See `CHALLENGES_HELD`.
const OFFERS_HELD: &str = "SELECT COUNT(*) FROM offers WHERE source = $1 AND expires_at > $2";

pub async fn put(
    State(state): State<AppState>,
    _gate: Admit<OfferPut>,
    ClientIp(ip): ClientIp,
    OfferOwner(owner): OfferOwner,
    Path(offer_id): Path<String>,
    Body(body): Body<PutOffer>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_id22("offerId", &offer_id)?;
    check_app("app", &body.app)?;
    let hello = decode_sealed("hello", &body.hello, HELLO_MAX_BYTES)?;
    let source = state.site_of(&ip);
    state
        .gauges
        .offers
        .admit(&state.db, state.config.max_offers)
        .await?;
    let now = crate::now();
    let expires_at = now + OFFER_TTL_SECS;
    let mut tx = begin_write(&state, Scope::Server).await?;
    // Counted under the server lock, so concurrent offers from one address
    // cannot both pass the cap.
    check_share(
        &mut *tx,
        OFFERS_HELD,
        &source,
        state.config.max_offers_per_address,
    )
    .await?;
    let live: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM offers WHERE id = $1 AND expires_at > $2")
            .bind(&offer_id)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
    if live.is_some() {
        return Err(ApiError::conflict(
            "offer_exists",
            "The offer id is already in use.",
        ));
    }
    sqlx::query(
        "INSERT INTO offers (id, app, hello, owner_hash, expires_at, state, source)
         VALUES ($1, $2, $3, $4, $5, 'waiting', $6)
         ON CONFLICT (id) DO UPDATE SET app = excluded.app, hello = excluded.hello,
           owner_hash = excluded.owner_hash, expires_at = excluded.expires_at,
           state = excluded.state, pool_id = NULL, welcome = NULL,
           invite_expires_at = NULL, reveal = NULL, answer = NULL, source = excluded.source",
    )
    .bind(&offer_id)
    .bind(&body.app)
    .bind(&hello)
    .bind(owner.to_vec())
    .bind(expires_at)
    .bind(&source)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "expiresAt": expires_at })),
    ))
}

pub async fn get(
    State(state): State<AppState>,
    _gate: Admit<OfferGet>,
    Path(offer_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    check_id22("offerId", &offer_id)?;
    type Row = (
        String,
        Vec<u8>,
        i64,
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT app, hello, expires_at, state, answer, reveal FROM offers
         WHERE id = $1 AND expires_at > $2",
    )
    .bind(&offer_id)
    .bind(crate::now())
    .fetch_optional(&state.db)
    .await?;
    let (app, hello, expires_at, offer_state, answer, reveal) =
        row.ok_or_else(ApiError::offer_gone)?;
    Ok(Json(json!({
        "app": app,
        "hello": b64u(&hello),
        "expiresAt": expires_at,
        "state": offer_state,
        "answer": answer.as_deref().map(b64u),
        "reveal": reveal.as_deref().map(b64u),
    })))
}

/// Another owner token is treated as an unknown offer: nothing is removed.
pub async fn cancel(
    State(state): State<AppState>,
    _gate: Admit<OfferGet>,
    OfferOwner(owner): OfferOwner,
    Path(offer_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    check_id22("offerId", &offer_id)?;
    sqlx::query("DELETE FROM offers WHERE id = $1 AND owner_hash = $2")
        .bind(&offer_id)
        .bind(owner.to_vec())
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Answer {
    answer: String,
}

/// A member's answer to an offer: its nonce, sealed under the offer's K_psk.
/// One answer per offer, from one pool; the new device reveals only after it,
/// and only that pool may then post the welcome. The same answer from the same
/// pool is accepted again, so a member whose response was lost can retry.
pub async fn answer(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, offer_id)): Path<(String, String)>,
    Body(body): Body<Answer>,
) -> Result<StatusCode, ApiError> {
    auth.for_pool(&pool_id)?;
    check_id22("offerId", &offer_id)?;
    let blob = decode_sealed("answer", &body.answer, REVEAL_MAX_BYTES)?;
    let now = crate::now();
    let done = sqlx::query(
        "UPDATE offers SET answer = $1, pool_id = $2
         WHERE id = $3 AND state = 'waiting' AND expires_at > $4
           AND app = (SELECT app FROM pools WHERE id = $2)
           AND (answer IS NULL OR (answer = $1 AND pool_id = $2))",
    )
    .bind(&blob)
    .bind(&pool_id)
    .bind(&offer_id)
    .bind(now)
    .execute(&state.db)
    .await?;
    if done.rows_affected() == 1 {
        return Ok(StatusCode::NO_CONTENT);
    }
    // An answer from a pool of another app would take the offer for nothing:
    // the welcome refuses it later, so it is refused here.
    let live: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT o.app, p.app FROM offers o LEFT JOIN pools p ON p.id = $2
         WHERE o.id = $1 AND o.expires_at > $3",
    )
    .bind(&offer_id)
    .bind(&pool_id)
    .bind(now)
    .fetch_optional(&state.db)
    .await?;
    match live {
        Some((offer_app, pool_app)) if pool_app.as_deref() != Some(offer_app.as_str()) => {
            Err(ApiError::conflict(
                "app_mismatch",
                "The offer is for another app than the pool.",
            ))
        }
        Some(_) => Err(ApiError::conflict(
            "offer_taken",
            "Another member already answered this offer.",
        )),
        None => Err(ApiError::offer_gone()),
    }
}

#[derive(Deserialize)]
pub struct Welcome {
    device: DeviceIn,
    welcome: String,
    /// The newest epoch sealed into the welcome. A rotation since then would
    /// leave the new device without the current key and no way to get it.
    epoch: i64,
    /// The add entry, signed by the approving member's device key.
    chain: String,
}

pub async fn welcome(
    State(state): State<AppState>,
    auth: Auth,
    Path((pool_id, offer_id)): Path<(String, String)>,
    Body(body): Body<Welcome>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    auth.for_pool(&pool_id)?;
    check_id22("offerId", &offer_id)?;
    let device = body.device.validate("device")?;
    let welcome = decode_sealed("welcome", &body.welcome, WELCOME_MAX_BYTES)?;
    let now = crate::now();

    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::Add,
        Actor::Device(&auth.device_id),
    )
    .await?;
    let mut tx = begin_write(&state, Scope::ServerAndPool(&pool_id)).await?;
    auth.recheck(&mut tx).await?;
    type OfferRow = (String, String, Option<String>, Option<Vec<u8>>);
    let offer: Option<OfferRow> = sqlx::query_as(
        "SELECT app, state, pool_id, reveal FROM offers
         WHERE id = $1 AND expires_at > $2",
    )
    .bind(&offer_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let (offer_app, offer_state, answered_by, reveal) = offer.ok_or_else(ApiError::offer_gone)?;
    if offer_state != "waiting" || answered_by.as_deref().is_some_and(|p| p != pool_id) {
        return Err(ApiError::conflict(
            "offer_taken",
            "Another member already answered this offer.",
        ));
    }
    // The keys leave only after the digits: the member answered, and the new
    // device revealed its nonce, so both screens could show them.
    if answered_by.is_none() || reveal.is_none() {
        return Err(ApiError::conflict(
            "offer_unconfirmed",
            "The offer has no answer and reveal yet: the digits come before the welcome.",
        ));
    }
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    if body.epoch != pool.current_epoch {
        return Err(ApiError::conflict(
            "epoch_conflict",
            "The welcome does not carry the pool's current epoch.",
        )
        .with("currentEpoch", pool.current_epoch));
    }
    if offer_app != pool.app {
        return Err(ApiError::conflict(
            "app_mismatch",
            "The offer is for another app than the pool.",
        ));
    }
    let existing: Option<String> =
        sqlx::query_scalar("SELECT status FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(&pool_id)
            .bind(&device.id)
            .fetch_optional(&mut *tx)
            .await?;
    if existing.as_deref() == Some("active") {
        return Err(ApiError::conflict(
            "device_exists",
            "This device is already active in the pool.",
        ));
    }
    if count_other_live_devices(&mut tx, &pool_id, &device.id).await? >= POOL_DEVICES_MAX {
        return Err(ApiError::conflict(
            "pool_full",
            "The pool's device limit is reached.",
        ));
    }
    let protocol = pool.protocol as u16;
    if !(device.protocol_min..=device.protocol_max).contains(&protocol) {
        return Err(ApiError::conflict(
            "protocol_mismatch",
            "The pool's protocol is outside the new device's range.",
        )
        .with("poolProtocol", protocol)
        .with("deviceMin", device.protocol_min)
        .with("deviceMax", device.protocol_max));
    }
    let invite_expires_at = now + INVITE_TTL_SECS;
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    if chain::payload_of(&entry)?
        != (Payload::Add {
            device_id: device.id.clone(),
            sign_pub: device.sign_pub.clone(),
            box_pub: device.box_pub.clone(),
        })
    {
        return Err(chain::payload_mismatch());
    }
    chain::append(&mut tx, &pool_id, &entry).await?;
    put_device(
        &mut tx,
        &pool_id,
        &device,
        "invited",
        protocol,
        Some(invite_expires_at),
        now,
    )
    .await?;
    sqlx::query(
        "UPDATE offers SET state = 'welcomed', pool_id = $1, welcome = $2, invite_expires_at = $3 WHERE id = $4",
    )
    .bind(&pool_id)
    .bind(&welcome)
    .bind(invite_expires_at)
    .bind(&offer_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "inviteExpiresAt": invite_expires_at })),
    ))
}

/// Posts the new device's nonce. Only the owner may reveal, and only once a
/// member answered: both sides then compute the digits, and the member checks
/// the nonce against the commitment in the hello before it sends any key. The
/// same reveal is accepted again, so a device whose response was lost can retry.
pub async fn reveal(
    State(state): State<AppState>,
    _gate: Admit<OfferPut>,
    OfferOwner(owner): OfferOwner,
    Path(offer_id): Path<String>,
    Body(body): Body<Reveal>,
) -> Result<StatusCode, ApiError> {
    check_id22("offerId", &offer_id)?;
    let blob = decode_sealed("reveal", &body.reveal, REVEAL_MAX_BYTES)?;
    let done = sqlx::query(
        "UPDATE offers SET reveal = $1
         WHERE id = $2 AND owner_hash = $3 AND state = 'waiting' AND answer IS NOT NULL
           AND (reveal IS NULL OR reveal = $1) AND expires_at > $4",
    )
    .bind(&blob)
    .bind(&offer_id)
    .bind(owner.to_vec())
    .bind(crate::now())
    .execute(&state.db)
    .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::offer_gone());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Reveal {
    reveal: String,
}

/// Another owner token is treated as an unknown offer: `offer_gone`.
pub async fn collect(
    State(state): State<AppState>,
    _gate: Admit<WelcomeGet>,
    OfferOwner(owner): OfferOwner,
    Path(offer_id): Path<String>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_id22("offerId", &offer_id)?;
    // One statement changes the state and returns the welcome, so two
    // collectors cannot both get it. The row stays for the reveal, which
    // comes after collecting; the sealed welcome stays with it until expiry.
    let taken: Option<(String, Vec<u8>, i64)> = sqlx::query_as(
        "UPDATE offers SET state = 'collected'
         WHERE id = $1 AND owner_hash = $2 AND state = 'welcomed' AND expires_at > $3
         RETURNING pool_id, welcome, invite_expires_at",
    )
    .bind(&offer_id)
    .bind(owner.to_vec())
    .bind(crate::now())
    .fetch_optional(&state.db)
    .await?;
    if let Some((pool_id, welcome, invite_expires_at)) = taken {
        return Ok((
            StatusCode::OK,
            Json(json!({
                "poolId": pool_id,
                "welcome": b64u(&welcome),
                "inviteExpiresAt": invite_expires_at,
            })),
        ));
    }
    let waiting: Option<i64> = sqlx::query_scalar(
        "SELECT expires_at FROM offers
         WHERE id = $1 AND owner_hash = $2 AND state = 'waiting' AND expires_at > $3",
    )
    .bind(&offer_id)
    .bind(owner.to_vec())
    .bind(crate::now())
    .fetch_optional(&state.db)
    .await?;
    let expires_at = waiting.ok_or_else(ApiError::offer_gone)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "state": "waiting", "expiresAt": expires_at })),
    ))
}
