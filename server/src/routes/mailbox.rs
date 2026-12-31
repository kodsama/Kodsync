// SPDX-License-Identifier: AGPL-3.0-only
//! Offers as a mailbox: the four sealed files of one pairing, each written
//! once. A join through the server runs the same pairing as one through a
//! shared folder; the server holds bytes sealed under a secret it never sees,
//! and keeps them only for the pairing window.

use axum::body::Body as RawBody;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::auth::{OfferOwner, digests_equal, owner_digest};
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::protocol::{HELLO_MAX_BYTES, INVITE_TTL_SECS, REVEAL_MAX_BYTES, WELCOME_MAX_BYTES};
use crate::ratelimit::{Admit, ClientIp, OfferGet, OfferPut};
use crate::state::{AppState, check_share, check_share_bytes};
use crate::wire::check_id22;

/// Live offers one source may hold. See `CHALLENGES_HELD`.
const OFFERS_HELD: &str =
    "SELECT COUNT(*) FROM offer_files WHERE name = 'hello' AND source = $1 AND expires_at > $2";

/// Bytes of the live offer files one source holds.
const OFFER_BYTES_HELD: &str =
    "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM offer_files WHERE source = $1 AND expires_at > $2";

/// The largest file of each name.
fn max_bytes(name: &str) -> Option<usize> {
    match name {
        "hello" | "answer" => Some(HELLO_MAX_BYTES),
        "reveal" => Some(REVEAL_MAX_BYTES),
        "welcome" => Some(WELCOME_MAX_BYTES),
        _ => None,
    }
}

/// Writes one file of an offer. The hello comes first and opens the offer
/// for the pairing window; it needs the owner token the device keeps. The
/// other files need a live hello. `201` when written, `409` when the name
/// holds a file already.
pub async fn put(
    State(state): State<AppState>,
    _gate: Admit<OfferPut>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path((offer_id, name)): Path<(String, String)>,
    body: RawBody,
) -> Result<StatusCode, ApiError> {
    check_id22("offerId", &offer_id)?;
    let max = max_bytes(&name).ok_or_else(ApiError::not_found)?;
    let data = axum::body::to_bytes(body, max).await.map_err(|_| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            "The offer file is over its size.",
        )
    })?;
    let now = crate::now();
    let source = state.site_of(&ip);
    // The offer gauge reads on a pool connection of its own. It is admitted
    // before the write transaction takes one, since a transaction holding a
    // connection while another waits for one can exhaust the pool under a burst.
    let owner = if name == "hello" {
        Some(owner_digest(&headers)?)
    } else {
        None
    };
    if owner.is_some() {
        if live_hello(&state.db, &offer_id, now).await?.is_some() {
            return Ok(StatusCode::CONFLICT);
        }
        // The share is checked before the gauge admits: a refused offer must not
        // take a slot of the table it never fills.
        check_share(
            &state.db,
            OFFERS_HELD,
            &source,
            state.config.max_offers_per_address,
        )
        .await?;
    }
    // Every file costs its bytes, whichever name it has: an offer's four files
    // fill the table as much as its hello does. The share is checked first, so
    // a refused write takes no slot of the server's total.
    let bytes = data.len() as i64;
    let share = state.config.max_offer_bytes_per_address;
    check_share_bytes(&state.db, OFFER_BYTES_HELD, &source, bytes, share, || {
        ApiError::offer_quota(share)
    })
    .await?;
    let total = state.config.max_offer_bytes;
    let bytes_slot = state
        .gauges
        .offer_bytes
        .admit_weighted(&state.db, total, bytes, || ApiError::offer_quota(total))
        .await?;
    if owner.is_some() {
        // A refused hello gives its bytes back: the write never happens.
        if let Err(refused) = state
            .gauges
            .offers
            .admit(&state.db, state.config.max_offers)
            .await
        {
            state.gauges.offer_bytes.release(bytes_slot).await;
            return Err(refused);
        }
    }
    // Nothing a client sends fails after this point, only a database fault
    // does, so an offer slot is not given back as a presence's is. The bytes
    // are given back unless the file was written.
    let stored = store_file(&state, &offer_id, &name, &data, owner, &source, now).await;
    if !matches!(stored, Ok(StatusCode::CREATED)) {
        state.gauges.offer_bytes.release(bytes_slot).await;
    }
    stored
}

/// Writes one offer file in a write transaction. `owner` is the digest of a
/// hello's owner token, and `None` for the other files, which need a live hello.
async fn store_file(
    state: &AppState,
    offer_id: &str,
    name: &str,
    data: &[u8],
    owner: Option<[u8; 64]>,
    source: &str,
    now: i64,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin_write(state, Scope::Server).await?;
    let hello = live_hello(&mut *tx, offer_id, now).await?;
    let (expires_at, owner_hash) = if let Some(owner) = owner {
        // An expired offer under this id is gone; its files go with it. A live
        // hello, one a concurrent request wrote, is kept: the insert below then
        // answers 409.
        sqlx::query("DELETE FROM offer_files WHERE offer_id = $1 AND expires_at <= $2")
            .bind(offer_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        (now + INVITE_TTL_SECS, Some(owner.to_vec()))
    } else {
        (hello.ok_or_else(ApiError::offer_gone)?, None)
    };
    let written = sqlx::query(
        "INSERT INTO offer_files (offer_id, name, data, owner_hash, source, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (offer_id, name) DO NOTHING",
    )
    .bind(offer_id)
    .bind(name)
    .bind(data)
    .bind(owner_hash)
    .bind(source)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(if written == 1 {
        StatusCode::CREATED
    } else {
        StatusCode::CONFLICT
    })
}

/// The expiry of an offer's live hello, if it has one.
async fn live_hello<'c>(
    db: impl sqlx::Executor<'c, Database = sqlx::Any>,
    offer_id: &str,
    now: i64,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT expires_at FROM offer_files WHERE offer_id = $1 AND name = 'hello' AND expires_at > $2",
    )
    .bind(offer_id)
    .bind(now)
    .fetch_optional(db)
    .await
}

/// One file of a live offer, or `404`.
pub async fn get(
    State(state): State<AppState>,
    _gate: Admit<OfferGet>,
    Path((offer_id, name)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    check_id22("offerId", &offer_id)?;
    max_bytes(&name).ok_or_else(ApiError::not_found)?;
    let data: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT data FROM offer_files WHERE offer_id = $1 AND name = $2 AND expires_at > $3",
    )
    .bind(&offer_id)
    .bind(&name)
    .bind(crate::now())
    .fetch_optional(&state.db)
    .await?;
    let Some(data) = data else {
        // A file not written yet is `404`; an offer that ended, `410`.
        let live: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM offer_files WHERE offer_id = $1 AND name = 'hello' AND expires_at > $2",
        )
        .bind(&offer_id)
        .bind(crate::now())
        .fetch_optional(&state.db)
        .await?;
        return Err(if live.is_some() {
            ApiError::not_found()
        } else {
            ApiError::offer_gone()
        });
    };
    let mut response = data.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(response)
}

/// Removes an offer and its files. Only the device that posted the hello
/// holds the token. The token is checked before the write lock, so a caller
/// without it never holds up the writers of every offer.
pub async fn delete(
    State(state): State<AppState>,
    _gate: Admit<OfferGet>,
    OfferOwner(owner): OfferOwner,
    Path(offer_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    check_id22("offerId", &offer_id)?;
    let stored: Option<Option<Vec<u8>>> = sqlx::query_scalar(
        "SELECT owner_hash FROM offer_files WHERE offer_id = $1 AND name = 'hello'",
    )
    .bind(&offer_id)
    .fetch_optional(&state.db)
    .await?;
    match stored {
        None => return Ok(StatusCode::NO_CONTENT),
        Some(Some(hash))
            if <[u8; 64]>::try_from(hash.as_slice())
                .is_ok_and(|hash| digests_equal(&hash, &owner)) => {}
        Some(_) => return Err(ApiError::token_invalid()),
    }
    // An expired hello is replaced by the next owner's, so the owner is checked
    // again under the lock: a close that waited on it must not remove an offer
    // another device now holds.
    let mut tx = begin_write(&state, Scope::Server).await?;
    sqlx::query(
        "DELETE FROM offer_files WHERE offer_id = $1 AND EXISTS (
             SELECT 1 FROM offer_files WHERE offer_id = $1 AND name = 'hello' AND owner_hash = $2)",
    )
    .bind(&offer_id)
    .bind(owner.to_vec())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
