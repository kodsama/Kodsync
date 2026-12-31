// SPDX-License-Identifier: AGPL-3.0-only
//! Challenges, pool creation, sessions and recovery. Every signed request
//! spends one challenge, so no clock has to agree.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::AnyConnection;

use crate::auth::{
    consume_challenge, issue_session, new_challenge, sign_in_origin, verify_signature,
};
use crate::chain;
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::feed::ENTRIES_MAX;
use crate::json::Body;
use crate::protocol::{PROTOCOL_MAX, PROTOCOL_MIN};
use crate::ratelimit::{Admit, Challenges, ClientIp, CreatePool, CreatePoolDay, Sessions};
use crate::routes::pools::{fetch_pool, put_device};
use crate::state::{AppState, check_share};
use crate::wire::{DeviceIn, b64u, check_app, check_id22, check_pool_id, check_versions};

/// Live challenges one source may hold. Sources are counted apart, so one
/// address cannot take the whole table.
const CHALLENGES_HELD: &str =
    "SELECT COUNT(*) FROM challenges WHERE source = $1 AND expires_at > $2";

pub async fn challenge(
    State(state): State<AppState>,
    _gate: Admit<Challenges>,
    ClientIp(ip): ClientIp,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let source = state.site_of(&ip);
    check_share(
        &state.db,
        CHALLENGES_HELD,
        &source,
        state.config.max_challenges_per_address,
    )
    .await?;
    state
        .gauges
        .challenges
        .admit(&state.db, state.config.max_challenges)
        .await?;
    let (challenge, expires_at) = new_challenge(&state.db, crate::now(), &source).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "challenge": challenge, "expiresAt": expires_at })),
    ))
}

/// Whether the pool id is in use, or was retired and may not be reused.
async fn pool_id_taken(conn: &mut AnyConnection, pool_id: &str) -> Result<bool, ApiError> {
    let taken: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM pools WHERE id = $1 UNION ALL SELECT 1 FROM retired_pool_ids WHERE id = $1",
    )
    .bind(pool_id)
    .fetch_optional(conn)
    .await?;
    Ok(taken.is_some())
}

async fn ensure_pool_free(conn: &mut AnyConnection, pool_id: &str) -> Result<(), ApiError> {
    if pool_id_taken(conn, pool_id).await? {
        return Err(pool_exists());
    }
    Ok(())
}

fn pool_exists() -> ApiError {
    ApiError::conflict("pool_exists", "The pool id is taken. Make a new one.")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedPoolBody {
    pool_id: String,
    app: String,
    protocol: i64,
    device: DeviceIn,
    entitlement: Option<String>,
    /// The genesis entry, signed by the creator's device key. Its payload names
    /// the recovery kit, whose key may later sign recovery entries.
    chain: String,
    /// The chain entries after genesis, base64url, in seq order. The registering
    /// device must be a member once they are applied, so a stranger holding only
    /// the genesis cannot register.
    #[serde(default)]
    entries: Vec<String>,
    /// A fresh challenge from `POST /v1/challenges`, which `signature` answers.
    challenge: String,
    /// The registering device's signature over the `create-pool` message: the
    /// genesis names the creator's key, and a member added by the chain has
    /// the key its add entry names. The genesis alone is public, so it proves
    /// nothing about who holds the key.
    signature: String,
}

/// Registers a feed pool: the server then takes its files from members. The
/// pool's data, wraps and feeds arrive through the files routes; this call
/// only records who may write, from the genesis entry. A member other than
/// the creator registers a pool that adds this server as a route later: it
/// is let in to relay the feeds, which then name every member.
pub async fn create_feed_pool(
    State(state): State<AppState>,
    _gate: Admit<CreatePool>,
    _day: Admit<CreatePoolDay>,
    headers: HeaderMap,
    Body(body): Body<FeedPoolBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    if state.config.entitlement_keys.is_empty() && !state.config.open_pool_creation {
        return Err(ApiError::pool_creation_closed());
    }
    check_pool_id("poolId", &body.pool_id)?;
    check_app("app", &body.app)?;
    if !(i64::from(PROTOCOL_MIN)..=i64::from(PROTOCOL_MAX)).contains(&body.protocol) {
        return Err(ApiError::protocol_unsupported(
            u16::try_from(body.protocol).unwrap_or(0),
        ));
    }
    let protocol = body.protocol as u16;
    let device = body.device.clone().validate("device")?;
    if !(device.protocol_min..=device.protocol_max).contains(&protocol) {
        return Err(ApiError::invalid(
            "device.protocolMin",
            "The device's protocol range must include the pool's protocol.",
        ));
    }
    let now = crate::now();
    crate::entitlement::check(
        &state.config.entitlement_keys,
        body.entitlement.as_deref(),
        &body.app,
        &body.pool_id,
        state.config.public_origin.as_deref().unwrap_or_default(),
        now,
    )?;
    // The slot is taken for the pool this request makes. A refusal after that
    // gives it back, so a request that writes nothing holds no slot of the cap.
    let slot = if state.config.max_pools > 0 {
        Some(
            state
                .gauges
                .pools
                .admit(&state.db, state.config.max_pools)
                .await?,
        )
    } else {
        None
    };
    let made = register_feed_pool(&state, &headers, &body, device, protocol, now).await;
    if let (Some(slot), Err(_)) = (slot, &made) {
        state.gauges.pools.release(slot).await;
    }
    made
}

/// The write of a feed pool once its slot is taken: the genesis, the kit, the
/// entries and the registering device's signature, in one transaction.
async fn register_feed_pool(
    state: &AppState,
    headers: &HeaderMap,
    body: &FeedPoolBody,
    device: crate::wire::Device,
    protocol: u16,
    now: i64,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    ensure_pool_free(&mut *state.db.acquire().await?, &body.pool_id).await?;
    let raw = crate::wire::decode_b64u("chain", &body.chain)?;
    let (_, genesis) = chain::genesis(&body.app, &body.pool_id, &raw)?;
    if body.entries.len() > ENTRIES_MAX as usize {
        return Err(ApiError::invalid(
            "entries",
            "A registration carries at most 1024 chain entries.",
        ));
    }
    let entries = body
        .entries
        .iter()
        .map(|text| crate::wire::decode_b64u("entries", text))
        .collect::<Result<Vec<_>, _>>()?;
    // Verified before the lock, as a segment is: the lock is server-wide, and
    // a registration's entries are as many as a segment's.
    let verified =
        crate::routes::membership::registration_keys(&body.app, &body.pool_id, &genesis, &entries);
    let creator = crate::wire::Device {
        id: genesis.device_id,
        sign_pub: genesis.sign_pub,
        box_pub: genesis.box_pub,
        platform: String::new(),
        client: String::new(),
        library: String::new(),
        protocol_min: protocol,
        protocol_max: protocol,
    };
    let ((kit_id, kit_package), kit_sign, kit_box) = (
        (genesis.kit_id, genesis.kit_package),
        genesis.kit_sign_pub,
        genesis.kit_box_pub,
    );
    let today = crate::day(now);
    let mut tx = begin_write(state, Scope::Server).await?;
    ensure_pool_free(&mut tx, &body.pool_id).await?;
    sqlx::query(
        "INSERT INTO pools (id, app, protocol, recovery_sign_pub, recovery_box_pub,
                            created_on, last_write_on, last_session_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&body.pool_id)
    .bind(&body.app)
    .bind(i64::from(protocol))
    .bind(&kit_sign)
    .bind(&kit_box)
    .bind(&today)
    .bind(&today)
    .bind(&today)
    .execute(&mut *tx)
    .await?;
    put_device(&mut tx, &body.pool_id, &creator, "invited", protocol, now).await?;
    // The genesis keys are held like any device's, so no later add or rekey
    // takes them over once they are superseded.
    crate::routes::membership::remember_keys(
        &mut tx,
        &body.pool_id,
        &creator.id,
        &creator.sign_pub,
        &creator.box_pub,
    )
    .await?;
    let kit = crate::wire::Device {
        id: crate::routes::files::KIT_DEVICE.to_owned(),
        sign_pub: kit_sign.clone(),
        box_pub: kit_box.clone(),
        platform: String::new(),
        client: String::new(),
        library: String::new(),
        protocol_min: protocol,
        protocol_max: protocol,
    };
    put_device(&mut tx, &body.pool_id, &kit, "active", protocol, now).await?;
    crate::routes::membership::remember_keys(
        &mut tx,
        &body.pool_id,
        &kit.id,
        &kit.sign_pub,
        &kit.box_pub,
    )
    .await?;
    if !crate::routes::kits::replace(&mut tx, &body.pool_id, &b64u(&kit_id), &kit_package).await? {
        return Err(crate::routes::kits::kit_in_use());
    }
    // The entries run through the same rules as a segment's, so only what the
    // chain admits becomes a member.
    let pool = fetch_pool(&mut tx, &body.pool_id).await?;
    // No member of a new pool is active before the registering device is put
    // active below, and only an active member's delete applies, so no delete in
    // these entries ends the pool part way through.
    for (raw, key) in entries.iter().zip(verified) {
        crate::routes::membership::apply_entry(
            &mut tx,
            &pool,
            raw,
            key.as_deref(),
            state.now_ms(),
            false,
            state.config.max_devices_per_pool,
        )
        .await?;
    }
    let member: Option<(Vec<u8>, Vec<u8>, String)> = sqlx::query_as(
        "SELECT sign_pub, box_pub, status FROM devices WHERE pool_id = $1 AND id = $2",
    )
    .bind(&body.pool_id)
    .bind(&device.id)
    .fetch_optional(&mut *tx)
    .await?;
    match member {
        Some((sign, box_key, status))
            if status != "removed" && sign == device.sign_pub && box_key == device.box_pub => {}
        _ => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "device_not_member",
                "The device is not a member of this pool's chain.",
            ));
        }
    }
    // The key is the chain's for this device, so the signature proves the
    // registering device holds the key the chain names for it. Checked inside
    // the transaction, which rolls back on refusal and leaves no pool row.
    verify_signature(
        "create-pool",
        &body.app,
        &body.challenge,
        &body.pool_id,
        &device.id,
        &sign_in_origin(state.config.public_origin.as_deref(), headers),
        &device.sign_pub,
        &body.signature,
    )?;
    consume_challenge(&mut tx, &body.challenge, now).await?;
    put_device(&mut tx, &body.pool_id, &device, "active", protocol, now).await?;
    let session = issue_session(&mut tx, &body.pool_id, &device.id, now).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "session": session }))))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionBody {
    pool_id: String,
    device_id: String,
    challenge: String,
    signature: String,
    client: String,
    library: String,
    protocol_min: i64,
    protocol_max: i64,
}

/// The key an unknown pool or device is checked against, so the check costs
/// what a real one does. It is no device's key and its `t1` is not all zero,
/// so it decodes like any other. The caller ignores the verdict and refuses
/// the sign-in.
const NO_DEVICE_SIGN_PUB: [u8; crate::sign::SIGN_PUB_BYTES] = {
    let mut key = [0; crate::sign::SIGN_PUB_BYTES];
    key[crate::sign::SIGN_PUB_BYTES - 1] = 1;
    key
};

pub async fn create_session(
    State(state): State<AppState>,
    _gate: Admit<Sessions>,
    headers: HeaderMap,
    Body(body): Body<SessionBody>,
) -> Result<Json<Value>, ApiError> {
    check_pool_id("poolId", &body.pool_id)?;
    check_id22("deviceId", &body.device_id)?;
    let (min, max) = check_versions(
        "",
        &body.client,
        &body.library,
        body.protocol_min,
        body.protocol_max,
    )?;

    let now = crate::now();
    let origin = sign_in_origin(state.config.public_origin.as_deref(), &headers);
    // The signature is checked before the write lock, so a bad one never waits
    // behind other writers. An unknown pool or device checks the signature
    // against a key no device holds, so it costs what a known device's check
    // costs and the refusal is the same bad signature. Sign-in does not reveal
    // which ids exist.
    let stored: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT d.sign_pub, p.app FROM devices d JOIN pools p ON p.id = d.pool_id \
         WHERE d.pool_id = $1 AND d.id = $2",
    )
    .bind(&body.pool_id)
    .bind(&body.device_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((sign_pub, app)) = stored else {
        let _ = verify_signature(
            "session",
            "kodsync",
            &body.challenge,
            &body.pool_id,
            &body.device_id,
            &origin,
            &NO_DEVICE_SIGN_PUB,
            &body.signature,
        );
        return Err(ApiError::signature_invalid());
    };
    // The signature comes first, so only the device's own key learns what became of it.
    verify_signature(
        "session",
        &app,
        &body.challenge,
        &body.pool_id,
        &body.device_id,
        &origin,
        &sign_pub,
        &body.signature,
    )?;

    let mut tx = begin_write(&state, Scope::Pool(&body.pool_id)).await?;
    consume_challenge(&mut tx, &body.challenge, now).await?;
    let device: Option<(Vec<u8>, String)> =
        sqlx::query_as("SELECT sign_pub, status FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(&body.pool_id)
            .bind(&body.device_id)
            .fetch_optional(&mut *tx)
            .await?;
    // A refusal past this point keeps the challenge spent: the answer was a
    // valid signature, and rolling back would let it be sent again.
    let refusal = match device {
        Some((current_key, _)) if current_key != sign_pub => Some(ApiError::signature_invalid()),
        None => Some(ApiError::signature_invalid()),
        Some((_, status)) if status == "removed" => {
            Some(chain::device_removed(&mut tx, &body.pool_id, &body.device_id).await?)
        }
        Some(_) => None,
    };
    if let Some(refusal) = refusal {
        tx.commit().await?;
        return Err(refusal);
    }
    let pool = fetch_pool(&mut tx, &body.pool_id).await?;
    let today = crate::day(now);
    sqlx::query(
        "UPDATE devices SET status = 'active', client = $1, library = $2,
                protocol_min = $3, protocol_max = $4, last_seen_on = $5
         WHERE pool_id = $6 AND id = $7",
    )
    .bind(&body.client)
    .bind(&body.library)
    .bind(i64::from(min))
    .bind(i64::from(max))
    .bind(&today)
    .bind(&body.pool_id)
    .bind(&body.device_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE pools SET last_session_on = $1 WHERE id = $2")
        .bind(&today)
        .bind(&body.pool_id)
        .execute(&mut *tx)
        .await?;
    let session = issue_session(&mut tx, &body.pool_id, &body.device_id, now).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "session": session,
        "status": "active",
        "poolProtocol": pool.protocol,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A placeholder that failed to decode would refuse at once, so an unknown
    /// device would be told apart from a known one by the time it takes.
    #[test]
    fn the_unknown_device_key_decodes_like_a_real_one() {
        assert!(crate::sign::SignPub::from_bytes(&NO_DEVICE_SIGN_PUB).is_some());
    }
}
