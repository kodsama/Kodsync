// SPDX-License-Identifier: AGPL-3.0-only
//! Challenges, pool creation, sessions and recovery. Every signed request
//! spends one challenge, so no clock has to agree.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::AnyConnection;

use crate::auth::{consume_challenge, issue_session, new_challenge, verify_signature};
use crate::chain::{self, Actor, HASH_BYTES, Kind, Payload};
use crate::db::{Scope, begin_write};
use crate::error::ApiError;
use crate::events::Notice;
use crate::json::Body;
use crate::protocol::{POOL_DEVICES_MAX, PROTOCOL_MAX, PROTOCOL_MIN};
use crate::ratelimit::{
    Admit, Challenges, ClientIp, CreatePool, CreatePoolDay, RecoverIp, Sessions,
};
use crate::routes::pools::{self, count_other_live_devices, fetch_pool, pool_info, put_device};
use crate::state::{AppState, check_share};
use crate::wire::{
    DeviceIn, b64u, check_app, check_id22, check_pool_id, check_versions, decode_blob,
    decode_box_pub, decode_sign_pub, decode_wrap,
};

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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBody {
    pool_id: String,
    app: String,
    protocol: i64,
    recovery: RecoveryIn,
    device: DeviceIn,
    entitlement: Option<String>,
    /// The genesis entry, signed by the creator's device key.
    chain: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryIn {
    sign_pub: String,
    box_pub: String,
    wrap_commit: String,
    wraps: Vec<crate::routes::pools::EpochWrap>,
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

pub async fn create_pool(
    State(state): State<AppState>,
    _gate: Admit<CreatePool>,
    _day: Admit<CreatePoolDay>,
    Body(body): Body<CreateBody>,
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
    let recovery_sign = decode_sign_pub("recovery.signPub", &body.recovery.sign_pub)?;
    let recovery_box = decode_box_pub("recovery.boxPub", &body.recovery.box_pub)?;
    let wrap_commit = decode_blob(
        "recovery.wrapCommit",
        &body.recovery.wrap_commit,
        HASH_BYTES,
    )?;
    let [first] = body.recovery.wraps.as_slice() else {
        return Err(ApiError::invalid(
            "recovery.wraps",
            "Exactly one wrap, for epoch 1.",
        ));
    };
    if first.epoch != 1 {
        return Err(ApiError::invalid(
            "recovery.wraps",
            "Exactly one wrap, for epoch 1.",
        ));
    }
    let wrap = decode_wrap("recovery.wraps[0].blob", &first.blob)?;
    let device = body.device.validate("device")?;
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
    if state.config.max_pools > 0 {
        state
            .gauges
            .pools
            .admit(&state.db, state.config.max_pools)
            .await?;
    }
    let today = crate::day(now);
    // A taken id is answered before the entry is checked. The write transaction
    // checks it again, since another create may land in between.
    ensure_pool_free(&mut *state.db.acquire().await?, &body.pool_id).await?;
    let checked = chain::check(
        &state.db,
        &body.pool_id,
        &body.chain,
        Kind::Genesis,
        Actor::Genesis {
            app: &body.app,
            device_id: &device.id,
            sign_pub: &device.sign_pub,
        },
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Server).await?;
    ensure_pool_free(&mut tx, &body.pool_id).await?;
    sqlx::query(
        "INSERT INTO pools (id, app, owner_id, protocol, recovery_sign_pub, recovery_box_pub,
                            created_on, last_write_on, last_session_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&body.pool_id)
    .bind(&body.app)
    .bind(&device.id)
    .bind(i64::from(protocol))
    .bind(recovery_sign.to_vec())
    .bind(recovery_box.to_vec())
    .bind(&today)
    .bind(&today)
    .bind(&today)
    .execute(&mut *tx)
    .await?;
    put_device(
        &mut tx,
        &body.pool_id,
        &device,
        "active",
        protocol,
        None,
        now,
    )
    .await?;
    sqlx::query(
        "INSERT INTO wraps (pool_id, recipient, epoch, blob) VALUES ($1, 'recovery', 1, $2)",
    )
    .bind(&body.pool_id)
    .bind(&wrap)
    .execute(&mut *tx)
    .await?;
    let entry = chain::accept(&mut tx, &body.pool_id, checked).await?;
    let (kit_id, kit_package) = match chain::payload_of(&entry)? {
        Payload::Genesis {
            device_id,
            sign_pub,
            box_pub,
            kit_sign_pub,
            kit_id,
            kit_package,
            kit_box_pub,
            kit_wrap_commit,
            ..
        } if device_id == device.id
            && sign_pub == device.sign_pub
            && box_pub == device.box_pub
            && kit_sign_pub == recovery_sign
            && kit_box_pub == recovery_box
            && kit_wrap_commit == wrap_commit =>
        {
            (kit_id, kit_package)
        }
        _ => return Err(chain::payload_mismatch()),
    };
    crate::routes::kits::replace(&mut tx, &body.pool_id, &b64u(&kit_id), &kit_package).await?;
    chain::append(&mut tx, &body.pool_id, &entry).await?;
    let session = issue_session(&mut tx, &body.pool_id, &device.id, now).await?;
    let pool = pool_info(&mut tx, &state.config, &body.pool_id).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "session": session, "pool": pool })),
    ))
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
    let device = body.device.validate("device")?;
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
    if state.config.max_pools > 0 {
        state
            .gauges
            .pools
            .admit(&state.db, state.config.max_pools)
            .await?;
    }
    ensure_pool_free(&mut *state.db.acquire().await?, &body.pool_id).await?;
    // The genesis entry names its creator and is signed by it, so the key it
    // carries is the one its signature must verify with.
    let raw = crate::wire::decode_b64u("chain", &body.chain)?;
    let (genesis_device, genesis_key) =
        match chain::Entry::parse(&raw).map(|e| Payload::parse(e.kind, &e.payload)) {
            Ok(Ok(Payload::Genesis {
                device_id,
                sign_pub,
                ..
            })) => (device_id, sign_pub),
            _ => return Err(chain::invalid_entry("The entry is not a genesis entry.")),
        };
    let checked = chain::check(
        &state.db,
        &body.pool_id,
        &body.chain,
        Kind::Genesis,
        Actor::Genesis {
            app: &body.app,
            device_id: &genesis_device,
            sign_pub: &genesis_key,
        },
    )
    .await?;
    let ((kit_id, kit_package), creator, kit_sign, kit_box) =
        match Payload::parse(checked.entry().kind, &checked.entry().payload)
            .map_err(chain::invalid_entry)?
        {
            Payload::Genesis {
                device_id,
                sign_pub,
                box_pub,
                kit_sign_pub,
                kit_box_pub,
                kit_id,
                kit_package,
                ..
            } => (
                (kit_id, kit_package),
                crate::wire::Device {
                    id: device_id,
                    sign_pub,
                    box_pub,
                    platform: String::new(),
                    client: String::new(),
                    library: String::new(),
                    protocol_min: protocol,
                    protocol_max: protocol,
                },
                kit_sign_pub,
                kit_box_pub,
            ),
            _ => return Err(chain::payload_mismatch()),
        };
    let today = crate::day(now);
    let mut tx = begin_write(&state, Scope::Server).await?;
    ensure_pool_free(&mut tx, &body.pool_id).await?;
    sqlx::query(
        "INSERT INTO pools (id, app, owner_id, protocol, recovery_sign_pub, recovery_box_pub,
                            created_on, last_write_on, last_session_on)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&body.pool_id)
    .bind(&body.app)
    .bind(&device.id)
    .bind(i64::from(protocol))
    .bind(&kit_sign)
    .bind(&kit_box)
    .bind(&today)
    .bind(&today)
    .bind(&today)
    .execute(&mut *tx)
    .await?;
    if creator.id != device.id {
        put_device(&mut tx, &body.pool_id, &creator, "invited", protocol, None, now).await?;
    }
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
    put_device(&mut tx, &body.pool_id, &kit, "active", protocol, None, now).await?;
    crate::routes::kits::replace(&mut tx, &body.pool_id, &b64u(&kit_id), &kit_package).await?;
    put_device(&mut tx, &body.pool_id, &device, "active", protocol, None, now).await?;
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

pub async fn create_session(
    State(state): State<AppState>,
    _gate: Admit<Sessions>,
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
    // The signature is checked before the write lock, so a bad one never waits
    // behind other writers. An unknown pool and an unknown device get the
    // refusal of a bad signature, so sign-in does not reveal which ids exist.
    let stored: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT d.sign_pub, p.app FROM devices d JOIN pools p ON p.id = d.pool_id \
         WHERE d.pool_id = $1 AND d.id = $2",
    )
    .bind(&body.pool_id)
    .bind(&body.device_id)
    .fetch_optional(&state.db)
    .await?;
    let Some((sign_pub, app)) = stored else {
        return Err(ApiError::signature_invalid());
    };
    // The signature comes first, so only the device's own key learns what became of it.
    verify_signature(
        "session",
        &app,
        &body.challenge,
        &body.pool_id,
        &body.device_id,
        &sign_pub,
        &body.signature,
    )?;

    let mut tx = begin_write(&state, Scope::Pool(&body.pool_id)).await?;
    consume_challenge(&mut tx, &body.challenge, now).await?;
    let device: Option<(Vec<u8>, String, Option<i64>)> = sqlx::query_as(
        "SELECT sign_pub, status, invite_expires_at FROM devices WHERE pool_id = $1 AND id = $2",
    )
    .bind(&body.pool_id)
    .bind(&body.device_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (current_key, status, invite_expires_at) =
        device.ok_or_else(ApiError::signature_invalid)?;
    (current_key == sign_pub)
        .then_some(())
        .ok_or_else(ApiError::signature_invalid)?;
    if status == "removed" {
        return Err(chain::device_removed(&mut tx, &body.pool_id, &body.device_id).await?);
    }
    // A device in an open recovery is not a member until the recovery
    // completes; until then only the kit signs in.
    if status == "recovering" {
        return Err(ApiError::signature_invalid());
    }
    if status == "invited" && invite_expires_at.is_some_and(|t| t <= now) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "invite_expired",
            "The invite was not taken up in time. Start again.",
        ));
    }
    let pool = fetch_pool(&mut tx, &body.pool_id).await?;
    let today = crate::day(now);
    sqlx::query(
        "UPDATE devices SET status = 'active', invite_expires_at = NULL, client = $1, library = $2,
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

#[derive(Deserialize)]
pub struct RecoverBody {
    device: DeviceIn,
    /// The recover-start entry, signed by the recovery kit.
    chain: String,
}

/// Opens a recovery. The device gets no devices row, no session and no wraps
/// here: those come from [`recover_complete`], once the wait has passed with
/// no veto. Until then the device only waits.
pub async fn recover(
    State(state): State<AppState>,
    _by_address: Admit<RecoverIp>,
    Path(pool_id): Path<String>,
    Body(body): Body<RecoverBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_pool_id("poolId", &pool_id)?;
    let device = body.device.validate("device")?;

    let now = crate::now();
    // An unknown pool is answered before the entry is parsed.
    fetch_pool(&mut *state.db.acquire().await?, &pool_id).await?;
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::RecoverStart,
        Actor::Kit,
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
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
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    // Charged only once the kit's signature holds: a stranger who knows the
    // pool id cannot use up the pool's budget and lock its owner out.
    state.limits.recover_pool.check(&pool_id).await?;
    if chain::payload_of(&entry)?
        != (Payload::RecoverStart {
            device_id: device.id.clone(),
            sign_pub: device.sign_pub.clone(),
            box_pub: device.box_pub.clone(),
        })
    {
        return Err(chain::payload_mismatch());
    }
    let protocol = pool.protocol as u16;
    if !(device.protocol_min..=device.protocol_max).contains(&protocol) {
        return Err(ApiError::protocol_unsupported(protocol));
    }
    if pools::open_recovery(&mut tx, &pool_id).await?.is_some() {
        return Err(ApiError::conflict(
            "recovery_open",
            "A recovery is already open for this pool.",
        ));
    }
    if chain::kit_spent(&mut tx, &pool_id).await? {
        return Err(ApiError::conflict(
            "kit_spent",
            "The kit was vetoed or has recovered once. Replace it before recovering again.",
        ));
    }
    sqlx::query(
        "INSERT INTO recoveries (pool_id, device_id, sign_pub, box_pub, platform, client,
                                 library, protocol_min, protocol_max, started_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&pool_id)
    .bind(&device.id)
    .bind(&device.sign_pub)
    .bind(&device.box_pub)
    .bind(&device.platform)
    .bind(&device.client)
    .bind(&device.library)
    .bind(i64::from(device.protocol_min))
    .bind(i64::from(device.protocol_max))
    .bind(now)
    .execute(&mut *tx)
    .await?;
    chain::append(&mut tx, &pool_id, &entry).await?;
    let open = pools::OpenRecovery {
        device,
        started_at: now,
    };
    let attempt = pools::attempt_json(&open, state.config.recovery_wait_hours);
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok((StatusCode::CREATED, Json(json!({ "recovery": attempt }))))
}

#[derive(Deserialize)]
pub struct CompleteBody {
    /// The recover-complete entry, signed by the recovery kit.
    chain: String,
}

/// Completes the open recovery once its wait has passed by server time. The
/// kit's entry is the authority, so the device needs no session yet. On
/// success the device becomes active and owner-eligible, and gets its wraps.
pub async fn recover_complete(
    State(state): State<AppState>,
    _by_address: Admit<RecoverIp>,
    Path(pool_id): Path<String>,
    Body(body): Body<CompleteBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    check_pool_id("poolId", &pool_id)?;

    let now = crate::now();
    let checked = chain::check(
        &state.db,
        &pool_id,
        &body.chain,
        Kind::RecoverComplete,
        Actor::Kit,
    )
    .await?;
    let mut tx = begin_write(&state, Scope::Pool(&pool_id)).await?;
    let pool = fetch_pool(&mut tx, &pool_id).await?;
    let entry = chain::accept(&mut tx, &pool_id, checked).await?;
    state.limits.recover_pool.check(&pool_id).await?;
    let device_id = chain::expect_payload!(
        &entry,
        Payload::RecoverComplete { device_id } => device_id
    );
    let open = pools::open_recovery(&mut tx, &pool_id)
        .await?
        .filter(|open| open.device.id == device_id)
        .ok_or_else(|| ApiError::conflict("no_recovery", "No recovery of this device is open."))?;
    let completes_at = open.started_at + state.config.recovery_wait_hours * 3600;
    if now < completes_at {
        return Err(
            ApiError::conflict("recovery_waiting", "The recovery's wait has not passed.")
                .with("completesAt", completes_at),
        );
    }
    let protocol = pool.protocol as u16;
    if count_other_live_devices(&mut tx, &pool_id, &device_id).await? >= POOL_DEVICES_MAX {
        return Err(ApiError::conflict(
            "pool_full",
            "The pool's device limit is reached.",
        ));
    }
    put_device(
        &mut tx,
        &pool_id,
        &open.device,
        "active",
        protocol,
        None,
        now,
    )
    .await?;
    sqlx::query("DELETE FROM recoveries WHERE pool_id = $1")
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    // The recovered device is the pool's owner: the kit is what proves it, and
    // the owner may be the device that was lost.
    sqlx::query("UPDATE pools SET owner_id = $1 WHERE id = $2")
        .bind(&device_id)
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    chain::append(&mut tx, &pool_id, &entry).await?;
    sqlx::query("UPDATE pools SET last_session_on = $1 WHERE id = $2")
        .bind(crate::day(now))
        .bind(&pool_id)
        .execute(&mut *tx)
        .await?;
    let wraps: Vec<Value> = sqlx::query_as::<_, (i64, Vec<u8>)>(
        "SELECT epoch, blob FROM wraps WHERE pool_id = $1 AND recipient = 'recovery' ORDER BY epoch",
    )
    .bind(&pool_id)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(epoch, blob)| json!({ "epoch": epoch, "blob": b64u(&blob) }))
    .collect();
    let session = issue_session(&mut tx, &pool_id, &device_id, now).await?;
    let info = pool_info(&mut tx, &state.config, &pool_id).await?;
    tx.commit().await?;
    state
        .hub
        .publish(&pool_id, Notice::Chain(entry.seq as i64))
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "session": session, "pool": info, "wraps": wraps })),
    ))
}
