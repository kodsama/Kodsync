// SPDX-License-Identifier: AGPL-3.0-only
//! Chain application: what a verified membership entry does to the devices the
//! server lets write. The files route checks a segment and hands its entries
//! here, so the rules that decide membership live in one place. Forks and
//! ordering are settled by the devices, not here.

use std::collections::{HashMap, HashSet};

use sqlx::{AnyConnection, FromRow};

use crate::chain::{self, Entry, Genesis, KIT_ACTOR, Kind, Payload};
use crate::cms;
use crate::error::ApiError;
use crate::feed::{Segment, segment_seq};
use crate::routes::files::{KIT_DEVICE, RECOVERY_MIN_WAIT_MS, bad_path};
use crate::routes::pools::PoolRow;
use crate::sign::SignPub;

/// A segment goes only into the feed of the device that signed it, under its
/// seq, signed with that device's current key. Any member may relay it: a
/// route that missed a segment gets it from whichever device holds it. Its
/// chain entries then update which devices the server lets write.
pub(crate) struct Checked {
    pub(crate) writer_key: Vec<u8>,
    /// For each chain entry, the key it verified under, if any.
    pub(crate) entry_keys: Vec<Option<Vec<u8>>>,
    /// The bytes the write is charged against its device's budget when it
    /// carries a verified removal of another device still in the pool: the bytes
    /// of its other entries. The removal and the segment around it are exempt, so a
    /// removal is not refused for the budget its own bytes would cost, and the
    /// records it carries still pay. `None` charges the whole write.
    pub(crate) charged: Option<i64>,
}

/// The device a verified entry removes, when that is another device still in
/// the pool. A device removing itself pays the budget like any write, so a
/// sybil cannot exempt itself. A removal already applied is an old signed
/// entry any member can copy, so it earns no exemption either. The other
/// entries of the write still pay, so a member cannot fill the pool behind a
/// removal.
async fn removed_member(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    entry: &Entry,
) -> Result<Option<String>, ApiError> {
    match Payload::parse(entry.kind, &entry.payload) {
        Ok(Payload::Remove { device_id }) if device_id != entry.actor => {
            Ok(removable(conn, &pool.id, &device_id)
                .await?
                .then_some(device_id))
        }
        _ => Ok(None),
    }
}

pub(crate) async fn precheck_segment(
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
    let writer_key = segment_key(conn, &pool.id, writer, seq)
        .await?
        .ok_or_else(chain::not_permitted)?;
    if !segment.verify(&writer_key) {
        return Err(invalid("the segment is not signed by its device"));
    }
    let mut entry_keys = Vec::new();
    let mut removal_bytes = 0;
    // Only the first removal of each device is exempt: copies of it in one
    // segment would otherwise carry megabytes past the writer's budget.
    let mut removed = HashSet::new();
    for raw in segment.chain_entries() {
        let key = match Entry::parse(raw) {
            Ok(entry) => match entry_key(conn, pool, &entry).await? {
                Some(key) if chain::verify_entry(&entry, &pool.app, &pool.id, &key) => {
                    if let Some(target) = removed_member(conn, pool, &entry).await?
                        && removed.insert(target)
                    {
                        removal_bytes += entry.raw.len() as i64;
                    }
                    Some(key)
                }
                _ => None,
            },
            Err(_) => None,
        };
        entry_keys.push(key);
    }
    let entry_bytes: i64 = segment
        .entries
        .iter()
        .map(|(_, bytes)| bytes.len() as i64)
        .sum();
    Ok(Checked {
        writer_key,
        entry_keys,
        charged: (!removed.is_empty()).then_some(entry_bytes - removal_bytes),
    })
}

/// The key each entry of a registration verifies under, read before the write
/// lock. The pool does not exist yet, so the keys come from the registration
/// itself: the genesis names the creator's key and the kit's, and each add or
/// rekey that verifies names the key its device holds from then on. The keys
/// are a hint: `apply_entry` checks each entry again under the key the pool
/// holds, and verifies under the lock only when the hint differs from it.
pub(crate) fn registration_keys(
    app: &str,
    pool_id: &str,
    genesis: &Genesis,
    entries: &[Vec<u8>],
) -> Vec<Option<Vec<u8>>> {
    let mut keys: HashMap<String, Vec<u8>> = HashMap::new();
    keys.insert(genesis.device_id.clone(), genesis.sign_pub.clone());
    keys.insert(KIT_ACTOR.to_owned(), genesis.kit_sign_pub.clone());
    entries
        .iter()
        .map(|raw| {
            let entry = Entry::parse(raw).ok()?;
            let payload = Payload::parse(entry.kind, &entry.payload).ok()?;
            let recovery = matches!(entry.kind, Kind::RecoverStart | Kind::RecoverComplete);
            let owner = match (entry.actor == KIT_ACTOR, recovery) {
                (true, true) => KIT_ACTOR,
                (false, false) if entry.actor != KIT_DEVICE => entry.actor.as_str(),
                _ => return None,
            };
            let key = keys.get(owner)?.clone();
            if !chain::verify_entry(&entry, app, pool_id, &key) {
                return None;
            }
            match payload {
                Payload::Add {
                    device_id,
                    sign_pub,
                    ..
                } => {
                    keys.entry(device_id).or_insert(sign_pub);
                }
                Payload::Rekey { sign_pub, .. } => {
                    keys.insert(entry.actor.clone(), sign_pub);
                }
                Payload::Kit { sign_pub, .. } => {
                    keys.insert(KIT_ACTOR.to_owned(), sign_pub);
                }
                _ => {}
            }
            Some(key)
        })
        .collect()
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

pub(crate) async fn apply_segment(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    data: &[u8],
    checked: Checked,
    now_ms: i64,
    max_devices: i64,
) -> Result<bool, ApiError> {
    let segment = Segment::parse(data).map_err(|why| ApiError::invalid("body", why))?;
    let key = segment_key(conn, &pool.id, &segment.device_id, segment.seq)
        .await?
        .ok_or_else(chain::not_permitted)?;
    still_signed(&checked.writer_key, &key, |key| segment.verify(key))?;
    let mut applied = false;
    for (raw, verified) in segment.chain_entries().zip(checked.entry_keys) {
        match apply_entry(
            conn,
            pool,
            raw,
            verified.as_deref(),
            now_ms,
            false,
            max_devices,
        )
        .await?
        {
            Outcome::Ignored => {}
            Outcome::Applied => applied = true,
            Outcome::Ended => {
                applied = true;
                break;
            }
        }
    }
    Ok(applied)
}

/// A recovery the pool has open: the recovering device's keys, and the store
/// time its start was filed at.
#[derive(FromRow)]
struct OpenRecovery {
    device_id: String,
    sign_pub: Vec<u8>,
    box_pub: Vec<u8>,
    started_ms: i64,
    start_hash: Vec<u8>,
}

async fn open_recovery(
    conn: &mut AnyConnection,
    pool_id: &str,
) -> Result<Option<OpenRecovery>, ApiError> {
    Ok(sqlx::query_as(
        "SELECT device_id, sign_pub, box_pub, started_ms, start_hash FROM recovering WHERE pool_id = $1",
    )
    .bind(pool_id)
    .fetch_optional(conn)
    .await?)
}

/// Whether a device other than the recovering one wrote a feed file after
/// the recovery started and by `now_ms`, by the server's write times.
async fn contested(
    conn: &mut AnyConnection,
    pool_id: &str,
    open: &OpenRecovery,
    now_ms: i64,
) -> Result<bool, ApiError> {
    let own = format!("feeds/{}/", open.device_id);
    let found: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM pool_files WHERE pool_id = $1 AND path LIKE 'feeds/%'
         AND substr(path, 1, length($2)) <> $2 AND written_ms > $3 AND written_ms <= $4
         LIMIT 1",
    )
    .bind(pool_id)
    .bind(&own)
    .bind(open.started_ms)
    .bind(now_ms)
    .fetch_optional(conn)
    .await?;
    Ok(found.is_some())
}

/// Whether an active member countersigned this recovery's start.
async fn countersigned(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    open: &OpenRecovery,
    countersign: Option<&(String, Vec<u8>)>,
) -> Result<bool, ApiError> {
    let Some((attester, signature)) = countersign else {
        return Ok(false);
    };
    // The kit's own row is active, but the kit is the party waiting, not a member.
    if attester == KIT_DEVICE {
        return Ok(false);
    }
    let key: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sign_pub FROM devices WHERE pool_id = $1 AND id = $2 AND status = 'active'",
    )
    .bind(&pool.id)
    .bind(attester)
    .fetch_optional(conn)
    .await?;
    let Some(key) = key else {
        return Ok(false);
    };
    let message =
        chain::recover_attest_message(&pool.app, &pool.id, &open.device_id, &open.start_hash)?;
    Ok(SignPub::cached(&key).is_some_and(|k| cms::verify_p1(&k, &message, signature)))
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

/// The key that signs `device_id`'s segment at `seq`: its current key from the
/// seq that key starts at, and below it the key of the era that covers `seq`.
/// A route that lacks a segment from before a rekey can then still take it,
/// and no key signs a seq outside its own era, as the devices read the feed.
async fn segment_key(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    seq: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    let seq = i64::try_from(seq).unwrap_or(i64::MAX);
    Ok(sqlx::query_scalar(
        "SELECT sign_pub FROM devices
         WHERE pool_id = $1 AND id = $2 AND status <> 'removed' AND sign_from_seq <= $3
         UNION ALL
         SELECT e.sign_pub FROM device_key_eras e
         JOIN devices d ON d.pool_id = e.pool_id AND d.id = e.device_id
         WHERE e.pool_id = $1 AND e.device_id = $2 AND d.status <> 'removed'
           AND e.from_seq <= $3 AND $3 < e.until_seq
         LIMIT 1",
    )
    .bind(pool_id)
    .bind(device_id)
    .bind(seq)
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
        // The kit's device row holds the kit key so that the kit can sign in,
        // which makes it an active row. The kit acts only as `recovery`, so
        // that row is never an actor.
        (false, false) if entry.actor != KIT_DEVICE => {
            device_key(conn, &pool.id, &entry.actor).await
        }
        _ => Ok(None),
    }
}

/// What applying a chain entry did. Only `Applied` and `Ended` changed the
/// pool; the write that carried the entry earns the pool's last quarter only
/// for those.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ignored,
    Applied,
    Ended,
}

/// Applies one chain entry to the devices the server lets write. Entries are
/// taken in any order and forks are not settled here: the devices decide the
/// chain. An entry that does not parse, verify or hold the authority its kind
/// needs changes nothing and is not an error: the segment is still stored, and
/// the devices judge the chain. `verified` is the key the entry already verified
/// under outside the lock; the check runs again only if that changed.
/// `anchored` is true when the entry arrives as a file under `recover/`: only
/// such a start counts, because its wait is timed from the file's store time.
/// `max_devices` is the pool's device cap: an add past it is not admitted.
/// Returns whether the entry was a delete that ended the pool, so the caller
/// applies nothing after it: nothing extends a deleted chain.
pub(crate) async fn apply_entry(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    raw: &[u8],
    verified: Option<&[u8]>,
    now_ms: i64,
    anchored: bool,
    max_devices: i64,
) -> Result<Outcome, ApiError> {
    let Ok(entry) = Entry::parse(raw) else {
        return Ok(Outcome::Ignored);
    };
    let Ok(payload) = Payload::parse(entry.kind, &entry.payload) else {
        return Ok(Outcome::Ignored);
    };
    let Some(key) = entry_key(conn, pool, &entry).await? else {
        return Ok(Outcome::Ignored);
    };
    if verified != Some(key.as_slice()) && !chain::verify_entry(&entry, &pool.app, &pool.id, &key) {
        return Ok(Outcome::Ignored);
    }
    let (kit_seq, kit_spent): (i64, i64) =
        sqlx::query_as("SELECT kit_seq, kit_spent FROM pools WHERE id = $1")
            .bind(&pool.id)
            .fetch_one(&mut *conn)
            .await?;
    // A signed entry stays valid forever and snapshots carry old ones again:
    // an older kit entry must not undo a later one. `Entry::parse` refuses a
    // seq past i64::MAX, so the cast keeps the value.
    let seq = entry.seq as i64;
    if !authorized(conn, pool, &entry.actor, &payload).await? {
        return Ok(Outcome::Ignored);
    }
    if let Payload::Rekey {
        sign_pub,
        box_pub,
        from_seq,
        new_signature,
    } = &payload
        && !rekey_proven(pool, &entry, sign_pub, box_pub, *from_seq, new_signature)
    {
        return Ok(Outcome::Ignored);
    }
    // A rekey onto the keys of an open recovery would leave its complete
    // nothing to admit, as an add on them would.
    if let Payload::Rekey {
        sign_pub, box_pub, ..
    } = &payload
        && (!keys_free_for(conn, &pool.id, &entry.actor, &[sign_pub, box_pub]).await?
            || open_recovery(conn, &pool.id)
                .await?
                .is_some_and(|open| &open.sign_pub == sign_pub || &open.box_pub == box_pub))
    {
        return Ok(Outcome::Ignored);
    }
    if matches!(payload, Payload::Kit { .. }) && seq <= kit_seq {
        return Ok(Outcome::Ignored);
    }
    let now = crate::now();
    let applied = match payload {
        Payload::Add {
            device_id,
            sign_pub,
            box_pub,
        } => {
            // Past the cap the add is not admitted: the device gets no key, so
            // it cannot sign in or write. An open recovery holds a slot too.
            // A recovery open for the device refuses its add, as the devices do.
            // Its keys are refused too: an add under another id would take
            // them, and the complete could then admit nothing.
            let recovering = open_recovery(conn, &pool.id).await?.is_some_and(|open| {
                open.device_id == device_id || open.sign_pub == sign_pub || open.box_pub == box_pub
            });
            if !recovering && live_devices(conn, &pool.id).await? < max_devices {
                invite(conn, pool, &device_id, &sign_pub, &box_pub, now).await?
            } else {
                false
            }
        }
        Payload::RecoverStart {
            device_id,
            sign_pub,
            box_pub,
        } => {
            // Refused while the kit is spent or another recovery is open: the
            // pool holds one recovery at a time, and a spent kit starts none.
            // A device the pool knows, or whose keys it has held, starts none either.
            // A full pool starts none: the recovered device takes a slot, so
            // kit after kit could otherwise grow the pool past its cap.
            let starts = anchored
                && kit_spent == 0
                && open_recovery(conn, &pool.id).await?.is_none()
                && live_devices(conn, &pool.id).await? < max_devices
                && admissible(conn, &pool.id, &device_id, &sign_pub, &box_pub).await?;
            if starts {
                sqlx::query(
                    "INSERT INTO recovering
                         (pool_id, device_id, sign_pub, box_pub, started_ms, start_hash)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(&pool.id)
                .bind(&device_id)
                .bind(sign_pub)
                .bind(box_pub)
                .bind(now_ms)
                .bind(crate::auth::sha512(raw).to_vec())
                .execute(&mut *conn)
                .await?;
            }
            starts
        }
        Payload::RecoverCancel { device_id } => {
            let cancels = open_recovery(conn, &pool.id)
                .await?
                .is_some_and(|open| open.device_id == device_id);
            if cancels {
                spend_kit(conn, &pool.id).await?;
            }
            cancels
        }
        Payload::RecoverComplete {
            device_id,
            countersign,
        } => {
            // The wait runs from the start's store time to this complete's
            // application, so a complete filed early applies nothing. A member
            // that wrote in the window was there to veto: then the server's
            // clock alone completes nothing, as on the clients.
            if let Some(open) = open_recovery(conn, &pool.id).await?
                && open.device_id == device_id
                && now_ms - open.started_ms >= RECOVERY_MIN_WAIT_MS
                && (!contested(conn, &pool.id, &open, now_ms).await?
                    || countersigned(conn, pool, &open, countersign.as_ref()).await?)
            {
                // The kit is spent only when the device got in, so the chain's
                // complete never burns the kit and admits nothing.
                let invited = invite(
                    conn,
                    pool,
                    &open.device_id,
                    &open.sign_pub,
                    &open.box_pub,
                    now,
                )
                .await?;
                if invited {
                    spend_kit(conn, &pool.id).await?;
                }
                invited
            } else {
                false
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
            true
        }
        Payload::Delete => {
            sqlx::query("UPDATE pools SET deleted_on = $1 WHERE id = $2")
                .bind(crate::day(now))
                .bind(&pool.id)
                .execute(&mut *conn)
                .await?;
            return Ok(Outcome::Ended);
        }
        Payload::Rekey {
            sign_pub,
            box_pub,
            from_seq,
            ..
        } => {
            let from_seq = i64::try_from(from_seq).unwrap_or(i64::MAX);
            let (old_pub, old_from): (Vec<u8>, i64) = sqlx::query_as(
                "SELECT sign_pub, sign_from_seq FROM devices WHERE pool_id = $1 AND id = $2",
            )
            .bind(&pool.id)
            .bind(&entry.actor)
            .fetch_one(&mut *conn)
            .await?;
            // A rekey applies only past the last one applied, so an older one a
            // member relays again cannot roll the device's keys back. Its
            // fromSeq moves strictly forward, as the devices hold: an equal one
            // would give the current key an era of no seqs.
            let moved = sqlx::query(
                "UPDATE devices SET sign_pub = $1, box_pub = $2, rekey_seq = $3, sign_from_seq = $6
                 WHERE pool_id = $4 AND id = $5 AND rekey_seq < $3 AND sign_from_seq < $6",
            )
            .bind(&sign_pub)
            .bind(&box_pub)
            .bind(seq)
            .bind(&pool.id)
            .bind(&entry.actor)
            .bind(from_seq)
            .execute(&mut *conn)
            .await?
            .rows_affected()
                > 0;
            if moved {
                // The old key keeps signing the seqs of its own era, so the
                // device's older segments still reach a route that lacks them.
                sqlx::query(
                    "INSERT INTO device_key_eras (pool_id, device_id, sign_pub, from_seq, until_seq)
                     VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                )
                .bind(&pool.id)
                .bind(&entry.actor)
                .bind(&old_pub)
                .bind(old_from)
                .bind(from_seq)
                .execute(&mut *conn)
                .await?;
                remember_keys(conn, &pool.id, &entry.actor, &sign_pub, &box_pub).await?;
                // A session opened under the old key ends with it, so a stolen
                // token does not outlive the key it was issued to.
                sqlx::query("DELETE FROM sessions WHERE pool_id = $1 AND device_id = $2")
                    .bind(&pool.id)
                    .bind(&entry.actor)
                    .execute(&mut *conn)
                    .await?;
            }
            moved
        }
        Payload::Kit {
            sign_pub,
            box_pub,
            kit_id,
            kit_package,
            ..
        } => {
            // A kit may not take a key a device of the pool holds or has held:
            // the kit row would then sign in as that device. Nor a key an
            // earlier kit held, or a spent kit's words would recover again.
            // Only the live kit may be stated again, as a device that rebuilds
            // it from its seeds does.
            let (live_sign, live_box): (Vec<u8>, Vec<u8>) = sqlx::query_as(
                "SELECT recovery_sign_pub, recovery_box_pub FROM pools WHERE id = $1",
            )
            .bind(&pool.id)
            .fetch_one(&mut *conn)
            .await?;
            let restated = kit_spent == 0 && live_sign == sign_pub && live_box == box_pub;
            let holder = if restated { KIT_DEVICE } else { "" };
            if !keys_free_for(conn, &pool.id, holder, &[&sign_pub, &box_pub]).await? {
                return Ok(Outcome::Ignored);
            }
            // An id another pool holds refuses the entry, and nothing else of it applies.
            if !crate::routes::kits::replace(
                conn,
                &pool.id,
                &crate::wire::b64u(&kit_id),
                &kit_package,
            )
            .await?
            {
                return Ok(Outcome::Ignored);
            }
            remember_keys(conn, &pool.id, KIT_DEVICE, &sign_pub, &box_pub).await?;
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
            true
        }
    };
    Ok(if applied {
        Outcome::Applied
    } else {
        Outcome::Ignored
    })
}

/// The authority each kind needs. Every active member holds the same: any
/// member may add a member, replace the kit, remove a device (itself included),
/// rekey its own keys or cancel a recovery. A delete needs the actor active,
/// not merely known: a device still invited has not signed in yet. `entry_key`
/// already refused an actor that is not a member. Recovery entries came from the
/// kit already.
async fn authorized(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    actor: &str,
    payload: &Payload,
) -> Result<bool, ApiError> {
    Ok(match payload {
        Payload::Add { .. } | Payload::Rekey { .. } | Payload::Kit { .. } => true,
        Payload::RecoverStart { .. } | Payload::RecoverComplete { .. } => true,
        Payload::RecoverCancel { .. } => true,
        Payload::Remove { device_id } => removable(conn, &pool.id, device_id).await?,
        Payload::Delete => active_member(conn, &pool.id, actor).await?,
    })
}

/// Whether `device_id` is an active device of the pool. A removed device is none.
async fn active_member(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM devices WHERE pool_id = $1 AND id = $2")
            .bind(pool_id)
            .bind(device_id)
            .fetch_optional(conn)
            .await?;
    Ok(status.as_deref() == Some("active"))
}

/// Whether the new key of a rekey signed the rekey's position in the chain. A
/// rekey the new key did not sign changes nothing.
fn rekey_proven(
    pool: &PoolRow,
    entry: &Entry,
    sign_pub: &[u8],
    box_pub: &[u8],
    from_seq: u64,
    new_signature: &[u8],
) -> bool {
    chain::rekey_message(
        &pool.app,
        &pool.id,
        entry.seq,
        &entry.prev,
        &entry.actor,
        sign_pub,
        box_pub,
        from_seq,
    )
    .is_ok_and(|message| {
        SignPub::cached(sign_pub).is_some_and(|key| cms::verify_p1(&key, &message, new_signature))
    })
}

/// The devices that count against the cap: those the pool holds or has
/// invited, its kit's row included, the device an open recovery would admit,
/// and each removed device that still holds bytes on the server. A removed
/// device's files stay until a member deletes them, so without that term adds
/// and removals in turn would mint a fresh device budget each time. Once its
/// files are gone, a removed id frees its slot.
async fn live_devices(conn: &mut AnyConnection, pool_id: &str) -> Result<i64, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM devices d WHERE d.pool_id = $1 AND (
             d.status <> 'removed' OR EXISTS (
                 SELECT 1 FROM device_bytes b
                 WHERE b.pool_id = d.pool_id AND b.device_id = d.id AND b.bytes > 0)))
           + (SELECT COUNT(*) FROM recovering r WHERE r.pool_id = $1)",
    )
    .bind(pool_id)
    .fetch_one(conn)
    .await?)
}

async fn device_live(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    Ok(device_key(conn, pool_id, device_id).await?.is_some())
}

/// Whether a member may remove `device_id`: a device still in the pool. The
/// kit's row is no member, so no chain entry removes it.
async fn removable(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    Ok(device_id != KIT_DEVICE && device_live(conn, pool_id, device_id).await?)
}

/// Lets a device the chain admitted sign in: it is invited until its first
/// session makes it active. Admits nothing when the device is not admissible.
/// A removed id never comes back: its device row goes after a while, but the
/// removal stays, and an old signed add replayed after that would otherwise let
/// the device in again.
async fn invite(
    conn: &mut AnyConnection,
    pool: &PoolRow,
    device_id: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
    now: i64,
) -> Result<bool, ApiError> {
    if !admissible(conn, &pool.id, device_id, sign_pub, box_pub).await? {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO devices
         (pool_id, id, status, sign_pub, box_pub, platform, client, library, protocol_min,
          protocol_max, joined_on, joined_protocol, joined_library, last_seen_on, read_seq,
          invite_expires_at, removed_on)
         VALUES ($1, $2, 'invited', $3, $4, '', '', '', $5, $5, $6, $5, '', $6, 0, NULL, NULL)",
    )
    .bind(&pool.id)
    .bind(device_id)
    .bind(sign_pub)
    .bind(box_pub)
    .bind(pool.protocol)
    .bind(crate::day(now))
    .execute(&mut *conn)
    .await?;
    remember_keys(conn, &pool.id, device_id, sign_pub, box_pub).await?;
    Ok(true)
}

/// Whether the pool may admit a device under these keys: its id is new to the
/// pool, and neither key is one a device of the pool has held. Past keys count,
/// so an old key cannot be claimed again by a new device.
async fn admissible(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
) -> Result<bool, ApiError> {
    if known_device(conn, pool_id, device_id).await? {
        return Ok(false);
    }
    let taken: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM pool_keys WHERE pool_id = $1 AND (public_key = $2 OR public_key = $3) LIMIT 1",
    )
    .bind(pool_id)
    .bind(sign_pub)
    .bind(box_pub)
    .fetch_optional(conn)
    .await?;
    Ok(taken.is_none())
}

/// Whether the pool has seen this device id, its row or the removal that
/// outlives the row. The comparison folds case, because a case-folding folder
/// would hold two ids that differ only in case in one directory.
async fn known_device(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    let known: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM devices WHERE pool_id = $1 AND LOWER(id) = LOWER($2)
         UNION ALL SELECT 1 FROM removals WHERE pool_id = $1 AND LOWER(device_id) = LOWER($2)
         LIMIT 1",
    )
    .bind(pool_id)
    .bind(device_id)
    .fetch_optional(conn)
    .await?;
    Ok(known.is_some())
}

/// Whether none of `keys` is held, or has been held, by a device of the pool
/// other than `device_id`. A rekey may take a key its own device held before,
/// but never one a removed or other device held: the device would sign in
/// under its own id with that key.
async fn keys_free_for(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    keys: &[&[u8]],
) -> Result<bool, ApiError> {
    let taken: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM pool_keys WHERE pool_id = $1 AND (public_key = $2 OR public_key = $3)
         AND (device_id IS NULL OR device_id <> $4) LIMIT 1",
    )
    .bind(pool_id)
    .bind(keys[0])
    .bind(keys[1])
    .bind(device_id)
    .fetch_optional(conn)
    .await?;
    Ok(taken.is_none())
}

/// Records the keys a device of the pool holds, so no later device may take them.
pub(crate) async fn remember_keys(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
) -> Result<(), ApiError> {
    for key in [sign_pub, box_pub] {
        sqlx::query(
            "INSERT INTO pool_keys (pool_id, public_key, device_id) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(pool_id)
        .bind(key)
        .bind(device_id)
        .execute(&mut *conn)
        .await?;
    }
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

    /// A registration's entries verify under the keys their devices hold when
    /// each one is read: the creator's from the genesis, an added device's from
    /// its add, and a rekeyed device's from the rekey on. An entry under a
    /// superseded key, or by a stranger, has none.
    #[test]
    fn a_registration_names_the_key_each_entry_verifies_under() {
        use crate::chain::{CHAIN_VERSION, Genesis, KIT_ACTOR, Kind, push_lp, seal_entry};
        use crate::sign::SignKey;

        let owner = SignKey::from_seed(&[1; 32]);
        let kit = SignKey::from_seed(&[2; 32]);
        let bob = SignKey::from_seed(&[3; 32]);
        let bob_new = SignKey::from_seed(&[4; 32]);
        let stranger = SignKey::from_seed(&[5; 32]);
        let kit_new = SignKey::from_seed(&[6; 32]);
        // Device ids are 16 random bytes in canonical base64url, so the last
        // character carries no bits past the sixteenth byte.
        let (app, pool) = ("notes", "pool");
        let creator = "A".repeat(22);
        let member = format!("{}Q", "A".repeat(21));
        let genesis = Genesis {
            device_id: creator.clone(),
            sign_pub: owner.public(),
            box_pub: vec![7; 1568],
            kit_sign_pub: kit.public(),
            kit_id: vec![0; 32],
            kit_package: Vec::new(),
            kit_box_pub: vec![7; 1568],
            kit_wrap_commit: vec![0; 64],
        };
        let seal = |signer: &SignKey, seq: u64, kind: Kind, actor: &str, payload: &[u8]| {
            let mut body = vec![CHAIN_VERSION];
            body.extend_from_slice(&seq.to_be_bytes());
            body.extend_from_slice(&[0; 64]);
            body.push(kind as u8);
            push_lp(&mut body, actor.as_bytes()).unwrap();
            push_lp(&mut body, payload).unwrap();
            seal_entry(signer, app, pool, &body).unwrap()
        };
        let mut add = Vec::new();
        push_lp(&mut add, member.as_bytes()).unwrap();
        push_lp(&mut add, &bob.public()).unwrap();
        push_lp(&mut add, &[7; 1568]).unwrap();
        let mut rekey = Vec::new();
        push_lp(&mut rekey, &bob_new.public()).unwrap();
        push_lp(&mut rekey, &[7; 1568]).unwrap();
        rekey.extend_from_slice(&0u64.to_be_bytes());
        push_lp(&mut rekey, &[]).unwrap();
        let mut kit_change = Vec::new();
        push_lp(&mut kit_change, &kit_new.public()).unwrap();
        push_lp(&mut kit_change, &[9; 32]).unwrap();
        push_lp(&mut kit_change, &[9; 366]).unwrap();
        push_lp(&mut kit_change, &[7; 1568]).unwrap();
        push_lp(&mut kit_change, &[0; 64]).unwrap();
        let mut recover = Vec::new();
        push_lp(&mut recover, member.as_bytes()).unwrap();
        push_lp(&mut recover, &bob.public()).unwrap();
        push_lp(&mut recover, &[7; 1568]).unwrap();
        let entries = vec![
            seal(&owner, 1, Kind::Add, &creator, &add),
            seal(&bob, 2, Kind::Rekey, &member, &rekey),
            seal(&bob, 3, Kind::Add, &member, &add),
            seal(&stranger, 4, Kind::Add, &creator, &add),
            seal(&kit, 5, Kind::Add, KIT_ACTOR, &add),
            seal(&owner, 5, Kind::Kit, &creator, &kit_change),
            seal(&kit_new, 6, Kind::RecoverStart, KIT_ACTOR, &recover),
        ];
        let keys = registration_keys(app, pool, &genesis, &entries);
        assert_eq!(
            keys,
            vec![
                Some(owner.public()),
                Some(bob.public()),
                None,
                None,
                None,
                Some(owner.public()),
                Some(kit_new.public()),
            ]
        );
    }
}
