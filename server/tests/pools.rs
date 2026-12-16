// SPDX-License-Identifier: AGPL-3.0-only
//! Pool lifecycle: device removal, rotation, recovery and deletion.

mod common;

use axum::http::Method;
use common::*;
use kodsync::chain::{self, KIT_ACTOR, Kind, push_lp};
use kodsync::protocol::RECORD_MIN_BYTES;
use serde_json::{Value, json};

fn pool_uri(id: &str) -> String {
    format!("/v1/pools/{id}")
}

async fn info(h: &Harness, pool: &Pool) -> Value {
    h.info(pool).await
}

async fn recovery_box(h: &Harness, pool: &Pool) -> Value {
    info(h, pool).await["recovery"]["boxPub"].clone()
}

async fn rotate(h: &Harness, pool: &Pool, epoch: i64, recipients: &[&str]) -> Reply {
    let wraps: Vec<Value> = recipients
        .iter()
        .map(|r| json!({"recipient": r, "blob": wrap(epoch as u8)}))
        .collect();
    let recovery = recovery_box(h, pool).await;
    let payload = rotate_payload(epoch as u32, &[0; 64]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Rotate,
            &pool.owner.id,
            &pool.owner.key,
            &payload,
        )
        .await;
    h.post(
        &format!("{}/epochs", pool_uri(&pool.id)),
        Some(&pool.token),
        json!({"epoch": epoch, "wraps": wraps, "recoveryBoxPub": recovery, "chain": chain}),
    )
    .await
}

#[tokio::test]
async fn removing_a_device_ends_its_sessions_and_marks_rotation_due() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    let device_token = h.join(&pool, &device).await;
    assert_eq!(info(&h, &pool).await["rotationDue"], false);

    h.remove(&pool, &device.id).await.expect(204);

    let after = info(&h, &pool).await;
    assert_eq!(after["rotationDue"], true);
    let ids: Vec<&str> = after["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [pool.owner.id.as_str()],
        "removed devices are not listed"
    );
    h.get(&pool_uri(&pool.id), Some(&device_token))
        .await
        .expect_error(401, "token_invalid");
    h.sign_in(&pool.id, &device)
        .await
        .expect_error(410, "device_removed");
    let sessions = h
        .sql_i64(
            "SELECT COUNT(*) FROM sessions WHERE device_id = $1",
            &device.id,
        )
        .await;
    assert_eq!(sessions, 0);
}

#[tokio::test]
async fn a_removed_device_is_refused_with_the_entry_that_removed_it() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.join(&pool, &device).await;

    // The removal's entry is the proof the refusal carries, byte for byte.
    let body = h
        .remove_body(&pool, &pool.owner, &pool.owner, &device.id)
        .await;
    let uri = format!("/v1/pools/{}/devices/{}", pool.id, device.id);
    h.delete_with(&uri, &pool.token, body.clone())
        .await
        .expect(204);

    let refused = h.sign_in(&pool.id, &device).await;
    refused.expect_error(410, "device_removed");
    assert_eq!(refused.body["error"]["removal"], body["chain"]);
}

/// A session outlives a status change only in a race or a bug. Either way the
/// session is refused on its next request: a removed device with the removal
/// entry, and any other status as an unknown token.
#[tokio::test]
async fn a_session_of_a_device_whose_status_changed_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    let token = h.join(&pool, &device).await;
    let uri = format!("/v1/pools/{}/records", pool.id);
    h.get(&uri, Some(&token)).await.expect(200);
    sqlx::query("UPDATE devices SET status = 'invited' WHERE pool_id = $1 AND id = $2")
        .bind(&pool.id)
        .bind(&device.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(&uri, Some(&token))
        .await
        .expect_error(401, "token_invalid");
    sqlx::query("UPDATE devices SET status = 'removed' WHERE pool_id = $1 AND id = $2")
        .bind(&pool.id)
        .bind(&device.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    h.get(&uri, Some(&token))
        .await
        .expect_error(410, "device_removed");
}

/// Each removal is its own entry, so the refusal of a device removed after
/// another one carries its own removal, not the earlier one.
#[tokio::test]
async fn a_device_removed_after_another_is_refused_with_its_own_removal() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let first = Dev::new();
    let second = Dev::new();
    h.join(&pool, &first).await;
    h.join(&pool, &second).await;
    h.remove(&pool, &first.id).await.expect(204);
    let body = h
        .remove_body(&pool, &pool.owner, &pool.owner, &second.id)
        .await;
    let uri = format!("/v1/pools/{}/devices/{}", pool.id, second.id);
    h.delete_with(&uri, &pool.token, body.clone())
        .await
        .expect(204);
    let refused = h.sign_in(&pool.id, &second).await;
    refused.expect_error(410, "device_removed");
    assert_eq!(refused.body["error"]["removal"], body["chain"]);
}

/// A retry of a removal that already happened succeeds and writes nothing.
#[tokio::test]
async fn removing_a_removed_device_again_is_not_an_error() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.join(&pool, &device).await;
    h.remove(&pool, &device.id).await.expect(204);
    let head = h
        .sql_i64(
            "SELECT COUNT(*) FROM chain_entries WHERE pool_id = $1",
            &pool.id,
        )
        .await;
    h.remove(&pool, &device.id).await.expect(204);
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM chain_entries WHERE pool_id = $1",
            &pool.id
        )
        .await,
        head
    );
}

#[tokio::test]
async fn a_device_can_remove_itself_and_the_pool_survives_when_it_was_the_last() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.remove(&pool, &pool.owner.id).await.expect(204);
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM pools WHERE id = $1", &pool.id)
            .await,
        1
    );
    assert_eq!(
        h.sql_i64("SELECT rotation_due FROM pools WHERE id = $1", &pool.id)
            .await,
        0,
        "nobody left to rotate for"
    );
    h.sign_in(&pool.id, &pool.owner)
        .await
        .expect_error(410, "device_removed");
}

#[tokio::test]
async fn removal_names_unknown_devices_and_is_repeatable() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.remove(&pool, &device.id)
        .await
        .expect_error(404, "device_not_found");
    h.join(&pool, &device).await;
    h.remove(&pool, &device.id).await.expect(204);
    h.remove(&pool, &device.id).await.expect(204);
    h.remove(&pool, "short")
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_token_alone_cannot_delete_a_pool_or_remove_a_device() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    let device_token = h.join(&pool, &device).await;
    let remove_uri = format!("{}/devices/{}", pool_uri(&pool.id), device.id);

    h.delete(&remove_uri, Some(&pool.token))
        .await
        .expect_error(400, "invalid_request");
    h.delete(&pool_uri(&pool.id), Some(&pool.token))
        .await
        .expect_error(400, "invalid_request");

    // An entry signed by someone else's key, as the owner.
    let stranger = Dev::new();
    let forged = h
        .remove_body(&pool, &pool.owner, &stranger, &device.id)
        .await;
    h.delete_with(&remove_uri, &pool.token, forged)
        .await
        .expect_error(401, "signature_invalid");
    // A device that names the owner for removal, from its own token.
    let theirs = h.remove_body(&pool, &device, &device, &pool.owner.id).await;
    h.delete_with(
        &format!("{}/devices/{}", pool_uri(&pool.id), pool.owner.id),
        &device_token,
        theirs,
    )
    .await
    .expect_error(403, "not_permitted");
    // An entry for another device than the path names.
    let other = h
        .remove_body(&pool, &pool.owner, &pool.owner, &pool.owner.id)
        .await;
    h.delete_with(&remove_uri, &pool.token, other)
        .await
        .expect_error(400, "chain_invalid");

    // A removal lands once. Its repeat finds the device removed and writes nothing.
    let body = h
        .remove_body(&pool, &pool.owner, &pool.owner, &device.id)
        .await;
    h.delete_with(&remove_uri, &pool.token, body.clone())
        .await
        .expect(204);
    let head = h.head(&pool.id).await.0;
    h.delete_with(&remove_uri, &pool.token, body)
        .await
        .expect(204);
    assert_eq!(h.head(&pool.id).await.0, head, "a repeat adds no entry");
    assert_eq!(h.info(&pool).await["devices"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn only_the_owner_deletes_the_pool() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    let device_token = h.join(&pool, &device).await;
    // The device's own key is valid, so only the owner check refuses it.
    h.delete_pool(&pool.id, &device_token, &device)
        .await
        .expect_error(403, "not_permitted");
    let proof = h
        .proof(&pool.owner, "delete-pool", &pool.id, &pool.owner.id)
        .await;
    h.send(
        Method::DELETE,
        &pool_uri(&pool.id),
        Some(&pool.token),
        &[],
        Some(proof),
    )
    .await
    .expect(204);
}

#[tokio::test]
async fn rotation_checks_the_epoch_and_the_recipients() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let gone = Dev::new();
    h.join(&pool, &gone).await;
    let invited = Dev::new();
    h.invite(&pool, &invited).await;
    h.remove(&pool, &gone.id).await.expect(204);
    let owner = pool.owner.id.as_str();

    let conflict = rotate(&h, &pool, 3, &[owner, &invited.id, "recovery"]).await;
    conflict.expect_error(409, "epoch_conflict");
    assert_eq!(conflict.body["error"]["currentEpoch"], 1);
    rotate(&h, &pool, 1, &[owner, &invited.id, "recovery"])
        .await
        .expect_error(409, "epoch_conflict");

    // The invited device counts as a recipient; the removed one and strangers do not.
    let mut expected = vec![owner.to_owned(), invited.id.clone(), "recovery".to_owned()];
    expected.sort();
    for recipients in [
        vec![owner, "recovery"],
        vec![owner, &invited.id],
        vec![owner, &invited.id, "recovery", &gone.id],
        vec![owner, &invited.id, "recovery", "recovery"],
    ] {
        let reply = rotate(&h, &pool, 2, &recipients).await;
        reply.expect_error(409, "recipients_mismatch");
        assert_eq!(reply.body["error"]["expected"], json!(expected));
    }
    assert_eq!(
        info(&h, &pool).await["currentEpoch"],
        1,
        "nothing was stored"
    );

    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Rotate,
            owner,
            &pool.owner.key,
            &rotate_payload(2, &[0; 64]),
        )
        .await;
    let short = h
        .post(
            &format!("{}/epochs", pool_uri(&pool.id)),
            Some(&pool.token),
            json!({"epoch": 2, "wraps": [{"recipient": owner, "blob": b64u(&[0u8; 139])}], "recoveryBoxPub": recovery_box(&h, &pool).await, "chain": chain}),
        )
        .await;
    short.expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_rotation_clears_the_flag_and_hands_each_device_its_own_wraps() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    let other_token = h.join(&pool, &other).await;
    let gone = Dev::new();
    h.join(&pool, &gone).await;
    h.remove(&pool, &gone.id).await.expect(204);
    assert_eq!(info(&h, &pool).await["rotationDue"], true);

    rotate(&h, &pool, 2, &[&pool.owner.id, &other.id, "recovery"])
        .await
        .expect(201);
    let after = info(&h, &pool).await;
    assert_eq!(after["currentEpoch"], 2);
    assert_eq!(after["rotationDue"], false);

    let uri = format!("{}/wraps?after=0", pool_uri(&pool.id));
    let mine = h.get(&uri, Some(&pool.token)).await;
    mine.expect(200);
    assert_eq!(mine.body["wraps"], json!([{"epoch": 2, "blob": wrap(2)}]));
    let theirs = h.get(&uri, Some(&other_token)).await;
    assert_eq!(theirs.body["wraps"].as_array().unwrap().len(), 1);
    let none = h
        .get(
            &format!("{}/wraps?after=2", pool_uri(&pool.id)),
            Some(&pool.token),
        )
        .await;
    assert_eq!(none.body["wraps"], json!([]));
    h.get(
        &format!("{}/wraps?after=-1", pool_uri(&pool.id)),
        Some(&pool.token),
    )
    .await
    .expect_error(400, "invalid_request");

    // A second rotation keeps ascending order.
    h.mark_due(&pool).await;
    rotate(&h, &pool, 3, &[&pool.owner.id, &other.id, "recovery"])
        .await
        .expect(201);
    let both = h.get(&uri, Some(&pool.token)).await;
    let epochs: Vec<i64> = both.body["wraps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["epoch"].as_i64().unwrap())
        .collect();
    assert_eq!(epochs, [2, 3]);

    // Removing a device drops the wraps sealed to it.
    h.remove(&pool, &other.id).await.expect(204);
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM wraps WHERE recipient = $1", &other.id)
            .await,
        0
    );
}

#[tokio::test]
async fn an_expired_invite_does_not_block_rotation_after_the_sweep() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let invited = Dev::new();
    h.invite(&pool, &invited).await;
    sqlx::query("UPDATE devices SET invite_expires_at = 1 WHERE id = $1")
        .bind(&invited.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    kodsync::maintenance::sweep(&h.state, kodsync::now())
        .await
        .unwrap();
    assert_eq!(info(&h, &pool).await["rotationDue"], true);
    rotate(&h, &pool, 2, &[&pool.owner.id, "recovery"])
        .await
        .expect(201);
}

/// The sweep deletes the row of an invite nobody took up, but the chain still admits it: the
/// owner can remove it once, and the remove entry then closes the door.
#[tokio::test]
async fn an_invite_the_sweep_deleted_can_still_be_removed_once() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let invited = Dev::new();
    let bystander = Dev::new();
    h.invite(&pool, &invited).await;
    h.invite(&pool, &bystander).await;
    sqlx::query("UPDATE devices SET invite_expires_at = 1")
        .execute(&h.state.db)
        .await
        .unwrap();
    kodsync::maintenance::sweep(&h.state, kodsync::now())
        .await
        .unwrap();
    h.remove(&pool, &invited.id).await.expect(204);
    h.remove(&pool, &invited.id)
        .await
        .expect_error(404, "device_not_found");
}

#[tokio::test]
async fn deleting_a_pool_needs_the_callers_own_signature() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.delete_pool(&pool.id, &pool.token, &Dev::new())
        .await
        .expect_error(401, "signature_invalid");
}

/// A recovery kit replacement by the owner: the kit entry names the new keys.
async fn kit_body(
    h: &Harness,
    pool: &Pool,
    sign_pub: &[u8],
    box_pub: &[u8],
    wraps: Value,
) -> Value {
    let payload = fields(&[
        sign_pub,
        &kit_id_for(sign_pub),
        &kit_package_for(sign_pub),
        box_pub,
        &kit_wrap_commit(),
    ]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Kit,
            &pool.owner.id,
            &pool.owner.key,
            &payload,
        )
        .await;
    json!({
        "signPub": b64u(sign_pub),
        "boxPub": b64u(box_pub),
        "wrapCommit": b64u(&kit_wrap_commit()),
        "wraps": wraps,
        "chain": chain,
    })
}

#[tokio::test]
async fn the_recovery_kit_joins_a_device_and_can_be_replaced() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&pool.owner.id, "recovery"])
        .await
        .expect(201);

    // One wrap per epoch, no more, no fewer.
    let uri = format!("{}/recovery", pool_uri(&pool.id));
    let new_key = signing_key();
    let kit_box = box_pub();
    for bad in [&[1][..], &[1, 2, 3][..], &[2, 2][..], &[][..]] {
        let wraps: Vec<Value> = bad
            .iter()
            .map(|e| json!({"epoch": e, "blob": wrap(*e as u8 + 100)}))
            .collect();
        let body = kit_body(&h, &pool, &new_key.public(), &kit_box, json!(wraps)).await;
        let reply = h.put(&uri, Some(&pool.token), body).await;
        reply.expect_error(409, "recipients_mismatch");
        assert_eq!(reply.body["error"]["expected"], json!([1, 2]));
    }
    let wraps = json!([{"epoch": 2, "blob": wrap(102)}, {"epoch": 1, "blob": wrap(101)}]);
    let body = kit_body(&h, &pool, &new_key.public(), &kit_box, wraps).await;
    h.put(&uri, Some(&pool.token), body).await.expect(204);
    assert_eq!(
        info(&h, &pool).await["recovery"]["signPub"],
        b64u(&new_key.public())
    );

    let newcomer = Dev::new();
    let recover = format!("{}/recover", pool_uri(&pool.id));
    // The replaced kit no longer works.
    let body = h
        .recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
        .await;
    h.post(&recover, None, body)
        .await
        .expect_error(401, "signature_invalid");

    let body = h
        .recover_body(&pool.app, &pool.id, &newcomer, &new_key)
        .await;
    let reply = h.post(&recover, None, body).await;
    reply.expect(201);
    assert!(
        reply.body.get("wraps").is_none(),
        "wraps wait for completion"
    );
    h.age_recovery(&pool.id, 73).await;
    let complete = format!("{}/recover/complete", pool_uri(&pool.id));
    let body = json!({"chain": h.next_entry(&pool.app, &pool.id, Kind::RecoverComplete, KIT_ACTOR, &new_key, &fields(&[newcomer.id.as_bytes()])).await});
    let reply = h.post(&complete, None, body).await;
    reply.expect(201);
    assert_eq!(
        reply.body["wraps"],
        json!([{"epoch": 1, "blob": wrap(101)}, {"epoch": 2, "blob": wrap(102)}])
    );
    assert_eq!(reply.body["pool"]["devices"].as_array().unwrap().len(), 2);
    let token = reply.body["session"]["token"].as_str().unwrap();
    h.get(&pool_uri(&pool.id), Some(token)).await.expect(200);
}

#[tokio::test]
async fn recovery_refuses_active_devices_unknown_pools_and_unsupported_ranges() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let recover = format!("{}/recover", pool_uri(&pool.id));

    let body = h
        .recover_body(&pool.app, &pool.id, &pool.owner, &pool.recovery)
        .await;
    h.post(&recover, None, body)
        .await
        .expect_error(409, "device_exists");

    // An unknown pool has no head to read, so the chain is not needed.
    let stranger = Dev::new();
    let body = json!({"device": stranger.json(2, 2), "chain": "AAAA"});
    h.post(
        &format!("{}/recover", pool_uri("0123456789ABCDEF")),
        None,
        body,
    )
    .await
    .expect_error(404, "pool_not_found");

    let future = Dev::new();
    let mut body = h
        .recover_body(&pool.app, &pool.id, &future, &pool.recovery)
        .await;
    body["device"] = future.json(3, 3);
    let reply = h.post(&recover, None, body).await;
    reply.expect_error(426, "protocol_unsupported");
    assert_eq!(reply.body["error"]["poolProtocol"], 2);
}

#[tokio::test]
async fn deleting_a_pool_removes_everything_in_it() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    let other = h.create_pool("notes").await;
    let device = Dev::new();
    h.join(&pool, &device).await;
    h.push(
        &pool.id,
        &pool.token,
        json!([{"id": offer_id(), "baseRev": 0, "deleted": false, "data": data(RECORD_MIN_BYTES)}]),
    )
    .await
    .expect(200);
    rotate(&h, &pool, 2, &[&pool.owner.id, &device.id, "recovery"])
        .await
        .expect(201);

    h.delete_pool(&pool.id, &other.token, &other.owner)
        .await
        .expect_error(403, "pool_mismatch");
    h.delete_pool(&pool.id, &pool.token, &pool.owner)
        .await
        .expect(204);

    for table in ["pools", "devices", "records", "wraps", "sessions"] {
        let column = if table == "pools" { "id" } else { "pool_id" };
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE {column} = $1");
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&pool.id)
            .fetch_one(&h.state.db)
            .await
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    h.get(&pool_uri(&pool.id), Some(&pool.token))
        .await
        .expect_error(401, "token_invalid");
    h.get(&pool_uri(&other.id), Some(&other.token))
        .await
        .expect(200);
}

#[tokio::test]
async fn a_strangers_failed_recoveries_do_not_lock_the_kit_out() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let uri = format!("{}/recover", pool_uri(&pool.id));
    // More than the per-pool hourly budget, each from its own address.
    let stranger = signing_key();
    for _ in 0..12 {
        let body = h
            .recover_body(&pool.app, &pool.id, &Dev::new(), &stranger)
            .await;
        h.post(&uri, None, body)
            .await
            .expect_error(401, "signature_invalid");
    }
    // The kit's own recoveries still count against the pool: ten an hour. A
    // device no protocol can open is refused after the charge, so the pool
    // stays free to open its one recovery.
    for _ in 0..10 {
        let dev = Dev::new();
        let mut body = h
            .recover_body(&pool.app, &pool.id, &dev, &pool.recovery)
            .await;
        body["device"] = dev.json(3, 3);
        h.post(&uri, None, body)
            .await
            .expect_error(426, "protocol_unsupported");
    }
    let body = h
        .recover_body(&pool.app, &pool.id, &Dev::new(), &pool.recovery)
        .await;
    h.post(&uri, None, body)
        .await
        .expect_error(429, "rate_limited");
}

/// A device's rekeys are rate-limited, so its chain entries cannot grow the
/// pool without bound: the ninth in a day is refused.
#[tokio::test]
async fn a_device_rekeys_at_most_eight_times_a_day() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let uri = format!("{}/devices/{}/keys", pool_uri(&pool.id), pool.owner.id);
    let mut devices: Vec<Dev> = Vec::new();
    for _ in 0..8 {
        let next = Dev::new();
        let old = devices.last().map_or(&pool.owner.key, |d| &d.key);
        let body = h.rekey_body(&pool, old, &next.key, &next).await;
        h.post(&uri, Some(&pool.token), body).await.expect(204);
        devices.push(next);
    }
    let next = Dev::new();
    let old = devices.last().map_or(&pool.owner.key, |d| &d.key);
    let body = h.rekey_body(&pool, old, &next.key, &next).await;
    h.post(&uri, Some(&pool.token), body)
        .await
        .expect_error(429, "rate_limited");
}

#[tokio::test]
async fn a_device_replaces_its_keys_with_both_signatures_and_the_pool_rotates() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    h.join(&pool, &other).await;
    let uri = format!("{}/devices/{}/keys", pool_uri(&pool.id), pool.owner.id);
    let mut next = Dev::new();
    next.id = pool.owner.id.clone();

    // Forged: the entry signed by a stranger, or the new key's signature
    // made by the old key.
    let stranger = signing_key();
    let forged = h.rekey_body(&pool, &stranger, &next.key, &next).await;
    h.post(&uri, Some(&pool.token), forged)
        .await
        .expect_error(401, "signature_invalid");
    let half = h
        .rekey_body(&pool, &pool.owner.key, &pool.owner.key, &next)
        .await;
    h.post(&uri, Some(&pool.token), half)
        .await
        .expect_error(401, "signature_invalid");
    // Another device's keys cannot be replaced.
    let theirs = format!("{}/devices/{}/keys", pool_uri(&pool.id), other.id);
    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(&theirs, Some(&pool.token), body)
        .await
        .expect_error(400, "invalid_request");

    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(&uri, Some(&pool.token), body.clone())
        .await
        .expect(204);
    // The rekey ended the old session, so the replay signs in with the new keys.
    let fresh = h.token(&pool.id, &next).await;
    h.post(&uri, Some(&fresh), body)
        .await
        .expect_error(409, "chain_conflict");

    h.sign_in(&pool.id, &pool.owner)
        .await
        .expect_error(401, "signature_invalid");
    h.sign_in(&pool.id, &next).await.expect(200);
    let reply = h.get(&format!("/v1/pools/{}", pool.id), Some(&fresh)).await;
    reply.expect(200);
    let info = reply.body;
    assert_eq!(info["rotationDue"], true);
    let me = info["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == pool.owner.id.as_str())
        .unwrap();
    assert_eq!(me["signPub"], b64u(&next.key.public()));
    assert_eq!(me["boxPub"], b64u(&next.box_pub));
}

#[tokio::test]
async fn a_rekey_ends_the_device_sessions_but_not_other_devices() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    let other_token = h.join(&pool, &other).await;
    let mut next = Dev::new();
    next.id = pool.owner.id.clone();
    let uri = format!("{}/devices/{}/keys", pool_uri(&pool.id), pool.owner.id);
    let spare = h.token(&pool.id, &pool.owner).await;
    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(&uri, Some(&pool.token), body).await.expect(204);

    let info = format!("/v1/pools/{}", pool.id);
    h.get(&info, Some(&pool.token)).await.expect(200);
    h.get(&info, Some(&spare))
        .await
        .expect_error(401, "token_invalid");
    h.get(&info, Some(&other_token)).await.expect(200);
}

#[tokio::test]
async fn a_hosted_rekey_names_from_seq_zero() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut next = Dev::new();
    next.id = pool.owner.id.clone();
    let (seq, prev) = h.head(&pool.id).await;
    let message = chain::rekey_message(
        &pool.app,
        &pool.id,
        seq + 1,
        &prev,
        &pool.owner.id,
        &next.key.public(),
        &next.box_pub,
        1,
    )
    .unwrap();
    let mut payload = fields(&[&next.key.public(), &next.box_pub]);
    payload.extend_from_slice(&1u64.to_be_bytes());
    push_lp(&mut payload, &next.key.sign(&message)).unwrap();
    let raw = entry(
        &pool.app,
        &pool.id,
        seq + 1,
        &prev,
        Kind::Rekey,
        &pool.owner.id,
        &payload,
        &pool.owner.key,
    );
    let uri = format!("{}/devices/{}/keys", pool_uri(&pool.id), pool.owner.id);
    h.post(&uri, Some(&pool.token), json!({"chain": b64u(&raw)}))
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn a_rekey_drops_the_ack_the_old_key_made() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let message = chain::epoch_ack_message(&pool.app, &pool.id, &pool.owner.id, 1).unwrap();
    h.post(
        &format!("{}/epochs/1/ack", pool_uri(&pool.id)),
        Some(&pool.token),
        json!({"signature": b64u(&pool.owner.key.sign(&message))}),
    )
    .await
    .expect(204);
    let mut next = Dev::new();
    next.id = pool.owner.id.clone();
    let uri = format!("{}/devices/{}/keys", pool_uri(&pool.id), pool.owner.id);
    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(&uri, Some(&pool.token), body).await.expect(204);
    let acks = h
        .get(
            &format!("{}/epoch-acks", pool_uri(&pool.id)),
            Some(&pool.token),
        )
        .await;
    acks.expect(200);
    assert!(acks.body["acks"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_rekey_closes_the_streams_of_the_sessions_it_ends() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let spare = h.token(&pool.id, &pool.owner).await;
    let mut ended = h.events(&pool.id, &spare).await;
    let mut kept = h.events(&pool.id, &pool.token).await;
    let mut next = Dev::new();
    next.id = pool.owner.id.clone();
    let uri = format!("{}/devices/{}/keys", pool_uri(&pool.id), pool.owner.id);
    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(&uri, Some(&pool.token), body).await.expect(204);
    assert!(ended.next_block().await.is_none());
    assert!(kept.next_data().await.unwrap()["chain"].is_number());
}

#[tokio::test]
async fn wraps_after_must_be_a_whole_number() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let reply = h
        .get(
            &format!("/v1/pools/{}/wraps?after=-1", pool.id),
            Some(&pool.token),
        )
        .await;
    reply.expect_error(400, "invalid_request");
    assert_eq!(reply.body["error"]["field"], "after");
}

#[tokio::test]
async fn a_member_may_not_remove_a_device_already_removed_by_someone_else() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (gone, member) = (Dev::new(), Dev::new());
    h.join(&pool, &gone).await;
    let member_token = h.join(&pool, &member).await;
    h.remove(&pool, &gone.id).await.expect(204);
    // A repeat removal is answered only for the owner or the device itself.
    let body = h.remove_body(&pool, &member, &member, &gone.id).await;
    let uri = format!("/v1/pools/{}/devices/{}", pool.id, gone.id);
    h.delete_with(&uri, &member_token, body)
        .await
        .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn wraps_without_after_start_from_epoch_zero() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let reply = h
        .get(&format!("/v1/pools/{}/wraps", pool.id), Some(&pool.token))
        .await;
    reply.expect(200);
    assert_eq!(reply.body["wraps"], json!([]));
}

/// A removal by the owner makes the owner the only one who may rotate: a
/// member that is neither the owner nor the device that made the pool due
/// gets `not_permitted`, and the rotation still lands from the owner.
#[tokio::test]
async fn only_the_owner_may_rotate_after_a_removal() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    let other_token = h.join(&pool, &other).await;
    let gone = Dev::new();
    h.join(&pool, &gone).await;
    h.remove(&pool, &gone.id).await.expect(204);
    assert_eq!(info(&h, &pool).await["rotationDue"], true);

    let wraps: Vec<Value> = [pool.owner.id.as_str(), other.id.as_str(), "recovery"]
        .iter()
        .map(|r| json!({"recipient": r, "blob": wrap(2)}))
        .collect();
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Rotate,
            &other.id,
            &other.key,
            &rotate_payload(2, &[0; 64]),
        )
        .await;
    h.post(
        &format!("{}/epochs", pool_uri(&pool.id)),
        Some(&other_token),
        json!({"epoch": 2, "wraps": wraps, "recoveryBoxPub": recovery_box(&h, &pool).await, "chain": chain}),
    )
    .await
    .expect_error(403, "not_permitted");
    assert_eq!(info(&h, &pool).await["currentEpoch"], 1);
    assert_eq!(info(&h, &pool).await["rotationDueBy"], pool.owner.id);

    rotate(&h, &pool, 2, &[&pool.owner.id, &other.id, "recovery"])
        .await
        .expect(201);
}

/// Key changes are budgeted per device, so a device that loops on acks is
/// refused with `rate_limited` instead of holding the writer lock for each.
#[tokio::test]
async fn a_device_gets_sixty_key_changes_a_minute() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let uri = format!("{}/epochs/2/ack", pool_uri(&pool.id));
    for _ in 0..60 {
        h.post(&uri, Some(&pool.token), json!({"signature": b64u(&[0; 4])}))
            .await;
    }
    h.post(&uri, Some(&pool.token), json!({"signature": b64u(&[0; 4])}))
        .await
        .expect_error(429, "rate_limited");
}
