// SPDX-License-Identifier: AGPL-3.0-only
//! Forward secrecy on the server: the record floor, epoch acknowledgements and
//! the deletion of devices' older wraps.

mod common;

use axum::http::Method;
use common::*;
use kodsync::chain::{self, Kind};
use kodsync::protocol::{RECORD_MIN_BYTES, ROTATION_BACKLOG_MAX};
use serde_json::{Value, json};

fn sealed(epoch: u32) -> String {
    let mut bytes = vec![7u8; RECORD_MIN_BYTES];
    bytes[0] = 2;
    bytes[1] = 0;
    bytes[2..6].copy_from_slice(&epoch.to_be_bytes());
    b64u(&bytes)
}

fn rec(id: &str, epoch: u32) -> Value {
    json!({"id": id, "baseRev": 0, "deleted": false, "data": sealed(epoch)})
}

async fn rotate(h: &Harness, pool: &Pool, epoch: i64, recipients: &[&str]) -> Reply {
    let wraps: Vec<Value> = recipients
        .iter()
        .map(|r| json!({"recipient": r, "blob": wrap(epoch as u8)}))
        .collect();
    let info = h.info(pool).await;
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Rotate,
            &pool.owner.id,
            &pool.owner.key,
            &rotate_payload(epoch as u32, &[0; 64]),
        )
        .await;
    h.post(
        &format!("/v1/pools/{}/epochs", pool.id),
        Some(&pool.token),
        json!({
            "epoch": epoch,
            "wraps": wraps,
            "recoveryBoxPub": info["recovery"]["boxPub"],
            "chain": chain,
        }),
    )
    .await
}

/// Acks [epoch] as [who], signing it with the device's chain key the way a
/// client does.
async fn ack(h: &Harness, pool: &Pool, who: &Dev, epoch: i64, token: &str) -> Reply {
    let message = chain::epoch_ack_message(&pool.app, &pool.id, &who.id, epoch as u32).unwrap();
    h.post(
        &format!("/v1/pools/{}/epochs/{epoch}/ack", pool.id),
        Some(token),
        json!({"signature": b64u(&who.key.sign(&message))}),
    )
    .await
}

/// A rekey waits while the backlog is full, so the wraps nobody acknowledged
/// stay bounded. A removal does not wait: its rotation revokes the device, and
/// the backlog must not keep that device's keys in use.
#[tokio::test]
async fn a_full_backlog_holds_rekeys_but_not_the_rotation_for_a_removal() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    let stalled = Dev::new();
    h.join(&pool, &stalled).await;
    for epoch in 2..2 + ROTATION_BACKLOG_MAX {
        h.mark_due(&pool).await;
        rotate(&h, &pool, epoch, &[&owner, &stalled.id, "recovery"])
            .await
            .expect(201);
    }
    let mut next = Dev::new();
    next.id = owner.clone();
    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(
        &format!("/v1/pools/{}/devices/{owner}/keys", pool.id),
        Some(&pool.token),
        body,
    )
    .await
    .expect_error(409, "rotation_pending");

    h.remove(&pool, &stalled.id).await.expect(204);
    let epoch = 2 + ROTATION_BACKLOG_MAX;
    rotate(&h, &pool, epoch, &[&owner, "recovery"])
        .await
        .expect(201);
}

/// A removal raises the floor when the devices that remain have acknowledged
/// the current epoch. Without that, a device that never acknowledged would hold
/// the backlog full after it left, and the owner could not rekey.
#[tokio::test]
async fn removing_the_last_unacknowledged_device_raises_the_floor() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    let stalled = Dev::new();
    h.join(&pool, &stalled).await;
    for epoch in 2..2 + ROTATION_BACKLOG_MAX {
        h.mark_due(&pool).await;
        rotate(&h, &pool, epoch, &[&owner, &stalled.id, "recovery"])
            .await
            .expect(201);
        ack(&h, &pool, &pool.owner, epoch, &pool.token)
            .await
            .expect(204);
    }
    h.remove(&pool, &stalled.id).await.expect(204);
    assert_eq!(
        h.sql_i64("SELECT record_floor FROM pools WHERE id = $1", &pool.id)
            .await,
        1 + ROTATION_BACKLOG_MAX
    );
    let mut next = Dev::new();
    next.id = owner.clone();
    let body = h.rekey_body(&pool, &pool.owner.key, &next.key, &next).await;
    h.post(
        &format!("/v1/pools/{}/devices/{owner}/keys", pool.id),
        Some(&pool.token),
        body,
    )
    .await
    .expect(204);
}

/// A rotation needs a removal or a rekey first. Without one, a member could
/// spend the backlog on epochs no device asked for.
#[tokio::test]
async fn a_rotation_needs_the_pool_to_be_due() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect_error(409, "rotation_not_due");
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect(201);
    rotate(&h, &pool, 3, &[&owner, "recovery"])
        .await
        .expect_error(409, "rotation_not_due");
}

/// The rotation that revokes a removed device is never held up by the device's
/// own write budget, spent on blob uploads.
#[tokio::test]
async fn a_spent_write_budget_does_not_stop_a_rotation() {
    let (clock, _) = manual_clock(1_800_000_000);
    let h = Harness::with_clock(clock).await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    let uri = format!("/v1/pools/{}/blobs/{}", pool.id, offer_id());
    for _ in 0..2048 {
        h.send(Method::DELETE, &uri, Some(&pool.token), &[], None)
            .await;
    }
    h.send(Method::DELETE, &uri, Some(&pool.token), &[], None)
        .await
        .expect_error(429, "rate_limited");
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect(201);
}

/// The rotation for a removal writes wraps and a chain entry, and neither
/// waits on the pool's byte budget: a full pool still revokes the removed device.
#[tokio::test]
async fn a_removal_rotation_is_not_refused_by_the_pool_byte_budget() {
    let h = Harness::with_config(|c| c.pool_bytes = 1).await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    let leaving = Dev::new();
    h.join(&pool, &leaving).await;
    h.remove(&pool, &leaving.id).await.expect(204);
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect(201);
}

#[tokio::test]
async fn an_ack_names_the_current_epoch() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    ack(&h, &pool, &pool.owner, 2, &pool.token)
        .await
        .expect_error(409, "epoch_conflict");
    let reply = ack(&h, &pool, &pool.owner, 1, &pool.token).await;
    reply.expect(204);
}

#[tokio::test]
async fn the_floor_rises_only_when_every_active_device_has_acked() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    let other_token = h.join(&pool, &other).await;
    let owner = pool.owner.id.clone();
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&owner, &other.id, "recovery"])
        .await
        .expect(201);

    ack(&h, &pool, &pool.owner, 2, &pool.token)
        .await
        .expect(204);
    assert_eq!(
        h.sql_i64("SELECT record_floor FROM pools WHERE id = $1", &pool.id)
            .await,
        1,
        "a device that has not acked holds the floor"
    );
    ack(&h, &pool, &other, 2, &other_token).await.expect(204);
    assert_eq!(
        h.sql_i64("SELECT record_floor FROM pools WHERE id = $1", &pool.id)
            .await,
        2
    );
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM wraps WHERE pool_id = $1 AND epoch < 2",
            &pool.id,
        )
        .await,
        0,
        "every wrap for an older epoch is deleted"
    );
    assert_eq!(
        h.sql_i64(
            "SELECT COUNT(*) FROM wraps WHERE pool_id = $1 AND recipient = 'recovery' AND epoch = 2",
            &pool.id,
        )
        .await,
        1,
        "the kit keeps the current epoch"
    );
}

#[tokio::test]
async fn a_write_under_a_dropped_epoch_is_refused_after_the_grace_period() {
    let h = Harness::with_config(|c| c.epoch_grace_hours = 0).await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect(201);
    h.push(&pool.id, &pool.token, json!([rec(&offer_id(), 1)]))
        .await
        .expect(200);
    ack(&h, &pool, &pool.owner, 2, &pool.token)
        .await
        .expect(204);

    let stale = h
        .push(&pool.id, &pool.token, json!([rec(&offer_id(), 1)]))
        .await;
    stale.expect_error(409, "epoch_retired");
    assert_eq!(stale.body["error"]["recordFloor"], 2);
    h.push(&pool.id, &pool.token, json!([rec(&offer_id(), 2)]))
        .await
        .expect(200);
}

#[tokio::test]
async fn an_old_epoch_write_is_accepted_during_the_grace_period() {
    let h = Harness::with_config(|c| c.epoch_grace_hours = 24).await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect(201);
    ack(&h, &pool, &pool.owner, 2, &pool.token)
        .await
        .expect(204);
    h.push(&pool.id, &pool.token, json!([rec(&offer_id(), 1)]))
        .await
        .expect(200);
}

#[tokio::test]
async fn pool_info_reports_the_newest_record_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    assert_eq!(h.info(&pool).await["recordHead"], 0);
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&offer_id(), 1), rec(&offer_id(), 1)]),
    )
    .await
    .expect(200);
    assert_eq!(h.info(&pool).await["recordHead"], 2);
}

#[tokio::test]
async fn a_new_kit_covers_the_epochs_from_the_floor_up() {
    let h = Harness::with_config(|c| c.epoch_grace_hours = 0).await;
    let pool = h.create_pool("notes").await;
    let owner = pool.owner.id.clone();
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, &[&owner, "recovery"])
        .await
        .expect(201);
    ack(&h, &pool, &pool.owner, 2, &pool.token)
        .await
        .expect(204);
    assert_eq!(h.info(&pool).await["recordFloor"], 2);

    let new_kit = signing_key();
    let kit_box = box_pub();
    let payload = fields(&[
        &new_kit.public(),
        &kit_id_for(&new_kit.public()),
        &kit_package_for(&new_kit.public()),
        &kit_box,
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
    let body = |epochs: &[u32]| {
        json!({
            "signPub": b64u(&new_kit.public()),
            "boxPub": b64u(&kit_box),
            "wrapCommit": b64u(&kit_wrap_commit()),
            "wraps": epochs.iter().map(|e| json!({"epoch": e, "blob": wrap(*e as u8)})).collect::<Vec<_>>(),
            "chain": chain,
        })
    };
    let url = format!("/v1/pools/{}/recovery", pool.id);
    h.put(&url, Some(&pool.token), body(&[1]))
        .await
        .expect_error(409, "recipients_mismatch");
    h.put(&url, Some(&pool.token), body(&[2])).await.expect(204);
}

#[tokio::test]
async fn an_ack_signed_by_another_key_is_refused_and_not_stored() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    h.join(&pool, &other).await;
    let message = chain::epoch_ack_message(&pool.app, &pool.id, &pool.owner.id, 1).unwrap();
    h.post(
        &format!("/v1/pools/{}/epochs/1/ack", pool.id),
        Some(&pool.token),
        json!({"signature": b64u(&other.key.sign(&message))}),
    )
    .await
    .expect_error(401, "signature_invalid");
    assert_eq!(
        h.sql_i64(
            "SELECT acked_epoch FROM devices WHERE id = $1",
            &pool.owner.id,
        )
        .await,
        0,
        "a refused ack leaves the device unacknowledged"
    );
}

#[tokio::test]
async fn acks_are_served_with_the_signatures_that_prove_them() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    ack(&h, &pool, &pool.owner, 1, &pool.token)
        .await
        .expect(204);
    let reply = h
        .get(
            &format!("/v1/pools/{}/epoch-acks", pool.id),
            Some(&pool.token),
        )
        .await;
    reply.expect(200);
    let acks = reply.body["acks"].as_array().unwrap();
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0]["deviceId"], json!(pool.owner.id));
    assert_eq!(acks[0]["epoch"], json!(1));
    let message = chain::epoch_ack_message(&pool.app, &pool.id, &pool.owner.id, 1).unwrap();
    let signature =
        kodsync::wire::decode_b64u("signature", acks[0]["signature"].as_str().unwrap()).unwrap();
    let key = kodsync::sign::SignPub::from_bytes(&pool.owner.key.public()).unwrap();
    assert!(key.verify(&message, &signature));
}
