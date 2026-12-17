// SPDX-License-Identifier: AGPL-3.0-only
//! Kit recovery on the wire: the recovering device waits with no session and
//! no wraps, a member may veto until a new kit is in place, only the kit may
//! start or complete a recovery once the server's wait has passed, and a kit
//! recovers once.

mod common;

use axum::http::StatusCode;
use common::*;
use kodsync::chain::{KIT_ACTOR, Kind};
use serde_json::{Value, json};

fn recover_uri(pool_id: &str) -> String {
    format!("/v1/pools/{pool_id}/recover")
}

fn complete_uri(pool_id: &str) -> String {
    format!("/v1/pools/{pool_id}/recover/complete")
}

fn cancel_uri(pool_id: &str, device_id: &str) -> String {
    format!("/v1/pools/{pool_id}/recover/{device_id}/cancel")
}

/// A recover-complete for `device`, signed by the kit. Its payload is the
/// device id alone: hosted pools complete on the wait.
async fn complete_body(h: &Harness, pool: &Pool, device: &str, kit: &SignKey) -> Value {
    let payload = fields(&[device.as_bytes()]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::RecoverComplete,
            KIT_ACTOR,
            kit,
            &payload,
        )
        .await;
    json!({"chain": chain})
}

/// A recover-cancel for `device`, signed by the member `by`.
async fn cancel_body(h: &Harness, pool: &Pool, device: &str, by: &Dev) -> Value {
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::RecoverCancel,
            &by.id,
            &by.key,
            &fields(&[device.as_bytes()]),
        )
        .await;
    json!({"chain": chain})
}

/// A kit replacement by the member `by`, with one wrap for the single epoch.
async fn replace_kit(h: &Harness, pool: &Pool, by: &Dev, new_kit: &SignKey) -> Value {
    let kit_box = box_pub();
    let payload = fields(&[
        &new_kit.public(),
        &kit_id_for(&new_kit.public()),
        &kit_package_for(&new_kit.public()),
        &kit_box,
        &kit_wrap_commit(),
    ]);
    let chain = h
        .next_entry(&pool.app, &pool.id, Kind::Kit, &by.id, &by.key, &payload)
        .await;
    json!({
        "signPub": b64u(&new_kit.public()),
        "boxPub": b64u(&kit_box),
        "wrapCommit": b64u(&kit_wrap_commit()),
        "wraps": [{"epoch": 1, "blob": wrap(1)}],
        "chain": chain,
    })
}

#[tokio::test]
async fn a_recovering_device_waits_without_session_or_wraps_until_the_wait_passes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();

    let reply = h
        .post(
            &recover_uri(&pool.id),
            None,
            h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
                .await,
        )
        .await;
    reply.expect(201);
    assert!(
        reply.body.get("session").is_none(),
        "no session before completion"
    );
    assert!(
        reply.body.get("wraps").is_none(),
        "no wraps before completion"
    );
    let started = reply.body["recovery"]["startedAt"].as_i64().unwrap();
    assert_eq!(reply.body["recovery"]["deviceId"], newcomer.id);
    assert_eq!(reply.body["recovery"]["completesAt"], started + 72 * 3600);

    // Members see the attempt on sync; the device is not yet a member.
    let info = h.info(&pool).await;
    assert_eq!(info["recoveryAttempt"]["deviceId"], newcomer.id);
    assert!(
        !info["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == newcomer.id)
    );
    h.sign_in(&pool.id, &newcomer)
        .await
        .expect_error(401, "signature_invalid");

    let body = complete_body(&h, &pool, &newcomer.id, &pool.recovery).await;
    h.post(&complete_uri(&pool.id), None, body.clone())
        .await
        .expect_error(409, "recovery_waiting");

    h.age_recovery(&pool.id, 73).await;
    let reply = h.post(&complete_uri(&pool.id), None, body).await;
    reply.expect(201);
    assert_eq!(reply.body["wraps"][0]["epoch"], 1);
    assert_eq!(h.info(&pool).await["ownerId"], newcomer.id);
    let token = reply.body["session"]["token"].as_str().unwrap().to_owned();
    h.get(&format!("/v1/pools/{}", pool.id), Some(&token))
        .await
        .expect(200);
    assert!(h.info(&pool).await["recoveryAttempt"].is_null());
}

#[tokio::test]
async fn a_completed_recovery_spends_the_kit_until_it_is_replaced() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.age_recovery(&pool.id, 73).await;
    let body = complete_body(&h, &pool, &newcomer.id, &pool.recovery).await;
    let reply = h.post(&complete_uri(&pool.id), None, body).await;
    reply.expect(201);
    let token = reply.body["session"]["token"].as_str().unwrap().to_owned();

    // The words that recovered once must not recover again.
    let other = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &other, &pool.recovery)
            .await,
    )
    .await
    .expect_error(409, "kit_spent");

    let new_kit = signing_key();
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&token),
        replace_kit(&h, &pool, &newcomer, &new_kit).await,
    )
    .await
    .expect(204);
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &other, &new_kit).await,
    )
    .await
    .expect(201);
}

/// The recover-complete entry sits in the chain, readable by every member. Replaying
/// it must not mint a session for the recovered device, which is now the owner.
#[tokio::test]
async fn a_replayed_recover_complete_entry_mints_no_session() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.age_recovery(&pool.id, 73).await;
    let body = complete_body(&h, &pool, &newcomer.id, &pool.recovery).await;
    h.post(&complete_uri(&pool.id), None, body.clone())
        .await
        .expect(201);
    let replay = h.post(&complete_uri(&pool.id), None, body).await;
    assert_ne!(replay.status, StatusCode::CREATED);
    assert!(replay.body.get("session").is_none());
}

/// The completing device reads the kit's wraps with its own session, so a lost
/// admission reply costs no more than a read. Other members do not read them.
#[tokio::test]
async fn only_the_device_that_completed_a_recovery_reads_the_kit_wraps() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    let member_token = h.join(&pool, &member).await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.age_recovery(&pool.id, 73).await;
    let done = h
        .post(
            &complete_uri(&pool.id),
            None,
            complete_body(&h, &pool, &newcomer.id, &pool.recovery).await,
        )
        .await;
    done.expect(201);
    let newcomer_token = done.body["session"]["token"].as_str().unwrap().to_owned();
    let uri = format!("/v1/pools/{}/wraps?after=0", pool.id);

    let mine = h.get(&uri, Some(&newcomer_token)).await;
    mine.expect(200);
    assert_eq!(mine.body["wraps"], done.body["wraps"]);
    assert!(!done.body["wraps"].as_array().unwrap().is_empty());

    let kit_blob = &done.body["wraps"][0]["blob"];
    let theirs = h.get(&uri, Some(&member_token)).await;
    theirs.expect(200);
    assert!(
        !theirs.body["wraps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["blob"] == *kit_blob)
    );
}

/// While the kit is spent, a rotation names no kit wrap: the server takes
/// exactly the live devices, and a wrap for the spent kit is refused.
#[tokio::test]
async fn a_rotation_while_the_kit_is_spent_takes_no_kit_wrap() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    let member = Dev::new();
    let member_token = h.join(&pool, &member).await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.post(
        &cancel_uri(&pool.id, &newcomer.id),
        Some(&member_token),
        cancel_body(&h, &pool, &newcomer.id, &member).await,
    )
    .await
    .expect(204);

    let recovery_box = h.info(&pool).await["recovery"]["boxPub"].clone();
    let owner = pool.owner.id.clone();
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Rotate,
            &pool.owner.id,
            &pool.owner.key,
            &rotate_payload(2, &[0; 64]),
        )
        .await;
    let body = |recipients: &[&str]| {
        let wraps: Vec<Value> = recipients
            .iter()
            .map(|r| json!({"recipient": r, "blob": wrap(2)}))
            .collect();
        json!({"epoch": 2, "wraps": wraps, "recoveryBoxPub": recovery_box, "chain": chain})
    };
    let epochs = format!("/v1/pools/{}/epochs", pool.id);
    h.post(
        &epochs,
        Some(&pool.token),
        body(&[&owner, &member.id, "recovery"]),
    )
    .await
    .expect_error(409, "recipients_mismatch");
    h.post(&epochs, Some(&pool.token), body(&[&owner, &member.id]))
        .await
        .expect(201);
}

#[tokio::test]
async fn a_member_veto_refuses_the_device_until_a_member_replaces_the_kit() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    let member_token = h.join(&pool, &member).await;
    let newcomer = Dev::new();

    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);

    // A veto must be signed by the member whose session sends it.
    let stranger = Dev::new();
    h.post(
        &cancel_uri(&pool.id, &newcomer.id),
        Some(&member_token),
        cancel_body(&h, &pool, &newcomer.id, &stranger).await,
    )
    .await
    .expect_error(403, "not_permitted");

    let complete = complete_body(&h, &pool, &newcomer.id, &pool.recovery).await;
    h.post(
        &cancel_uri(&pool.id, &newcomer.id),
        Some(&member_token),
        cancel_body(&h, &pool, &newcomer.id, &member).await,
    )
    .await
    .expect(204);

    // The refused device cannot complete, even after the wait.
    h.age_recovery(&pool.id, 73).await;
    h.post(&complete_uri(&pool.id), None, complete)
        .await
        .expect(409);
    assert!(h.info(&pool).await["recoveryAttempt"].is_null());

    // Rotation is due: no new recovery until the kit is replaced, and only the
    // owner may replace it.
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect_error(409, "kit_spent");

    let new_kit = signing_key();
    let stranger_kit = replace_kit(&h, &pool, &stranger, &new_kit).await;
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&member_token),
        stranger_kit,
    )
    .await
    .expect_error(403, "not_permitted");

    // A spent kit is replaced by the owner alone. A member that could do it could
    // start a recovery of its own device and take ownership.
    let member_kit = replace_kit(&h, &pool, &member, &new_kit).await;
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&member_token),
        member_kit,
    )
    .await
    .expect_error(403, "not_permitted");
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&pool.token),
        replace_kit(&h, &pool, &pool.owner, &new_kit).await,
    )
    .await
    .expect(204);

    // The veto is answered: the member may not replace the kit again, and the
    // pool can recover with the new kit.
    let again = replace_kit(&h, &pool, &member, &signing_key()).await;
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&member_token),
        again,
    )
    .await
    .expect_error(403, "not_permitted");
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &new_kit)
            .await,
    )
    .await
    .expect(201);
}

#[tokio::test]
async fn only_the_kit_starts_and_completes_a_recovery() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    let payload = fields(&[
        newcomer.id.as_bytes(),
        &newcomer.key.public(),
        &newcomer.box_pub,
    ]);
    let member_start = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::RecoverStart,
            &pool.owner.id,
            &pool.owner.key,
            &payload,
        )
        .await;
    h.post(
        &recover_uri(&pool.id),
        None,
        json!({"device": newcomer.json(2, 2), "chain": member_start}),
    )
    .await
    .expect_error(403, "not_permitted");

    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.age_recovery(&pool.id, 73).await;

    let complete = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::RecoverComplete,
            &pool.owner.id,
            &pool.owner.key,
            &fields(&[newcomer.id.as_bytes()]),
        )
        .await;
    h.post(&complete_uri(&pool.id), None, json!({"chain": complete}))
        .await
        .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn a_recover_complete_with_countersign_fields_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.age_recovery(&pool.id, 73).await;

    let signed = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::RecoverComplete,
            KIT_ACTOR,
            &pool.recovery,
            &fields(&[newcomer.id.as_bytes(), pool.owner.id.as_bytes(), b"sig"]),
        )
        .await;
    h.post(&complete_uri(&pool.id), None, json!({"chain": signed}))
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn one_recovery_is_open_at_a_time_and_it_completes_only_its_device() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let first = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &first, &pool.recovery)
            .await,
    )
    .await
    .expect(201);

    let second = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &second, &pool.recovery)
            .await,
    )
    .await
    .expect_error(409, "recovery_open");

    h.age_recovery(&pool.id, 73).await;
    let other = complete_body(&h, &pool, &second.id, &pool.recovery).await;
    h.post(&complete_uri(&pool.id), None, other)
        .await
        .expect_error(409, "no_recovery");
}

#[tokio::test]
async fn a_recovery_cannot_complete_into_a_full_pool() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    // The owner plus 31 fillers fill the 32 places; the recovering device is the 33rd.
    h.fill_devices(&pool.id, 31).await;
    h.age_recovery(&pool.id, 73).await;
    let body = complete_body(&h, &pool, &newcomer.id, &pool.recovery).await;
    h.post(&complete_uri(&pool.id), None, body)
        .await
        .expect_error(409, "pool_full");
}

#[tokio::test]
async fn replacing_the_kit_cancels_a_recovery_the_old_kit_started() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);

    let new_kit = signing_key();
    let owner_kit = replace_kit(&h, &pool, &pool.owner, &new_kit).await;
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&pool.token),
        owner_kit,
    )
    .await
    .expect(204);
    assert!(h.info(&pool).await["recoveryAttempt"].is_null());

    // The new kit must not finish what the old kit started, even after the wait.
    h.age_recovery(&pool.id, 73).await;
    let completed_by_new = complete_body(&h, &pool, &newcomer.id, &new_kit).await;
    h.post(&complete_uri(&pool.id), None, completed_by_new)
        .await
        .expect_error(409, "no_recovery");

    // The cancel does not block a fresh recovery under the new kit.
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &new_kit)
            .await,
    )
    .await
    .expect(201);
}

#[tokio::test]
async fn chain_entries_carry_receipt_times_and_meta_reports_the_wait() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let newcomer = Dev::new();
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &newcomer, &pool.recovery)
            .await,
    )
    .await
    .expect(201);
    h.age_recovery(&pool.id, 73).await;
    let body = complete_body(&h, &pool, &newcomer.id, &pool.recovery).await;
    h.post(&complete_uri(&pool.id), None, body)
        .await
        .expect(201);

    // Members read each entry's receipt time with it, from the chain pages.
    let page = h
        .get(
            &format!("/v1/pools/{}/chain?after=0", pool.id),
            Some(&pool.token),
        )
        .await;
    page.expect(200);
    let entries = page.body["entries"].as_array().unwrap();
    let times: Vec<i64> = entries
        .iter()
        .map(|e| e["receivedAt"].as_i64().expect("a receipt time"))
        .collect();
    assert_eq!(times.len(), 2, "the start and the completion");
    assert!(times[0] <= times[1]);
}

#[tokio::test]
async fn a_kit_commitment_must_be_a_sha512_digest() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut body = replace_kit(&h, &pool, &pool.owner, &signing_key()).await;
    body["wrapCommit"] = json!(b64u(&[7u8; 63]));
    let reply = h
        .put(
            &format!("/v1/pools/{}/recovery", pool.id),
            Some(&pool.token),
            body,
        )
        .await;
    reply.expect_error(400, "invalid_request");
    assert_eq!(reply.body["error"]["field"], "wrapCommit");
}

#[tokio::test]
async fn a_kit_entry_must_carry_the_commitment_the_request_names() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut body = replace_kit(&h, &pool, &pool.owner, &signing_key()).await;
    body["wrapCommit"] = json!(b64u(&[8u8; 64]));
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&pool.token),
        body,
    )
    .await
    .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn cancelling_a_recovery_that_is_not_open_is_a_conflict() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let body = cancel_body(&h, &pool, &pool.owner.id, &pool.owner).await;
    h.post(
        &cancel_uri(&pool.id, &pool.owner.id),
        Some(&pool.token),
        body,
    )
    .await
    .expect_error(409, "no_recovery");
}

#[tokio::test]
async fn a_cancel_must_name_the_device_in_its_path() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = Dev::new();
    h.join(&pool, &other).await;
    // The entry cancels the owner's own recovery, but is sent to the other device's path.
    let body = cancel_body(&h, &pool, &pool.owner.id, &pool.owner).await;
    h.post(&cancel_uri(&pool.id, &other.id), Some(&pool.token), body)
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn a_recovery_entry_for_another_device_than_the_request_is_chain_invalid() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (named, sent) = (Dev::new(), Dev::new());
    let mut body = h
        .recover_body(&pool.app, &pool.id, &named, &pool.recovery)
        .await;
    body["device"] = sent.json(2, 2);
    let (seq, _) = h.head(&pool.id).await;

    h.post(&recover_uri(&pool.id), None, body)
        .await
        .expect_error(400, "chain_invalid");
    assert_eq!(h.head(&pool.id).await.0, seq, "the chain did not grow");
    assert!(h.info(&pool).await["recoveryAttempt"].is_null());
}

#[tokio::test]
async fn a_removed_device_cannot_recover_into_the_pool() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let device = Dev::new();
    h.join(&pool, &device).await;
    h.remove(&pool, &device.id).await.expect(204);
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &device, &pool.recovery)
            .await,
    )
    .await
    .expect_error(400, "chain_invalid");
}

/// The kit may not start a recovery for an id that differs from a member's only
/// by case: the client refuses that entry, so the server must refuse it first.
#[tokio::test]
async fn a_recover_start_refuses_a_case_variant_of_a_member() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev {
        id: "A".repeat(22),
        ..Dev::new()
    };
    h.join(&pool, &member).await;
    let variant = Dev {
        id: format!("a{}", "A".repeat(21)),
        ..Dev::new()
    };
    h.post(
        &recover_uri(&pool.id),
        None,
        h.recover_body(&pool.app, &pool.id, &variant, &pool.recovery)
            .await,
    )
    .await
    .expect_error(400, "chain_invalid");
}

/// A kit-signed completion for a pool that does not exist is `pool_not_found`,
/// the answer every other route gives, not an internal error.
#[tokio::test]
async fn completing_a_recovery_for_an_unknown_pool_is_not_found() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let complete = complete_body(&h, &pool, &Dev::new().id, &pool.recovery).await;
    let unknown = pool_id();
    h.post(
        &format!("/v1/pools/{unknown}/recover/complete"),
        None,
        complete,
    )
    .await
    .expect_error(404, "pool_not_found");
}
