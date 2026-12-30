// SPDX-License-Identifier: AGPL-3.0-only
//! Who may change a pool's server state through its chain entries. Every active
//! member is equal: any member may remove a device, itself included, or replace
//! the kit. The kit signs only recovery entries, and a removal names a device the
//! pool holds. Entries that fail these rules change nothing, and the segment
//! carrying them is still stored.

mod common;

use common::*;
use kodsync::auth::challenge_message;
use kodsync::chain::{KIT_ACTOR, Kind};
use kodsync::routes::files::KIT_DEVICE;
use serde_json::json;

/// A chain entry of `kind` signed by `actor`, as a segment carries it.
fn chain(pool: &Pool, actor: &Dev, seq: u64, kind: Kind, payload: &[u8]) -> (u8, Vec<u8>) {
    (
        SEG_CHAIN,
        entry(
            &pool.app, &pool.id, seq, &[0; 64], kind, &actor.id, payload, &actor.key,
        ),
    )
}

/// The kit signs in as the kit device with `key`, whatever the pool holds.
async fn kit_session_with(h: &Harness, pool: &Pool, key: &SignKey) -> Reply {
    let challenge = h.challenge().await;
    let signature = sign_with(key, &pool.app, "session", &challenge, &pool.id, KIT_DEVICE);
    h.post(
        "/v1/sessions",
        None,
        json!({
            "poolId": pool.id,
            "deviceId": KIT_DEVICE,
            "challenge": challenge,
            "signature": signature,
            "client": "kit/1.0.0",
            "library": "1.0.0",
            "protocolMin": 2,
            "protocolMax": 2,
        }),
    )
    .await
}

/// A pool whose owner added `bob` and `carol`, each of whom then signed in.
/// Returns the members with their tokens.
async fn pool_with_members(h: &Harness) -> (Pool, Dev, String, Dev) {
    let pool = h.create_pool("app").await;
    let bob = Dev::new();
    let carol = Dev::new();
    let reply = h
        .write_segment(
            &pool,
            &pool.token,
            &pool.owner,
            1,
            &[
                chain(&pool, &pool.owner, 1, Kind::Add, &device_payload(&bob)),
                chain(&pool, &pool.owner, 2, Kind::Add, &device_payload(&carol)),
            ],
        )
        .await;
    reply.expect(201);
    let bob_token = h.token(&pool.id, &bob).await;
    (pool, bob, bob_token, carol)
}

#[tokio::test]
async fn a_member_replaces_the_kit() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
    let new_kit = signing_key();
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        0,
        &[chain(
            &pool,
            &bob,
            3,
            Kind::Kit,
            &kit_payload(&new_kit, &kit_id_for(&new_kit.public()), &box_pub()),
        )],
    )
    .await
    .expect(201);
    kit_session_with(&h, &pool, &new_kit).await.expect(200);
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect_error(401, "signature_invalid");
}

/// A removed member's kit entry applies nothing, even when a live member's
/// segment carries it.
#[tokio::test]
async fn a_removed_member_replaces_no_kit() {
    let h = Harness::new().await;
    let (pool, bob, _bob_token, carol) = pool_with_members(&h).await;
    let carol_token = h.token(&pool.id, &carol).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    let attacker = signing_key();
    let forged = chain(
        &pool,
        &bob,
        4,
        Kind::Kit,
        &kit_payload(&attacker, &kit_id_for(&attacker.public()), &box_pub()),
    );
    h.write_segment(&pool, &carol_token, &carol, 0, &[forged])
        .await
        .expect(201);
    kit_session_with(&h, &pool, &attacker)
        .await
        .expect_error(401, "signature_invalid");
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect(200);
}

#[tokio::test]
async fn a_member_removes_another_member() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, carol) = pool_with_members(&h).await;
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        0,
        &[chain(
            &pool,
            &bob,
            3,
            Kind::Remove,
            &remove_payload(&carol.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(410, "device_removed");
    // The refusal spends the challenge: the same signed answer is not taken twice.
    let challenge = h.challenge().await;
    let body = h.session_body(&pool.id, &carol, &challenge);
    h.post("/v1/sessions", None, body.clone())
        .await
        .expect_error(410, "device_removed");
    h.post("/v1/sessions", None, body)
        .await
        .expect_error(401, "challenge_invalid");
}

/// No chain entry removes the kit's device: the kit signs in for recovery, and
/// a member cannot take that away.
#[tokio::test]
async fn no_chain_entry_removes_the_kit_device() {
    let h = Harness::new().await;
    let (pool, _bob, _bob_token, _carol) = pool_with_members(&h).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Remove,
            &remove_payload(KIT_DEVICE),
        )],
    )
    .await
    .expect(201);
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect(200);
}

/// A removal names a device the pool holds. One that names a device the pool
/// never held writes no removal, so the id can still join.
#[tokio::test]
async fn a_removal_of_an_unknown_device_burns_no_id() {
    let h = Harness::new().await;
    let pool = h.create_pool("app").await;
    let ghost = Dev::new();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[chain(
            &pool,
            &pool.owner,
            1,
            Kind::Remove,
            &remove_payload(&ghost.id),
        )],
    )
    .await
    .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            2,
            Kind::Add,
            &device_payload(&ghost),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &ghost).await.expect(200);
}

#[tokio::test]
async fn a_kit_signed_add_or_remove_in_a_recovery_file_is_ignored() {
    let h = Harness::new().await;
    let (pool, bob, _bob_token, _carol) = pool_with_members(&h).await;
    let stranger = Dev::new();
    let kit_add = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::Add,
        KIT_ACTOR,
        &device_payload(&stranger),
        &pool.recovery,
    );
    h.write_recovery(&pool, "stranger.start", kit_add)
        .await
        .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");

    let kit_remove = entry(
        &pool.app,
        &pool.id,
        2,
        &[0; 64],
        Kind::Remove,
        KIT_ACTOR,
        &remove_payload(&bob.id),
        &pool.recovery,
    );
    h.write_recovery(&pool, "removal.complete", kit_remove)
        .await
        .expect(201);
    h.sign_in(&pool.id, &bob).await.expect(200);
}

#[tokio::test]
async fn the_creators_kit_and_removals_still_apply() {
    let h = Harness::new().await;
    let (pool, _bob, _bob_token, carol) = pool_with_members(&h).await;
    let new_kit = signing_key();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        10,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Kit,
            &kit_payload(&new_kit, &kit_id_for(&new_kit.public()), &box_pub()),
        )],
    )
    .await
    .expect(201);
    kit_session_with(&h, &pool, &new_kit).await.expect(200);
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect_error(401, "signature_invalid");

    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        11,
        &[chain(
            &pool,
            &pool.owner,
            4,
            Kind::Remove,
            &remove_payload(&carol.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(410, "device_removed");
}

/// A device id that differs from a known one only in case is the same device
/// on a case-folding folder, so the chain does not admit it.
#[tokio::test]
async fn a_device_id_differing_only_in_case_is_not_admitted() {
    let h = Harness::new().await;
    let (pool, bob, _bob_token, _carol) = pool_with_members(&h).await;
    let mut bytes = bob.id.clone().into_bytes();
    let at = bytes[..21]
        .iter()
        .position(u8::is_ascii_alphabetic)
        .expect("a letter before the last character");
    bytes[at] ^= 0x20;
    let fresh = Dev::new();
    let twin = Dev {
        key: fresh.key,
        id: String::from_utf8(bytes).unwrap(),
        box_pub: fresh.box_pub,
    };
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Add,
            &device_payload(&twin),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &twin)
        .await
        .expect_error(401, "signature_invalid");
}

/// A member's add is refused while a recovery of that device is open, as the
/// devices refuse it.
#[tokio::test]
async fn an_add_is_refused_while_a_recovery_of_the_device_is_open() {
    let h = Harness::new().await;
    let (pool, _bob, _bob_token, _carol) = pool_with_members(&h).await;
    let newcomer = Dev::new();
    let start = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::RecoverStart,
        KIT_ACTOR,
        &device_payload(&newcomer),
        &pool.recovery,
    );
    h.write_recovery(&pool, "newcomer.start", start)
        .await
        .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Add,
            &device_payload(&newcomer),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &newcomer)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_member_may_remove_itself() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
    h.write_segment(
        &pool,
        &bob_token,
        &bob,
        0,
        &[chain(
            &pool,
            &bob,
            3,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &bob)
        .await
        .expect_error(410, "device_removed");
}

/// The registration of `device`, signed by `device`, with `entries` after genesis.
async fn register(
    h: &Harness,
    id: &str,
    owner: &Dev,
    recovery: &SignKey,
    device: &Dev,
    entries: &[Vec<u8>],
) -> Reply {
    let chain = genesis_entry("app", id, owner, recovery);
    let body = h
        .registration_body(id, "app", device, &chain, entries)
        .await;
    h.post("/v1/feed-pools", None, body).await
}

#[tokio::test]
async fn a_stranger_holding_the_genesis_is_refused_and_leaves_no_pool() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let stranger = Dev::new();
    register(&h, &id, &owner, &recovery, &stranger, &[])
        .await
        .expect_error(403, "device_not_member");
    let rows = h
        .sql_i64("SELECT COUNT(*) FROM pools WHERE id = $1", &id)
        .await;
    assert_eq!(rows, 0, "a refused registration leaves no pool row");
}

/// The genesis is public, so registering takes a signature by the creator's key
/// over a fresh challenge. Without one, or with another key's, no pool appears.
#[tokio::test]
async fn the_creator_registers_only_with_a_signature_by_its_key() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let chain = genesis_entry("app", &id, &owner, &recovery);
    let body = h.registration_body(&id, "app", &owner, &chain, &[]).await;
    let challenge = body["challenge"].as_str().unwrap().to_owned();

    let mut unsigned = body.clone();
    unsigned.as_object_mut().unwrap().remove("signature");
    h.post("/v1/feed-pools", None, unsigned)
        .await
        .expect_error(400, "invalid_request");

    let mut forged = body.clone();
    forged["signature"] = json!(Dev::new().sign("app", "create-pool", &challenge, &id));
    h.post("/v1/feed-pools", None, forged)
        .await
        .expect_error(401, "signature_invalid");
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM pools WHERE id = $1", &id)
            .await,
        0,
        "a refused registration leaves no pool row"
    );

    h.post("/v1/feed-pools", None, body).await.expect(201);
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM pools WHERE id = $1", &id)
            .await,
        1
    );
}

/// The signature names the origin the device dialed, so one made for another
/// server does not register here, even with the challenge and key right.
#[tokio::test]
async fn a_registration_signed_for_another_origin_is_refused() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let chain = genesis_entry("app", &id, &owner, &recovery);
    let mut body = h.registration_body(&id, "app", &owner, &chain, &[]).await;
    let challenge = body["challenge"].as_str().unwrap().to_owned();
    let message = challenge_message(
        "create-pool",
        "app",
        &challenge,
        &id,
        &owner.id,
        "https://relay.example.net",
    )
    .unwrap();
    body["signature"] = json!(b64u(&owner.key.sign(&message)));
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_member_added_in_the_chain_registers_with_its_add_entry() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let member = Dev::new();
    let add = entry(
        "app",
        &id,
        1,
        &[0; 64],
        Kind::Add,
        &owner.id,
        &device_payload(&member),
        &owner.key,
    );
    register(&h, &id, &owner, &recovery, &member, &[add])
        .await
        .expect(201);
}

#[tokio::test]
async fn a_removed_member_is_refused_at_registration() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let member = Dev::new();
    let add = entry(
        "app",
        &id,
        1,
        &[0; 64],
        Kind::Add,
        &owner.id,
        &device_payload(&member),
        &owner.key,
    );
    let remove = entry(
        "app",
        &id,
        2,
        &[0; 64],
        Kind::Remove,
        &owner.id,
        &remove_payload(&member.id),
        &owner.key,
    );
    register(&h, &id, &owner, &recovery, &member, &[add, remove])
        .await
        .expect_error(403, "device_not_member");
}

#[tokio::test]
async fn an_older_kit_entry_replayed_later_does_not_bring_its_kit_back() {
    let h = Harness::new().await;
    let pool = h.create_pool("app").await;
    let old_kit = signing_key();
    let new_kit = signing_key();
    let kit = |key: &SignKey, seq| {
        chain(
            &pool,
            &pool.owner,
            seq,
            Kind::Kit,
            &kit_payload(key, &kit_id_for(&key.public()), &box_pub()),
        )
    };
    h.write_segment(&pool, &pool.token, &pool.owner, 1, &[kit(&old_kit, 1)])
        .await
        .expect(201);
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[kit(&new_kit, 2)])
        .await
        .expect(201);
    // A snapshot carries the old entry again, as compaction does.
    h.write_segment(&pool, &pool.token, &pool.owner, 3, &[kit(&old_kit, 1)])
        .await
        .expect(201);
    kit_session_with(&h, &pool, &new_kit).await.expect(200);
    kit_session_with(&h, &pool, &old_kit)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn the_creator_may_remove_itself_while_members_remain() {
    let h = Harness::new().await;
    let (pool, _bob, _bob_token, _carol) = pool_with_members(&h).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Remove,
            &remove_payload(&pool.owner.id),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &pool.owner)
        .await
        .expect_error(410, "device_removed");
}

#[tokio::test]
async fn a_removed_device_is_not_let_back_in_by_its_old_add_entry() {
    let h = Harness::new().await;
    let (pool, _bob, _bob_token, carol) = pool_with_members(&h).await;
    let add = chain(&pool, &pool.owner, 2, Kind::Add, &device_payload(&carol));
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Remove,
            &remove_payload(&carol.id),
        )],
    )
    .await
    .expect(201);
    // The device row goes after a while; the removal stays.
    sqlx::query("DELETE FROM devices WHERE pool_id = $1 AND id = $2")
        .bind(&pool.id)
        .bind(&carol.id)
        .execute(&h.state.db)
        .await
        .unwrap();
    h.write_segment(&pool, &pool.token, &pool.owner, 3, &[add])
        .await
        .expect(201);
    h.sign_in(&pool.id, &carol)
        .await
        .expect_error(401, "signature_invalid");
}

/// Deleting a pool removes every feed, so any member may remove the whole
/// `feeds` folder.
#[tokio::test]
async fn a_member_deletes_every_feed_at_once() {
    let h = Harness::new().await;
    let (pool, _bob, bob_token, _carol) = pool_with_members(&h).await;
    h.delete_file(&pool.id, &bob_token, "feeds")
        .await
        .expect(204);
}

#[tokio::test]
async fn a_chain_entry_naming_a_malformed_device_id_admits_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("app").await;
    let mut odd = Dev::new();
    odd.id = "not-a-device-id".to_owned();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[chain(
            &pool,
            &pool.owner,
            1,
            Kind::Add,
            &device_payload(&odd),
        )],
    )
    .await
    .expect(201);
    let rows = h
        .sql_i64("SELECT COUNT(*) FROM devices WHERE pool_id = $1", &pool.id)
        .await;
    assert_eq!(rows, 2, "only the owner and the kit");
}

/// The kit's device row is active and holds the kit key, but the kit acts only
/// as `recovery` on a recovery start or complete. An entry that names the kit
/// device as its actor, signed by the kit, admits nothing, whatever its kind.
#[tokio::test]
async fn the_kit_device_is_no_actor_in_a_recovery_file() {
    let h = Harness::new().await;
    let (pool, bob, _bob_token, _carol) = pool_with_members(&h).await;
    let stranger = Dev::new();
    let kit_add = entry(
        &pool.app,
        &pool.id,
        3,
        &[0; 64],
        Kind::Add,
        KIT_DEVICE,
        &device_payload(&stranger),
        &pool.recovery,
    );
    h.write_recovery(&pool, "stranger.start", kit_add)
        .await
        .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");

    let kit_remove = entry(
        &pool.app,
        &pool.id,
        4,
        &[0; 64],
        Kind::Remove,
        KIT_DEVICE,
        &remove_payload(&bob.id),
        &pool.recovery,
    );
    h.write_recovery(&pool, "removal.complete", kit_remove)
        .await
        .expect(201);
    h.sign_in(&pool.id, &bob).await.expect(200);
}

/// The same refusal holds for a kit-signed entry carried in a member's segment.
#[tokio::test]
async fn the_kit_device_is_no_actor_in_a_member_segment() {
    let h = Harness::new().await;
    let (pool, bob, _bob_token, _carol) = pool_with_members(&h).await;
    let stranger = Dev::new();
    let kit_add = entry(
        &pool.app,
        &pool.id,
        3,
        &[0; 64],
        Kind::Add,
        KIT_DEVICE,
        &device_payload(&stranger),
        &pool.recovery,
    );
    let kit_remove = entry(
        &pool.app,
        &pool.id,
        4,
        &[0; 64],
        Kind::Remove,
        KIT_DEVICE,
        &remove_payload(&bob.id),
        &pool.recovery,
    );
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[(SEG_CHAIN, kit_add), (SEG_CHAIN, kit_remove)],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
    h.sign_in(&pool.id, &bob).await.expect(200);
}

/// A kit-signed kit change under the kit device's name replaces nothing: the
/// kit that recovers the pool is still the one the owner set.
#[tokio::test]
async fn the_kit_device_replaces_no_kit() {
    let h = Harness::new().await;
    let (pool, _bob, _bob_token, _carol) = pool_with_members(&h).await;
    let replacement = signing_key();
    let kit_id = kit_id_for(&replacement.public());
    let payload = kit_payload(&replacement, &kit_id, &box_pub());
    let kit_change = entry(
        &pool.app,
        &pool.id,
        3,
        &[0; 64],
        Kind::Kit,
        KIT_DEVICE,
        &payload,
        &pool.recovery,
    );
    h.write_recovery(&pool, "change.complete", kit_change)
        .await
        .expect(201);
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect(200);
}

/// A registration carries at most one segment's worth of chain entries. Each is
/// verified before the write lock, so an unbounded list would make one request
/// hold the verification of every pool's writes.
#[tokio::test]
async fn a_registration_past_one_segments_entries_is_refused() {
    let h = Harness::new().await;
    let owner = Dev::new();
    let recovery = signing_key();
    let id = pool_id();
    let chain = genesis_entry("app", &id, &owner, &recovery);
    let entries: Vec<Vec<u8>> = (0..1025).map(|_| vec![0; 4]).collect();
    let body = h
        .registration_body(&id, "app", &owner, &chain, &entries)
        .await;
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(400, "invalid_request");
}

/// A kit entry's seq past the signed 64-bit range is no entry: it is refused at
/// parse, so it cannot lock every later kit change out by reading as the
/// largest seq the pool has seen.
#[tokio::test]
async fn a_kit_entry_seq_past_i64_is_refused_and_later_kits_still_apply() {
    let h = Harness::new().await;
    let pool = h.create_pool("app").await;
    let kit_entry = |seq: u64, key: &SignKey| {
        let kit_id = kit_id_for(&key.public());
        let payload = kit_payload(key, &kit_id, &box_pub());
        (
            SEG_CHAIN,
            entry(
                &pool.app,
                &pool.id,
                seq,
                &[0; 64],
                Kind::Kit,
                &pool.owner.id,
                &payload,
                &pool.owner.key,
            ),
        )
    };
    let huge = signing_key();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[kit_entry(1u64 << 63, &huge)],
    )
    .await
    .expect(201);
    let next = signing_key();
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[kit_entry(2, &next)])
        .await
        .expect(201);
    let served = |key: &SignKey| format!("/v1/kits/{}", b64u(&kit_id_for(&key.public())));
    h.get(&served(&next), None).await.expect(200);
    h.get(&served(&huge), None)
        .await
        .expect_error(404, "kit_not_found");
}

/// A kit may not take the keys of a removed member: its kit row would sign in
/// as that device, which holds read access to the pool.
#[tokio::test]
async fn a_kit_may_not_take_a_removed_members_keys() {
    let h = Harness::new().await;
    let (pool, bob, _bob_token, _carol) = pool_with_members(&h).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[chain(
            &pool,
            &pool.owner,
            3,
            Kind::Remove,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        3,
        &[chain(
            &pool,
            &pool.owner,
            4,
            Kind::Kit,
            &kit_payload(&bob.key, &kit_id_for(&bob.key.public()), &bob.box_pub),
        )],
    )
    .await
    .expect(201);
    kit_session_with(&h, &pool, &bob.key)
        .await
        .expect_error(401, "signature_invalid");
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect(200);
}

/// The creator's keys come from the genesis, not an add, and are held like any
/// device's: an add naming them under another id admits nothing.
#[tokio::test]
async fn an_add_cannot_take_the_creators_keys() {
    let h = Harness::new().await;
    let seed = random::<32>();
    let owner = Dev::new();
    let owner = Dev {
        key: kodsync::sign::SignKey::from_seed(&seed),
        ..owner
    };
    let copy = Dev {
        key: kodsync::sign::SignKey::from_seed(&seed),
        id: Dev::new().id,
        box_pub: owner.box_pub.clone(),
    };
    let pool = h.create_pool_owned_by("app", owner).await;
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        1,
        &[chain(
            &pool,
            &pool.owner,
            1,
            Kind::Add,
            &device_payload(&copy),
        )],
    )
    .await
    .expect(201);
    h.sign_in(&pool.id, &copy)
        .await
        .expect_error(401, "signature_invalid");
}

/// Migration 0023 records the keys a registration left out of `pool_keys` before
/// it recorded them, each with its device as owner.
#[tokio::test]
async fn the_genesis_key_migration_records_each_devices_keys() {
    let h = Harness::new().await;
    let pool = h.create_pool("app").await;
    sqlx::query("DELETE FROM pool_keys WHERE pool_id = $1")
        .bind(&pool.id)
        .execute(&h.state.db)
        .await
        .expect("drop the keys");
    let backfill = match backend_under_test() {
        kodsync::db::Backend::Postgres => {
            include_str!("../migrations/postgres/0023_genesis_keys.sql")
        }
        kodsync::db::Backend::Sqlite => include_str!("../migrations/sqlite/0023_genesis_keys.sql"),
    };
    let sql: String = backfill
        .lines()
        .filter(|line| !line.starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for statement in sql.split(';').filter(|s| s.contains("INSERT")) {
        sqlx::query(sqlx::AssertSqlSafe(statement.to_owned()))
            .execute(&h.state.db)
            .await
            .expect("backfill");
    }
    let owner: Option<String> = sqlx::query_scalar(
        "SELECT device_id FROM pool_keys WHERE pool_id = $1 AND public_key = $2",
    )
    .bind(&pool.id)
    .bind(pool.owner.key.public())
    .fetch_optional(&h.state.db)
    .await
    .expect("read the owner");
    assert_eq!(owner.as_deref(), Some(pool.owner.id.as_str()));
    let kit: Option<String> = sqlx::query_scalar(
        "SELECT device_id FROM pool_keys WHERE pool_id = $1 AND public_key = $2",
    )
    .bind(&pool.id)
    .bind(pool.recovery.public())
    .fetch_optional(&h.state.db)
    .await
    .expect("read the kit");
    assert_eq!(kit.as_deref(), Some(KIT_DEVICE));
}
