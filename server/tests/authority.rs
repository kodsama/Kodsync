// SPDX-License-Identifier: AGPL-3.0-only
//! Who may change a pool's server state through its chain entries. A member
//! that is not the owner cannot take ownership, swap the kit or remove another
//! member, and a kit cannot join a device or change the owner. Entries that
//! fail these rules change nothing, and the segment carrying them is still
//! stored.

mod common;

use common::*;
use kodsync::auth::challenge_message;
use kodsync::chain::{KIT_ACTOR, Kind};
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
async fn a_member_cannot_make_itself_owner() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
    // The owner's own feed, which only the owner may delete while it owns the pool.
    h.write_segment(&pool, &pool.token, &pool.owner, 0, &[])
        .await
        .expect(201);
    let forged = h
        .write_segment(
            &pool,
            &bob_token,
            &bob,
            0,
            &[chain(&pool, &bob, 3, Kind::Owner, &remove_payload(&bob.id))],
        )
        .await;
    forged.expect(201);
    let delete = h
        .delete_file(
            &pool.id,
            &bob_token,
            &format!("feeds/{}/0.seg", pool.owner.id),
        )
        .await;
    delete.expect_error(403, "not_permitted");
}

#[tokio::test]
async fn a_member_cannot_swap_the_kit_key() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
    let attacker = signing_key();
    let kit_box = box_pub();
    let forged = h
        .write_segment(
            &pool,
            &bob_token,
            &bob,
            0,
            &[chain(
                &pool,
                &bob,
                3,
                Kind::Kit,
                &kit_payload(&attacker, &kit_id_for(&attacker.public()), &kit_box),
            )],
        )
        .await;
    forged.expect(201);
    kit_session_with(&h, &pool, &pool.recovery)
        .await
        .expect(200);
    kit_session_with(&h, &pool, &attacker)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_member_cannot_remove_another_member() {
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
    h.sign_in(&pool.id, &carol).await.expect(200);
}

#[tokio::test]
async fn a_kit_signed_add_or_owner_in_a_recovery_file_is_ignored() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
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

    let kit_owner = entry(
        &pool.app,
        &pool.id,
        2,
        &[0; 64],
        Kind::Owner,
        KIT_ACTOR,
        &remove_payload(&bob.id),
        &pool.recovery,
    );
    h.write_recovery(&pool, "takeover.complete", kit_owner)
        .await
        .expect(201);
    h.write_segment(&pool, &pool.token, &pool.owner, 0, &[])
        .await
        .expect(201);
    h.delete_file(
        &pool.id,
        &bob_token,
        &format!("feeds/{}/0.seg", pool.owner.id),
    )
    .await
    .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn the_owners_entries_still_apply() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, carol) = pool_with_members(&h).await;
    h.write_segment(&pool, &pool.token, &pool.owner, 10, &[])
        .await
        .expect(201);
    // Bob cannot delete the owner's feed before the owner hands it over.
    h.delete_file(
        &pool.id,
        &bob_token,
        &format!("feeds/{}/10.seg", pool.owner.id),
    )
    .await
    .expect_error(403, "not_permitted");

    let new_kit = signing_key();
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        11,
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
        12,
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

    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        13,
        &[chain(
            &pool,
            &pool.owner,
            5,
            Kind::Owner,
            &remove_payload(&bob.id),
        )],
    )
    .await
    .expect(201);
    h.delete_file(
        &pool.id,
        &bob_token,
        &format!("feeds/{}/10.seg", pool.owner.id),
    )
    .await
    .expect(204);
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
async fn an_older_owner_entry_replayed_later_does_not_move_ownership_back() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
    let to_bob = chain(&pool, &pool.owner, 3, Kind::Owner, &remove_payload(&bob.id));
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        std::slice::from_ref(&to_bob),
    )
    .await
    .expect(201);
    let back = chain(&pool, &bob, 4, Kind::Owner, &remove_payload(&pool.owner.id));
    h.write_segment(&pool, &bob_token, &bob, 0, &[back])
        .await
        .expect(201);
    // The owner's first transfer, carried again: it must not hand the pool to Bob.
    h.write_segment(&pool, &pool.token, &pool.owner, 3, &[to_bob])
        .await
        .expect(201);
    h.delete_file(
        &pool.id,
        &bob_token,
        &format!("feeds/{}/2.seg", pool.owner.id),
    )
    .await
    .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn the_owner_cannot_remove_itself_while_members_remain() {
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
    h.sign_in(&pool.id, &pool.owner).await.expect(200);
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

#[tokio::test]
async fn a_member_cannot_delete_every_feed_at_once() {
    let h = Harness::new().await;
    let (pool, _bob, bob_token, _carol) = pool_with_members(&h).await;
    h.delete_file(&pool.id, &bob_token, "feeds")
        .await
        .expect_error(403, "not_permitted");
    h.delete_file(&pool.id, &pool.token, "feeds")
        .await
        .expect(204);
}

/// Only the owner deletes a pool. A member with a live session and its own
/// proof is refused, and the pool and its files survive.
#[tokio::test]
async fn a_member_cannot_delete_the_pool() {
    let h = Harness::new().await;
    let (pool, bob, bob_token, _carol) = pool_with_members(&h).await;
    h.delete_pool(&pool.id, &bob_token, &bob)
        .await
        .expect_error(403, "not_permitted");
    h.list_files(&pool.id, &pool.token, "feeds")
        .await
        .expect(200);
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
