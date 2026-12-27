// SPDX-License-Identifier: AGPL-3.0-only
//! A delete entry ends a pool: who may end it, what a deleted pool still
//! serves, and when the sweep purges it.

mod common;

use common::*;
use kodsync::chain::Kind;
use kodsync::maintenance::sweep;
use kodsync::now;
use kodsync::protocol::REMOVED_KEEP_DAYS;

/// A chain entry of `kind` by `actor`, sealed by `signer`, carried in a segment.
fn chain(pool: &Pool, actor: &Dev, signer: &SignKey, kind: Kind, payload: &[u8]) -> (u8, Vec<u8>) {
    (
        SEG_CHAIN,
        entry(
            &pool.app, &pool.id, 1, &[0; 64], kind, &actor.id, payload, signer,
        ),
    )
}

/// The owner adds `member` in the chain and the member signs in, so it is active.
async fn add_active(h: &Harness, pool: &Pool, seq: u64, member: &Dev) -> String {
    let add = chain(
        pool,
        &pool.owner,
        &pool.owner.key,
        Kind::Add,
        &device_payload(member),
    );
    h.write_segment(pool, &pool.token, &pool.owner, seq, &[add])
        .await
        .expect(201);
    h.token(&pool.id, member).await
}

/// The owner's segment `seq` carrying a delete entry of its own, which ends the pool.
async fn owner_deletes(h: &Harness, pool: &Pool, seq: u64) -> Reply {
    let delete = chain(pool, &pool.owner, &pool.owner.key, Kind::Delete, &[]);
    h.write_segment(pool, &pool.token, &pool.owner, seq, &[delete])
        .await
}

async fn deleted_on(h: &Harness, pool: &Pool) -> Option<String> {
    sqlx::query_scalar("SELECT deleted_on FROM pools WHERE id = $1")
        .bind(&pool.id)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

async fn count(h: &Harness, sql: &'static str, pool: &Pool) -> i64 {
    sqlx::query_scalar(sql)
        .bind(&pool.id)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_delete_by_an_active_member_ends_the_pool_and_its_tombstone_is_stored() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    owner_deletes(&h, &pool, 2).await.expect(201);
    assert!(deleted_on(&h, &pool).await.is_some());
    let tombstone = h
        .get_file(
            &pool.id,
            &pool.token,
            &format!("feeds/{}/2.seg", pool.owner.id),
        )
        .await;
    tombstone.expect(200);
}

#[tokio::test]
async fn a_delete_entry_of_a_removed_device_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_active(&h, &pool, 1, &bob).await;
    let remove = chain(
        &pool,
        &pool.owner,
        &pool.owner.key,
        Kind::Remove,
        &remove_payload(&bob.id),
    );
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[remove])
        .await
        .expect(201);
    // Bob's delete, signed after his removal, is relayed by the owner.
    let delete = chain(&pool, &bob, &bob.key, Kind::Delete, &[]);
    h.write_segment(&pool, &pool.token, &pool.owner, 3, &[delete])
        .await
        .expect(201);
    assert_eq!(deleted_on(&h, &pool).await, None);
}

#[tokio::test]
async fn a_delete_entry_of_a_device_not_yet_signed_in_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let invited = Dev::new();
    let add = chain(
        &pool,
        &pool.owner,
        &pool.owner.key,
        Kind::Add,
        &device_payload(&invited),
    );
    h.write_segment(&pool, &pool.token, &pool.owner, 1, &[add])
        .await
        .expect(201);
    let delete = chain(&pool, &invited, &invited.key, Kind::Delete, &[]);
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[delete])
        .await
        .expect(201);
    assert_eq!(deleted_on(&h, &pool).await, None);
}

#[tokio::test]
async fn a_delete_entry_with_a_bad_signature_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    // Named as the owner's, sealed by a key the owner does not hold.
    let forged = chain(&pool, &pool.owner, &stranger.key, Kind::Delete, &[]);
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[forged])
        .await
        .expect(201);
    assert_eq!(deleted_on(&h, &pool).await, None);
}

/// The kit is a device of the pool's rows, signed for by the recovery key. It
/// may recover a pool but never end one.
#[tokio::test]
async fn a_delete_entry_signed_as_the_kit_changes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let kit_delete = entry(
        &pool.app,
        &pool.id,
        1,
        &[0; 64],
        Kind::Delete,
        KIT_DEVICE,
        &[],
        &pool.recovery,
    );
    h.write_segment(
        &pool,
        &pool.token,
        &pool.owner,
        2,
        &[(SEG_CHAIN, kit_delete)],
    )
    .await
    .expect(201);
    assert_eq!(deleted_on(&h, &pool).await, None);
}

#[tokio::test]
async fn a_deleted_pool_refuses_every_write_that_stores_bytes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_active(&h, &pool, 1, &bob).await;
    owner_deletes(&h, &pool, 2).await.expect(201);
    h.put_file(&pool.id, &pool.token, "wraps/late", vec![1; 64])
        .await
        .expect_error(410, "pool_deleted");
    h.write_segment(&pool, &bob_token, &bob, 1, &[])
        .await
        .expect_error(410, "pool_deleted");
    let kit = h.kit_session(&pool).await;
    h.put_file(&pool.id, &kit, "clock/probe", vec![1; 64])
        .await
        .expect_error(410, "pool_deleted");
}

#[tokio::test]
async fn a_deleted_pool_keeps_its_reads_sign_ins_listings_and_file_deletes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    let bob_token = add_active(&h, &pool, 1, &bob).await;
    h.put_file(&pool.id, &pool.token, "wraps/bob", vec![2; 64])
        .await
        .expect(201);
    owner_deletes(&h, &pool, 2).await.expect(201);
    let tombstone = format!("feeds/{}/2.seg", pool.owner.id);
    h.get_file(&pool.id, &bob_token, &tombstone)
        .await
        .expect(200);
    h.list_files(&pool.id, &bob_token, "feeds")
        .await
        .expect(200);
    h.sign_in(&pool.id, &bob).await.expect(200);
    h.delete_file(&pool.id, &pool.token, "wraps/bob")
        .await
        .expect(204);
    h.get_file(&pool.id, &pool.token, "wraps/bob")
        .await
        .expect(404);
}

#[tokio::test]
async fn a_deleted_pool_is_purged_only_after_the_keep_window() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let bob = Dev::new();
    add_active(&h, &pool, 1, &bob).await;
    h.put_file(&pool.id, &pool.token, "wraps/owner", vec![3; 64])
        .await
        .expect(201);
    owner_deletes(&h, &pool, 2).await.expect(201);
    let day = 86_400;
    sweep(&h.state, now() + (REMOVED_KEEP_DAYS - 1) * day)
        .await
        .unwrap();
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM pools WHERE id = $1", &pool).await,
        1
    );
    sweep(&h.state, now() + (REMOVED_KEEP_DAYS + 1) * day)
        .await
        .unwrap();
    assert_eq!(
        count(&h, "SELECT COUNT(*) FROM pools WHERE id = $1", &pool).await,
        0
    );
    for sql in [
        "SELECT COUNT(*) FROM pool_files WHERE pool_id = $1",
        "SELECT COUNT(*) FROM devices WHERE pool_id = $1",
        "SELECT COUNT(*) FROM sessions WHERE pool_id = $1",
        "SELECT COUNT(*) FROM device_bytes WHERE pool_id = $1",
    ] {
        assert_eq!(count(&h, sql, &pool).await, 0, "{sql}");
    }
    let retired: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM retired_pool_ids WHERE id = $1")
        .bind(&pool.id)
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(retired, 1, "the purged pool id is never reused");
}

/// A delete ends the pool where it sits in its segment: an entry after it in the
/// same segment applies nothing, so its device is never admitted.
#[tokio::test]
async fn chain_entries_after_a_delete_in_the_same_segment_apply_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    let delete = chain(&pool, &pool.owner, &pool.owner.key, Kind::Delete, &[]);
    let add = chain(
        &pool,
        &pool.owner,
        &pool.owner.key,
        Kind::Add,
        &device_payload(&stranger),
    );
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &[delete, add])
        .await
        .expect(201);
    assert!(deleted_on(&h, &pool).await.is_some());
    h.sign_in(&pool.id, &stranger)
        .await
        .expect_error(401, "signature_invalid");
}
