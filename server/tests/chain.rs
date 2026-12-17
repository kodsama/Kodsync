// SPDX-License-Identifier: AGPL-3.0-only
//! The membership chain on the wire: order, the head, refusals and who may
//! sign which entry.

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use kodsync::auth::sha512;
use kodsync::chain::{Entry, Kind};
use serde_json::{Value, json};

/// The bytes of the add entry that welcomes `dev`, at `seq` after `prev`.
fn add_entry(pool: &Pool, seq: u64, prev: &[u8; 64], dev: &Dev, signer: &SignKey) -> String {
    let payload = fields(&[dev.id.as_bytes(), &dev.key.public(), &dev.box_pub]);
    b64u(&entry(
        &pool.app,
        &pool.id,
        seq,
        prev,
        Kind::Add,
        &pool.owner.id,
        &payload,
        signer,
    ))
}

/// Opens an offer and welcomes `dev` with `chain` as the add entry.
async fn welcome_with(h: &Harness, pool: &Pool, dev: &Dev, chain: &str) -> Reply {
    let offer = offer_id();
    h.put(
        &format!("/v1/offers/{offer}"),
        None,
        json!({"app": pool.app, "hello": b64u(b"hello")}),
    )
    .await
    .expect(201);
    h.confirm_offer(pool, &offer).await;
    let epoch = h.info(pool).await["currentEpoch"].clone();
    h.put(
        &format!("/v1/pools/{}/offers/{offer}", pool.id),
        Some(&pool.token),
        json!({
            "device": dev.json(2, 2),
            "welcome": b64u(b"welcome"),
            "epoch": epoch,
            "chain": chain,
        }),
    )
    .await
}

fn decode(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

#[tokio::test]
async fn the_chain_keeps_entries_in_order_and_serves_them_after_a_cursor() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let dev = Dev::new();
    h.join(&pool, &dev).await;
    h.remove(&pool, &dev.id).await.expect(204);

    let uri = format!("/v1/pools/{}/chain", pool.id);
    let all = h.get(&uri, Some(&pool.token)).await;
    all.expect(200);
    let entries = all.body["entries"].as_array().unwrap();
    let seqs: Vec<u64> = entries.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [0, 1, 2]);
    let raw: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| decode(e["entry"].as_str().unwrap()))
        .collect();
    let parsed: Vec<Entry> = raw.iter().map(|r| Entry::parse(r).unwrap()).collect();
    // The entries are genesis, add, remove.
    assert_eq!(
        [parsed[0].kind, parsed[1].kind, parsed[2].kind],
        [Kind::Genesis, Kind::Add, Kind::Remove]
    );
    // Each entry names the hash of the one before it.
    assert_eq!(parsed[1].prev, sha512(&raw[0]));
    assert_eq!(parsed[2].prev, sha512(&raw[1]));
    assert_eq!(all.body["head"]["seq"], 2);
    assert_eq!(all.body["head"]["hash"], b64u(&sha512(&raw[2])));

    let later = h.get(&format!("{uri}?after=1"), Some(&pool.token)).await;
    later.expect(200);
    assert_eq!(later.body["entries"][0]["seq"], 2);
    assert_eq!(later.body["entries"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn the_chain_is_for_members_and_the_head_is_public() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let uri = format!("/v1/pools/{}/chain", pool.id);
    h.get(&uri, None).await.expect_error(401, "token_invalid");
    h.get(&uri, Some(&other.token))
        .await
        .expect_error(403, "pool_mismatch");
    h.get(&format!("{uri}?after=-1"), Some(&pool.token))
        .await
        .expect_error(400, "invalid_request");

    let head = h
        .get(&format!("/v1/pools/{}/chain/head", pool.id), None)
        .await;
    head.expect(200);
    assert_eq!(head.body["seq"], 0);
    h.get("/v1/pools/0123456789ABCDEF/chain/head", None)
        .await
        .expect_error(404, "pool_not_found");
}

#[tokio::test]
async fn a_stale_or_skipped_entry_is_refused_with_the_head() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (seq, prev) = h.head(&pool.id).await;
    assert_eq!(seq, 0);
    let dev = Dev::new();

    // Wrong previous hash, then a skipped sequence number.
    let wrong_prev = add_entry(&pool, 1, &[1; 64], &dev, &pool.owner.key);
    let reply = welcome_with(&h, &pool, &dev, &wrong_prev).await;
    reply.expect_error(409, "chain_conflict");
    assert_eq!(reply.body["error"]["head"]["seq"], 0);
    assert_eq!(
        reply.body["error"]["head"]["hash"],
        h.head_hash(&pool.id).await
    );
    let skipped = add_entry(&pool, 2, &prev, &dev, &pool.owner.key);
    welcome_with(&h, &pool, &dev, &skipped)
        .await
        .expect_error(409, "chain_conflict");

    // Nothing was stored by the refusals, so the right entry still lands.
    let good = add_entry(&pool, 1, &prev, &dev, &pool.owner.key);
    welcome_with(&h, &pool, &dev, &good).await.expect(201);
    assert_eq!(h.head(&pool.id).await.0, 1);
}

#[tokio::test]
async fn a_malformed_entry_is_chain_invalid() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let dev = Dev::new();
    let (_, prev) = h.head(&pool.id).await;
    let good = add_entry(&pool, 1, &prev, &dev, &pool.owner.key);

    welcome_with(&h, &pool, &dev, "AAAA")
        .await
        .expect_error(400, "chain_invalid");
    let mut trailing = decode(&good);
    trailing.push(0);
    welcome_with(&h, &pool, &dev, &b64u(&trailing))
        .await
        .expect_error(400, "chain_invalid");
    let mut version = decode(&good);
    version[0] = 9;
    welcome_with(&h, &pool, &dev, &b64u(&version))
        .await
        .expect_error(400, "chain_invalid");
    // A kind byte no entry defines.
    let mut kind = decode(&good);
    kind[1 + 8 + 64] = 99;
    welcome_with(&h, &pool, &dev, &b64u(&kind))
        .await
        .expect_error(400, "chain_invalid");
    // A remove entry sent to the welcome route.
    let removal = h
        .remove_body(&pool, &pool.owner, &pool.owner, &dev.id)
        .await;
    welcome_with(&h, &pool, &dev, removal["chain"].as_str().unwrap())
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn a_forged_entry_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let dev = Dev::new();
    let (_, prev) = h.head(&pool.id).await;
    let forged = add_entry(&pool, 1, &prev, &dev, &signing_key());
    welcome_with(&h, &pool, &dev, &forged)
        .await
        .expect_error(401, "signature_invalid");
}

#[tokio::test]
async fn a_welcome_entry_must_name_the_device_it_welcomes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let welcomed = Dev::new();
    let named = Dev::new();
    let (_, prev) = h.head(&pool.id).await;
    let chain = add_entry(&pool, 1, &prev, &named, &pool.owner.key);
    welcome_with(&h, &pool, &welcomed, &chain)
        .await
        .expect_error(400, "chain_invalid");
}

#[tokio::test]
async fn a_member_removes_only_itself() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let a = Dev::new();
    let b = Dev::new();
    let a_token = h.join(&pool, &a).await;
    h.join(&pool, &b).await;
    let uri = format!("/v1/pools/{}/devices/{}", pool.id, b.id);
    let body = h.remove_body(&pool, &a, &a, &b.id).await;
    h.delete_with(&uri, &a_token, body)
        .await
        .expect_error(403, "not_permitted");
    h.get(&format!("/v1/pools/{}", pool.id), Some(&a_token))
        .await
        .expect(200);
}

#[tokio::test]
async fn only_the_owner_replaces_the_kit() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    let member_token = h.join(&pool, &member).await;
    let new_kit = signing_key();
    let kit_box = box_pub();
    let (seq, prev) = h.head(&pool.id).await;
    let payload = fields(&[
        &new_kit.public(),
        &kit_id_for(&new_kit.public()),
        &kit_package_for(&new_kit.public()),
        &kit_box,
        &kit_wrap_commit(),
    ]);
    let chain = b64u(&entry(
        &pool.app,
        &pool.id,
        seq + 1,
        &prev,
        Kind::Kit,
        &member.id,
        &payload,
        &member.key,
    ));
    let body = json!({
        "signPub": b64u(&new_kit.public()),
        "boxPub": b64u(&kit_box),
        "wrapCommit": b64u(&kit_wrap_commit()),
        "wraps": [{"epoch": 1, "blob": wrap(1)}],
        "chain": chain,
    });
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&member_token),
        body,
    )
    .await
    .expect_error(403, "not_permitted");
}

#[tokio::test]
async fn a_rotation_entry_must_name_the_epoch_it_rotates_to() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    let (seq, prev) = h.head(&pool.id).await;
    let kit = h.info(&pool).await["recovery"]["boxPub"].clone();
    let chain = b64u(&entry(
        &pool.app,
        &pool.id,
        seq + 1,
        &prev,
        Kind::Rotate,
        &pool.owner.id,
        &rotate_payload(3, &[0; 64]),
        &pool.owner.key,
    ));
    let body = json!({
        "epoch": 2,
        "wraps": [
            {"recipient": pool.owner.id, "blob": wrap(2)},
            {"recipient": "recovery", "blob": wrap(2)},
        ],
        "recoveryBoxPub": kit,
        "chain": chain,
    });
    h.post(
        &format!("/v1/pools/{}/epochs", pool.id),
        Some(&pool.token),
        body,
    )
    .await
    .expect_error(400, "chain_invalid");
    assert_eq!(h.info(&pool).await["currentEpoch"], 1);
}

fn owner_id(info: &Value) -> String {
    info["ownerId"].as_str().unwrap().to_owned()
}

/// The body of an owner entry naming `new_owner`, signed by `signer` as `actor`.
async fn transfer_body(
    h: &Harness,
    pool: &Pool,
    actor: &Dev,
    signer: &SignKey,
    new_owner: &str,
) -> Value {
    let payload = fields(&[new_owner.as_bytes()]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Owner,
            &actor.id,
            signer,
            &payload,
        )
        .await;
    json!({ "chain": chain })
}

/// `from`, holding `token`, hands the pool to `to`.
async fn transfer(h: &Harness, pool: &Pool, from: &Dev, token: &str, to: &str) -> Reply {
    let body = transfer_body(h, pool, from, &from.key, to).await;
    h.post(&format!("/v1/pools/{}/owner", pool.id), Some(token), body)
        .await
}

/// A kit replacement by `actor`, with one wrap for epoch 1.
async fn kit_body(h: &Harness, pool: &Pool, actor: &Dev) -> Value {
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
            &actor.id,
            &actor.key,
            &payload,
        )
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
async fn only_the_owner_transfers_ownership() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    let member_token = h.join(&pool, &member).await;
    let other = Dev::new();
    h.join(&pool, &other).await;

    // The member's entry is valid and signed by its own key: only the owner check refuses it.
    transfer(&h, &pool, &member, &member_token, &other.id)
        .await
        .expect_error(403, "not_permitted");
    assert_eq!(owner_id(&h.info(&pool).await), pool.owner.id);

    transfer(&h, &pool, &pool.owner, &pool.token, &member.id)
        .await
        .expect(204);
    assert_eq!(owner_id(&h.info(&pool).await), member.id);
}

#[tokio::test]
async fn ownership_goes_only_to_another_active_device() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let (seq, prev) = h.head(&pool.id).await;
    let invited = Dev::new();
    let add = add_entry(&pool, seq + 1, &prev, &invited, &pool.owner.key);
    welcome_with(&h, &pool, &invited, &add).await.expect(201);
    let gone = Dev::new();
    h.join(&pool, &gone).await;
    h.remove(&pool, &gone.id).await.expect(204);
    let before = h.head(&pool.id).await.0;

    let refused = [
        Dev::new().id,
        pool.owner.id.clone(),
        invited.id.clone(),
        gone.id.clone(),
    ];
    for target in refused {
        transfer(&h, &pool, &pool.owner, &pool.token, &target)
            .await
            .expect_error(409, "owner_target_invalid");
    }
    assert_eq!(h.head(&pool.id).await.0, before, "a refusal adds no entry");
    assert_eq!(owner_id(&h.info(&pool).await), pool.owner.id);
}

#[tokio::test]
async fn a_transfer_must_extend_the_head() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    h.join(&pool, &member).await;
    let (seq, prev) = h.head(&pool.id).await;
    let payload = fields(&[member.id.as_bytes()]);
    let signed = |seq: u64, prev: &[u8; 64]| {
        b64u(&entry(
            &pool.app,
            &pool.id,
            seq,
            prev,
            Kind::Owner,
            &pool.owner.id,
            &payload,
            &pool.owner.key,
        ))
    };
    let uri = format!("/v1/pools/{}/owner", pool.id);

    let stale = h
        .post(
            &uri,
            Some(&pool.token),
            json!({ "chain": signed(seq + 1, &[1; 64]) }),
        )
        .await;
    stale.expect_error(409, "chain_conflict");
    assert_eq!(stale.body["error"]["head"]["seq"], seq);
    let skipped = h
        .post(
            &uri,
            Some(&pool.token),
            json!({ "chain": signed(seq + 2, &prev) }),
        )
        .await;
    skipped.expect_error(409, "chain_conflict");

    h.post(
        &uri,
        Some(&pool.token),
        json!({ "chain": signed(seq + 1, &prev) }),
    )
    .await
    .expect(204);
    assert_eq!(owner_id(&h.info(&pool).await), member.id);
}

#[tokio::test]
async fn after_a_transfer_only_the_new_owner_replaces_the_kit_or_deletes_the_pool() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let new_owner = Dev::new();
    let new_token = h.join(&pool, &new_owner).await;
    transfer(&h, &pool, &pool.owner, &pool.token, &new_owner.id)
        .await
        .expect(204);

    let kit_uri = format!("/v1/pools/{}/recovery", pool.id);
    let old_kit = kit_body(&h, &pool, &pool.owner).await;
    h.put(&kit_uri, Some(&pool.token), old_kit)
        .await
        .expect_error(403, "not_permitted");
    h.delete_pool(&pool.id, &pool.token, &pool.owner)
        .await
        .expect_error(403, "not_permitted");

    let new_kit = kit_body(&h, &pool, &new_owner).await;
    h.put(&kit_uri, Some(&new_token), new_kit).await.expect(204);
    h.delete_pool(&pool.id, &new_token, &new_owner)
        .await
        .expect(204);
}

#[tokio::test]
async fn the_owner_leaves_only_after_transferring_while_others_remain() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let member = Dev::new();
    h.join(&pool, &member).await;
    let (seq, prev) = h.head(&pool.id).await;
    let invited = Dev::new();
    let add = add_entry(&pool, seq + 1, &prev, &invited, &pool.owner.key);
    welcome_with(&h, &pool, &invited, &add).await.expect(201);

    // Invited devices count as remaining: the owner may not leave with one invited.
    let uri = format!("/v1/pools/{}/devices/{}", pool.id, pool.owner.id);
    let before = h.head(&pool.id).await.0;
    let leave = h
        .remove_body(&pool, &pool.owner, &pool.owner, &pool.owner.id)
        .await;
    h.delete_with(&uri, &pool.token, leave)
        .await
        .expect_error(409, "owner_transfer_first");
    assert_eq!(h.head(&pool.id).await.0, before, "a refusal adds no entry");
    h.get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await
        .expect(200);

    transfer(&h, &pool, &pool.owner, &pool.token, &member.id)
        .await
        .expect(204);
    let leave = h
        .remove_body(&pool, &pool.owner, &pool.owner, &pool.owner.id)
        .await;
    h.delete_with(&uri, &pool.token, leave).await.expect(204);
}

#[tokio::test]
async fn the_chain_pages_by_limit_and_reports_more() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let b = Dev::new();
    let b_token = h.join(&pool, &b).await;
    // Twenty-four transfers between the two devices, after genesis and the join.
    let people = [(&pool.owner, pool.token.clone()), (&b, b_token)];
    for i in 0..24 {
        let (from, token) = &people[i % 2];
        transfer(&h, &pool, from, token, &people[(i + 1) % 2].0.id)
            .await
            .expect(204);
    }
    let last = h.head(&pool.id).await.0;
    assert_eq!(last, 25);

    async fn page(h: &Harness, pool: &Pool, query: &str) -> Reply {
        h.get(
            &format!("/v1/pools/{}/chain{query}", pool.id),
            Some(&pool.token),
        )
        .await
    }
    fn seqs(reply: &Reply) -> Vec<u64> {
        reply.body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["seq"].as_u64().unwrap())
            .collect()
    }

    let first = page(&h, &pool, "").await;
    first.expect(200);
    assert_eq!(seqs(&first), (0..20).collect::<Vec<u64>>());
    assert_eq!(first.body["more"], true);
    assert_eq!(first.body["head"]["seq"], last);

    let rest = page(&h, &pool, "?after=19").await;
    assert_eq!(seqs(&rest), (20..=25).collect::<Vec<u64>>());
    assert_eq!(rest.body["more"], false);

    let slice = page(&h, &pool, "?after=2&limit=3").await;
    assert_eq!(seqs(&slice), [3, 4, 5]);
    assert_eq!(slice.body["more"], true);

    let tail = page(&h, &pool, "?after=23&limit=2").await;
    assert_eq!(seqs(&tail), [24, 25]);
    assert_eq!(tail.body["more"], false);

    let whole = page(&h, &pool, "?limit=50").await;
    assert_eq!(seqs(&whole), (0..=25).collect::<Vec<u64>>());
    assert_eq!(whole.body["more"], false);

    for bad in ["?limit=0", "?limit=51", "?limit=-1", "?limit=many"] {
        page(&h, &pool, bad)
            .await
            .expect_error(400, "invalid_request");
    }
}

#[tokio::test]
async fn a_kit_entry_with_a_short_wrap_commitment_is_chain_invalid() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let payload = fields(&[
        &signing_key().public(),
        &kit_id_for(&[9u8; 4]),
        &kit_package_for(&[9u8; 4]),
        &box_pub(),
        &[7u8; 63],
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
    let (seq, _) = h.head(&pool.id).await;
    let mut body = kit_body(&h, &pool, &pool.owner).await;
    body["chain"] = json!(chain);
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&pool.token),
        body,
    )
    .await
    .expect_error(400, "chain_invalid");
    assert_eq!(h.head(&pool.id).await.0, seq, "the chain did not grow");
}

#[tokio::test]
async fn removing_a_removed_device_again_succeeds_and_writes_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let dev = Dev::new();
    h.join(&pool, &dev).await;
    h.remove(&pool, &dev.id).await.expect(204);
    let (seq, _) = h.head(&pool.id).await;
    h.remove(&pool, &dev.id).await.expect(204);
    assert_eq!(h.head(&pool.id).await.0, seq, "no second entry");
}

#[tokio::test]
async fn removing_a_device_the_chain_never_admitted_is_not_found() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let stranger = Dev::new();
    let (seq, _) = h.head(&pool.id).await;
    h.remove(&pool, &stranger.id)
        .await
        .expect_error(404, "device_not_found");
    assert_eq!(h.head(&pool.id).await.0, seq, "no entry written");
}
