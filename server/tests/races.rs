// SPDX-License-Identifier: AGPL-3.0-only
//! Welcome and rotation races, retired pool ids and the pull byte budget.

mod common;

use common::*;
use kodsync::chain::Kind;
use serde_json::{Value, json};

async fn rotate(h: &Harness, pool: &Pool, epoch: i64, recovery_box: Value) -> Reply {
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
        &format!("/v1/pools/{}/epochs", pool.id),
        Some(&pool.token),
        json!({
            "epoch": epoch,
            "wraps": [
                {"recipient": pool.owner.id, "blob": wrap(epoch as u8)},
                {"recipient": "recovery", "blob": wrap(epoch as u8)},
            ],
            "recoveryBoxPub": recovery_box,
            "chain": chain,
        }),
    )
    .await
}

async fn welcome(h: &Harness, pool: &Pool, epoch: i64) -> Reply {
    let offer = offer_id();
    h.put(
        &format!("/v1/offers/{offer}"),
        None,
        json!({"app": pool.app, "hello": b64u(b"hello")}),
    )
    .await
    .expect(201);
    h.confirm_offer(pool, &offer).await;
    let newcomer = Dev::new();
    let payload = fields(&[
        newcomer.id.as_bytes(),
        &newcomer.key.public(),
        &newcomer.box_pub,
    ]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Add,
            &pool.owner.id,
            &pool.owner.key,
            &payload,
        )
        .await;
    h.put(
        &format!("/v1/pools/{}/offers/{offer}", pool.id),
        Some(&pool.token),
        json!({"device": newcomer.json(2, 2), "welcome": b64u(b"w"), "epoch": epoch, "chain": chain}),
    )
    .await
}

#[tokio::test]
async fn a_welcome_sealed_before_a_rotation_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    let kit = h.info(&pool).await["recovery"]["boxPub"].clone();
    rotate(&h, &pool, 2, kit).await.expect(201);

    let stale = welcome(&h, &pool, 1).await;
    stale.expect_error(409, "epoch_conflict");
    assert_eq!(stale.body["error"]["currentEpoch"], 2);
    welcome(&h, &pool, 2).await.expect(201);
}

#[tokio::test]
async fn a_rotation_wrapped_for_a_replaced_kit_is_refused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    rotate(&h, &pool, 2, json!(b64u(&box_pub())))
        .await
        .expect_error(409, "recovery_changed");
    assert_eq!(h.info(&pool).await["currentEpoch"], 1, "nothing stored");
}

#[tokio::test]
async fn a_deleted_pool_id_is_never_reused() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.delete_pool(&pool.id, &pool.token, &pool.owner)
        .await
        .expect(204);

    let recovery = signing_key();
    let body = h.create_body(&pool.id, "notes", &Dev::new(), &recovery);
    h.post("/v1/pools", None, body)
        .await
        .expect_error(409, "pool_exists");
}

#[tokio::test]
async fn a_pull_page_stops_near_eight_mebibytes() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    // 40 records of 250 KiB: about 10 MiB, more than one page holds.
    for batch in 0..20 {
        let records: Vec<Value> = (0..2)
            .map(|i| {
                json!({"id": b64u(&[batch as u8, i as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                       "baseRev": 0, "deleted": false, "data": data(250 * 1024)})
            })
            .collect();
        h.push(&pool.id, &pool.token, json!(records))
            .await
            .expect(200);
    }

    let first = h
        .get(
            &format!("/v1/pools/{}/records?limit=1000", pool.id),
            Some(&pool.token),
        )
        .await;
    first.expect(200);
    let n = first.body["records"].as_array().unwrap().len();
    assert!((30..40).contains(&n), "page held {n} records");
    assert_eq!(first.body["more"], true);
    let cursor = first.body["cursor"].as_i64().unwrap();

    let rest = h
        .get(
            &format!("/v1/pools/{}/records?after={cursor}&limit=1000", pool.id),
            Some(&pool.token),
        )
        .await;
    rest.expect(200);
    assert_eq!(rest.body["records"].as_array().unwrap().len(), 40 - n);
    assert_eq!(rest.body["more"], false);
}
