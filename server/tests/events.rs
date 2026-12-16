// SPDX-License-Identifier: AGPL-3.0-only
//! The live change stream: who may open it, what wakes it, and when it closes.

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use kodsync::chain::Kind;
use kodsync::events::Notice;
use kodsync::protocol::RECORD_MIN_BYTES;
use serde_json::json;

fn rec(id: &str, base_rev: i64) -> serde_json::Value {
    json!({"id": id, "baseRev": base_rev, "deleted": false, "data": data(RECORD_MIN_BYTES)})
}

#[tokio::test]
async fn the_stream_needs_a_session_for_its_own_pool() {
    let h = Harness::new().await;
    let a = h.create_pool("notes").await;
    let b = h.create_pool("notes").await;
    let uri = format!("/v1/pools/{}/events", b.id);

    let no_token = h.get(&uri, None).await;
    no_token.expect_error(401, "token_invalid");

    let other_pool = h.events(&b.id, &a.token).await.reply().await;
    other_pool.expect_error(403, "pool_mismatch");

    let feed = h.events(&b.id, &b.token).await;
    assert_eq!(feed.status, StatusCode::OK);
    assert_eq!(feed.headers["content-type"], "text/event-stream");
}

#[tokio::test]
async fn a_committed_push_sends_the_latest_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let other = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;

    // Another pool's write must not reach this stream.
    h.push(&other.id, &other.token, json!([rec(&offer_id(), 0)]))
        .await
        .expect(200);
    h.push(
        &pool.id,
        &pool.token,
        json!([rec(&offer_id(), 0), rec(&offer_id(), 0)]),
    )
    .await
    .expect(200);

    assert_eq!(feed.next_data().await.unwrap(), json!({"seq": 2}));
}

#[tokio::test]
async fn a_refused_push_sends_nothing() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let existing = offer_id();
    h.push(&pool.id, &pool.token, json!([rec(&existing, 0)]))
        .await
        .expect(200);
    let mut feed = h.events(&pool.id, &pool.token).await;

    // A stale base_rev is a conflict: nothing is written, so nothing is announced.
    let stale = h
        .push(&pool.id, &pool.token, json!([rec(&existing, 0)]))
        .await;
    stale.expect(200);
    assert_eq!(stale.body["accepted"], json!([]));

    h.push(&pool.id, &pool.token, json!([rec(&offer_id(), 0)]))
        .await
        .expect(200);
    assert_eq!(feed.next_data().await.unwrap(), json!({"seq": 2}));
}

#[tokio::test]
async fn a_membership_change_sends_the_chain_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;

    let dev = Dev::new();
    h.join(&pool, &dev).await;
    let (seq, _) = h.head(&pool.id).await;
    assert_eq!(feed.next_data().await.unwrap(), json!({"chain": seq}));
}

#[tokio::test]
async fn a_removed_device_stream_closes_and_others_stay_open() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let gone = Dev::new();
    let gone_token = h.join(&pool, &gone).await;
    let mut kept = h.events(&pool.id, &pool.token).await;
    let mut removed = h.events(&pool.id, &gone_token).await;

    h.remove(&pool, &gone.id).await.expect(204);
    let (seq, _) = h.head(&pool.id).await;

    // The removed device may hear the membership change first, then must see the close.
    while removed.next_block().await.is_some() {}
    assert_eq!(kept.next_data().await.unwrap(), json!({"chain": seq}));
}

#[tokio::test]
async fn deleting_the_pool_closes_every_stream() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let dev = Dev::new();
    let dev_token = h.join(&pool, &dev).await;
    let mut owner = h.events(&pool.id, &pool.token).await;
    let mut member = h.events(&pool.id, &dev_token).await;

    h.delete_pool(&pool.id, &pool.token, &pool.owner)
        .await
        .expect(204);

    assert!(owner.next_block().await.is_none());
    assert!(member.next_block().await.is_none());
}

#[tokio::test]
async fn a_stream_closes_when_its_session_expires() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    // The session is valid for one more second; the stream must end with it.
    sqlx::query("UPDATE sessions SET expires_at = $1")
        .bind(kodsync::now() + 1)
        .execute(&h.state.db)
        .await
        .unwrap();
    let mut feed = h.events(&pool.id, &pool.token).await;
    assert!(feed.next_block().await.is_none());
}

#[tokio::test]
async fn caps_refuse_past_the_device_and_total_limits() {
    let h = Harness::with_config(|c| {
        c.max_streams_per_device = 1;
        c.max_streams = 2;
    })
    .await;
    let pool = h.create_pool("notes").await;
    let (a, b) = (Dev::new(), Dev::new());
    let a_token = h.join(&pool, &a).await;
    let b_token = h.join(&pool, &b).await;

    let owner = h.events(&pool.id, &pool.token).await;
    h.events(&pool.id, &pool.token)
        .await
        .reply()
        .await
        .expect_error(503, "server_busy");

    let member = h.events(&pool.id, &a_token).await;
    h.events(&pool.id, &b_token)
        .await
        .reply()
        .await
        .expect_error(503, "server_busy");

    // Closing one stream frees its slot for the next device.
    drop(member);
    let again = h.events(&pool.id, &b_token).await;
    assert_eq!(again.status, StatusCode::OK);
    drop(owner);
}

#[tokio::test]
async fn an_idle_stream_gets_a_keep_alive_comment_every_25_seconds() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;
    // Paused once the database work is done, so the wait takes no real time.
    tokio::time::pause();
    feed.wait = Duration::from_secs(60);
    let comment = feed.next_block().await.unwrap();
    assert!(comment.starts_with(':'), "not a comment: {comment}");
}

#[tokio::test]
async fn a_rotation_sends_the_chain_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.mark_due(&pool).await;
    let other = Dev::new();
    h.join(&pool, &other).await;
    let mut feed = h.events(&pool.id, &pool.token).await;

    let recovery = h.info(&pool).await["recovery"]["boxPub"].clone();
    let payload = rotate_payload(2, &[0; 64]);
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
            "epoch": 2,
            "wraps": [
                {"recipient": pool.owner.id, "blob": wrap(2)},
                {"recipient": other.id, "blob": wrap(2)},
                {"recipient": "recovery", "blob": wrap(2)},
            ],
            "recoveryBoxPub": recovery,
            "chain": chain,
        }),
    )
    .await
    .expect(201);

    let (seq, _) = h.head(&pool.id).await;
    assert_eq!(feed.next_data().await.unwrap(), json!({"chain": seq}));
}

#[tokio::test]
async fn an_owner_transfer_sends_the_chain_seq() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let dev = Dev::new();
    h.join(&pool, &dev).await;
    let mut feed = h.events(&pool.id, &pool.token).await;

    let payload = fields(&[dev.id.as_bytes()]);
    let chain = h
        .next_entry(
            &pool.app,
            &pool.id,
            Kind::Owner,
            &pool.owner.id,
            &pool.owner.key,
            &payload,
        )
        .await;
    let reply = h
        .post(
            &format!("/v1/pools/{}/owner", pool.id),
            Some(&pool.token),
            json!({ "chain": chain }),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let (seq, _) = h.head(&pool.id).await;
    assert_eq!(feed.next_data().await.unwrap(), json!({"chain": seq}));
}

/// Another device leaving is no reason to close this device's stream.
#[tokio::test]
async fn another_devices_removal_keeps_the_stream_open() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;
    h.state
        .hub
        .publish(&pool.id, Notice::Gone(Some("someone-else".into())))
        .await;
    h.state.hub.publish(&pool.id, Notice::Records(1)).await;
    assert_eq!(feed.next_data().await.unwrap(), json!({"seq": 1}));
}

/// A resync notice must reach the device, or it never learns that notices were lost.
#[tokio::test]
async fn a_resync_notice_reaches_the_device() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;
    h.state.hub.publish(&pool.id, Notice::Resync).await;
    assert_eq!(feed.next_data().await.unwrap(), json!({"resync": true}));
}

/// A stream that falls more than the buffer behind is told to resync rather
/// than handed the notices it missed as if nothing was lost.
#[tokio::test]
async fn a_stream_that_falls_behind_is_told_to_resync() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;
    for seq in 1..=100 {
        h.state.hub.publish(&pool.id, Notice::Records(seq)).await;
    }
    assert_eq!(feed.next_data().await.unwrap(), json!({"resync": true}));
}

/// A relay that cannot reach Postgres tells every stream to resync, since notices may be
/// lost, and keeps trying: the second resync comes from the retry.
#[tokio::test]
async fn a_relay_that_cannot_connect_resyncs_streams_and_retries() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let mut feed = h.events(&pool.id, &pool.token).await;
    let relay = tokio::spawn(kodsync::events::relay(
        "not a database url".to_owned(),
        h.state.hub.clone(),
        None,
    ));
    assert_eq!(feed.next_data().await.unwrap(), json!({"resync": true}));
    assert_eq!(feed.next_data().await.unwrap(), json!({"resync": true}));
    relay.abort();
}

/// Stream slots are counted per site (IPv6: /48), so one site cannot open more
/// streams per address by spreading them over its /64s.
#[tokio::test]
async fn one_site_holds_one_share_of_stream_slots() {
    let h = Harness::with_config(|c| {
        c.max_streams_per_address = 2;
        c.max_streams = 10;
    })
    .await;
    let pool = h.create_pool("notes").await;
    let mut open = Vec::new();
    for ip in ["2001:db8:8:1::1", "2001:db8:8:2::1"] {
        open.push(h.events_from(&pool.id, &pool.token, ip).await);
    }
    h.events_from(&pool.id, &pool.token, "2001:db8:8:3::1")
        .await
        .reply()
        .await
        .expect_error(503, "server_busy");
    drop(open);
}

/// A stream lives as long as its session, so it must not take the only request
/// slot. Other routes keep answering while it is open.
#[tokio::test]
async fn an_open_stream_holds_no_request_slot() {
    let h = Harness::with_config(|c| c.max_concurrency = 1).await;
    let pool = h.create_pool("notes").await;
    let open = h.events(&pool.id, &pool.token).await;
    assert_eq!(open.status, StatusCode::OK);
    h.get("/v1/meta", None).await.expect(200);
    drop(open);
}
