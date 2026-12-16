// SPDX-License-Identifier: AGPL-3.0-only
//! Kit packages: carried by the kit chain entries (genesis and kit change),
//! indexed by kit id, fetched by it. A kit change retires the old id.

mod common;

use axum::http::Method;
use common::*;
use kodsync::chain::Kind;
use kodsync::db::Backend;
use kodsync::protocol::KIT_PACKAGE_BYTES;
use serde_json::json;

const ADDRESS: &str = "198.51.100.9";

fn from(address: &str) -> [(&str, &str); 1] {
    [("x-forwarded-for", address)]
}

fn fetch_uri(kit_id: &[u8]) -> String {
    format!("/v1/kits/{}", b64u(kit_id))
}

/// A kit change by the owner: its entry carries `kit`'s id and package, and
/// the recovery body names the new keys.
async fn change_kit(h: &Harness, pool: &Pool, kit: &SignKey, package: &[u8]) -> Reply {
    let sign = kit.public();
    let kit_box = box_pub();
    let kit_id = kit_id_for(&sign);
    let payload = fields(&[&sign, &kit_id, package, &kit_box, &kit_wrap_commit()]);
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
    let body = json!({
        "signPub": b64u(&sign),
        "boxPub": b64u(&kit_box),
        "wrapCommit": b64u(&kit_wrap_commit()),
        "wraps": [{"epoch": 1, "blob": wrap(1)}],
        "chain": chain,
    });
    h.put(
        &format!("/v1/pools/{}/recovery", pool.id),
        Some(&pool.token),
        body,
    )
    .await
}

#[tokio::test]
async fn the_genesis_entry_indexes_the_kit_package() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let reply = h
        .get(&fetch_uri(&kit_id_for(&pool.recovery.public())), None)
        .await;
    reply.expect(200);
    assert_eq!(
        reply.body["package"],
        json!(b64u(&kit_package_for(&pool.recovery.public())))
    );
}

/// A kit change indexes its own package and retires the old id: the old one
/// answers `kit_not_found`.
#[tokio::test]
async fn a_kit_change_retires_the_old_kit_id() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let new_kit = signing_key();
    let package = kit_package_for(&new_kit.public());
    change_kit(&h, &pool, &new_kit, &package).await.expect(204);

    h.get(&fetch_uri(&kit_id_for(&pool.recovery.public())), None)
        .await
        .expect_error(404, "kit_not_found");
    let reply = h
        .get(&fetch_uri(&kit_id_for(&new_kit.public())), None)
        .await;
    reply.expect(200);
    assert_eq!(reply.body["package"], json!(b64u(&package)));
}

/// The package the entry carried is the one served.
#[tokio::test]
async fn the_served_package_is_the_entry_package() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let new_kit = signing_key();
    let package = vec![0x5a; KIT_PACKAGE_BYTES];
    change_kit(&h, &pool, &new_kit, &package).await.expect(204);
    let reply = h
        .get(&fetch_uri(&kit_id_for(&new_kit.public())), None)
        .await;
    reply.expect(200);
    assert_eq!(reply.body["package"], json!(b64u(&package)));
}

/// A kit package of any length but the fixed one is refused inside the entry:
/// the kit change is `chain_invalid` and the old kit stays.
#[tokio::test]
async fn a_kit_package_of_another_length_is_refused_in_the_entry() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let new_kit = signing_key();
    for len in [KIT_PACKAGE_BYTES - 1, KIT_PACKAGE_BYTES + 1] {
        change_kit(&h, &pool, &new_kit, &vec![1u8; len])
            .await
            .expect_error(400, "chain_invalid");
    }
    h.get(&fetch_uri(&kit_id_for(&pool.recovery.public())), None)
        .await
        .expect(200);
}

/// A kit id names one pool. A second pool cannot be created on the same kit.
#[tokio::test]
async fn a_kit_id_of_another_pool_is_refused() {
    let h = Harness::new().await;
    let first = h.create_pool("notes").await;
    let owner = Dev::new();
    let id = pool_id();
    let body = h.create_body(&id, "notes", &owner, &first.recovery);
    h.post("/v1/pools", None, body)
        .await
        .expect_error(409, "kit_exists");
}

#[tokio::test]
async fn an_unknown_kit_id_is_not_found() {
    let h = Harness::new().await;
    let kit = random::<32>();
    h.get(&fetch_uri(&kit), None)
        .await
        .expect_error(404, "kit_not_found");
}

#[tokio::test]
async fn a_kit_id_is_32_bytes_in_canonical_base64url() {
    let h = Harness::new().await;
    let short = b64u(&random::<31>());
    h.get(&format!("/v1/kits/{short}"), None)
        .await
        .expect_error(400, "invalid_request");
    let kit = b64u(&random::<32>());
    h.get(&format!("/v1/kits/{kit}="), None)
        .await
        .expect_error(400, "invalid_request");
    // The last character's two low bits are padding: set, they name no id.
    h.get(&format!("/v1/kits/{}B", &kit[..42]), None)
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn deleting_the_pool_takes_its_kit_package() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    h.delete_pool(&pool.id, &pool.token, &pool.owner)
        .await
        .expect(204);
    h.get(&fetch_uri(&kit_id_for(&pool.recovery.public())), None)
        .await
        .expect_error(404, "kit_not_found");
}

/// Fetches are public, so each address gets the offer-fetch budget: 120 a minute.
#[tokio::test]
async fn kit_fetches_are_rate_limited_per_address() {
    let h = Harness::new().await;
    let kit = random::<32>();
    for _ in 0..120 {
        h.send(Method::GET, &fetch_uri(&kit), None, &from(ADDRESS), None)
            .await
            .expect_error(404, "kit_not_found");
    }
    h.send(Method::GET, &fetch_uri(&kit), None, &from(ADDRESS), None)
        .await
        .expect_error(429, "rate_limited");
}

/// A kit id has one spelling: the canonical base64url of its 32 bytes.
#[tokio::test]
async fn a_kit_id_has_one_spelling() {
    let h = Harness::new().await;
    let canonical = b64u(&random::<32>());
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = canonical.as_bytes()[42];
    let idx = alphabet.iter().position(|&c| c == last).unwrap();
    let other = alphabet[idx ^ 1] as char;
    let spelled = format!("{}{other}", &canonical[..42]);
    h.get(&format!("/v1/kits/{spelled}"), None)
        .await
        .expect_error(400, "invalid_request");
}

/// Postgres lets two pools' kit writes run at once. Pool A's uncommitted insert
/// makes pool B's check see no holder, so B's insert waits on the unique index
/// and then fails: that must answer `kit_exists`. SQLite serializes writers, so
/// this race is Postgres only.
#[tokio::test]
async fn a_kit_id_taken_mid_write_is_refused_not_a_server_error() {
    if !matches!(backend_under_test(), Backend::Postgres) {
        return;
    }
    let h = Harness::new().await;
    let a = h.create_pool("notes").await;
    let b = h.create_pool("notes").await;
    let kit = signing_key().public();
    let id = b64u(&kit_id_for(&kit));
    let package = kit_package_for(&kit);

    let mut first = h.state.db.begin().await.unwrap();
    kodsync::routes::kits::replace(&mut first, &a.id, &id, &package)
        .await
        .unwrap();
    let db = h.state.db.clone();
    let (b_id, b_kit, b_package) = (b.id.clone(), id.clone(), package.clone());
    let racer = tokio::spawn(async move {
        let mut conn = db.acquire().await.unwrap();
        kodsync::routes::kits::replace(&mut conn, &b_id, &b_kit, &b_package).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    first.commit().await.unwrap();
    let err = racer.await.unwrap().expect_err("the id is taken");
    assert_eq!(err.code, "kit_exists");
}
