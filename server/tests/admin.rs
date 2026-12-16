// SPDX-License-Identifier: AGPL-3.0-only
//! The admin API and dashboard.

mod common;

use axum::http::Method;
use common::*;
use kodsync::protocol::RECORD_MIN_BYTES;
use serde_json::json;
use sha2::{Digest, Sha512};

async fn admin_harness() -> Harness {
    Harness::with_config(|c| {
        c.admin_token_hash = Some(Sha512::digest(ADMIN_TOKEN.as_bytes()).into())
    })
    .await
}

async fn admin_get(h: &Harness, uri: &str) -> Reply {
    h.get(uri, Some(ADMIN_TOKEN)).await
}

async fn age(h: &Harness, pool: &str, on: &str) {
    sqlx::query("UPDATE pools SET last_write_on = $1, last_session_on = $2 WHERE id = $3")
        .bind(on)
        .bind(on)
        .bind(pool)
        .execute(&h.state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn every_admin_route_is_404_without_a_configured_token() {
    let h = Harness::new().await;
    for (method, uri) in [
        (Method::GET, "/admin"),
        (Method::GET, "/admin/app.js"),
        (Method::GET, "/admin/v1/stats"),
        (Method::GET, "/admin/v1/pools"),
        (Method::GET, "/admin/v1/pools/0123456789ABCDEF"),
        (Method::DELETE, "/admin/v1/pools/0123456789ABCDEF"),
    ] {
        let reply = h.send(method, uri, Some(ADMIN_TOKEN), &[], None).await;
        reply.expect_error(404, "not_found");
    }
}

/// With `KODSYNC_ADMIN_ADDR` set, the public router does not serve the admin
/// routes, so a direct connection to the public port cannot reach them. The
/// admin router serves them.
#[tokio::test]
async fn an_admin_address_keeps_the_admin_routes_off_the_public_listener() {
    let h = Harness::with_config(|c| {
        c.admin_token_hash = Some(Sha512::digest(ADMIN_TOKEN.as_bytes()).into());
        c.admin_addr = Some("127.0.0.1:8082".into());
    })
    .await;
    h.get("/admin/v1/stats", Some(ADMIN_TOKEN))
        .await
        .expect_error(404, "not_found");
    let bound = kodsync::routes::serve_admin(h.state.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let mut socket = tokio::net::TcpStream::connect(bound).await.unwrap();
    let request = format!(
        "GET /admin/v1/stats HTTP/1.1\r\nHost: admin\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nConnection: close\r\n\r\n"
    );
    tokio::io::AsyncWriteExt::write_all(&mut socket, request.as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut socket, &mut reply)
        .await
        .unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}

#[tokio::test]
async fn the_api_needs_the_exact_token() {
    let h = admin_harness().await;
    h.get("/admin/v1/stats", None)
        .await
        .expect_error(401, "token_invalid");
    h.get("/admin/v1/stats", Some("wrong"))
        .await
        .expect_error(401, "token_invalid");
    h.get(
        "/admin/v1/stats",
        Some(&ADMIN_TOKEN[..ADMIN_TOKEN.len() - 1]),
    )
    .await
    .expect_error(401, "token_invalid");
    h.get("/admin/v1/pools", Some("wrong"))
        .await
        .expect_error(401, "token_invalid");
    h.delete("/admin/v1/pools/0123456789ABCDEF", Some("wrong"))
        .await
        .expect_error(401, "token_invalid");
    admin_get(&h, "/admin/v1/stats").await.expect(200);
    // A pool session token is not an admin token.
    let pool = h.create_pool("notes").await;
    h.get("/admin/v1/stats", Some(&pool.token))
        .await
        .expect_error(401, "token_invalid");
}

#[tokio::test]
async fn the_page_and_script_are_self_contained() {
    let h = admin_harness().await;
    let page = h.get("/admin", None).await;
    page.expect(200);
    let html = page.body.as_str().unwrap();
    assert!(
        page.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("script-src 'self'") && !csp.contains("script-src 'self' 'unsafe"),
        "{csp}"
    );
    assert!(
        csp.contains("connect-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert!(html.contains("prefers-color-scheme: dark"));
    assert!(html.contains(r#"<script src="/admin/app.js">"#));
    assert!(!html.contains("<script>"), "no inline script");
    assert!(
        !html.contains("http://") && !html.contains("https://"),
        "no external resources"
    );

    let script = h.get("/admin/app.js", None).await;
    script.expect(200);
    let js = script.body.as_str().unwrap();
    assert!(
        script.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(js.contains("sessionStorage") && !js.contains("localStorage"));
    assert!(
        !js.contains("innerHTML"),
        "stored strings reach the page as text only"
    );
}

#[tokio::test]
async fn stats_count_pools_devices_versions_and_inactivity() {
    let h = admin_harness().await;
    let notes = h.create_pool("notes").await;
    let photos = h.create_pool("photos").await;
    let old = h.create_pool("notes").await;
    let member = Dev::new();
    let member_token = h.join(&notes, &member).await;
    h.push(
        &notes.id,
        &notes.token,
        json!([{"id": offer_id(), "baseRev": 0, "deleted": false, "data": data(RECORD_MIN_BYTES)}]),
    )
    .await
    .expect(200);
    h.remove(&photos, &photos.owner.id).await.expect(204);
    h.put(
        &format!("/v1/offers/{}", offer_id()),
        None,
        json!({"app": "notes", "hello": b64u(b"x")}),
    )
    .await
    .expect(201);
    age(&h, &old.id, "2020-01-01").await;

    let stats = admin_get(&h, "/admin/v1/stats").await;
    stats.expect(200);
    let s = &stats.body;
    assert_eq!(
        (s["pools"].as_i64(), s["devices"].as_i64()),
        (Some(3), Some(3)),
        "the removed device does not count"
    );
    assert_eq!(
        (s["records"].as_i64(), s["bytes"].as_i64()),
        (Some(1), Some(RECORD_MIN_BYTES as i64))
    );
    assert_eq!(s["byProtocol"], json!([{"protocol": 2, "pools": 3}]));
    assert_eq!(
        s["byApp"],
        json!([{"app": "notes", "pools": 2}, {"app": "photos", "pools": 1}])
    );
    assert_eq!(s["byLibrary"], json!([{"library": "1.0.0", "devices": 3}]));
    assert_eq!(s["inactive"], json!({"d30": 1, "d180": 1, "d365": 1}));
    assert_eq!(s["rotationDue"], 0);
    // The invite made by `join` was never collected, so it still counts.
    assert_eq!(s["offersOpen"], 2);
    assert_eq!(
        s["server"],
        format!("kodsync/{}", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(s["protocol"], json!({"min": 2, "max": 2, "recommended": 2}));

    // A member left a pool that still has a device: that pool must rotate.
    // The owner may not leave while others remain, so the member leaves.
    let leave = h.remove_body(&notes, &member, &member, &member.id).await;
    h.delete_with(
        &format!("/v1/pools/{}/devices/{}", notes.id, member.id),
        &member_token,
        leave,
    )
    .await
    .expect(204);
    assert_eq!(
        admin_get(&h, "/admin/v1/stats").await.body["rotationDue"],
        1,
        "one device remains and must rotate"
    );
}

#[tokio::test]
async fn the_pool_list_filters_orders_and_pages() {
    let h = admin_harness().await;
    let (a, b, c) = (
        h.create_pool("notes").await,
        h.create_pool("photos").await,
        h.create_pool("notes").await,
    );
    age(&h, &a.id, "2024-05-01").await;
    age(&h, &b.id, "2023-01-01").await;
    h.join(&c, &Dev::new()).await;

    let all = admin_get(&h, "/admin/v1/pools").await;
    all.expect(200);
    assert_eq!(all.body["total"], 3);
    let ids: Vec<&str> = all.body["pools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["poolId"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [b.id.as_str(), a.id.as_str(), c.id.as_str()],
        "oldest activity first"
    );
    let first = &all.body["pools"][0];
    assert_eq!(first["lastActivityOn"], "2023-01-01");
    assert_eq!(
        (
            first["devices"].as_i64(),
            first["protocol"].as_i64(),
            first["minProtocolMax"].as_i64()
        ),
        (Some(1), Some(2), Some(2))
    );
    assert_eq!(first["libraries"], json!(["1.0.0"]));
    assert_eq!(first["rotationDue"], false);
    assert_eq!(all.body["pools"][2]["devices"], 2);

    let by_app = admin_get(&h, "/admin/v1/pools?app=notes").await;
    assert_eq!(by_app.body["total"], 2);
    let by_protocol = admin_get(&h, "/admin/v1/pools?protocol=1").await;
    assert_eq!(
        (
            by_protocol.body["total"].as_i64(),
            by_protocol.body["pools"].as_array().unwrap().len()
        ),
        (Some(0), 0)
    );
    let inactive = admin_get(&h, "/admin/v1/pools?inactiveDays=365").await;
    assert_eq!(inactive.body["total"], 2);
    let both = admin_get(&h, "/admin/v1/pools?app=notes&inactiveDays=365").await;
    assert_eq!(both.body["pools"][0]["poolId"], a.id);
    let page = admin_get(&h, "/admin/v1/pools?limit=1&offset=1").await;
    assert_eq!(
        (
            page.body["total"].as_i64(),
            page.body["pools"][0]["poolId"].as_str()
        ),
        (Some(3), Some(a.id.as_str()))
    );

    for bad in [
        "limit=0",
        "limit=1001",
        "offset=-1",
        "protocol=x",
        "inactiveDays=-3",
        "inactiveDays=9223372036854775807",
    ] {
        admin_get(&h, &format!("/admin/v1/pools?{bad}"))
            .await
            .expect_error(400, "invalid_request");
    }
}

#[tokio::test]
async fn a_pool_detail_lists_devices_with_versions_and_no_keys() {
    let h = admin_harness().await;
    let pool = h.create_pool("notes").await;
    let gone = Dev::new();
    h.join(&pool, &gone).await;
    h.remove(&pool, &gone.id).await.expect(204);

    let reply = admin_get(&h, &format!("/admin/v1/pools/{}", pool.id)).await;
    reply.expect(200);
    assert_eq!(reply.body["app"], "notes");
    assert_eq!(reply.body["rotationDue"], true);
    let devices = reply.body["devices"].as_array().unwrap();
    let removed = devices.iter().find(|d| d["id"] == gone.id).unwrap();
    assert_eq!(removed["status"], "removed");
    assert_eq!(
        (
            removed["protocolMin"].as_i64(),
            removed["joinedProtocol"].as_i64()
        ),
        (Some(2), Some(2))
    );
    assert_eq!(removed["joinedLibrary"], "1.0.0");
    let text = reply.body.to_string();
    assert!(
        !text.contains("signPub") && !text.contains("boxPub"),
        "no keys in the admin view"
    );
    assert!(!devices.iter().any(|d| d.get("signPub").is_some()));

    admin_get(&h, "/admin/v1/pools/0123456789ABCDEF")
        .await
        .expect_error(404, "pool_not_found");
    admin_get(&h, "/admin/v1/pools/nope")
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn the_admin_can_delete_a_pool() {
    let h = admin_harness().await;
    let pool = h.create_pool("notes").await;
    h.push(
        &pool.id,
        &pool.token,
        json!([{"id": offer_id(), "baseRev": 0, "deleted": false, "data": data(RECORD_MIN_BYTES)}]),
    )
    .await
    .expect(200);
    h.delete(&format!("/admin/v1/pools/{}", pool.id), Some(ADMIN_TOKEN))
        .await
        .expect(204);
    assert_eq!(
        h.sql_i64("SELECT COUNT(*) FROM records WHERE pool_id = $1", &pool.id)
            .await,
        0
    );
    h.get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
        .await
        .expect_error(401, "token_invalid");
    h.delete(&format!("/admin/v1/pools/{}", pool.id), Some(ADMIN_TOKEN))
        .await
        .expect_error(404, "pool_not_found");
}

#[tokio::test]
async fn failed_admin_logins_are_limited_per_address_and_a_right_token_still_works() {
    let h = admin_harness().await;
    let from = [("x-forwarded-for", "198.51.100.50")];
    for _ in 0..10 {
        h.send(Method::GET, "/admin/v1/stats", Some("wrong"), &from, None)
            .await
            .expect_error(401, "token_invalid");
    }
    let limited = h
        .send(Method::GET, "/admin/v1/stats", Some("wrong"), &from, None)
        .await;
    limited.expect_error(429, "rate_limited");
    assert!(limited.headers.get("retry-after").is_some());
    h.send(
        Method::GET,
        "/admin/v1/stats",
        Some(ADMIN_TOKEN),
        &from,
        None,
    )
    .await
    .expect(200);
    h.send(Method::GET, "/admin/v1/stats", Some(ADMIN_TOKEN), &[], None)
        .await
        .expect(200);
}
