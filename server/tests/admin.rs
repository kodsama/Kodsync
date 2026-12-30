// SPDX-License-Identifier: AGPL-3.0-only
//! The admin API and dashboard.

mod common;

use axum::http::Method;
use common::*;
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

/// The public router serves no admin route, with a token configured or not, so
/// a direct connection to the public port cannot reach the dashboard or its API.
/// The admin listener serves them.
#[tokio::test]
async fn the_public_router_serves_no_admin_route() {
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;
    let h = admin_harness().await;
    for uri in ["/admin", "/admin/app.js", "/admin/v1/stats"] {
        let request = Request::builder()
            .uri(uri)
            .header("host", "sync.example.com")
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let reply = h.app.clone().oneshot(request).await.unwrap();
        assert_eq!(reply.status(), 404, "{uri}");
    }
    h.get("/admin/v1/stats", Some(ADMIN_TOKEN))
        .await
        .expect(200);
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

/// Admin misses count per site: a guesser that moves across the /64s of one
/// /48 gets ten misses in all, not ten per /64.
#[tokio::test]
async fn failed_admin_logins_are_limited_per_site_not_per_slash_64() {
    let h = admin_harness().await;
    for i in 0..10 {
        let from = format!("2001:db8:7:{i:x}::1");
        h.send(
            Method::GET,
            "/admin/v1/stats",
            Some("wrong"),
            &[("x-forwarded-for", from.as_str())],
            None,
        )
        .await
        .expect_error(401, "token_invalid");
    }
    h.send(
        Method::GET,
        "/admin/v1/stats",
        Some("wrong"),
        &[("x-forwarded-for", "2001:db8:7:ff::1")],
        None,
    )
    .await
    .expect_error(429, "rate_limited");
    h.send(
        Method::GET,
        "/admin/v1/stats",
        Some("wrong"),
        &[("x-forwarded-for", "2001:db8:8::1")],
        None,
    )
    .await
    .expect_error(401, "token_invalid");
}

#[tokio::test]
async fn the_stats_count_pools_devices_and_files() {
    let h = admin_harness().await;
    let notes = h.create_pool("notes").await;
    h.create_pool("photos").await;
    h.put_file(&notes.id, &notes.token, "blobs/a", vec![9; 2000])
        .await
        .expect(201);
    let stats = admin_get(&h, "/admin/v1/stats").await;
    stats.expect(200);
    assert_eq!(stats.body["pools"], 2);
    // Each pool holds its creator and its kit's device row.
    assert_eq!(stats.body["devices"], 4);
    assert_eq!(stats.body["files"], 1);
    assert_eq!(stats.body["bytes"], 2000);
    assert_eq!(
        stats.body["byApp"][0],
        serde_json::json!({"app": "notes", "pools": 1})
    );
}

#[tokio::test]
async fn the_pool_list_filters_pages_and_refuses_bad_numbers() {
    let h = admin_harness().await;
    h.create_pool("notes").await;
    h.create_pool("notes").await;
    h.create_pool("photos").await;
    assert_eq!(admin_get(&h, "/admin/v1/pools").await.body["total"], 3);
    assert_eq!(
        admin_get(&h, "/admin/v1/pools?app=notes").await.body["total"],
        2
    );
    assert_eq!(
        admin_get(&h, "/admin/v1/pools?protocol=3").await.body["total"],
        0
    );
    let page = admin_get(&h, "/admin/v1/pools?limit=2&offset=2").await;
    assert_eq!(page.body["total"], 3);
    assert_eq!(page.body["pools"].as_array().unwrap().len(), 1);
    // Fresh pools are active today, so none are inactive for a long time.
    assert_eq!(
        admin_get(&h, "/admin/v1/pools?inactiveDays=365").await.body["total"],
        0
    );
    admin_get(&h, "/admin/v1/pools?limit=0")
        .await
        .expect_error(400, "invalid_request");
    admin_get(&h, "/admin/v1/pools?protocol=-1")
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_pool_detail_lists_devices_without_their_keys() {
    let h = admin_harness().await;
    let pool = h.create_pool("notes").await;
    let detail = admin_get(&h, &format!("/admin/v1/pools/{}", pool.id)).await;
    detail.expect(200);
    assert_eq!(detail.body["poolId"], pool.id);
    assert_eq!(detail.body["app"], "notes");
    let owner = detail.body["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == pool.owner.id)
        .expect("the owner is listed");
    assert_eq!(owner["status"], "active");
    assert!(owner.get("signPub").is_none(), "no keys in the admin view");
    admin_get(&h, "/admin/v1/pools/0123456789ABCDEF")
        .await
        .expect_error(404, "pool_not_found");
    admin_get(&h, "/admin/v1/pools/not-a-pool")
        .await
        .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn an_admin_can_delete_a_pool() {
    let h = admin_harness().await;
    let pool = h.create_pool("notes").await;
    let deleted = h
        .send(
            Method::DELETE,
            &format!("/admin/v1/pools/{}", pool.id),
            Some(ADMIN_TOKEN),
            &[],
            None,
        )
        .await;
    deleted.expect(204);
    admin_get(&h, &format!("/admin/v1/pools/{}", pool.id))
        .await
        .expect_error(404, "pool_not_found");
    h.send(
        Method::DELETE,
        &format!("/admin/v1/pools/{}", pool.id),
        Some(ADMIN_TOKEN),
        &[],
        None,
    )
    .await
    .expect_error(404, "pool_not_found");
}

#[tokio::test]
async fn an_inactivity_window_too_long_to_count_is_refused() {
    let h = admin_harness().await;
    admin_get(&h, &format!("/admin/v1/pools?inactiveDays={}", i64::MAX))
        .await
        .expect_error(400, "invalid_request");
}
