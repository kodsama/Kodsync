// SPDX-License-Identifier: AGPL-3.0-only
//! Load limits: the per-address gate runs before the body is read, caps on
//! unauthenticated rows and pools answer `server_busy`, and requests past the
//! concurrency cap are refused rather than queued.

mod common;

use axum::http::{Method, StatusCode};
use common::*;
use kodsync::intake::JSON_LIMIT;
use kodsync::ratelimit::bucket_of;
use serde_json::json;

const ADDRESS: &str = "198.51.100.7";

fn from(address: &str) -> [(&str, &str); 1] {
    [("x-forwarded-for", address)]
}

/// A hello for a fresh offer, sent from `headers` with the offer's owner token.
async fn hello(h: &Harness, headers: &[(&str, &str)]) -> Reply {
    let offer = offer_id();
    h.send(
        Method::PUT,
        &format!("/v1/offers/{offer}/hello"),
        Some(&owner_token(&offer)),
        headers,
        Some(json!({"app": "notes", "hello": b64u(b"hello")})),
    )
    .await
}

#[tokio::test]
async fn a_hello_past_the_address_budget_is_refused_before_the_route() {
    let h = Harness::new().await;
    for _ in 0..40 {
        hello(&h, &from(ADDRESS)).await.expect(201);
    }
    // The address is over its 40 an hour: the gate answers before the route runs.
    let refused = hello(&h, &from(ADDRESS)).await;
    refused.expect_error(429, "rate_limited");
    assert!(refused.headers.get("retry-after").is_some());
}

#[tokio::test]
async fn a_full_challenge_table_refuses_new_challenges() {
    let h = Harness::with_config(|c| c.max_challenges = 1).await;
    h.challenge().await;
    let busy = h.post("/v1/challenges", None, json!({})).await;
    busy.expect_error(503, "server_busy");
    assert_eq!(busy.headers["retry-after"], "30");
}

#[tokio::test]
async fn a_full_offer_table_refuses_new_offers() {
    let h = Harness::with_config(|c| c.max_offers = 1).await;
    hello(&h, &[]).await.expect(201);
    hello(&h, &[]).await.expect_error(503, "server_busy");
}

#[tokio::test]
async fn a_full_pool_cap_refuses_creation_and_zero_means_no_cap() {
    let h = Harness::with_config(|c| c.max_pools = 1).await;
    h.create_pool("notes").await;
    let owner = Dev::new();
    let recovery = signing_key();
    let body = h.create_body(&pool_id(), "notes", &owner, &recovery).await;
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(503, "server_busy");

    let open = Harness::new().await;
    open.create_pool("notes").await;
    open.create_pool("notes").await;
}

#[tokio::test]
async fn requests_past_the_concurrency_cap_are_refused_not_queued() {
    let h = Harness::new().await;
    let permits = h.state.config.max_concurrency as u32;
    let held = h
        .state
        .inflight
        .clone()
        .try_acquire_many_owned(permits)
        .expect("permits are free at start");
    let busy = h.get("/v1/meta", None).await;
    busy.expect_error(503, "server_busy");
    assert_eq!(busy.headers["retry-after"], "1");
    drop(held);
    h.get("/v1/meta", None).await.expect(200);
}

const CLIENT: &str = "198.51.100.20";
const OTHER: &str = "198.51.100.21";

/// A POST that declares `length` body bytes, sends `sent` of them, then stalls.
/// Resolves to the status the server answers once the body is cut off.
fn stalled(
    app: axum::Router,
    uri: &str,
    length: usize,
    sent: usize,
    address: &str,
) -> tokio::task::JoinHandle<StatusCode> {
    use futures_util::StreamExt as _;
    let first = futures_util::stream::once(std::future::ready(Ok::<_, std::io::Error>(
        axum::body::Bytes::from(vec![b' '; sent]),
    )));
    let body = axum::body::Body::from_stream(first.chain(futures_util::stream::pending::<
        Result<axum::body::Bytes, std::io::Error>,
    >()));
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("x-forwarded-for", address)
        .header("content-length", length)
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    tokio::spawn(async move {
        tower::ServiceExt::oneshot(app, request)
            .await
            .unwrap()
            .status()
    })
}

/// A POST of `body` from `address`, sent whole.
async fn posted(h: &Harness, uri: &str, address: &str, body: Vec<u8>) -> StatusCode {
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("x-forwarded-for", address)
        .header("content-length", body.len())
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .unwrap();
    tower::ServiceExt::oneshot(h.app.clone(), request)
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn a_slow_body_holds_no_request_slot() {
    let h = Harness::with_config(|c| c.max_concurrency = 1).await;
    let _slow = stalled(h.app.clone(), "/v1/sessions", 100, 0, CLIENT);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    h.get("/v1/meta", None).await.expect(200);
}

/// A stalled body holds the bytes it sent. Another body past the budget is
/// refused, and once the stalled one is gone the budget is back.
#[tokio::test]
async fn a_request_past_the_body_byte_budget_is_refused() {
    let h = Harness::with_config(|c| c.max_body_bytes = 1_000).await;
    let held = stalled(h.app.clone(), "/v1/sessions", 800, 800, CLIENT);
    eventually("the stalled body holds its 800 bytes", || {
        h.state.body_bytes.available_permits() <= 200
    })
    .await;
    let busy = posted(&h, "/v1/sessions", OTHER, vec![b' '; 800]).await;
    assert_eq!(busy, StatusCode::SERVICE_UNAVAILABLE);
    held.abort();
    eventually("the aborted body gives its bytes back", || {
        h.state.body_bytes.available_permits() == 1_000
    })
    .await;
    let free = posted(&h, "/v1/sessions", OTHER, vec![b' '; 800]).await;
    assert_ne!(free, StatusCode::SERVICE_UNAVAILABLE);
}

/// A stalled body that declares a large length but sends nothing holds no
/// budget, so a body that does arrive is not refused for it.
#[tokio::test]
async fn a_declared_length_holds_no_budget_until_bytes_arrive() {
    let h = Harness::with_config(|c| c.max_body_bytes = 1_000).await;
    let _declared = stalled(h.app.clone(), "/v1/sessions", 800, 0, CLIENT);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let other = posted(&h, "/v1/sessions", OTHER, vec![b' '; 800]).await;
    assert_ne!(other, StatusCode::SERVICE_UNAVAILABLE);
}

/// A JSON route takes one byte past its limit at most, so a body well past it
/// reaches the route, which refuses it, instead of being held against the budget.
#[tokio::test]
async fn a_json_route_holds_at_most_one_byte_past_its_limit() {
    let h = Harness::with_config(|c| c.max_body_bytes = JSON_LIMIT + 2).await;
    let status = posted(&h, "/v1/sessions", OTHER, vec![b' '; 2 * JSON_LIMIT]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// A body the budget has no room for is refused before the route runs, with
/// `Retry-After`, as a full budget answers.
#[tokio::test]
async fn a_body_the_budget_has_no_room_for_answers_server_busy() {
    let h = Harness::with_config(|c| c.max_body_bytes = 16).await;
    let reply = hello(&h, &from(ADDRESS)).await;
    reply.expect_error(503, "server_busy");
    assert_eq!(reply.headers["retry-after"], "1");
}

/// A body that declares itself past the route's limit is refused at once. It
/// is not read up to the limit first, which would hold budget until the read
/// timeout for a body that is refused anyway.
#[tokio::test]
async fn a_body_declared_past_its_limit_is_refused_before_it_takes_budget() {
    let h = Harness::with_config(|c| c.max_body_bytes = 1024).await;
    h.send(
        Method::PUT,
        &format!("/v1/offers/{}", offer_id()),
        None,
        &from(ADDRESS),
        Some(json!({"app": "notes", "hello": b64u(&vec![0; JSON_LIMIT])})),
    )
    .await
    .expect_error(413, "body_too_large");
}

#[tokio::test]
async fn one_address_cannot_take_every_challenge_slot() {
    let h = Harness::with_config(|c| c.max_challenges_per_address = 3).await;
    for _ in 0..3 {
        h.send(
            Method::POST,
            "/v1/challenges",
            None,
            &from(CLIENT),
            Some(json!({})),
        )
        .await
        .expect(201);
    }
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &from(CLIENT),
        Some(json!({})),
    )
    .await
    .expect_error(503, "server_busy");
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &from(OTHER),
        Some(json!({})),
    )
    .await
    .expect(201);
}

/// A site's /64s are one source for the table share: spread over distinct /64s
/// of one /48, its challenges still stop at the share. Another site gets in.
#[tokio::test]
async fn one_site_cannot_take_every_challenge_slot() {
    let h = Harness::with_config(|c| c.max_challenges_per_address = 3).await;
    for host in ["2001:db8:1:1::1", "2001:db8:1:2::1", "2001:db8:1:3::1"] {
        h.send(
            Method::POST,
            "/v1/challenges",
            None,
            &from(host),
            Some(json!({})),
        )
        .await
        .expect(201);
    }
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &from("2001:db8:1:4::1"),
        Some(json!({})),
    )
    .await
    .expect_error(503, "server_busy");
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &from("2001:db8:2::1"),
        Some(json!({})),
    )
    .await
    .expect(201);
}

/// A site's /64s share one challenge budget beyond each /64's own: ten /64s of
/// one /48 make ten times a /64's challenges, then none of its /64s gets one.
/// Another site is not touched.
#[tokio::test]
async fn one_site_shares_its_challenge_budget_across_its_slash_64s() {
    let h = Harness::with_config(|c| c.max_challenges_per_address = 10_000).await;
    for host in 0..10 {
        for _ in 0..60 {
            h.send(
                Method::POST,
                "/v1/challenges",
                None,
                &from(&format!("2001:db8:b:{host:x}::1")),
                Some(json!({})),
            )
            .await
            .expect(201);
        }
    }
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &from("2001:db8:b:ff::1"),
        Some(json!({})),
    )
    .await
    .expect_error(429, "rate_limited");
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &from("2001:db8:c::1"),
        Some(json!({})),
    )
    .await
    .expect(201);
}

/// A site's /64s share one sign-in budget beyond each /64's own, as challenges
/// do. Attempts a /64 refuses itself charge nothing to the site, so the site's
/// 300 are the 300 admitted, whichever /64 admitted them.
#[tokio::test]
async fn one_site_shares_its_sign_in_budget_across_its_slash_64s() {
    let h = Harness::new().await;
    let sign_in = |host: &str| {
        let h = &h;
        let address = format!("2001:db8:d:{host}::1");
        async move {
            h.send(
                Method::POST,
                "/v1/sessions",
                None,
                &[("x-forwarded-for", address.as_str())],
                Some(json!({})),
            )
            .await
        }
    };
    for host in 0..9 {
        for _ in 0..30 {
            sign_in(&format!("{host:x}")).await;
        }
    }
    for _ in 0..100 {
        sign_in("0").await.expect_error(429, "rate_limited");
    }
    for _ in 0..30 {
        let reply = sign_in("9").await;
        assert_ne!(reply.status.as_u16(), 429, "the site has budget left");
    }
    sign_in("a").await.expect_error(429, "rate_limited");
    h.send(
        Method::POST,
        "/v1/sessions",
        None,
        &from("2001:db8:e::1"),
        Some(json!({})),
    )
    .await
    .expect_error(400, "invalid_request");
}

/// Writes one offer file of `bytes` from `address`, with `token` as the bearer.
async fn put_from(
    h: &Harness,
    address: &str,
    offer: &str,
    name: &str,
    token: Option<&str>,
    bytes: usize,
) -> Reply {
    h.send_bytes(
        Method::PUT,
        &format!("/v1/offers/{offer}/{name}"),
        token,
        &from(address),
        vec![1; bytes],
    )
    .await
}

/// A site's offer bytes are capped beyond its /64s' own budgets, and every file
/// of its offers counts, answer included. Another site keeps its share.
#[tokio::test]
async fn one_site_shares_its_offer_bytes_across_its_slash_64s() {
    let h = Harness::with_config(|c| c.max_offer_bytes_per_address = 32 * 1024).await;
    let (a, b, c) = (offer_id(), offer_id(), offer_id());
    let (first, second) = ("2001:db8:f:1::1", "2001:db8:f:2::1");
    put_from(&h, first, &a, "hello", Some(&owner_token(&a)), 8192)
        .await
        .expect(201);
    put_from(&h, second, &a, "answer", None, 8192)
        .await
        .expect(201);
    put_from(&h, first, &b, "hello", Some(&owner_token(&b)), 8192)
        .await
        .expect(201);
    put_from(&h, second, &b, "answer", None, 8192)
        .await
        .expect(201);
    put_from(&h, first, &c, "hello", Some(&owner_token(&c)), 1024)
        .await
        .expect_error(507, "quota_exceeded");
    put_from(
        &h,
        "2001:db8:10::1",
        &c,
        "hello",
        Some(&owner_token(&c)),
        1024,
    )
    .await
    .expect(201);
}

/// The server's offer bytes are one total: a site that fills it leaves none for
/// another site.
#[tokio::test]
async fn the_offer_bytes_are_one_total_across_sites() {
    let h = Harness::with_config(|c| c.max_offer_bytes = 16 * 1024).await;
    let (a, b) = (offer_id(), offer_id());
    put_from(
        &h,
        "2001:db8:11::1",
        &a,
        "hello",
        Some(&owner_token(&a)),
        8192,
    )
    .await
    .expect(201);
    put_from(
        &h,
        "2001:db8:11::1",
        &b,
        "hello",
        Some(&owner_token(&b)),
        8192,
    )
    .await
    .expect(201);
    put_from(
        &h,
        "2001:db8:12::1",
        &offer_id(),
        "hello",
        Some(&owner_token(&a)),
        1024,
    )
    .await
    .expect_error(507, "quota_exceeded");
}

/// A hello the offer cap refuses gives back the bytes it took, so the bytes
/// are still free for the answer of a live offer.
#[tokio::test]
async fn a_refused_hello_gives_its_offer_bytes_back() {
    let h = Harness::with_config(|c| {
        c.max_offers = 1;
        c.max_offer_bytes = 16 * 1024;
    })
    .await;
    let (a, b) = (offer_id(), offer_id());
    put_from(&h, ADDRESS, &a, "hello", Some(&owner_token(&a)), 1024)
        .await
        .expect(201);
    put_from(&h, ADDRESS, &b, "hello", Some(&owner_token(&b)), 8192)
        .await
        .expect_error(503, "server_busy");
    put_from(&h, ADDRESS, &a, "answer", None, 15 * 1024)
        .await
        .expect(201);
}

#[tokio::test]
async fn one_address_cannot_take_every_offer_slot() {
    let h = Harness::with_config(|c| c.max_offers_per_address = 2).await;
    for _ in 0..2 {
        hello(&h, &from(CLIENT)).await.expect(201);
    }
    hello(&h, &from(CLIENT))
        .await
        .expect_error(503, "server_busy");
    hello(&h, &from(OTHER)).await.expect(201);
}

/// One address stalls with a share of the body budget. Its next body is refused
/// even though the whole budget has room; another address still gets in.
#[tokio::test]
async fn one_address_cannot_take_the_whole_body_budget() {
    let h = Harness::with_config(|c| {
        c.max_body_bytes = 1_000;
        c.max_body_bytes_per_address = 300;
    })
    .await;
    let _held = stalled(h.app.clone(), "/v1/sessions", 200, 200, CLIENT);
    eventually("the stalled body holds its 200 bytes", || {
        h.state.body_holds.lock().unwrap().values().sum::<usize>() >= 200
    })
    .await;
    let own = posted(&h, "/v1/sessions", CLIENT, vec![b' '; 200]).await;
    assert_eq!(own, StatusCode::SERVICE_UNAVAILABLE);
    let other = posted(&h, "/v1/sessions", OTHER, vec![b' '; 200]).await;
    assert_ne!(other, StatusCode::SERVICE_UNAVAILABLE);
}

/// A stalled body is cut at the read timeout, and the bytes it sent go back to
/// the budget with it.
#[tokio::test]
async fn a_stalled_body_releases_what_it_sent_at_the_read_timeout() {
    let h = Harness::with_config(|c| {
        c.max_body_bytes = 1_000;
        c.max_body_bytes_per_address = 1_000;
    })
    .await;
    tokio::time::pause();
    let cut = stalled(h.app.clone(), "/v1/sessions", 600, 600, CLIENT);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let busy = posted(&h, "/v1/sessions", OTHER, vec![b' '; 600]).await;
    assert_eq!(busy, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cut.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
    // Real time again for the database: with the clock paused, the pool wait
    // would time out at once on Postgres, which is not what this test measures.
    tokio::time::resume();
    let after = posted(&h, "/v1/sessions", OTHER, vec![b' '; 600]).await;
    assert_ne!(after, StatusCode::SERVICE_UNAVAILABLE);
}

async fn create_from(h: &Harness, ip: &str) -> Reply {
    let body = h
        .create_body(&pool_id(), "notes", &Dev::new(), &signing_key())
        .await;
    h.send(
        Method::POST,
        "/v1/feed-pools",
        None,
        &[("x-forwarded-for", ip)],
        Some(body),
    )
    .await
}

/// Pool creation per address is capped per day as well as per hour, so an
/// address that spends its hour each hour still stops at the daily count. The
/// other address is not affected.
#[tokio::test]
async fn pool_creation_is_capped_per_address_per_day() {
    let (clock, seconds) = manual_clock(1_800_000_000);
    let h = Harness::with_clock(clock).await;
    for hour in 0..2 {
        if hour > 0 {
            seconds.fetch_add(3600, std::sync::atomic::Ordering::SeqCst);
        }
        for _ in 0..10 {
            create_from(&h, "10.80.0.1").await.expect(201);
        }
    }
    seconds.fetch_add(3600, std::sync::atomic::Ordering::SeqCst);
    create_from(&h, "10.80.0.1")
        .await
        .expect_error(429, "rate_limited");
    create_from(&h, "10.81.0.1").await.expect(201);
}

#[tokio::test]
async fn an_oversized_body_past_the_byte_budget_is_refused() {
    let h = Harness::with_config(|c| c.max_body_bytes = 1_000).await;
    let status = posted(&h, "/v1/sessions", OTHER, vec![b' '; 2_000]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_body_longer_than_it_declared_is_refused() {
    let h = Harness::new().await;
    h.send(
        Method::POST,
        "/v1/sessions",
        None,
        &[("content-length", "2")],
        Some(json!({"padding": "more than two bytes"})),
    )
    .await
    .expect_error(400, "invalid_request");
}

#[tokio::test]
async fn a_body_that_never_arrives_times_out() {
    let h = Harness::new().await;
    // Time is the mocked externality: the 10 second read limit passes at once.
    tokio::time::pause();
    let body = axum::body::Body::from_stream(futures_util::stream::pending::<
        Result<axum::body::Bytes, std::io::Error>,
    >());
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/v1/sessions")
        .header("x-forwarded-for", CLIENT)
        .header("content-length", 100)
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let response = tower::ServiceExt::oneshot(h.app.clone(), request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
}

#[tokio::test]
async fn address_buckets_are_keyed_by_a_stored_secret_on_every_backend() {
    let h = Harness::new().await;
    let reply = h
        .send(
            Method::POST,
            "/v1/challenges",
            None,
            &[("x-forwarded-for", "198.51.100.7")],
            Some(json!({})),
        )
        .await;
    reply.expect(201);
    let secret: Vec<u8> =
        sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = 'rate_limit'")
            .fetch_one(&h.state.db)
            .await
            .unwrap();
    assert_eq!(secret.len(), 64);
    let source: String = sqlx::query_scalar("SELECT source FROM challenges")
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    assert_eq!(source, bucket_of(&secret, "198.51.100.7"));
    assert_ne!(source, bucket_of(&[], "198.51.100.7"));
}

/// Pool creation is capped per site (IPv6: /48), so a site cannot make more
/// pools an hour by spreading them over its /64s.
#[tokio::test]
async fn pool_creation_is_capped_per_site_not_per_slash_64() {
    let (clock, _seconds) = manual_clock(1_800_000_000);
    let h = Harness::with_clock(clock).await;
    for _ in 0..10 {
        create_from(&h, "2001:db8:5:1::1").await.expect(201);
    }
    create_from(&h, "2001:db8:5:2::1")
        .await
        .expect_error(429, "rate_limited");
    create_from(&h, "2001:db8:6:1::1").await.expect(201);
}

/// One site flooding challenges from many /64s fills only its own share. No
/// server-wide budget is charged first, which one /48 could drain for everyone.
#[tokio::test]
async fn one_site_flooding_challenges_leaves_other_sites_signing_in() {
    let (clock, _seconds) = manual_clock(1_800_000_000);
    let h = Harness::with_clock(clock).await;
    for i in 0..3001 {
        let ip = format!("2001:db8:7:{i:x}::1");
        h.send(
            Method::POST,
            "/v1/challenges",
            None,
            &[("x-forwarded-for", &ip)],
            None,
        )
        .await;
    }
    h.send(
        Method::POST,
        "/v1/challenges",
        None,
        &[("x-forwarded-for", "2001:db8:8::1")],
        None,
    )
    .await
    .expect(201);
}

/// An address may write 40 offer files an hour: one pairing writes four, so a
/// home behind one address pairs ten devices, and one source still cannot
/// fill the offer table.
#[tokio::test]
async fn an_address_writes_forty_offer_files_an_hour() {
    let (clock, _seconds) = manual_clock(1_800_000_000);
    let h = Harness::with_clock(clock).await;
    for _ in 0..40 {
        hello(&h, &[("x-forwarded-for", "10.90.0.1")])
            .await
            .expect(201);
    }
    hello(&h, &[("x-forwarded-for", "10.90.0.1")])
        .await
        .expect_error(429, "rate_limited");
}

/// A site that presents bearers matching no session is refused once it has
/// spent its failed-lookup budget, so it cannot read the database without end.
#[tokio::test]
async fn a_site_gets_a_budget_of_failed_bearer_lookups() {
    let (clock, _seconds) = manual_clock(1_800_000_000);
    let h = Harness::with_clock(clock).await;
    let pool = pool_id();
    for i in 0..300 {
        let token = b64u(&random::<64>());
        h.send(
            Method::GET,
            &format!("/v1/pools/{pool}/files?dir=feeds"),
            Some(&token),
            &[("x-forwarded-for", &format!("2001:db8:7:{}::1", i % 4))],
            None,
        )
        .await
        .expect_error(401, "token_invalid");
    }
    h.send(
        Method::GET,
        &format!("/v1/pools/{pool}/files?dir=feeds"),
        Some(&b64u(&random::<64>())),
        &[("x-forwarded-for", "2001:db8:7:9::1")],
        None,
    )
    .await
    .expect_error(429, "rate_limited");
}

/// A hello the address's share refuses takes no slot of the offer table, so the
/// table still has room for another address.
#[tokio::test]
async fn a_hello_refused_by_its_address_share_takes_no_offer_slot() {
    let h = Harness::with_config(|c| {
        c.max_offers = 2;
        c.max_offers_per_address = 1;
    })
    .await;
    hello(&h, &from(CLIENT)).await.expect(201);
    hello(&h, &from(CLIENT))
        .await
        .expect_error(503, "server_busy");
    hello(&h, &from(OTHER)).await.expect(201);
}

/// A pool creation refused after its slot is taken gives the slot back, so the
/// next valid creation is not refused for the cap.
#[tokio::test]
async fn a_refused_pool_creation_gives_its_slot_back() {
    let h = Harness::with_config(|c| c.max_pools = 1).await;
    let pool = pool_id();
    let mut body = h
        .create_body(&pool, "notes", &Dev::new(), &signing_key())
        .await;
    body["chain"] = json!("!!!");
    h.post("/v1/feed-pools", None, body)
        .await
        .expect_error(400, "invalid_request");
    h.create_pool("notes").await;
}

/// A chain entry costs its device what a write does. A segment of 1024 entries
/// verifies each one, so a second such segment in the same minute is refused.
#[tokio::test]
async fn a_segment_of_many_chain_entries_spends_the_devices_write_budget() {
    let h = Harness::new().await;
    let pool = h.create_pool("notes").await;
    let entries: Vec<(u8, Vec<u8>)> = (0..1024).map(|_| (SEG_CHAIN, vec![0; 4])).collect();
    h.write_segment(&pool, &pool.token, &pool.owner, 1, &entries)
        .await
        .expect(201);
    h.write_segment(&pool, &pool.token, &pool.owner, 2, &entries)
        .await
        .expect_error(429, "rate_limited");
}
