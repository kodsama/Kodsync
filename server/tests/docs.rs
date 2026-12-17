// SPDX-License-Identifier: AGPL-3.0-only
//! The API docs (`/docs`, `/openapi.yaml`) and the agreement between the
//! router and the spec.

mod common;

use std::collections::BTreeSet;

use axum::http::StatusCode;
use common::*;

#[tokio::test]
async fn the_docs_page_loads_pinned_swagger_under_its_own_policy() {
    let h = Harness::with_config(|c| c.api_docs = true).await;
    let page = h.get("/docs", None).await;
    page.expect(200);
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("script-src 'self' https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/;"),
        "{csp}"
    );
    let host_wide = csp.split(';').any(|d| {
        d.split_whitespace()
            .any(|t| t == "https://cdn.jsdelivr.net")
    });
    assert!(!host_wide, "no source is the whole CDN host: {csp}");
    assert!(csp.contains("connect-src 'self'"), "{csp}");
    let html = page.body.as_str().unwrap();
    assert!(html.contains("swagger-ui-dist@5.17.14/swagger-ui-bundle.js"));
    assert_eq!(html.matches("integrity=\"sha384-").count(), 2);
    assert!(
        !html.contains("<script>"),
        "no inline script: the policy forbids it"
    );

    let spec = h.get("/openapi.yaml", None).await;
    assert_eq!(spec.status, StatusCode::OK);
    assert!(
        spec.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/yaml")
    );
    assert!(spec.body.as_str().unwrap().starts_with("openapi: 3.1.0"));
    h.get("/docs/init.js", None).await.expect(200);
}

#[test]
fn the_spec_is_valid_yaml() {
    let spec = include_str!("../openapi.yaml");
    if let Err(e) = yaml_rust2::YamlLoader::load_from_str(spec) {
        panic!("openapi.yaml does not parse: {e}");
    }
}

#[tokio::test]
async fn the_docs_are_off_by_default() {
    let h = Harness::new().await;
    h.get("/docs", None).await.expect_error(404, "not_found");
    h.get("/openapi.yaml", None)
        .await
        .expect_error(404, "not_found");
}

#[tokio::test]
async fn plain_responses_carry_the_default_policy() {
    let h = Harness::new().await;
    let reply = h.get("/v1/meta", None).await;
    assert_eq!(
        reply.headers["content-security-policy"],
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert_eq!(reply.headers["x-content-type-options"], "nosniff");
    assert_eq!(reply.headers["cache-control"], "no-store");
}

/// `METHOD /path` for every route the router serves.
fn router_routes() -> BTreeSet<String> {
    let source = include_str!("../src/routes/mod.rs");
    let mut out = BTreeSet::new();
    for chunk in source.split(".route(").skip(1) {
        let path = chunk.split('"').nth(1).unwrap().to_owned();
        // The method calls of this route, up to the closing paren of `.route(`.
        let mut depth = 1;
        let mut end = chunk.len();
        for (i, c) in chunk.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let call = &chunk[..end];
        for method in ["get", "post", "put", "delete"] {
            let called = call.match_indices(&format!("{method}(")).any(|(i, _)| {
                i == 0
                    || !call.as_bytes()[i - 1].is_ascii_alphanumeric()
                        && call.as_bytes()[i - 1] != b'_'
            });
            if called {
                out.insert(format!("{} {path}", method.to_uppercase()));
            }
        }
    }
    out
}

/// `METHOD /path` for every operation in the spec.
fn spec_operations() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut path: Option<String> = None;
    for line in kodsync::docs::OPENAPI_YAML.lines() {
        // Paths sit two spaces in under `paths:`, their methods four.
        if let Some(p) = line.strip_prefix("  /").and_then(|l| l.strip_suffix(':')) {
            path = Some(format!("/{}", p.trim_matches('"')));
            continue;
        }
        if !line.starts_with("    ") && !line.trim().is_empty() {
            path = None;
        }
        if let (Some(p), Some(m)) = (
            &path,
            line.strip_prefix("    ").and_then(|l| l.strip_suffix(':')),
        ) && ["get", "post", "put", "delete"].contains(&m)
        {
            out.insert(format!("{} {p}", m.to_uppercase()));
        }
    }
    out
}

#[test]
fn the_spec_documents_every_route_and_nothing_else() {
    let routes = router_routes();
    let spec = spec_operations();
    assert!(routes.len() >= 25, "the router parse found {routes:?}");
    assert_eq!(
        routes.difference(&spec).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "routes missing from openapi.yaml"
    );
    assert_eq!(
        spec.difference(&routes).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "operations in openapi.yaml the router does not serve"
    );
}

/// Every code the server answers with, as its `ApiError` constructors name them.
/// A new code goes here and into the spec's `Error` description.
const ERROR_CODES: &[&str] = &[
    "already_listening",
    "app_mismatch",
    "batch_too_large",
    "body_too_large",
    "challenge_invalid",
    "chain_conflict",
    "chain_invalid",
    "chunk_not_found",
    "chunk_too_large",
    "device_exists",
    "device_not_found",
    "device_removed",
    "entitlement_required",
    "epoch_conflict",
    "epoch_retired",
    "invalid_request",
    "invite_expired",
    "kit_exists",
    "kit_not_found",
    "kit_spent",
    "no_recovery",
    "not_found",
    "not_listening",
    "not_permitted",
    "offer_exists",
    "offer_gone",
    "offer_taken",
    "owner_target_invalid",
    "owner_transfer_first",
    "pool_creation_closed",
    "pool_exists",
    "pool_full",
    "pool_mismatch",
    "pool_not_found",
    "protocol_mismatch",
    "protocol_retired",
    "protocol_unsupported",
    "quota_exceeded",
    "rate_limited",
    "record_too_large",
    "recipients_mismatch",
    "recovery_changed",
    "recovery_open",
    "recovery_waiting",
    "request_timeout",
    "rotation_not_due",
    "rotation_pending",
    "server_busy",
    "signature_invalid",
    "token_invalid",
    "unhealthy",
];

#[test]
fn the_spec_lists_every_error_code_the_server_answers_with() {
    let spec = include_str!("../openapi.yaml");
    let missing: Vec<&str> = ERROR_CODES
        .iter()
        .copied()
        .filter(|code| !spec.contains(&format!("`{code}`")))
        .collect();
    assert_eq!(
        missing,
        Vec::<&str>::new(),
        "codes missing from openapi.yaml"
    );
}
