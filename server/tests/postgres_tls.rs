// SPDX-License-Identifier: AGPL-3.0-only
//! A database URL asking for TLS reaches the server's TLS negotiation. The
//! build must carry a TLS backend for that, or sqlx refuses before it contacts
//! the server. The test server serves no TLS, so the expected failure is the
//! server's refusal, never the build-time one. Needs `KODSYNC_TEST_POSTGRES_URL`;
//! without it the test prints a skip line and passes.

mod common;

use common::postgres_url;

#[tokio::test]
async fn sslmode_require_reaches_the_server_negotiation() {
    let Some(server) = postgres_url() else {
        eprintln!(
            "SKIP: KODSYNC_TEST_POSTGRES_URL is not set; the TLS negotiation test did not run"
        );
        return;
    };
    let separator = if server.contains('?') { '&' } else { '?' };
    let url = format!("{server}{separator}sslmode=require");

    let error = match kodsync::db::open(&url, kodsync::db::ACQUIRE_WAIT).await {
        Ok(_) => panic!(
            "the test server accepted TLS; point KODSYNC_TEST_POSTGRES_URL at a server without TLS"
        ),
        Err(error) => error.to_string(),
    };
    assert!(
        !error.contains("without TLS support"),
        "sqlx was built without TLS: {error}"
    );
    assert!(
        error.contains("does not support TLS"),
        "expected the server to refuse TLS, got: {error}"
    );
}
