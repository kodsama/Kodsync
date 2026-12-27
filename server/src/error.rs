// SPDX-License-Identifier: AGPL-3.0-only
//! One JSON error shape with stable codes. Clients branch on `code`.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header::RETRY_AFTER};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    /// Extra fields beside `code` and `message`, such as `field` or `currentEpoch`.
    pub details: Map<String, Value>,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: Map::new(),
            retry_after: None,
        }
    }

    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_owned(), value.into());
        self
    }

    pub fn invalid(field: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message).with("field", field)
    }

    pub fn token_invalid() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "token_invalid",
            "The session token is unknown or expired. Sign a new challenge.",
        )
    }

    pub fn challenge_invalid() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "challenge_invalid",
            "The challenge is unknown, used or expired.",
        )
    }

    pub fn signature_invalid() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "signature_invalid",
            "The signature does not verify.",
        )
    }

    pub fn pool_mismatch() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "pool_mismatch",
            "The token belongs to another pool.",
        )
    }

    /// No entitlement keys and open creation is off. No token can help, so the
    /// client must not offer one.
    pub fn pool_creation_closed() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "pool_creation_closed",
            "Pool creation is closed on this server.",
        )
    }

    pub fn pool_not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "pool_not_found", "No such pool.")
    }

    pub fn offer_gone() -> Self {
        Self::new(
            StatusCode::GONE,
            "offer_gone",
            "The offer is unknown, expired or already collected.",
        )
    }

    /// The pool's byte budget is spent. Records, blobs and epoch material share it.
    pub fn pool_quota(limit: i64) -> Self {
        Self::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "quota_exceeded",
            "The pool's byte or record limit is reached.",
        )
        .with("limit", limit)
    }

    /// The offers' byte limit, the server's or an address's share of it, is reached.
    pub fn offer_quota(limit: i64) -> Self {
        Self::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "quota_exceeded",
            "The offers' byte limit is reached.",
        )
        .with("limit", limit)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn device_removed() -> Self {
        Self::new(
            StatusCode::GONE,
            "device_removed",
            "This device was removed from the pool. Forget the pool's keys.",
        )
    }

    /// The pool was deleted by a member's delete entry. Its files stay readable
    /// and deletable until the sweep purges it, but nothing new is stored.
    pub fn pool_deleted() -> Self {
        Self::new(
            StatusCode::GONE,
            "pool_deleted",
            "This pool was deleted. Its files can be read and removed, and nothing new is stored.",
        )
    }

    pub fn protocol_unsupported(pool_protocol: u16) -> Self {
        use crate::protocol::{PROTOCOL_MAX, PROTOCOL_MIN};
        Self::new(
            StatusCode::UPGRADE_REQUIRED,
            "protocol_unsupported",
            "This device's protocol range does not include what the pool needs. Update the app.",
        )
        .with("poolProtocol", pool_protocol)
        .with("serverMin", PROTOCOL_MIN)
        .with("serverMax", PROTOCOL_MAX)
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        let mut error = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Wait and try again.",
        );
        error.retry_after = Some(retry_after);
        error
    }

    /// A cap is reached. Nothing is wrong with the request, so it may be retried.
    pub fn server_busy(retry_after: u64) -> Self {
        let mut error = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_busy",
            "The server is busy. Wait and try again.",
        );
        error.retry_after = Some(retry_after);
        error
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "No such route.")
    }

    /// Logs the cause and returns a message that reveals nothing about it.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        tracing::error!(%cause, "internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "Something went wrong on the server.",
        )
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        if is_busy(&err) {
            return Self::server_busy(crate::protocol::BUSY_RETRY_SECS);
        }
        Self::internal(err)
    }
}

/// A full pool or a held SQLite write lock is load, not a fault, so the client
/// retries instead of reporting an error. SQLITE_BUSY is 5 and SQLITE_LOCKED is 6;
/// the low byte of an extended code keeps the primary code.
fn is_busy(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Database(db) => db
            .code()
            .and_then(|code| code.parse::<i32>().ok())
            .is_some_and(|code| matches!(code & 0xff, 5 | 6)),
        _ => false,
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut error = Map::new();
        error.insert("code".into(), json!(self.code));
        error.insert("message".into(), json!(self.message));
        error.extend(self.details);
        let mut response = (self.status, Json(json!({ "error": error }))).into_response();
        if let Some(secs) = self.retry_after {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::time::Duration;

    fn status_of(err: sqlx::Error) -> (StatusCode, &'static str) {
        let api = ApiError::from(err);
        (api.status, api.code)
    }

    #[test]
    fn a_full_pool_answers_server_busy() {
        assert_eq!(
            status_of(sqlx::Error::PoolTimedOut),
            (StatusCode::SERVICE_UNAVAILABLE, "server_busy")
        );
    }

    #[test]
    fn a_failure_that_is_not_from_the_database_stays_internal() {
        assert_eq!(
            status_of(sqlx::Error::RowNotFound),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal")
        );
    }

    #[tokio::test]
    async fn a_constraint_violation_stays_internal() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query("CREATE TABLE t (x INTEGER PRIMARY KEY)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO t VALUES (1)")
            .execute(&pool)
            .await
            .unwrap();
        let err = sqlx::query("INSERT INTO t VALUES (1)")
            .execute(&pool)
            .await
            .unwrap_err();
        assert_eq!(
            status_of(err),
            (StatusCode::INTERNAL_SERVER_ERROR, "internal")
        );
    }

    /// A write blocked by another connection's open transaction is SQLite's
    /// busy error. It is load, so the client retries.
    #[tokio::test]
    async fn a_write_blocked_by_another_connection_answers_server_busy() {
        let dir = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(dir.path().join("busy.db"))
            .create_if_missing(true)
            .busy_timeout(Duration::ZERO);
        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE t (x INTEGER)")
            .execute(&pool)
            .await
            .unwrap();
        let mut holder = pool.acquire().await.unwrap();
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let err = sqlx::query("INSERT INTO t VALUES (2)")
            .execute(&pool)
            .await
            .unwrap_err();
        sqlx::query("ROLLBACK").execute(&mut *holder).await.unwrap();
        assert_eq!(
            status_of(err),
            (StatusCode::SERVICE_UNAVAILABLE, "server_busy")
        );
    }
}
