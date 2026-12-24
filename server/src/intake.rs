// SPDX-License-Identifier: AGPL-3.0-only
//! Request intake. A body is read to its end before the request takes one of
//! the `max_concurrency` slots, so a stalled upload holds bytes, not a slot.
//! Each byte is counted against one budget as it arrives, so a stalled upload
//! holds only what it sent, and a flood of uploads gets `server_busy` instead
//! of exhausting memory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::CONTENT_LENGTH;
use axum::http::request::Parts;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use http_body::Body as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::ApiError;
use crate::feed::SEGMENT_MAX_BYTES;
use crate::ratelimit::ClientIp;
use crate::state::AppState;

/// The largest body every other route takes. Past it the route refuses with 413.
pub const JSON_LIMIT: usize = 1024 * 1024;

/// How long a body may take to arrive. A slower client is cut off.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn admit(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let ClientIp(client) = ClientIp::from_request_parts(&mut parts, &state)
        .await
        .unwrap_or_else(|never| match never {});
    let mut hold = Hold::new(
        Arc::clone(&state.body_bytes),
        Arc::clone(&state.body_holds),
        state.site_of(&client),
        state.config.max_body_bytes_per_address,
    );
    let (limit, too_large) = read_limit(&parts);
    let expected = declared_length(&parts, &body);
    // A body that declares itself too large is refused now. Reading it up to the
    // limit would hold budget until the read timeout for a body that is refused anyway.
    if expected.is_some_and(|n| n > limit) {
        return too_large.into_response();
    }
    let bytes = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        read_body(&mut hold, body, limit, expected),
    )
    .await
    {
        Err(_) => return crate::routes::request_timeout(),
        Ok(Err(Refused::Busy)) => return ApiError::server_busy(1).into_response(),
        Ok(Err(Refused::Invalid)) => {
            return ApiError::invalid("body", "The request body is not valid for this route.")
                .into_response();
        }
        Ok(Ok(bytes)) => bytes,
    };
    let Ok(slot) = state.inflight.clone().try_acquire_owned() else {
        return ApiError::server_busy(1).into_response();
    };
    let response = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    // The slot stays with the body until it is sent, so a response that waits on
    // a slow reader holds memory only while it is still in use.
    let (head, body) = response.into_parts();
    let sent = body.into_data_stream().map(move |chunk| {
        let _held = &slot;
        chunk
    });
    Response::from_parts(head, Body::from_stream(sent))
}

/// The most a route reads, and the refusal for a body past it: a pool file
/// takes its own limit and code, every other route the JSON limit.
fn read_limit(parts: &Parts) -> (usize, ApiError) {
    let segments: Vec<&str> = parts.uri.path().split('/').collect();
    let is_file = segments.len() > 5 && segments[2] == "pools" && segments[4] == "files";
    if parts.method == Method::PUT && is_file {
        (
            SEGMENT_MAX_BYTES,
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "file_too_large",
                "A pool file is at most 8 MiB.",
            ),
        )
    } else {
        (
            JSON_LIMIT,
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "The request body is larger than this route takes.",
            ),
        )
    }
}

/// The length the request declares, else what the body reports. `None` for a
/// chunked body of unknown length.
fn declared_length(parts: &Parts, body: &Body) -> Option<usize> {
    parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .or_else(|| {
            body.size_hint()
                .upper()
                .and_then(|n| usize::try_from(n).ok())
        })
}

#[derive(Debug, PartialEq)]
enum Refused {
    /// The budget, or the client's share of it, has no room.
    Busy,
    /// The body is longer than it declared, or the stream failed.
    Invalid,
}

/// Reads the body as it arrives, holding budget for each byte taken. Stops one
/// byte past `limit`, so the route sees an oversized body and refuses it with
/// its own error.
async fn read_body(
    hold: &mut Hold,
    body: Body,
    limit: usize,
    expected: Option<usize>,
) -> Result<Bytes, Refused> {
    let cap = limit + 1;
    let mut frames = body.into_data_stream();
    let mut buf = Vec::new();
    while let Some(frame) = frames.next().await {
        let chunk = frame.map_err(|_| Refused::Invalid)?;
        if expected.is_some_and(|n| buf.len() + chunk.len() > n) {
            return Err(Refused::Invalid);
        }
        // The byte past the limit is not held. It only tells the route the body is
        // oversized. Holding it could answer an oversized body with server_busy,
        // which asks the client to retry, and a retry cannot make the body smaller.
        let within = chunk.len().min(limit - buf.len());
        hold.take(within)?;
        let take = chunk.len().min(cap - buf.len());
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() == cap {
            break;
        }
    }
    Ok(Bytes::from(buf))
}

/// Body bytes one request holds, released when the hold drops. Bytes are taken
/// as they arrive, so a stalled body holds only the bytes it has sent.
struct Hold {
    budget: Arc<Semaphore>,
    holds: Arc<Mutex<HashMap<String, usize>>>,
    client: String,
    per_address: usize,
    bytes: usize,
    permits: Vec<OwnedSemaphorePermit>,
}

impl Hold {
    fn new(
        budget: Arc<Semaphore>,
        holds: Arc<Mutex<HashMap<String, usize>>>,
        client: String,
        per_address: usize,
    ) -> Self {
        Self {
            budget,
            holds,
            client,
            per_address,
            bytes: 0,
            permits: Vec::new(),
        }
    }

    /// Takes `bytes` more. Past the budget, or past the client's share of it,
    /// the take is refused and nothing is held for it.
    fn take(&mut self, bytes: usize) -> Result<(), Refused> {
        if bytes == 0 {
            return Ok(());
        }
        let mut holds = self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        let held = holds.get(&self.client).copied().unwrap_or(0);
        if held + bytes > self.per_address {
            return Err(Refused::Busy);
        }
        let permit = self
            .budget
            .clone()
            .try_acquire_many_owned(u32::try_from(bytes).unwrap_or(u32::MAX))
            .map_err(|_| Refused::Busy)?;
        *holds.entry(self.client.clone()).or_default() += bytes;
        self.bytes += bytes;
        self.permits.push(permit);
        Ok(())
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut holds = self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        let held = holds
            .get(&self.client)
            .copied()
            .unwrap_or(0)
            .saturating_sub(self.bytes);
        holds.insert(self.client.clone(), held);
        if held == 0 {
            holds.remove(&self.client);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;
    use std::io;

    fn hold(budget: usize, per_address: usize) -> Hold {
        Hold::new(
            Arc::new(Semaphore::new(budget)),
            Arc::default(),
            "203.0.113.1".to_owned(),
            per_address,
        )
    }

    fn chunks(parts: Vec<Result<Bytes, io::Error>>) -> Body {
        Body::from_stream(stream::iter(parts))
    }

    #[tokio::test]
    async fn a_body_is_read_whole_under_the_limit() {
        let mut held = hold(1024, 1024);
        let body = chunks(vec![
            Ok(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"cd")),
        ]);
        let read = read_body(&mut held, body, 10, None).await;
        assert_eq!(read.unwrap(), "abcd");
    }

    /// A route past its limit gets one byte more than the limit, so it can
    /// refuse, and no more than that is buffered.
    #[tokio::test]
    async fn a_body_past_the_limit_is_cut_one_byte_past_it() {
        let mut held = hold(1024, 1024);
        let body = chunks(vec![Ok(Bytes::from_static(b"abcdefgh"))]);
        let read = read_body(&mut held, body, 4, None).await.unwrap();
        assert_eq!(read, "abcde");
    }

    #[tokio::test]
    async fn a_body_longer_than_it_declared_is_refused() {
        let mut held = hold(1024, 1024);
        let body = chunks(vec![Ok(Bytes::from_static(b"abcdef"))]);
        let read = read_body(&mut held, body, 10, Some(2)).await;
        assert_eq!(read, Err(Refused::Invalid));
    }

    #[tokio::test]
    async fn a_body_error_mid_stream_fails_the_read() {
        let mut held = hold(1024, 1024);
        let broken = chunks(vec![Err(io::Error::other("connection reset"))]);
        let read = read_body(&mut held, broken, 10, None).await;
        assert_eq!(read, Err(Refused::Invalid));
    }

    /// A take past the budget is refused, and the bytes already taken stay
    /// held until the hold drops.
    #[tokio::test]
    async fn a_take_past_the_budget_is_busy_and_keeps_what_it_held() {
        let budget = Arc::new(Semaphore::new(5));
        let mut held = Hold::new(Arc::clone(&budget), Arc::default(), "a".into(), 100);
        let body = chunks(vec![
            Ok(Bytes::from_static(b"abc")),
            Ok(Bytes::from_static(b"defg")),
        ]);
        assert_eq!(
            read_body(&mut held, body, 10, None).await,
            Err(Refused::Busy)
        );
        assert_eq!(budget.available_permits(), 2);
        drop(held);
        assert_eq!(budget.available_permits(), 5);
    }

    #[tokio::test]
    async fn a_client_past_its_share_is_busy_before_the_budget_is_spent() {
        let budget = Arc::new(Semaphore::new(100));
        let holds: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let mut first = Hold::new(Arc::clone(&budget), Arc::clone(&holds), "a".into(), 4);
        first.take(3).unwrap();
        let mut second = Hold::new(Arc::clone(&budget), Arc::clone(&holds), "a".into(), 4);
        assert_eq!(second.take(2), Err(Refused::Busy));
        assert_eq!(budget.available_permits(), 97);
        drop(first);
        assert!(holds.lock().unwrap().is_empty());
    }

    #[test]
    fn a_client_keeps_its_share_while_one_of_its_holds_remains() {
        let budget = Arc::new(Semaphore::new(100));
        let holds: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let mut first = Hold::new(Arc::clone(&budget), Arc::clone(&holds), "a".into(), 4);
        first.take(3).unwrap();
        let mut second = Hold::new(Arc::clone(&budget), Arc::clone(&holds), "a".into(), 4);
        second.take(1).unwrap();
        drop(first);
        assert_eq!(holds.lock().unwrap().get("a"), Some(&1));
        let mut third = Hold::new(Arc::clone(&budget), Arc::clone(&holds), "a".into(), 4);
        assert_eq!(third.take(4), Err(Refused::Busy));
        third.take(3).unwrap();
    }
}
