// SPDX-License-Identifier: AGPL-3.0-only
//! The live change stream: `GET /v1/pools/{poolId}/events`.

use std::time::Duration;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::events;
use crate::ratelimit::ClientIp;
use crate::state::AppState;

pub async fn watch(
    State(state): State<AppState>,
    auth: Auth,
    ClientIp(ip): ClientIp,
    Path(pool_id): Path<String>,
) -> Result<Response, ApiError> {
    auth.for_pool(&pool_id)?;
    auth.require_protocol_range()?;
    // Subscribe before checking the device again: a removal commits, then
    // publishes. If the check passes, the removal's notice comes after the
    // subscription and reaches this stream.
    let watch = state
        .hub
        .open(&auth.pool_id, &auth.device_id, &state.site_of(&ip))?;
    auth.recheck(&mut *state.db.acquire().await?).await?;
    let ttl = u64::try_from(auth.expires_at - crate::now()).unwrap_or(0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(ttl);
    Ok(events::stream(watch, deadline, state.db.clone(), auth.token_hash.clone()).into_response())
}
