// SPDX-License-Identifier: AGPL-3.0-only
//! The relay route: `GET /v1/relay/{token}?role=listen|dial`, a WebSocket
//! upgrade. See `relay.rs` for the pairing.

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::Deserialize;

use crate::error::ApiError;
use crate::protocol::{RELAY_MAX_MESSAGE_BYTES, RELAY_TOKEN_BYTES};
use crate::ratelimit::{Admit, ClientIp, RelayConnect, site_key};
use crate::relay::serve_listener;
use crate::state::AppState;
use crate::wire::decode_exact;

#[derive(Deserialize)]
pub struct RelayQuery {
    role: String,
}

pub async fn connect(
    State(state): State<AppState>,
    _gate: Admit<RelayConnect>,
    ClientIp(ip): ClientIp,
    Path(token): Path<String>,
    Query(query): Query<RelayQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    decode_exact::<RELAY_TOKEN_BYTES>("token", &token)?;
    let relay = state.relay.clone();
    // The per-address share is a site share (IPv6: /48), so a site cannot take
    // more waiting listeners by moving between its /64s.
    let site = site_key(&ip);
    let upgrade = upgrade
        .max_message_size(RELAY_MAX_MESSAGE_BYTES)
        .max_frame_size(RELAY_MAX_MESSAGE_BYTES);
    match query.role.as_str() {
        "listen" => {
            let (unlisten, rx, slot) = relay.listen(&token, &site)?;
            Ok(upgrade.on_upgrade(move |socket| serve_listener(unlisten, rx, slot, socket)))
        }
        "dial" => {
            let (tx, slot, permit) = relay.claim(&token, &site)?;
            Ok(upgrade.on_upgrade(move |socket| async move {
                // A listener that gave up has dropped its end. The socket
                // then drops here, and the dialer sees the connection close.
                let _ = tx.send((socket, slot, permit));
            }))
        }
        _ => Err(ApiError::invalid("role", "use listen or dial")),
    }
}
