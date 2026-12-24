// SPDX-License-Identifier: AGPL-3.0-only
//! Relay: pairs a listener and a dialer that name the same token, then copies
//! binary frames between them. The frames are a peer handshake the server
//! cannot read, so nothing is stored: a pairing lives in memory and ends with
//! its sockets.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use axum::http::StatusCode;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::error::ApiError;
use crate::protocol::{
    RELAY_MAX_BYTES, RELAY_MAX_SECS, RELAY_PER_ADDRESS, RELAY_WAIT_SECS, RELAY_WAITING_PER_PAIRING,
};

/// What a dialer hands its listener: the dialer's socket and its slot.
pub type Handoff = (WebSocket, Slot, OwnedSemaphorePermit);

struct Waiter {
    id: u64,
    tx: oneshot::Sender<Handoff>,
}

#[derive(Default)]
struct Open {
    waiting: HashMap<String, Waiter>,
    per_address: HashMap<String, usize>,
}

pub struct Relay {
    open: Mutex<Open>,
    pairings: Arc<Semaphore>,
    max_waiting: usize,
    next_id: AtomicU64,
}

impl Relay {
    pub fn new(max_pairings: usize) -> Self {
        Self {
            open: Mutex::default(),
            pairings: Arc::new(Semaphore::new(max_pairings)),
            max_waiting: max_pairings * RELAY_WAITING_PER_PAIRING,
            next_id: AtomicU64::new(0),
        }
    }

    /// One socket of `key`'s share. Refused past the per-address cap.
    fn slot(self: &Arc<Self>, key: &str) -> Result<Slot, ApiError> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let held = open.per_address.get(key).copied().unwrap_or(0);
        if held >= RELAY_PER_ADDRESS {
            return Err(ApiError::server_busy(crate::protocol::BUSY_RETRY_SECS));
        }
        *open.per_address.entry(key.to_owned()).or_default() += 1;
        Ok(Slot {
            relay: self.clone(),
            key: key.to_owned(),
        })
    }

    /// Registers a listener on `token`. The registration lasts until a dialer
    /// claims it, the wait ends, or the returned guard drops.
    pub fn listen(
        self: &Arc<Self>,
        token: &str,
        key: &str,
    ) -> Result<(Unlisten, oneshot::Receiver<Handoff>, Slot), ApiError> {
        let slot = self.slot(key)?;
        let (tx, rx) = oneshot::channel();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.waiting.contains_key(token) {
            return Err(ApiError::conflict(
                "already_listening",
                "A listener already waits on this token.",
            ));
        }
        if open.waiting.len() >= self.max_waiting {
            return Err(ApiError::server_busy(crate::protocol::BUSY_RETRY_SECS));
        }
        open.waiting.insert(token.to_owned(), Waiter { id, tx });
        let guard = Unlisten {
            relay: self.clone(),
            token: token.to_owned(),
            id,
        };
        Ok((guard, rx, slot))
    }

    /// Takes the listener waiting on `token`, for a dialer that will pair with
    /// it. Refused when no listener waits, or when no pairing permit is free.
    /// The permit is taken before the dialer upgrades, so a refused dialer gets
    /// a status rather than a socket that is closed without a reason.
    pub fn claim(
        self: &Arc<Self>,
        token: &str,
        key: &str,
    ) -> Result<(oneshot::Sender<Handoff>, Slot, OwnedSemaphorePermit), ApiError> {
        let slot = self.slot(key)?;
        let permit = self
            .pairings
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError::server_busy(crate::protocol::BUSY_RETRY_SECS))?;
        let waiter = self
            .open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waiting
            .remove(token)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_listening",
                    "No listener waits on this token.",
                )
            })?;
        Ok((waiter.tx, slot, permit))
    }
}

/// Frees one socket of an address's share when it drops.
pub struct Slot {
    relay: Arc<Relay>,
    key: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.relay.open.lock().unwrap_or_else(|e| e.into_inner());
        let held = open
            .per_address
            .get(&self.key)
            .copied()
            .unwrap_or(0)
            .saturating_sub(1);
        open.per_address.insert(self.key.clone(), held);
        if held == 0 {
            open.per_address.remove(&self.key);
        }
    }
}

/// Removes a listener's registration when it drops, unless a dialer already
/// took it. Dropping it also covers a listener whose upgrade never completed.
pub struct Unlisten {
    relay: Arc<Relay>,
    token: String,
    id: u64,
}

impl Drop for Unlisten {
    fn drop(&mut self) {
        let mut open = self.relay.open.lock().unwrap_or_else(|e| e.into_inner());
        let ours = open
            .waiting
            .get(&self.token)
            .is_some_and(|w| w.id == self.id);
        if ours {
            open.waiting.remove(&self.token);
        }
    }
}

/// Runs a listener's side: waits for a dialer, then pairs the two sockets.
/// A listener that is never paired is closed when the wait ends.
pub async fn serve_listener(
    unlisten: Unlisten,
    rx: oneshot::Receiver<Handoff>,
    slot: Slot,
    mut socket: WebSocket,
) {
    // A listener sends nothing before its pairing, so any message or close
    // from it ends the wait: the listener has left.
    let waited = tokio::select! {
        waited = tokio::time::timeout(Duration::from_secs(RELAY_WAIT_SECS), rx) => waited,
        _ = socket.recv() => return,
    };
    drop(unlisten);
    let Ok(Ok((dialer, dialer_slot, permit))) = waited else {
        return;
    };
    pipe(socket, dialer, permit).await;
    drop((slot, dialer_slot));
}

/// Copies frames both ways until either side ends, the byte cap is passed, or
/// the duration cap ends the pairing.
async fn pipe(a: WebSocket, b: WebSocket, _permit: OwnedSemaphorePermit) {
    let moved = Arc::new(AtomicU64::new(0));
    let (a_tx, a_rx) = a.split();
    let (b_tx, b_rx) = b.split();
    let up = copy(a_rx, b_tx, moved.clone());
    let down = copy(b_rx, a_tx, moved);
    let _ = tokio::time::timeout(Duration::from_secs(RELAY_MAX_SECS), async {
        tokio::select! {
            () = up => {}
            () = down => {}
        }
    })
    .await;
}

/// Public so the fuzz target drives the frame loop over in-memory streams.
pub async fn copy<R, W>(mut from: R, mut to: W, moved: Arc<AtomicU64>)
where
    R: Stream<Item = Result<Message, axum::Error>> + Unpin,
    W: Sink<Message> + Unpin,
{
    while let Some(Ok(message)) = from.next().await {
        match message {
            Message::Binary(bytes) => {
                let len = bytes.len() as u64;
                if moved.fetch_add(len, Ordering::Relaxed) + len > RELAY_MAX_BYTES {
                    break;
                }
                if to.send(Message::Binary(bytes)).await.is_err() {
                    break;
                }
            }
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Text(_) | Message::Close(_) => break,
        }
    }
    let _ = to.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_poisoned_by_a_panic_does_not_stop_pairing() {
        let relay = Arc::new(Relay::new(1));
        let poisoner = relay.clone();
        let panicked = std::thread::spawn(move || {
            let _held = poisoner.open.lock().unwrap();
            panic!("a request panicked while it held the relay lock");
        })
        .join();
        assert!(panicked.is_err());
        let (_listening, _handoff, _slot) = relay.listen("token", "203.0.113.1").expect("listen");
        assert!(relay.claim("token", "203.0.113.2").is_ok());
    }

    #[tokio::test]
    async fn a_frame_the_peer_refuses_ends_the_copy_before_the_next_frame_is_read() {
        let mut from = futures_util::stream::iter(vec![
            Ok::<Message, axum::Error>(Message::Binary(vec![1; 4].into())),
            Ok(Message::Binary(vec![2; 4].into())),
        ]);
        let refusing = futures_util::sink::unfold((), |(), _: Message| async {
            Err::<(), _>(std::io::Error::other("the peer closed"))
        });
        copy(&mut from, Box::pin(refusing), Arc::new(AtomicU64::new(0))).await;
        match from.next().await {
            Some(Ok(Message::Binary(bytes))) => assert_eq!(bytes.as_ref(), [2; 4]),
            other => panic!("the second frame was read past a refused one: {other:?}"),
        }
    }
}
