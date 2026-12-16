// SPDX-License-Identifier: AGPL-3.0-only
//! Live change notices. A notice says that something committed in a pool and
//! carries a counter only; the device reads what changed through the record and
//! chain routes, so the stream never needs content or keys.
//!
//! Every committed record write and membership change calls [`Hub::publish`]
//! after its transaction commits. A notice sent before the commit could make a
//! device pull before the data exists, and then nothing would wake it again.
//!
//! On SQLite the hub delivers in process. On Postgres `publish` sends a
//! `NOTIFY`, and each process's [`relay`] task delivers what it hears to its own
//! streams. Stream caps stay per process: each process admits its own streams.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;
use serde_json::{Value, json};
use sqlx::AnyPool;
use sqlx::postgres::PgListener;
use tokio::sync::broadcast;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::error::ApiError;

/// The Postgres channel every process listens on.
const CHANNEL: &str = "kodsync_events";

/// Proxies and clients drop an idle connection after a minute or so; a comment
/// every 25 seconds keeps it open without carrying anything.
pub const KEEP_ALIVE: Duration = Duration::from_secs(25);

/// How many notices a slow stream may fall behind before it is told to resync.
const BUFFER: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A record write committed; the pool's latest seq.
    Records(i64),
    /// A membership entry committed; its chain seq.
    Chain(i64),
    /// A device was removed (`Some`) or the pool was deleted (`None`).
    Gone(Option<String>),
    /// Notices may have been lost, so every stream must sync as if it had seen them.
    Resync,
}

/// Stream slot limits. Each is enforced on its own, so the first to fill refuses.
pub struct StreamCaps {
    pub total: usize,
    pub per_device: usize,
    pub per_pool: usize,
    /// Per address, or per /64 for IPv6.
    pub per_address: usize,
}

#[derive(Default)]
struct Open {
    senders: HashMap<String, broadcast::Sender<Notice>>,
    total: usize,
    per_device: HashMap<(String, String), usize>,
    per_pool: HashMap<String, usize>,
    per_address: HashMap<String, usize>,
}

/// Fan-out to this process's streams, one broadcast channel per pool.
pub struct Hub {
    open: Mutex<Open>,
    caps: StreamCaps,
    /// Postgres: `publish` goes through `NOTIFY` so every process hears it.
    relay: Option<AnyPool>,
}

impl Hub {
    pub fn new(caps: StreamCaps, relay: Option<AnyPool>) -> Self {
        Self {
            open: Mutex::new(Open::default()),
            caps,
            relay,
        }
    }

    /// The single point where a committed change becomes a notice. Call it
    /// after the commit. A failed `NOTIFY` falls back to this process, so its
    /// own streams still hear the change.
    pub async fn publish(&self, pool_id: &str, notice: Notice) {
        let Some(db) = &self.relay else {
            return self.deliver(pool_id, &notice);
        };
        let sent = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(CHANNEL)
            .bind(to_wire(pool_id, &notice).to_string())
            .execute(db)
            .await;
        if let Err(cause) = sent {
            tracing::warn!(?cause, "live notice not relayed; delivering locally");
            self.deliver(pool_id, &notice);
        }
    }

    /// Hands a notice to this process's open streams of the pool.
    fn deliver(&self, pool_id: &str, notice: &Notice) {
        let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = open.senders.get(pool_id) {
            // No receiver left is fine: nobody was listening.
            let _ = tx.send(notice.clone());
        }
    }

    /// Tells every open stream to resync. Used when the relay loses its
    /// connection, since notices sent meanwhile are gone.
    fn resync_all(&self) {
        let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        for tx in open.senders.values() {
            let _ = tx.send(Notice::Resync);
        }
    }

    /// Refuses with `server_busy` past any cap in `caps`. `source` is the
    /// caller's address bucket. The device, pool and source caps keep one device,
    /// one pool or one address from holding every slot.
    pub fn open(
        self: &Arc<Self>,
        pool_id: &str,
        device_id: &str,
        source: &str,
    ) -> Result<Watch, ApiError> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        let key = (pool_id.to_owned(), device_id.to_owned());
        let mine = open.per_device.get(&key).copied().unwrap_or(0);
        let pool = open.per_pool.get(pool_id).copied().unwrap_or(0);
        let theirs = open.per_address.get(source).copied().unwrap_or(0);
        if open.total >= self.caps.total
            || mine >= self.caps.per_device
            || pool >= self.caps.per_pool
            || theirs >= self.caps.per_address
        {
            return Err(ApiError::server_busy(crate::protocol::BUSY_RETRY_SECS));
        }
        open.total += 1;
        *open.per_device.entry(key).or_default() += 1;
        *open.per_pool.entry(pool_id.to_owned()).or_default() += 1;
        *open.per_address.entry(source.to_owned()).or_default() += 1;
        let rx = open
            .senders
            .entry(pool_id.to_owned())
            .or_insert_with(|| broadcast::channel(BUFFER).0)
            .subscribe();
        Ok(Watch {
            hub: Arc::clone(self),
            pool_id: pool_id.to_owned(),
            device_id: device_id.to_owned(),
            source: source.to_owned(),
            rx,
        })
    }
}

fn to_wire(pool_id: &str, notice: &Notice) -> Value {
    match notice {
        Notice::Records(seq) => json!({ "pool": pool_id, "records": seq }),
        Notice::Chain(seq) => json!({ "pool": pool_id, "chain": seq }),
        Notice::Gone(device) => json!({ "pool": pool_id, "gone": device }),
        Notice::Resync => json!({ "pool": pool_id, "resync": true }),
    }
}

fn from_wire(text: &str) -> Option<(String, Notice)> {
    let value: Value = serde_json::from_str(text).ok()?;
    let pool = value.get("pool")?.as_str()?.to_owned();
    let notice = if let Some(seq) = value.get("records") {
        Notice::Records(seq.as_i64()?)
    } else if let Some(seq) = value.get("chain") {
        Notice::Chain(seq.as_i64()?)
    } else if let Some(device) = value.get("gone") {
        Notice::Gone(device.as_str().map(str::to_owned))
    } else {
        Notice::Resync
    };
    Some((pool, notice))
}

/// Carries Postgres notices into this process, for as long as the process
/// runs. A lost connection resyncs every stream, before and after the
/// reconnect: notices sent while the listener was away are not replayed.
/// `recv` would hide a silent reconnect, so this uses `try_recv`, which reports it.
pub async fn relay(url: String, hub: std::sync::Arc<Hub>, mut ready: Option<oneshot::Sender<()>>) {
    loop {
        match PgListener::connect(&url).await {
            Ok(mut listener) => {
                if let Err(cause) = listener.listen(CHANNEL).await {
                    tracing::warn!(?cause, "live notice relay could not listen");
                } else {
                    hub.resync_all();
                    if let Some(tx) = ready.take() {
                        let _ = tx.send(());
                    }
                    loop {
                        match listener.try_recv().await {
                            Ok(Some(note)) => {
                                if let Some((pool, notice)) = from_wire(note.payload()) {
                                    hub.deliver(&pool, &notice);
                                }
                            }
                            // The listener reconnected itself, so notices sent in the gap are gone.
                            Ok(None) => hub.resync_all(),
                            Err(cause) => {
                                tracing::warn!(?cause, "live notice relay lost its connection");
                                break;
                            }
                        }
                    }
                }
            }
            Err(cause) => tracing::warn!(?cause, "live notice relay cannot connect"),
        }
        hub.resync_all();
        tokio::time::sleep(RELAY_RETRY).await;
    }
}

/// Starts the relay for this process when the backend is shared. Call once per
/// `AppState`, from the runtime that serves it.
///
/// Returns once the relay listens, so no notice sent after this returns can be
/// missed. A relay that cannot connect yet keeps retrying; this gives up waiting
/// after a few seconds and lets the server start.
pub async fn spawn_relay(state: &crate::AppState) {
    if state.backend != crate::db::Backend::Postgres {
        return;
    }
    let (ready_tx, ready_rx) = oneshot::channel();
    tokio::spawn(relay(
        state.config.database_url.clone(),
        state.hub.clone(),
        Some(ready_tx),
    ));
    if tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .is_err()
    {
        tracing::warn!("live notice relay is not listening yet");
    }
}

/// Pause before the relay reconnects.
const RELAY_RETRY: Duration = Duration::from_secs(1);

/// One open stream. Dropping it frees its slots and, when it was the pool's
/// last listener, the pool's channel.
pub struct Watch {
    hub: Arc<Hub>,
    pool_id: String,
    device_id: String,
    source: String,
    rx: broadcast::Receiver<Notice>,
}

/// Decrements `key` in `counts`, dropping the entry at zero.
fn release<K: std::hash::Hash + Eq + Clone>(counts: &mut HashMap<K, usize>, key: &K) {
    match counts.get_mut(key) {
        Some(n) if *n > 1 => *n -= 1,
        _ => {
            counts.remove(key);
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let mut open = self.hub.open.lock().unwrap_or_else(|e| e.into_inner());
        release(
            &mut open.per_device,
            &(self.pool_id.clone(), self.device_id.clone()),
        );
        release(&mut open.per_pool, &self.pool_id);
        release(&mut open.per_address, &self.source);
        open.total -= 1;
        // This stream's own receiver is still counted here; fields drop after this body.
        if open
            .senders
            .get(&self.pool_id)
            .is_some_and(|tx| tx.receiver_count() <= 1)
        {
            open.senders.remove(&self.pool_id);
        }
    }
}

/// The SSE body. It ends when the device is removed, the pool is deleted, the
/// session reaches `deadline`, or the session is deleted (a rekey ends the
/// device's other sessions); the client then reconnects, and that reconnect is
/// refused if the device lost its place.
pub fn stream(
    watch: Watch,
    deadline: Instant,
    db: AnyPool,
    token_hash: Vec<u8>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let frames = futures_util::stream::unfold(watch, move |mut watch| {
        let (db, token_hash) = (db.clone(), token_hash.clone());
        async move {
            loop {
                let next = tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => return None,
                    next = watch.rx.recv() => next,
                };
                // Notices follow the commit that ends a session, so the check after
                // each one finds the session gone. A failed check ends the stream.
                let live: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE token_hash = $1")
                        .bind(&token_hash)
                        .fetch_one(&db)
                        .await
                        .unwrap_or(0);
                if live == 0 {
                    return None;
                }
                let payload: Value = match next {
                    Ok(Notice::Records(seq)) => json!({ "seq": seq }),
                    Ok(Notice::Chain(seq)) => json!({ "chain": seq }),
                    Ok(Notice::Gone(None)) => return None,
                    Ok(Notice::Gone(Some(_))) => continue,
                    // Notices were dropped; the client must sync as if it had seen them all.
                    // The hub holds the sender while this watch counts as a receiver, so
                    // the channel cannot close under a live stream; a lag is the only error.
                    Ok(Notice::Resync) | Err(_) => json!({ "resync": true }),
                };
                let event = Event::default().data(payload.to_string());
                return Some((Ok(event), watch));
            }
        }
    });
    Sse::new(frames).keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub(per_pool: usize, per_address: usize) -> Arc<Hub> {
        Arc::new(Hub::new(
            StreamCaps {
                total: 100,
                per_device: 10,
                per_pool,
                per_address,
            },
            None,
        ))
    }

    #[test]
    fn one_address_cannot_hold_every_stream_slot() {
        let hub = hub(100, 2);
        let _a = hub
            .open("p1", "d1", "src-a")
            .unwrap_or_else(|_| panic!("first stream"));
        let _b = hub
            .open("p2", "d2", "src-a")
            .unwrap_or_else(|_| panic!("second stream"));
        assert!(
            hub.open("p3", "d3", "src-a").is_err(),
            "third from one address"
        );
        assert!(
            hub.open("p3", "d3", "src-b").is_ok(),
            "another address still streams"
        );
    }

    #[test]
    fn one_pool_cannot_hold_every_stream_slot() {
        let hub = hub(2, 100);
        let _a = hub
            .open("p1", "d1", "src-a")
            .unwrap_or_else(|_| panic!("first stream"));
        let _b = hub
            .open("p1", "d2", "src-b")
            .unwrap_or_else(|_| panic!("second stream"));
        assert!(hub.open("p1", "d3", "src-c").is_err(), "third in one pool");
        assert!(
            hub.open("p2", "d4", "src-c").is_ok(),
            "another pool still streams"
        );
    }

    #[test]
    fn a_closed_stream_frees_its_address_and_pool_slots() {
        let hub = hub(1, 1);
        let open = hub
            .open("p1", "d1", "src-a")
            .unwrap_or_else(|_| panic!("first stream"));
        assert!(hub.open("p1", "d2", "src-a").is_err());
        drop(open);
        assert!(hub.open("p1", "d2", "src-a").is_ok());
    }

    #[test]
    fn every_notice_survives_the_wire() {
        for notice in [
            Notice::Records(7),
            Notice::Chain(3),
            Notice::Gone(Some("d1".into())),
            Notice::Gone(None),
            Notice::Resync,
        ] {
            let text = to_wire("p1", &notice).to_string();
            assert_eq!(from_wire(&text), Some(("p1".to_owned(), notice)));
        }
    }

    #[test]
    fn a_malformed_notice_is_dropped_and_a_bare_one_resyncs() {
        assert_eq!(from_wire("not json"), None);
        assert_eq!(from_wire(r#"{"records":1}"#), None, "no pool");
        assert_eq!(from_wire(r#"{"pool":"p1","records":"x"}"#), None);
        assert_eq!(
            from_wire(r#"{"pool":"p1"}"#),
            Some(("p1".to_owned(), Notice::Resync))
        );
    }

    #[test]
    fn resync_all_tells_every_open_stream() {
        let hub = hub(100, 100);
        let mut a = hub
            .open("p1", "d1", "src-a")
            .unwrap_or_else(|_| panic!("first stream"));
        let mut b = hub
            .open("p2", "d2", "src-b")
            .unwrap_or_else(|_| panic!("second stream"));
        hub.resync_all();
        assert_eq!(a.rx.try_recv(), Ok(Notice::Resync));
        assert_eq!(b.rx.try_recv(), Ok(Notice::Resync));
    }

    #[tokio::test]
    async fn a_failed_notify_still_reaches_this_process() {
        sqlx::any::install_default_drivers();
        let db = sqlx::AnyPool::connect("sqlite::memory:").await.unwrap();
        db.close().await;
        let hub = Arc::new(Hub::new(
            StreamCaps {
                total: 100,
                per_device: 10,
                per_pool: 100,
                per_address: 100,
            },
            Some(db),
        ));
        let mut watch = hub
            .open("p1", "d1", "src-a")
            .unwrap_or_else(|_| panic!("stream"));
        hub.publish("p1", Notice::Records(5)).await;
        assert_eq!(watch.rx.try_recv(), Ok(Notice::Records(5)));
    }

    #[tokio::test]
    async fn a_relay_that_cannot_connect_never_reports_ready() {
        let (ready_tx, mut ready_rx) = oneshot::channel();
        let hub = hub(100, 100);
        let mut watch = hub
            .open("p1", "d1", "src-a")
            .unwrap_or_else(|_| panic!("stream"));
        let task = tokio::spawn(relay("not a url".to_owned(), hub, Some(ready_tx)));
        // A failed connect resyncs the streams, so this also waits for the failure itself.
        let told = tokio::time::timeout(Duration::from_secs(10), watch.rx.recv()).await;
        task.abort();
        assert_eq!(told.unwrap().unwrap(), Notice::Resync);
        assert!(ready_rx.try_recv().is_err(), "the relay is not listening");
    }
}
