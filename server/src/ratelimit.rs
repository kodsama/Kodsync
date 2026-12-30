// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed-window counters. One SQLite process keeps them in memory. Several
//! Postgres processes share them through the `rate_windows` table, so a limit
//! holds across the whole deployment.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use sqlx::AnyPool;

use crate::error::ApiError;
use crate::state::{AppState, Limits};
use crate::wire::b64u;

/// Keys kept at most. Past it the window that opened first is dropped, so a
/// flood of made-up keys cannot grow memory without bound.
const MAX_KEYS: usize = 50_000;

type HmacSha512 = Hmac<Sha512>;

/// Time since the Unix epoch, as the limiters read it. Tests inject their own
/// so a window cannot end while a test runs.
pub type Clock = Arc<dyn Fn() -> Duration + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
    })
}

/// Time since the first call, on the monotonic clock. Local windows count on
/// it, so a step of the wall clock cannot end or stretch a window.
pub fn monotonic_clock() -> Clock {
    static START: OnceLock<Instant> = OnceLock::new();
    Arc::new(|| START.get_or_init(Instant::now).elapsed())
}

struct Window {
    start: Duration,
    count: u32,
}

#[derive(Default)]
struct Table {
    windows: HashMap<String, Window>,
    /// Keys by the number of their window. A window opened later has a larger
    /// number, so the first entry is always the oldest window.
    order: BTreeMap<u64, String>,
    next_seq: u64,
}

impl Table {
    /// Drops windows that have run out. Only the front of `order` can be
    /// expired, so each call costs what it removes, not the table size.
    fn drop_expired(&mut self, now: Duration, window: Duration) {
        while let Some((seq, key)) = self.order.first_key_value().map(|(s, k)| (*s, k.clone())) {
            let expired = self
                .windows
                .get(&key)
                .is_none_or(|w| now.saturating_sub(w.start) >= window);
            if !expired {
                break;
            }
            self.order.remove(&seq);
            self.windows.remove(&key);
        }
    }
}

/// Where a shared limiter's counters live: the `rate_windows` rows of `name`.
/// Rows hold an HMAC of the client key, never the address itself.
struct Shared {
    db: AnyPool,
    name: &'static str,
    secret: Vec<u8>,
}

/// The bucket a client key is counted under. Keyed, so the rows alone name no
/// address. The secret lives in the same database (`server_secrets`): a full
/// copy of it lets anyone test a guessed address against the rows.
pub fn bucket_of(secret: &[u8], key: &str) -> String {
    let mut mac = <HmacSha512 as KeyInit>::new_from_slice(secret).expect("HMAC takes any key");
    mac.update(key.as_bytes());
    b64u(&mac.finalize().into_bytes())
}

pub struct RateLimiter {
    enabled: bool,
    limit: u32,
    max_keys: usize,
    window: Duration,
    /// The wall clock shared rows are dated by.
    clock: Clock,
    /// The clock local windows count on.
    timer: Clock,
    table: Mutex<Table>,
    shared: Option<Shared>,
}

/// One statement counts the request's `$5` units and returns the window's count
/// and start. A window that has run out restarts. So does one dated after `now`:
/// the wall clock stepped back since it opened, and it would otherwise refuse
/// until the clock caught up with it.
const SHARED_COUNT: &str = "INSERT INTO rate_windows (limiter, bucket, started_at, hits)
     VALUES ($1, $2, CAST($3 AS BIGINT), CAST($5 AS BIGINT))
     ON CONFLICT (limiter, bucket) DO UPDATE SET
       started_at = CASE WHEN rate_windows.started_at <= CAST($3 AS BIGINT) - CAST($4 AS BIGINT)
                           OR rate_windows.started_at > CAST($3 AS BIGINT)
                         THEN CAST($3 AS BIGINT) ELSE rate_windows.started_at END,
       hits = CASE WHEN rate_windows.started_at <= CAST($3 AS BIGINT) - CAST($4 AS BIGINT)
                        OR rate_windows.started_at > CAST($3 AS BIGINT)
                   THEN CAST($5 AS BIGINT) ELSE rate_windows.hits + CAST($5 AS BIGINT) END
     RETURNING hits, started_at";

impl RateLimiter {
    pub fn new(limit: u32, window: Duration) -> Self {
        Self {
            enabled: true,
            limit,
            max_keys: MAX_KEYS,
            window,
            clock: system_clock(),
            timer: monotonic_clock(),
            table: Mutex::new(Table::default()),
            shared: None,
        }
    }

    /// A limiter whose counters are shared by every process on `db`. `secret`
    /// keys the buckets, so it must be the same in every process.
    pub fn shared(
        name: &'static str,
        db: AnyPool,
        secret: Vec<u8>,
        limit: u32,
        window: Duration,
    ) -> Self {
        Self {
            shared: Some(Shared { db, name, secret }),
            ..Self::new(limit, window)
        }
    }

    /// Reads `clock` for both the shared rows and the local windows. Tests move
    /// time with it.
    pub fn with_clock(self, clock: Clock) -> Self {
        self.with_clocks(clock.clone(), clock)
    }

    pub fn with_clocks(mut self, clock: Clock, timer: Clock) -> Self {
        self.clock = clock;
        self.timer = timer;
        self
    }

    /// A limiter that admits everything.
    pub fn off(mut self) -> Self {
        self.enabled = false;
        self
    }

    /// Counts one request for `key`. Once the window is full it answers the
    /// whole seconds until the window ends, for `Retry-After`.
    ///
    /// Local counters cost O(log n) in the number of keys: expired windows leave
    /// from the front, and at the cap the oldest window is dropped. Nothing
    /// scans the table.
    pub async fn check(&self, key: &str) -> Result<(), ApiError> {
        self.check_n(key, 1).await
    }

    /// Counts `n` units of work for `key`, for a request whose work is `n`
    /// times one request's. Refused once the window cannot hold them all.
    pub async fn check_n(&self, key: &str, n: u32) -> Result<(), ApiError> {
        if !self.enabled {
            return Ok(());
        }
        match &self.shared {
            Some(shared) => self.check_shared(shared, key, n).await,
            None => self.check_local(key, n),
        }
    }

    async fn check_shared(&self, shared: &Shared, key: &str, n: u32) -> Result<(), ApiError> {
        let now = i64::try_from((self.clock)().as_secs()).unwrap_or(i64::MAX);
        let window = i64::try_from(self.window.as_secs()).unwrap_or(i64::MAX);
        let (hits, started_at): (i64, i64) = sqlx::query_as(SHARED_COUNT)
            .bind(shared.name)
            .bind(bucket_of(&shared.secret, key))
            .bind(now)
            .bind(window)
            .bind(i64::from(n))
            .fetch_one(&shared.db)
            .await?;
        if hits > i64::from(self.limit) {
            let left = (started_at + window - now).max(0);
            return Err(ApiError::rate_limited(u64::try_from(left).unwrap_or(0) + 1));
        }
        Ok(())
    }

    fn check_local(&self, key: &str, n: u32) -> Result<(), ApiError> {
        let Ok(mut table) = self.table.lock() else {
            return Err(ApiError::rate_limited(self.window.as_secs().max(1)));
        };
        let now = (self.timer)();
        table.drop_expired(now, self.window);
        if let Some(window) = table.windows.get_mut(key) {
            if window.count.saturating_add(n) > self.limit {
                let left = self.window.saturating_sub(now.saturating_sub(window.start));
                return Err(ApiError::rate_limited(left.as_secs() + 1));
            }
            window.count += n;
            return Ok(());
        }
        // More than a whole window holds: no later request could fit it either.
        if n > self.limit {
            return Err(ApiError::rate_limited(self.window.as_secs() + 1));
        }
        // Past the cap the oldest window goes, so a flood of made-up keys can
        // reset a victim's count. Accepted: each key still gets its own limit,
        // and the cap is far above the active keys of a real deployment.
        if table.windows.len() >= self.max_keys
            && let Some((_, oldest)) = table.order.pop_first()
        {
            table.windows.remove(&oldest);
        }
        let seq = table.next_seq;
        table.next_seq += 1;
        table.order.insert(seq, key.to_owned());
        table.windows.insert(
            key.to_owned(),
            Window {
                start: now,
                count: n,
            },
        );
        Ok(())
    }
}

/// The key a request is limited under: IPv4 by its address, IPv6 by its /64,
/// since one host normally owns a whole /64. A `ClientIp` read from
/// X-Forwarded-For is the last entry of the last header line, and only when
/// the config says a trusted proxy sets it. Anything that does not parse as an
/// address falls back to the socket address, so a client cannot choose its key
/// length or content.
pub fn client_key(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> String {
    match client_addr(trust_proxy, headers, peer) {
        Some(ip) => key_of(ip),
        None => "unknown".to_owned(),
    }
}

/// The address a request is from, as the server trusts it: the forwarded
/// entry when the proxy is trusted and sent one, else the socket address.
/// The entry is read only from a peer on loopback or a private network, where
/// a proxy sits: a client that reaches a public listener directly would
/// otherwise name a new address per request and escape every limit.
pub fn client_addr(trust_proxy: bool, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let forwarded = (trust_proxy && peer.is_none_or(is_proxy_addr))
        .then(|| {
            headers
                .get_all("x-forwarded-for")
                .iter()
                .next_back()
                .and_then(|line| line.to_str().ok())
                .and_then(|line| line.rsplit(',').next())
                .and_then(|entry| entry.trim().parse::<IpAddr>().ok())
        })
        .flatten();
    forwarded.or(peer)
}

/// Loopback, a private IPv4 range or an IPv6 unique local address: where a
/// proxy in front of the server connects from.
fn is_proxy_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback() || v4.is_private(),
            None => v6.is_loopback() || v6.is_unique_local(),
        },
    }
}

fn key_of(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// The key a per-source share is counted under: IPv6 by its /48, so one site
/// cannot take a share for each of its /64s. Rate limits stay per /64.
pub fn site_key(key: &str) -> String {
    match key
        .strip_suffix("/64")
        .and_then(|prefix| prefix.parse::<Ipv6Addr>().ok())
    {
        Some(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        None => key.to_owned(),
    }
}

/// The caller's limiter key, as read by `client_key`.
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(client_key(
            state.config.trust_proxy,
            &parts.headers,
            socket_peer(parts),
        )))
    }
}

/// The address and port a request is answered with, unkeyed: a rendezvous tells
/// the caller the endpoint it is seen from. The address is `None` only when no
/// socket address is known. The port is the socket's, so it is `None` whenever
/// the address came from a trusted proxy's header, which carries no port.
pub struct ObservedAddr(pub Option<IpAddr>, pub Option<u16>);

impl FromRequestParts<AppState> for ObservedAddr {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let socket = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        let forwarded = client_addr(state.config.trust_proxy, &parts.headers, None).is_some();
        let port = if forwarded {
            None
        } else {
            socket.map(|s| s.port())
        };
        let ip = client_addr(state.config.trust_proxy, &parts.headers, socket_peer(parts));
        Ok(Self(ip, port))
    }
}

fn socket_peer(parts: &Parts) -> Option<IpAddr> {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip())
}

/// Names the limiter an `Admit` extractor charges.
pub trait Bucket: 'static {
    fn limiter(limits: &Limits) -> &RateLimiter;
    /// A limiter that also counts the caller's whole site (IPv6: /48), checked
    /// after the caller's own budget. A site's /64s then share a larger budget
    /// without one /64 spending it: a refused attempt charges nothing here.
    fn site_limiter(_limits: &Limits) -> Option<&RateLimiter> {
        None
    }
    /// Counts the caller under its site (IPv6: /48), not its /64, so one site
    /// cannot make more attempts by moving between its /64s.
    const BY_SITE: bool = false;
}

macro_rules! buckets {
    ($($name:ident => $field:ident),* $(,)?) => {
        $(
            pub struct $name;
            impl Bucket for $name {
                fn limiter(limits: &Limits) -> &RateLimiter {
                    &limits.$field
                }
            }
        )*
    };
}

/// Pool creation counts per site: a /48 is one party, and a /64 is cheap to move to.
pub struct CreatePool;
impl Bucket for CreatePool {
    const BY_SITE: bool = true;
    fn limiter(limits: &Limits) -> &RateLimiter {
        &limits.create
    }
}

/// Relay connects count per site, as the relay's own share of waiting
/// listeners does.
pub struct RelayConnect;
impl Bucket for RelayConnect {
    const BY_SITE: bool = true;
    fn limiter(limits: &Limits) -> &RateLimiter {
        &limits.relay_connect
    }
}

pub struct CreatePoolDay;
impl Bucket for CreatePoolDay {
    const BY_SITE: bool = true;
    fn limiter(limits: &Limits) -> &RateLimiter {
        &limits.create_day
    }
}

/// Challenges count per /64 and per site: a /48 holds ten times a /64's budget
/// however many /64s it spreads over.
pub struct Challenges;
impl Bucket for Challenges {
    fn limiter(limits: &Limits) -> &RateLimiter {
        &limits.challenges
    }
    fn site_limiter(limits: &Limits) -> Option<&RateLimiter> {
        Some(&limits.challenges_site)
    }
}

/// Sign-ins count per /64 and per site, as challenges do.
pub struct Sessions;
impl Bucket for Sessions {
    fn limiter(limits: &Limits) -> &RateLimiter {
        &limits.sessions
    }
    fn site_limiter(limits: &Limits) -> Option<&RateLimiter> {
        Some(&limits.sessions_site)
    }
}

buckets! {
    OfferPut => offer_put,
    OfferGet => offer_get,
    KitGet => kit_get,
    RendezvousPut => rendezvous_put,
    RendezvousGet => rendezvous_get,
}

/// Charges the caller's address against a limiter. Extractors run in the order
/// of the handler's arguments, so put this before `Body`: a refused request is
/// answered without parsing its JSON. The intake layer has already buffered its
/// body, within a per-client memory budget and a size cap.
pub struct Admit<B>(PhantomData<B>);

impl<B: Bucket> FromRequestParts<AppState> for Admit<B> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state)
            .await
            .unwrap_or_else(|never| match never {});
        let site = site_key(&ip);
        let key = if B::BY_SITE { site.clone() } else { ip };
        B::limiter(&state.limits).check(&key).await?;
        if let Some(limiter) = B::site_limiter(&state.limits) {
            limiter.check(&site).await?;
        }
        Ok(Self(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(lines: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for line in lines {
            map.append("x-forwarded-for", HeaderValue::from_str(line).unwrap());
        }
        map
    }

    fn peer() -> Option<IpAddr> {
        Some("203.0.113.9".parse().unwrap())
    }

    #[tokio::test]
    async fn window_admits_the_limit_then_refuses() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check("a").await.is_ok());
        assert!(limiter.check("a").await.is_ok());
        let refused = limiter.check("a").await.unwrap_err();
        let secs = refused.retry_after.expect("retry-after is set");
        assert!((1..=60).contains(&secs));
        assert!(limiter.check("b").await.is_ok(), "keys count separately");
    }

    #[tokio::test]
    async fn a_switched_off_limiter_admits_everything() {
        let limiter = RateLimiter::new(1, Duration::from_secs(60)).off();
        for _ in 0..5 {
            assert!(limiter.check("a").await.is_ok());
        }
    }

    #[tokio::test]
    async fn made_up_keys_never_grow_past_the_cap() {
        let mut limiter = RateLimiter::new(5, Duration::from_secs(3600));
        limiter.max_keys = 500;
        for i in 0..1_500 {
            let _ = limiter.check(&format!("spoofed-{i}")).await;
        }
        let table = limiter.table.lock().unwrap();
        assert!(table.windows.len() <= 500);
        assert_eq!(table.windows.len(), table.order.len());
    }

    #[tokio::test]
    async fn past_the_cap_the_oldest_window_goes_first() {
        let mut limiter = RateLimiter::new(1, Duration::from_secs(3600));
        limiter.max_keys = 2;
        assert!(limiter.check("first").await.is_ok());
        assert!(limiter.check("second").await.is_ok());
        assert!(limiter.check("third").await.is_ok(), "evicts `first`");
        assert!(
            limiter.check("second").await.is_err(),
            "`second` kept its count"
        );
        assert!(limiter.check("first").await.is_ok(), "`first` starts again");
    }

    #[tokio::test]
    async fn expired_windows_leave_without_a_full_scan() {
        let limiter = RateLimiter::new(1, Duration::from_millis(1));
        for i in 0..1_000 {
            assert!(limiter.check(&format!("k{i}")).await.is_ok());
        }
        std::thread::sleep(Duration::from_millis(5));
        assert!(limiter.check("fresh").await.is_ok());
        assert_eq!(limiter.table.lock().unwrap().windows.len(), 1);
    }

    #[tokio::test]
    async fn a_closed_window_starts_again() {
        let limiter = RateLimiter::new(1, Duration::from_millis(1));
        assert!(limiter.check("a").await.is_ok());
        std::thread::sleep(Duration::from_millis(5));
        assert!(limiter.check("a").await.is_ok());
    }

    #[tokio::test]
    async fn a_poisoned_table_refuses_instead_of_panicking() {
        let limiter = RateLimiter::new(5, Duration::from_secs(60));
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _held = limiter.table.lock().unwrap();
                    panic!("poison the table");
                })
                .join();
        });
        let refused = limiter.check("a").await.unwrap_err();
        assert_eq!(refused.retry_after, Some(60));
    }

    #[test]
    fn ipv6_clients_share_their_slash_64() {
        let a = client_key(
            false,
            &HeaderMap::new(),
            Some("2001:db8:1:2::1".parse().unwrap()),
        );
        let b = client_key(
            false,
            &HeaderMap::new(),
            Some("2001:db8:1:2:ffff::9".parse().unwrap()),
        );
        let other = client_key(
            false,
            &HeaderMap::new(),
            Some("2001:db8:1:3::1".parse().unwrap()),
        );
        assert_eq!(a, "2001:db8:1:2::/64");
        assert_eq!(a, b);
        assert_ne!(a, other);
    }

    #[test]
    fn ipv4_clients_keep_their_full_address() {
        let key = client_key(false, &HeaderMap::new(), Some("192.0.2.7".parse().unwrap()));
        assert_eq!(key, "192.0.2.7");
        let mapped = client_key(
            false,
            &HeaderMap::new(),
            Some("::ffff:192.0.2.7".parse().unwrap()),
        );
        assert_eq!(mapped, "192.0.2.7");
    }

    #[test]
    fn forwarded_for_is_ignored_without_a_trusted_proxy() {
        let key = client_key(false, &headers(&["198.51.100.1"]), peer());
        assert_eq!(key, "203.0.113.9");
    }

    /// The bundled proxy's address on the compose front network.
    fn proxy() -> Option<IpAddr> {
        Some("172.30.250.3".parse().unwrap())
    }

    #[test]
    fn forwarded_for_takes_the_last_entry_of_the_last_line() {
        let h = headers(&["9.9.9.9", "1.2.3.4, 5.6.7.8"]);
        assert_eq!(client_key(true, &h, proxy()), "5.6.7.8");
    }

    #[test]
    fn forwarded_for_from_a_public_peer_is_ignored_even_with_a_trusted_proxy() {
        let h = headers(&["5.6.7.8"]);
        assert_eq!(client_key(true, &h, peer()), "203.0.113.9");
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "::1",
            "fd00::5",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(
                client_key(true, &h, Some(local.parse().unwrap())),
                "5.6.7.8",
                "{local}"
            );
        }
    }

    #[test]
    fn a_forwarded_entry_that_is_not_an_address_falls_back_to_the_socket() {
        let garbage = headers(&["not-an-ip"]);
        assert_eq!(client_key(true, &garbage, proxy()), "172.30.250.3");
        let long = headers(&[&"a".repeat(4096)]);
        assert_eq!(client_key(true, &long, proxy()), "172.30.250.3");
        let blank = headers(&["1.2.3.4,   "]);
        assert_eq!(client_key(true, &blank, proxy()), "172.30.250.3");
    }

    #[test]
    fn no_address_at_all_is_one_shared_key() {
        assert_eq!(client_key(true, &HeaderMap::new(), None), "unknown");
    }

    #[test]
    fn a_forwarded_ipv6_address_is_reduced_to_its_slash_64() {
        let h = headers(&["2001:db8:aa:bb:1:2:3:4"]);
        assert_eq!(client_key(true, &h, proxy()), "2001:db8:aa:bb::/64");
    }

    #[tokio::test]
    async fn a_local_window_counts_on_its_timer_not_the_wall_clock() {
        let wall_secs = Arc::new(std::sync::atomic::AtomicU64::new(1_000));
        let wall_read = wall_secs.clone();
        let wall: Clock = Arc::new(move || {
            Duration::from_secs(wall_read.load(std::sync::atomic::Ordering::SeqCst))
        });
        let timer: Clock = Arc::new(|| Duration::from_secs(0));
        let limiter = RateLimiter::new(1, Duration::from_secs(60)).with_clocks(wall.clone(), timer);
        assert_eq!(wall(), Duration::from_secs(1_000));
        assert!(limiter.check("key").await.is_ok());
        wall_secs.store(10 * 86_400, std::sync::atomic::Ordering::SeqCst);
        assert!(
            limiter.check("key").await.is_err(),
            "the window is open on its own timer, whatever the wall clock reads"
        );
    }

    /// A request of many units spends them all at once, so a second one that
    /// would pass the limit is refused, and one larger than the limit never fits.
    #[tokio::test]
    async fn a_weighted_request_spends_its_units_of_the_window() {
        let timer: Clock = Arc::new(|| Duration::from_secs(0));
        let limiter =
            RateLimiter::new(5, Duration::from_secs(60)).with_clocks(system_clock(), timer);
        assert!(limiter.check_n("key", 3).await.is_ok());
        assert!(limiter.check_n("key", 3).await.is_err(), "3 + 3 passes 5");
        assert!(limiter.check_n("key", 2).await.is_ok(), "3 + 2 fits 5");
        assert!(limiter.check("key").await.is_err(), "the window is full");
        assert!(limiter.check_n("fresh", 6).await.is_err(), "6 never fits 5");
    }
}
