// SPDX-License-Identifier: AGPL-3.0-only
//! Shared handles every route gets.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::AnyPool;
use tokio::sync::{Mutex, Semaphore};

use crate::config::Config;
use crate::db::Backend;
use crate::error::ApiError;
use crate::events::{Hub, StreamCaps};
use crate::protocol::BUSY_RETRY_SECS;
use crate::ratelimit::{Clock, RateLimiter, bucket_of, site_key, system_clock};
use crate::relay::Relay;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);

/// Per address unless the name says otherwise. On Postgres every limit is
/// shared by all processes; on SQLite each process counts its own requests.
pub struct Limits {
    pub challenges: RateLimiter,
    pub create: RateLimiter,
    /// Pool creation per address over a day, so a source cannot keep the
    /// hourly budget spent for a whole day of pools.
    pub create_day: RateLimiter,
    pub sessions: RateLimiter,
    pub recover_ip: RateLimiter,
    pub recover_pool: RateLimiter,
    pub offer_put: RateLimiter,
    pub offer_get: RateLimiter,
    pub welcome_get: RateLimiter,
    /// Kit package reads per address. Recovery reads them before it has a device.
    pub kit_get: RateLimiter,
    /// Rendezvous posts and reads per address. A post is sealed, so the limit
    /// stops a source from filling its share of presences faster than they expire.
    pub rendezvous_put: RateLimiter,
    pub rendezvous_get: RateLimiter,
    /// Public chain-head reads. Their own budget, so a head read never spends
    /// the recovery budget and recovery never starves head reads.
    pub chain_head: RateLimiter,
    /// Charged only by refused admin tokens, so a correct token is never limited.
    pub admin_failures: RateLimiter,
    /// Writes per device, keyed by pool and device. Sized so one largest blob
    /// (1024 chunks) fits a window, so the budget never stops an honest upload.
    pub device_writes: RateLimiter,
    /// Rekeys per device per day. A rekey is never charged to the data quota,
    /// so this is what bounds the chain bytes a device can add.
    pub rekey: RateLimiter,
    /// Failed bearer lookups per site. A bearer that matches no session costs a read;
    /// past the budget the site gets `429` instead.
    pub bearer_failures: RateLimiter,
    /// Removals, rotations and acks per device. These skip the write budget so
    /// a rotation is never stalled by blob uploads, so they get a budget of
    /// their own: honest clients send a handful a minute at most.
    pub key_writes: RateLimiter,
}

impl Limits {
    fn new(enabled: bool, shared: Option<(AnyPool, Vec<u8>)>, clock: Clock) -> Self {
        let limiter = |name: &'static str, limit, window| {
            let l = match &shared {
                Some((db, secret)) => {
                    RateLimiter::shared(name, db.clone(), secret.clone(), limit, window)
                }
                None => RateLimiter::new(limit, window),
            }
            .with_clock(clock.clone());
            if enabled { l } else { l.off() }
        };
        Self {
            challenges: limiter("challenges", 60, MINUTE),
            create: limiter("create", 10, HOUR),
            create_day: limiter("create_day", 20, DAY),
            sessions: limiter("sessions", 30, MINUTE),
            recover_ip: limiter("recover_ip", 10, HOUR),
            recover_pool: limiter("recover_pool", 10, HOUR),
            offer_put: limiter("offer_put", 5, HOUR),
            offer_get: limiter("offer_get", 120, MINUTE),
            welcome_get: limiter("welcome_get", 120, MINUTE),
            kit_get: limiter("kit_get", 120, MINUTE),
            chain_head: limiter("chain_head", 120, MINUTE),
            rendezvous_put: limiter("rendezvous_put", 30, MINUTE),
            rendezvous_get: limiter("rendezvous_get", 60, MINUTE),
            admin_failures: limiter("admin_failures", 10, MINUTE),
            device_writes: limiter("device_writes", 2048, MINUTE),
            rekey: limiter("rekey", 8, DAY),
            key_writes: limiter("key_writes", 60, MINUTE),
            bearer_failures: limiter("bearer_failures", 300, MINUTE),
        }
    }
}

/// A live-row count for a cap. It is read at most once a second, so a cap
/// check costs one cheap read per second, not one count per request.
pub struct Gauge {
    sql: &'static str,
    /// The query takes the current time as `$1`, for rows that expire.
    live: bool,
    cached: Mutex<Cached>,
}

struct Cached {
    at: Option<Instant>,
    count: i64,
}

const GAUGE_TTL: Duration = Duration::from_secs(1);

impl Gauge {
    pub const fn new(sql: &'static str, live: bool) -> Self {
        Self {
            sql,
            live,
            cached: Mutex::const_new(Cached { at: None, count: 0 }),
        }
    }

    /// Refuses with `server_busy` once the count reaches `cap`. An admission
    /// counts toward the next check, so a burst cannot overshoot by much.
    pub async fn admit(&self, db: &AnyPool, cap: i64) -> Result<(), ApiError> {
        let mut cached = self.cached.lock().await;
        if !cached.at.is_some_and(|t| t.elapsed() < GAUGE_TTL) {
            let query = sqlx::query_scalar(self.sql);
            cached.count = if self.live {
                query.bind(crate::now()).fetch_one(db).await?
            } else {
                query.fetch_one(db).await?
            };
            cached.at = Some(Instant::now());
        }
        if cached.count >= cap {
            return Err(ApiError::server_busy(BUSY_RETRY_SECS));
        }
        cached.count += 1;
        Ok(())
    }
}

/// Refuses with `server_busy` once `source` holds `cap` live rows. `sql` counts
/// the table's rows of one source that have not expired, taking the source and
/// the current time. Rows carry their source's bucket, not the address.
/// Concurrent requests from one source can overshoot the share by the number
/// in flight.
pub async fn check_share<'c>(
    db: impl sqlx::Executor<'c, Database = sqlx::Any>,
    sql: &'static str,
    source: &str,
    cap: i64,
) -> Result<(), ApiError> {
    let held: i64 = sqlx::query_scalar(sql)
        .bind(source)
        .bind(crate::now())
        .fetch_one(db)
        .await?;
    if held >= cap {
        return Err(ApiError::server_busy(BUSY_RETRY_SECS));
    }
    Ok(())
}

/// The database health probe. A good answer serves the next second too, so a
/// flood of health checks costs one query a second, not one per request.
#[derive(Default)]
pub struct DbHealth {
    ok_at: Mutex<Option<Instant>>,
}

impl DbHealth {
    pub async fn check(&self, db: &AnyPool) -> Result<(), sqlx::Error> {
        let mut ok_at = self.ok_at.lock().await;
        if ok_at.is_some_and(|t| t.elapsed() < GAUGE_TTL) {
            return Ok(());
        }
        sqlx::query_scalar::<_, i64>("SELECT 1")
            .fetch_one(db)
            .await?;
        *ok_at = Some(Instant::now());
        Ok(())
    }
}

pub struct Gauges {
    pub challenges: Gauge,
    pub offers: Gauge,
    pub pools: Gauge,
    pub presences: Gauge,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub backend: Backend,
    pub db: AnyPool,
    pub limits: Arc<Limits>,
    pub gauges: Arc<Gauges>,
    pub health: Arc<DbHealth>,
    pub hub: Arc<Hub>,
    pub relay: Arc<Relay>,
    /// One permit per request in flight. Past `KODSYNC_MAX_CONCURRENCY`
    /// requests are refused, not queued.
    pub inflight: Arc<Semaphore>,
    /// Bytes of request bodies held at once. See `Config::max_body_bytes`.
    pub body_bytes: Arc<Semaphore>,
    /// Body bytes each client key holds, for `Config::max_body_bytes_per_address`.
    /// A key leaves the map when it holds nothing.
    pub body_holds: Arc<std::sync::Mutex<HashMap<String, usize>>>,
    /// Keys the bucket of each address in rows and stream slots, so the database
    /// alone does not reveal which address a row belongs to.
    pub bucket_secret: Arc<[u8]>,
}

impl AppState {
    /// The bucket a source's share of a table is counted under. See `site_key`.
    pub fn site_of(&self, key: &str) -> String {
        bucket_of(&self.bucket_secret, &site_key(key))
    }
}

impl AppState {
    /// Opens the database `config` names and builds the state on it. Every
    /// process on a shared database opens it this way.
    pub async fn open(config: Config) -> Result<Self, sqlx::Error> {
        Self::open_with_clock(config, system_clock()).await
    }

    /// As `open`, with the rate limiters reading `clock`. Tests hold time still
    /// with it; the server itself always uses the wall clock.
    pub async fn open_with_clock(config: Config, clock: Clock) -> Result<Self, sqlx::Error> {
        let db = crate::db::open(&config.database_url).await?;
        let secret = crate::db::rate_secret(&db).await?;
        Ok(Self::new(config, db, secret, clock))
    }

    /// `rate_secret` keys every address bucket. Postgres also shares its limits
    /// across processes under it.
    fn new(config: Config, db: AnyPool, rate_secret: Vec<u8>, clock: Clock) -> Self {
        let backend = config.backend();
        let bucket_secret: Arc<[u8]> = Arc::from(rate_secret.as_slice());
        let shared = (backend == Backend::Postgres).then(|| (db.clone(), rate_secret));
        let limits = Arc::new(Limits::new(config.rate_limits, shared, clock));
        let gauges = Arc::new(Gauges {
            challenges: Gauge::new(
                "SELECT COUNT(*) FROM challenges WHERE expires_at > $1",
                true,
            ),
            offers: Gauge::new("SELECT COUNT(*) FROM offers WHERE expires_at > $1", true),
            pools: Gauge::new("SELECT COUNT(*) FROM pools", false),
            presences: Gauge::new("SELECT COUNT(*) FROM presences WHERE expires_at > $1", true),
        });
        let pairs = Arc::new(Relay::new(config.max_relay_pairings));
        let inflight = Arc::new(Semaphore::new(config.max_concurrency));
        let body_bytes = Arc::new(Semaphore::new(config.max_body_bytes));
        let relay = (backend == Backend::Postgres).then(|| db.clone());
        let hub = Arc::new(Hub::new(
            StreamCaps {
                total: config.max_streams,
                per_device: config.max_streams_per_device,
                per_pool: config.max_streams_per_pool,
                per_address: config.max_streams_per_address,
            },
            relay,
        ));

        Self {
            backend,
            config: Arc::new(config),
            db,
            limits,
            gauges,
            health: Arc::default(),
            hub,
            relay: pairs,
            inflight,
            body_bytes,
            body_holds: Arc::default(),
            bucket_secret,
        }
    }
}
