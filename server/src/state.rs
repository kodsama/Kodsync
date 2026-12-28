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
use crate::protocol::BUSY_RETRY_SECS;
use crate::ratelimit::{Clock, RateLimiter, bucket_of, monotonic_clock, site_key, system_clock};
use crate::relay::Relay;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);
/// 128 MiB a minute per device. A sync of a few MiB never reaches it, and a blob
/// download of a gigabyte takes several minutes. A response the peer stops reading
/// holds its slot until the stall timeout, so this caps how many one device can
/// pin at once: 16 of 8 MiB files a minute.
const DEVICE_READ_KIB_PER_MINUTE: u32 = 128 * 1024;

/// Per address unless the name says otherwise. On Postgres every limit is
/// shared by all processes; on SQLite each process counts its own requests.
pub struct Limits {
    pub challenges: RateLimiter,
    /// Challenges per site, beside the per-/64 budget: see `Bucket::site_limiter`.
    pub challenges_site: RateLimiter,
    pub create: RateLimiter,
    /// Pool creation per address over a day, so a source cannot keep the
    /// hourly budget spent for a whole day of pools.
    pub create_day: RateLimiter,
    pub sessions: RateLimiter,
    /// Sign-ins per site, beside the per-/64 budget: see `Bucket::site_limiter`.
    pub sessions_site: RateLimiter,
    /// Offer writes per address. One pairing writes four files, and a home
    /// behind one NAT pairs several devices in an evening.
    pub offer_put: RateLimiter,
    pub offer_get: RateLimiter,
    /// Kit package reads per address. Recovery reads them before it has a device.
    pub kit_get: RateLimiter,
    /// Rendezvous posts and reads per address. A post is sealed, so the limit
    /// stops a source from filling its share of presences faster than they expire.
    pub rendezvous_put: RateLimiter,
    pub rendezvous_get: RateLimiter,
    /// Relay connects per site, listen and dial alike.
    pub relay_connect: RateLimiter,
    /// Charged only by refused admin tokens, so a correct token is never limited.
    pub admin_failures: RateLimiter,
    /// Writes per device, keyed by pool and device, for the files a pool takes.
    pub device_writes: RateLimiter,
    /// Reads per device, keyed by pool and device. A sync reads every file it
    /// has not seen, so the budget is far above what a device writes.
    pub device_reads: RateLimiter,
    /// Bytes of files read per device, in KiB, each file charged its size. Without
    /// it a device's read budget counts requests, so 20,000 reads of 8 MiB files a
    /// minute would pin the server's memory and slots. A file costs 1 KiB more than
    /// its size in KiB, so an empty file still counts.
    pub device_read_kib: RateLimiter,
    /// Failed bearer lookups per site. A bearer that matches no session costs a read;
    /// past the budget the site gets `429` instead.
    pub bearer_failures: RateLimiter,
}

impl Limits {
    fn new(enabled: bool, shared: Option<(AnyPool, Vec<u8>)>, clock: Clock, timer: Clock) -> Self {
        let limiter = |name: &'static str, limit, window| {
            let l = match &shared {
                Some((db, secret)) => {
                    RateLimiter::shared(name, db.clone(), secret.clone(), limit, window)
                }
                None => RateLimiter::new(limit, window),
            }
            .with_clocks(clock.clone(), timer.clone());
            if enabled { l } else { l.off() }
        };
        Self {
            challenges: limiter("challenges", 60, MINUTE),
            challenges_site: limiter("challenges_site", 600, MINUTE),
            create: limiter("create", 10, HOUR),
            create_day: limiter("create_day", 20, DAY),
            sessions: limiter("sessions", 30, MINUTE),
            sessions_site: limiter("sessions_site", 300, MINUTE),
            offer_put: limiter("offer_put", 40, HOUR),
            offer_get: limiter("offer_get", 120, MINUTE),
            kit_get: limiter("kit_get", 120, MINUTE),
            rendezvous_put: limiter("rendezvous_put", 30, MINUTE),
            rendezvous_get: limiter("rendezvous_get", 60, MINUTE),
            relay_connect: limiter("relay_connect", 60, MINUTE),
            admin_failures: limiter("admin_failures", 10, MINUTE),
            device_writes: limiter("device_writes", 2048, MINUTE),
            device_reads: limiter("device_reads", 20_000, MINUTE),
            device_read_kib: limiter("device_read_kib", DEVICE_READ_KIB_PER_MINUTE, MINUTE),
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
    /// Bumped at each refresh, so a slot taken before it gives nothing back.
    generation: u64,
}

/// A slot an admission took. Only the refresh it was taken under can return it.
pub struct Slot {
    generation: u64,
    weight: i64,
}

const GAUGE_TTL: Duration = Duration::from_secs(1);

impl Gauge {
    pub const fn new(sql: &'static str, live: bool) -> Self {
        Self {
            sql,
            live,
            cached: Mutex::const_new(Cached {
                at: None,
                count: 0,
                generation: 0,
            }),
        }
    }

    /// Refuses with `server_busy` once the count reaches `cap`. An admission
    /// counts toward the next check, so a burst cannot overshoot by much.
    pub async fn admit(&self, db: &AnyPool, cap: i64) -> Result<Slot, ApiError> {
        self.admit_weighted(db, cap, 1, || ApiError::server_busy(BUSY_RETRY_SECS))
            .await
    }

    /// Admits `weight` units, such as the bytes of a write. Refuses with `full`
    /// once the count plus `weight` passes `cap`.
    pub async fn admit_weighted(
        &self,
        db: &AnyPool,
        cap: i64,
        weight: i64,
        full: impl FnOnce() -> ApiError,
    ) -> Result<Slot, ApiError> {
        let mut cached = self.cached.lock().await;
        if !cached.at.is_some_and(|t| t.elapsed() < GAUGE_TTL) {
            let query = sqlx::query_scalar(self.sql);
            cached.count = if self.live {
                query.bind(crate::now()).fetch_one(db).await?
            } else {
                query.fetch_one(db).await?
            };
            cached.at = Some(Instant::now());
            cached.generation += 1;
        }
        if cached.count + weight > cap {
            return Err(full());
        }
        cached.count += weight;
        Ok(Slot {
            generation: cached.generation,
            weight,
        })
    }

    /// Gives back the slot an admission took, for a write that did not happen.
    /// A refresh since the admission counted the table, which holds no row for
    /// the slot, so the give-back then changes nothing.
    pub async fn release(&self, slot: Slot) {
        let mut cached = self.cached.lock().await;
        if slot.generation == cached.generation {
            cached.count -= slot.weight;
        }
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

/// Refuses with `full` once `source`'s live rows hold `cap` bytes or more, with
/// `bytes` more counted. `sql` sums the bytes of one source's rows that have not
/// expired, taking the source and the current time. As `check_share`, concurrent
/// requests from one source can overshoot by the bytes in flight.
pub async fn check_share_bytes<'c>(
    db: impl sqlx::Executor<'c, Database = sqlx::Any>,
    sql: &'static str,
    source: &str,
    bytes: i64,
    cap: i64,
    full: impl FnOnce() -> ApiError,
) -> Result<(), ApiError> {
    let held: i64 = sqlx::query_scalar(sql)
        .bind(source)
        .bind(crate::now())
        .fetch_one(db)
        .await?;
    if held + bytes > cap {
        return Err(full());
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
    /// Bytes of live offer files, counted in `admit_weighted`.
    pub offer_bytes: Gauge,
    pub pools: Gauge,
    pub presences: Gauge,
}

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub backend: Backend,
    /// Pairings the peer relay holds open.
    pub relay: Arc<Relay>,
    pub db: AnyPool,
    pub limits: Arc<Limits>,
    pub gauges: Arc<Gauges>,
    pub health: Arc<DbHealth>,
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
    /// The time the server reads for its own waits and stored times. Tests
    /// hold it still or move it; the server runs on the wall clock.
    pub clock: Clock,
}

impl AppState {
    /// The bucket a source's share of a table is counted under. See `site_key`.
    pub fn site_of(&self, key: &str) -> String {
        bucket_of(&self.bucket_secret, &site_key(key))
    }

    /// Unix time in milliseconds on this server's clock: the store clock a
    /// pool's files carry and a recovery wait is counted on.
    pub fn now_ms(&self) -> i64 {
        i64::try_from((self.clock)().as_millis()).unwrap_or(i64::MAX)
    }
}

/// How long a connection waits on a server opened by `AppState::open_with_clock`.
const TEST_ACQUIRE_WAIT: Duration = Duration::from_secs(60);

impl AppState {
    /// Opens the database `config` names and builds the state on it. Every
    /// process on a shared database opens it this way.
    pub async fn open(config: Config) -> Result<Self, sqlx::Error> {
        Self::open_timed(
            config,
            system_clock(),
            monotonic_clock(),
            crate::db::ACQUIRE_WAIT,
        )
        .await
    }

    /// As `open`, with the server and the rate limiters reading `clock`. Tests
    /// hold time still with it; the server itself always uses the wall clock.
    /// A connection waits as long as `TEST_ACQUIRE_WAIT`: a machine running the
    /// suite in parallel, instrumented, can take longer than a request's wait
    /// to open one, and the tests check answers, not that wait.
    pub async fn open_with_clock(config: Config, clock: Clock) -> Result<Self, sqlx::Error> {
        Self::open_timed(config, clock.clone(), clock, TEST_ACQUIRE_WAIT).await
    }

    /// `clock` is the wall time the server stores; `timer` is what local rate
    /// windows count on.
    async fn open_timed(
        config: Config,
        clock: Clock,
        timer: Clock,
        acquire_wait: Duration,
    ) -> Result<Self, sqlx::Error> {
        let db = crate::db::open(&config.database_url, acquire_wait).await?;
        let secret = crate::db::rate_secret(&db).await?;
        Ok(Self::new(config, db, secret, clock, timer))
    }

    /// `rate_secret` keys every address bucket. Postgres also shares its limits
    /// across processes under it.
    fn new(config: Config, db: AnyPool, rate_secret: Vec<u8>, clock: Clock, timer: Clock) -> Self {
        let backend = config.backend();
        let bucket_secret: Arc<[u8]> = Arc::from(rate_secret.as_slice());
        let shared = (backend == Backend::Postgres).then(|| (db.clone(), rate_secret));
        let limits = Arc::new(Limits::new(
            config.rate_limits,
            shared,
            clock.clone(),
            timer,
        ));
        let gauges = Arc::new(Gauges {
            challenges: Gauge::new(
                "SELECT COUNT(*) FROM challenges WHERE expires_at > $1",
                true,
            ),
            offers: Gauge::new(
                "SELECT COUNT(*) FROM offer_files WHERE name = 'hello' AND expires_at > $1",
                true,
            ),
            offer_bytes: Gauge::new(
                "SELECT COALESCE(SUM(LENGTH(data)), 0) FROM offer_files WHERE expires_at > $1",
                true,
            ),
            pools: Gauge::new("SELECT COUNT(*) FROM pools", false),
            presences: Gauge::new("SELECT COUNT(*) FROM presences WHERE expires_at > $1", true),
        });
        let pairs = Arc::new(Relay::new(config.max_relay_pairings));
        let inflight = Arc::new(Semaphore::new(config.max_concurrency));
        let body_bytes = Arc::new(Semaphore::new(config.max_body_bytes));

        Self {
            backend,
            config: Arc::new(config),
            db,
            limits,
            gauges,
            health: Arc::default(),
            relay: pairs,
            inflight,
            body_bytes,
            body_holds: Arc::default(),
            bucket_secret,
            clock,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_good_probe_answers_the_next_second_without_asking_the_database() {
        let db = crate::db::open("sqlite::memory:", crate::db::ACQUIRE_WAIT)
            .await
            .unwrap();
        let health = DbHealth::default();
        health.check(&db).await.unwrap();
        db.close().await;
        health
            .check(&db)
            .await
            .expect("a probe within the second is answered from the last good one");
    }

    /// A loaded test machine can take seconds to open a connection; a request
    /// on the real server still waits only `ACQUIRE_WAIT`.
    #[tokio::test]
    async fn a_refused_write_gives_its_admission_back() {
        let db = crate::db::open("sqlite::memory:", crate::db::ACQUIRE_WAIT)
            .await
            .unwrap();
        let gauge = Gauge::new("SELECT 0", false);
        let slot = gauge.admit(&db, 1).await.expect("the first slot");
        assert!(gauge.admit(&db, 1).await.is_err(), "the cap is full");
        gauge.release(slot).await;
        gauge
            .admit(&db, 1)
            .await
            .expect("the slot a refused write held is free again");
    }

    /// A refresh counts the table, which holds no row for a slot whose write
    /// never happened. A give-back of a slot from before that refresh must not
    /// subtract it again, or the cap admits writes past its share.
    #[tokio::test]
    async fn a_give_back_after_a_refresh_leaves_the_refreshed_count_alone() {
        let dir = tempfile::TempDir::new().unwrap();
        let url = format!("sqlite://{}?mode=rwc", dir.path().join("db").display());
        let db = crate::db::open(&url, crate::db::ACQUIRE_WAIT)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE rows_held (id INTEGER)")
            .execute(&db)
            .await
            .unwrap();
        let gauge = Gauge::new("SELECT COUNT(*) FROM rows_held", false);
        let before_refresh = gauge.admit(&db, 3).await.expect("the first slot");
        sqlx::query("INSERT INTO rows_held (id) VALUES (1)")
            .execute(&db)
            .await
            .unwrap();
        gauge.cached.lock().await.at = None;
        gauge.admit(&db, 3).await.expect("a refresh and a slot");
        gauge.release(before_refresh).await;
        gauge
            .admit(&db, 3)
            .await
            .expect("one row and one slot leave room for one more");
        assert!(
            gauge.admit(&db, 3).await.is_err(),
            "the stale give-back did not free a slot the refresh counted"
        );
    }

    #[tokio::test]
    async fn only_a_test_server_waits_long_for_a_connection() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = || Config {
            database_url: format!("sqlite://{}?mode=rwc", dir.path().join("db").display()),
            ..Config::default()
        };
        let served = AppState::open(config()).await.unwrap();
        assert_eq!(
            served.db.options().get_acquire_timeout(),
            crate::db::ACQUIRE_WAIT
        );
        let tested = AppState::open_with_clock(config(), system_clock())
            .await
            .unwrap();
        assert_eq!(tested.db.options().get_acquire_timeout(), TEST_ACQUIRE_WAIT);
    }
}
