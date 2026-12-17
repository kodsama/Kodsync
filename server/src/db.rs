// SPDX-License-Identifier: AGPL-3.0-only
//! The database. SQLite serves one process and keeps its counters in memory.
//! Postgres serves several processes on one database and shares what they must
//! agree on. Both run the same statements through sqlx's `Any` driver, so every
//! query uses `$N` placeholders and SQL that both engines accept.

use sha2::{Digest, Sha512};
use sqlx::any::{Any, AnyPoolOptions, install_default_drivers};
use sqlx::{AnyConnection, AnyPool, Transaction};

use crate::state::AppState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    /// The backend a URL names. Config checks the scheme before this runs.
    pub fn of(url: &str) -> Self {
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            Self::Postgres
        } else {
            Self::Sqlite
        }
    }
}

/// How long a request waits for a database connection before it is refused.
const ACQUIRE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

const SQLITE_PRAGMAS: [&str; 4] = [
    "PRAGMA journal_mode = WAL",
    "PRAGMA synchronous = NORMAL",
    "PRAGMA foreign_keys = ON",
    "PRAGMA busy_timeout = 5000",
];

async fn sqlite_pragmas(conn: &mut AnyConnection) -> Result<(), sqlx::Error> {
    for pragma in SQLITE_PRAGMAS {
        sqlx::query(pragma).execute(&mut *conn).await?;
    }
    Ok(())
}

/// Which rows a write transaction may change, and so what it must exclude.
/// SQLite has one write lock and ignores the scope. On Postgres each scope maps
/// to advisory locks, so writes to different pools run in parallel.
#[derive(Clone, Copy, Debug)]
pub enum Scope<'a> {
    /// Checks or claims something shared by all pools: a pool id, the pool
    /// count, the offer table's live-offer cap.
    Server,
    /// Changes rows of one pool only, such as its chain, records, devices and blobs.
    Pool(&'a str),
    /// Changes the presences posted under one rendezvous topic. The topic keys
    /// its own lock, as a pool does, so posts to different topics never wait.
    Topic(&'a str),
    /// Changes an offer that a pool admits, and that pool's devices. Server
    /// first, then the pool, the same order every writer takes them in.
    ServerAndPool(&'a str),
    /// Changes rows that no other write's check depends on, such as deleting
    /// expired rows. Each statement stays atomic without a lock.
    Rows,
}

/// Lock key for the whole server. Shares the 64-bit space with pool keys, so a
/// collision only makes two writers wait for each other.
const SERVER_LOCK: i64 = 0x6b6f_6473_7276;

/// The advisory lock key of one pool: the first 8 bytes of SHA-512 of its id.
fn pool_lock(pool_id: &str) -> i64 {
    let digest = Sha512::digest(pool_id.as_bytes());
    i64::from_be_bytes(digest[..8].try_into().expect("8 of 64 bytes"))
}

/// The key rate-limit buckets are HMACed with. The first process to need it
/// stores a random value; every process then reads that same value.
pub async fn rate_secret(db: &AnyPool) -> Result<Vec<u8>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO server_secrets (name, value) VALUES ('rate_limit', $1)
         ON CONFLICT (name) DO NOTHING",
    )
    .bind(crate::random_bytes::<64>().to_vec())
    .execute(db)
    .await?;
    sqlx::query_scalar("SELECT value FROM server_secrets WHERE name = 'rate_limit'")
        .fetch_one(db)
        .await
}

pub async fn open(url: &str) -> Result<AnyPool, sqlx::Error> {
    install_default_drivers();
    let backend = Backend::of(url);
    // A request waiting for a connection holds its request slot, so the wait is
    // short: past it the request answers `server_busy` and frees the slot.
    let options = AnyPoolOptions::new()
        .max_connections(match backend {
            Backend::Sqlite => 8,
            Backend::Postgres => 16,
        })
        .acquire_timeout(ACQUIRE_WAIT);
    let options = match backend {
        // Foreign keys are switched on per connection, so every connection runs
        // the pragmas. Setting them again is harmless, and WAL is already on for the file.
        Backend::Sqlite => options.after_connect(|conn, _| Box::pin(sqlite_pragmas(conn))),
        Backend::Postgres => options,
    };
    let pool = options.connect(url).await?;
    match backend {
        Backend::Sqlite => sqlx::migrate!("./migrations/sqlite").run(&pool).await?,
        // The migrator holds its own advisory lock, so several processes may start at once.
        Backend::Postgres => sqlx::migrate!("./migrations/postgres").run(&pool).await?,
    }
    Ok(pool)
}

/// Starts a read transaction whose statements all see one snapshot. Postgres
/// reads at READ COMMITTED unless asked otherwise, so it needs the isolation level.
pub async fn begin_read(state: &AppState) -> Result<Transaction<'static, Any>, sqlx::Error> {
    match state.backend {
        Backend::Sqlite => state.db.begin().await,
        Backend::Postgres => {
            state
                .db
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await
        }
    }
}

/// Starts a write transaction for `scope`. Every sequence number allocation and
/// every multi-row change goes through it. SQLite takes its write lock at once,
/// so a read-then-write transaction cannot lose the lock midway. Postgres takes
/// transaction-scoped advisory locks for the scope, so two writers that share
/// rows wait for each other, and each statement sees what the earlier writer
/// committed.
pub async fn begin_write(
    state: &AppState,
    scope: Scope<'_>,
) -> Result<Transaction<'static, Any>, sqlx::Error> {
    match state.backend {
        Backend::Sqlite => state.db.begin_with("BEGIN IMMEDIATE").await,
        Backend::Postgres => {
            let mut tx = state.db.begin().await?;
            let mut locks = Vec::with_capacity(2);
            match scope {
                Scope::Server => locks.push(SERVER_LOCK),
                Scope::Pool(id) | Scope::Topic(id) => locks.push(pool_lock(id)),
                Scope::ServerAndPool(id) => {
                    locks.push(SERVER_LOCK);
                    locks.push(pool_lock(id));
                }
                Scope::Rows => {}
            }
            for key in locks {
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
            }
            Ok(tx)
        }
    }
}
