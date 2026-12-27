// SPDX-License-Identifier: AGPL-3.0-only
//! Shared harness: a fresh database, the real router and real ML-DSA-87 keys.
//! Every request carries its own X-Forwarded-For address (proxy trust is on),
//! so the per-address rate limits do not couple unrelated calls in one test.
//!
//! The backend comes from `KODSYNC_TEST_BACKEND`: `sqlite` (the default, a temp
//! file) or `postgres`, which needs `KODSYNC_TEST_POSTGRES_URL` pointing at a
//! server whose user may create databases. Each test gets its own database on
//! that server, dropped when the test ends.

#![allow(dead_code)]

pub mod envelope;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use kodsync::auth::challenge_message;
use kodsync::chain::{CHAIN_VERSION, Kind, push_lp};
use kodsync::config::Config;
use kodsync::db::Backend;
use kodsync::ratelimit::{Clock, system_clock};
use kodsync::{AppState, routes};
use serde_json::{Value, json};
use sqlx::Connection;
use tempfile::TempDir;
use tower::ServiceExt;

pub use kodsync::sign::SignKey;

pub const ADMIN_TOKEN: &str = "admin-token-0123456789-abcdefghij-xyz";

/// Enables the admin routes, which answer to [ADMIN_TOKEN].
pub fn with_admin_token(c: &mut Config) {
    use sha2::Digest;
    c.admin_token_hash = Some(sha2::Sha512::digest(ADMIN_TOKEN.as_bytes()).into());
}

pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

pub fn pool_id() -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    random::<16>()
        .iter()
        .map(|b| ALPHABET[(*b as usize) % 32] as char)
        .collect()
}

pub fn offer_id() -> String {
    b64u(&random::<16>())
}

/// The owner token a test's new device holds for `offer`: fixed per offer id,
/// so tests need not carry it around. A wrong-owner test passes its own.
pub fn owner_token(offer: &str) -> String {
    use sha2::Digest;
    b64u(&sha2::Sha512::digest(offer.as_bytes()))
}

/// The offer id of a route only the offer's owner may call: posting it,
/// cancelling it, collecting its welcome.
fn offer_owner_route<'a>(method: &Method, uri: &'a str) -> Option<&'a str> {
    let rest = uri.strip_prefix("/v1/offers/")?;
    match (method, rest.split_once('/')) {
        (&Method::PUT | &Method::DELETE, None) => Some(rest),
        (&Method::GET, Some((id, "welcome"))) => Some(id),
        _ => None,
    }
}

/// A raw ML-KEM-1024 public key, 1568 bytes.
pub fn box_pub() -> Vec<u8> {
    random::<1568>().to_vec()
}

/// The kit id a test kit with this signing key has: 32 bytes derived from its
/// public key, as the client derives it from the kit's entropy.
pub fn kit_id_for(sign_pub: &[u8]) -> Vec<u8> {
    kodsync::auth::sha512(&[b"kit-id".as_slice(), sign_pub].concat())[..32].to_vec()
}

/// The sealed package a test kit carries: `KIT_PACKAGE_BYTES`, derived from its
/// public key.
pub fn kit_package_for(sign_pub: &[u8]) -> Vec<u8> {
    let seed = kodsync::auth::sha512(&[b"kit-package".as_slice(), sign_pub].concat());
    (0..kodsync::protocol::KIT_PACKAGE_BYTES)
        .map(|i| seed[i % 64] ^ (i as u8))
        .collect()
}

/// A fresh ML-DSA-87 signing key.
pub fn signing_key() -> SignKey {
    SignKey::from_seed(&random())
}

/// The payload of a chain entry: each field length-prefixed, in order.
pub fn fields(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        push_lp(&mut out, part).unwrap();
    }
    out
}

/// One chain entry as the server receives it: the P1 signature by `signer`
/// over the app, pool and body, which carries the entry's fields.
#[allow(clippy::too_many_arguments)]
pub fn entry(
    app: &str,
    pool_id: &str,
    seq: u64,
    prev: &[u8; 64],
    kind: Kind,
    actor: &str,
    payload: &[u8],
    signer: &SignKey,
) -> Vec<u8> {
    let mut body = vec![CHAIN_VERSION];
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(prev);
    body.push(kind as u8);
    push_lp(&mut body, actor.as_bytes()).unwrap();
    push_lp(&mut body, payload).unwrap();
    kodsync::chain::seal_entry(signer, app, pool_id, &body).unwrap()
}

/// Record data of `len` bytes (RECORD_MIN_BYTES is the smallest the server takes). Its
/// envelope header is version 1 with the given flags, as a device writes it.
pub fn envelope(flags: u8, len: usize) -> String {
    let mut bytes = vec![7u8; len];
    bytes[0] = 2;
    bytes[1] = flags;
    // The epoch of a first rotation, which is what a fresh pool has.
    bytes[2..6].copy_from_slice(&1u32.to_be_bytes());
    b64u(&bytes)
}

pub fn data(len: usize) -> String {
    envelope(0, len)
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Reply {
    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("")
    }

    /// Panics with the body when the status differs, so a failure explains itself.
    pub fn expect(&self, status: u16) -> &Self {
        assert_eq!(self.status.as_u16(), status, "body: {}", self.body);
        self
    }

    pub fn expect_error(&self, status: u16, code: &str) -> &Self {
        self.expect(status);
        assert_eq!(self.code(), code, "body: {}", self.body);
        self
    }
}

pub struct Dev {
    pub key: SignKey,
    pub id: String,
    pub box_pub: Vec<u8>,
}

impl Dev {
    pub fn new() -> Self {
        Self {
            key: signing_key(),
            id: b64u(&random::<16>()),
            box_pub: box_pub(),
        }
    }

    /// A device of the current suite: suite 2 signing and KEM keys.
    pub fn suite_2() -> Self {
        Self::new()
    }

    pub fn json(&self, min: u16, max: u16) -> Value {
        json!({
            "id": self.id,
            "signPub": b64u(&self.key.public()),
            "boxPub": b64u(&self.box_pub),
            "platform": "android",
            "client": "testapp/1.0.0",
            "library": "1.0.0",
            "protocolMin": min,
            "protocolMax": max,
        })
    }

    pub fn sign(&self, app: &str, purpose: &str, challenge: &str, pool_id: &str) -> String {
        sign_with(&self.key, app, purpose, challenge, pool_id, &self.id)
    }
}

/// The server origin every test server runs as, and the origin signatures name.
pub const ORIGIN: &str = "https://sync.example.com";

pub fn sign_with(
    key: &SignKey,
    app: &str,
    purpose: &str,
    challenge: &str,
    pool_id: &str,
    device_id: &str,
) -> String {
    let message = challenge_message(purpose, app, challenge, pool_id, device_id, ORIGIN)
        .expect("a test challenge message");
    b64u(&key.sign(&message))
}

pub struct Pool {
    pub id: String,
    pub app: String,
    pub owner: Dev,
    pub recovery: SignKey,
    pub token: String,
}

/// The backend the suite runs on, from `KODSYNC_TEST_BACKEND`.
pub fn backend_under_test() -> Backend {
    match std::env::var("KODSYNC_TEST_BACKEND").as_deref() {
        Ok("postgres") => Backend::Postgres,
        Ok("sqlite") | Err(_) => Backend::Sqlite,
        Ok(other) => panic!("KODSYNC_TEST_BACKEND must be sqlite or postgres, not {other:?}"),
    }
}

/// The Postgres server tests may create databases on, if one is configured.
pub fn postgres_url() -> Option<String> {
    std::env::var("KODSYNC_TEST_POSTGRES_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
}

/// One test's database. A temp SQLite file, or a database created for this
/// test on the configured Postgres server. Postgres databases are not dropped
/// here: a drop waits for every connection to the database, and a connection
/// still being opened by the test's runtime cannot finish while that runtime
/// is blocked. `tool/test-postgres.sh` drops them after the suite, through
/// `tests/postgres_cleanup.rs`.
pub struct TestDatabase {
    url: String,
    _dir: Option<TempDir>,
}

impl TestDatabase {
    pub async fn new() -> Arc<Self> {
        match backend_under_test() {
            Backend::Sqlite => {
                let dir = TempDir::new().unwrap();
                let url = format!("sqlite://{}?mode=rwc", dir.path().join("test.db").display());
                Arc::new(Self {
                    url,
                    _dir: Some(dir),
                })
            }
            Backend::Postgres => {
                let server = postgres_url().expect(
                    "KODSYNC_TEST_POSTGRES_URL is required when KODSYNC_TEST_BACKEND=postgres",
                );
                Self::postgres_on(&server).await
            }
        }
    }

    /// A fresh database on the Postgres server at `server`.
    pub async fn postgres_on(server: &str) -> Arc<Self> {
        sqlx::any::install_default_drivers();
        let name = format!("kodsync_test_{}", hex(&random::<8>()));
        let mut admin = <sqlx::AnyConnection as Connection>::connect(server)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        Arc::new(Self {
            url: with_database(server, &name),
            _dir: None,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

/// The same server URL, naming another database.
fn with_database(server: &str, name: &str) -> String {
    let (base, query) = match server.split_once('?') {
        Some((base, query)) => (base, format!("?{query}")),
        None => (server, String::new()),
    };
    let (root, _) = base
        .rsplit_once('/')
        .expect("a Postgres URL names a database");
    format!("{root}/{name}{query}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Polls `check` until it holds, for at most five seconds. A test waits on the
/// effect it needs this way, not for a guessed length of time.
pub async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    let held = tokio::time::timeout(Duration::from_secs(5), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(held.is_ok(), "{what}, within five seconds");
}

/// Unix seconds the test moves by hand. The clock feeds `Harness::with_clock`;
/// the counter moves the window's end.
pub fn manual_clock(start: u64) -> (Clock, Arc<AtomicU64>) {
    let seconds = Arc::new(AtomicU64::new(start));
    let read = seconds.clone();
    (
        Arc::new(move || Duration::from_secs(read.load(Ordering::SeqCst))),
        seconds,
    )
}

pub struct Harness {
    pub app: Router,
    /// The admin listener's router. `send` routes every `/admin` path here, since
    /// the public router serves no admin route.
    pub admin: Router,
    pub state: AppState,
    _db: Arc<TestDatabase>,
    next_ip: AtomicU32,
    /// The app of each pool made here, so helpers can sign what the server checks.
    pools_app: std::sync::Mutex<std::collections::HashMap<String, String>>,
}

/// The commitment every fixture kit carries. The server checks its shape,
/// not its value, so one fixed digest serves.
pub fn kit_wrap_commit() -> Vec<u8> {
    vec![7; 64]
}

impl Harness {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config(tweak: impl FnOnce(&mut Config)) -> Self {
        let db = TestDatabase::new().await;
        Self::on(db, tweak).await
    }

    /// A server on an existing test database. Two of these on one database are
    /// two app instances sharing one store.
    pub async fn on(db: Arc<TestDatabase>, tweak: impl FnOnce(&mut Config)) -> Self {
        Self::build(db, tweak, system_clock()).await
    }

    /// A server whose rate limiters read `clock`, so a test decides when a
    /// window ends instead of waiting for the wall clock.
    pub async fn with_clock(clock: Clock) -> Self {
        Self::build(TestDatabase::new().await, |_| {}, clock).await
    }

    async fn build(db: Arc<TestDatabase>, tweak: impl FnOnce(&mut Config), clock: Clock) -> Self {
        let mut config = Config {
            database_url: db.url().to_owned(),
            trust_proxy: true,
            public_origin: Some(ORIGIN.into()),
            // Most tests create pools with no entitlement keys. The closed
            // default is tested by overriding this.
            open_pool_creation: true,
            // Peer routes are off by default; the rendezvous and relay tests need them.
            peers: true,
            ..Config::default()
        };
        tweak(&mut config);
        let state = AppState::open_with_clock(config, clock).await.unwrap();
        Self {
            app: routes::router(state.clone()),
            admin: routes::admin_router(state.clone()),
            state,
            _db: db,
            next_ip: AtomicU32::new(1),
            pools_app: Default::default(),
        }
    }

    /// The router that answers `uri`: the admin listener's for an admin path.
    fn router_for(&self, uri: &str) -> &Router {
        if uri.starts_with("/admin") {
            &self.admin
        } else {
            &self.app
        }
    }

    pub async fn send(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> Reply {
        let n = self.next_ip.fetch_add(1, Ordering::Relaxed);
        let mut builder = Request::builder().method(method.clone()).uri(uri).header(
            "x-forwarded-for",
            format!("10.{}.{}.{}", n >> 16 & 255, n >> 8 & 255, n & 255),
        );
        let owner = offer_owner_route(&method, uri).map(owner_token);
        if let Some(token) = token.or(owner.as_deref()) {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        // A client always names the host it dialed, which is the server's origin.
        builder = builder.header("host", "sync.example.com");
        for (name, value) in headers {
            // A caller-set address or host replaces the generated one.
            if name.eq_ignore_ascii_case("x-forwarded-for") || name.eq_ignore_ascii_case("host") {
                builder.headers_mut().unwrap().remove(*name);
            }
            builder = builder.header(*name, *value);
        }
        let request = match body {
            Some(value) => builder
                .header("content-type", "application/json")
                .body(Body::from(value.to_string())),
            None => builder.body(Body::empty()),
        }
        .unwrap();
        let response = self.router_for(uri).clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    /// A request whose body is raw bytes, for the chunk routes.
    pub async fn send_bytes(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Reply {
        let n = self.next_ip.fetch_add(1, Ordering::Relaxed);
        let mut builder = Request::builder().method(method).uri(uri).header(
            "x-forwarded-for",
            format!("10.{}.{}.{}", n >> 16 & 255, n >> 8 & 255, n & 255),
        );
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let request = builder
            .header("content-type", "application/octet-stream")
            .body(Body::from(body))
            .unwrap();
        let response = self.router_for(uri).clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Reply {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    pub async fn get(&self, uri: &str, token: Option<&str>) -> Reply {
        self.send(Method::GET, uri, token, &[], None).await
    }

    pub async fn post(&self, uri: &str, token: Option<&str>, body: Value) -> Reply {
        self.send(Method::POST, uri, token, &[], Some(body)).await
    }

    pub async fn put(&self, uri: &str, token: Option<&str>, body: Value) -> Reply {
        self.send(Method::PUT, uri, token, &[], Some(body)).await
    }

    pub async fn delete(&self, uri: &str, token: Option<&str>) -> Reply {
        self.send(Method::DELETE, uri, token, &[], None).await
    }

    /// A DELETE of `uri` with `token` and `body`.
    pub async fn delete_with(&self, uri: &str, token: &str, body: Value) -> Reply {
        self.send(Method::DELETE, uri, Some(token), &[], Some(body))
            .await
    }

    /// Deletes a pool row through the operator's admin route. The pool's id is
    /// retired with it, and its kit package goes with it.
    pub async fn admin_delete_pool(&self, pool_id: &str) -> Reply {
        self.delete(&format!("/admin/v1/pools/{pool_id}"), Some(ADMIN_TOKEN))
            .await
    }

    pub async fn challenge(&self) -> String {
        let reply = self.post("/v1/challenges", None, json!({})).await;
        reply.expect(201);
        reply.body["challenge"].as_str().unwrap().to_owned()
    }

    /// The app a pool was made under, which its challenge signatures cover.
    pub fn app_of(&self, pool_id: &str) -> String {
        self.pools_app
            .lock()
            .unwrap()
            .get(pool_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn session_body(&self, pool: &str, dev: &Dev, challenge: &str) -> Value {
        json!({
            "poolId": pool,
            "deviceId": dev.id,
            "challenge": challenge,
            "signature": dev.sign(&self.app_of(pool), "session", challenge, pool),
            "client": "testapp/1.0.0",
            "library": "1.0.0",
            "protocolMin": 2,
            "protocolMax": 2,
        })
    }

    pub async fn sign_in(&self, pool: &str, dev: &Dev) -> Reply {
        let challenge = self.challenge().await;
        self.post(
            "/v1/sessions",
            None,
            self.session_body(pool, dev, &challenge),
        )
        .await
    }

    pub async fn token(&self, pool: &str, dev: &Dev) -> String {
        let reply = self.sign_in(pool, dev).await;
        reply.expect(200);
        reply.body["session"]["token"].as_str().unwrap().to_owned()
    }

    pub async fn sql_i64(&self, sql: &'static str, bind: &str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(bind)
            .fetch_one(&self.state.db)
            .await
            .unwrap()
    }
}

/// The segment kinds a feed carries, as the segment format numbers them.
pub const SEG_RECORD: u8 = 1;
pub const SEG_CHAIN: u8 = 2;

/// The payload of an add, a recover start: the device's id and keys.
pub fn device_payload(dev: &Dev) -> Vec<u8> {
    fields(&[dev.id.as_bytes(), &dev.key.public(), &dev.box_pub])
}

pub fn remove_payload(device_id: &str) -> Vec<u8> {
    fields(&[device_id.as_bytes()])
}

/// The payload of a rekey: the new keys, a zero from-seq and an empty new
/// signature. The server reads the keys and never checks the signature.
pub fn rekey_payload(
    sign_pub: &[u8],
    box_pub: &[u8],
    from_seq: u64,
    new_signature: &[u8],
) -> Vec<u8> {
    let mut out = fields(&[sign_pub, box_pub]);
    out.extend_from_slice(&from_seq.to_be_bytes());
    push_lp(&mut out, new_signature).unwrap();
    out
}

/// The payload of a kit change: the kit's sign key, id, sealed package, box key
/// and wrap commitment.
pub fn kit_payload(recovery: &SignKey, kit_id: &[u8], kit_box: &[u8]) -> Vec<u8> {
    fields(&[
        &recovery.public(),
        kit_id,
        &kit_package_for(&recovery.public()),
        kit_box,
        &kit_wrap_commit(),
    ])
}

/// One feed segment as a device writes it: the P1 signature by `key` over the
/// feed body. `entries` are (kind, bytes) pairs in order.
pub fn segment(
    app: &str,
    pool_id: &str,
    device_id: &str,
    key: &SignKey,
    seq: u64,
    entries: &[(u8, Vec<u8>)],
) -> Vec<u8> {
    let mut body = b"KSFD".to_vec();
    body.push(2);
    push_lp(&mut body, app.as_bytes()).unwrap();
    push_lp(&mut body, pool_id.as_bytes()).unwrap();
    push_lp(&mut body, device_id.as_bytes()).unwrap();
    body.extend_from_slice(&seq.to_be_bytes());
    body.extend_from_slice(&[0u8; 64]);
    body.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (kind, bytes) in entries {
        body.push(*kind);
        body.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        body.extend_from_slice(bytes);
    }
    kodsync::cms::sign_p1(key, &body)
}

/// The genesis of a feed pool: the creator's signed entry, naming the kit.
pub fn genesis_entry(app: &str, pool_id: &str, owner: &Dev, recovery: &SignKey) -> Vec<u8> {
    let kit_box = box_pub();
    let payload = fields(&[
        owner.id.as_bytes(),
        &owner.key.public(),
        &owner.box_pub,
        &recovery.public(),
        &kit_id_for(&recovery.public()),
        &kit_package_for(&recovery.public()),
        &kit_box,
        &kit_wrap_commit(),
    ]);
    entry(
        app,
        pool_id,
        0,
        &[0; 64],
        Kind::Genesis,
        &owner.id,
        &payload,
        &owner.key,
    )
}

impl Harness {
    /// Registers a feed pool whose genesis is signed by `owner`, and returns its
    /// session as the pool's creator.
    pub async fn create_pool_owned_by(&self, app: &str, owner: Dev) -> Pool {
        let id = pool_id();
        let recovery = signing_key();
        let body = self.create_body(&id, app, &owner, &recovery).await;
        let reply = self.post("/v1/feed-pools", None, body).await;
        reply.expect(201);
        let token = reply.body["session"]["token"].as_str().unwrap().to_owned();
        Pool {
            id,
            app: app.to_owned(),
            owner,
            recovery,
            token,
        }
    }

    /// The body that registers a feed pool with `owner` as its creator, signed
    /// by `owner` over a fresh challenge.
    pub async fn create_body(
        &self,
        pool: &str,
        app: &str,
        owner: &Dev,
        recovery: &SignKey,
    ) -> Value {
        let chain = genesis_entry(app, pool, owner, recovery);
        self.registration_body(pool, app, owner, &chain, &[]).await
    }

    /// A `POST /v1/feed-pools` body in which `device` registers with the genesis
    /// `chain` and the chain `entries` after it. `device` signs the `create-pool`
    /// message over a fresh challenge with its own key.
    pub async fn registration_body(
        &self,
        pool: &str,
        app: &str,
        device: &Dev,
        chain: &[u8],
        entries: &[Vec<u8>],
    ) -> Value {
        self.pools_app
            .lock()
            .unwrap()
            .insert(pool.to_owned(), app.to_owned());
        let challenge = self.challenge().await;
        json!({
            "poolId": pool,
            "app": app,
            "protocol": 2,
            "device": device.json(2, 2),
            "chain": b64u(chain),
            "entries": entries.iter().map(|e| b64u(e)).collect::<Vec<_>>(),
            "challenge": challenge,
            "signature": device.sign(app, "create-pool", &challenge, pool),
        })
    }

    pub async fn create_pool(&self, app: &str) -> Pool {
        self.create_pool_owned_by(app, Dev::new()).await
    }

    /// Writes one file of a pool under `path`, with `token` as the bearer.
    pub async fn put_file(&self, pool: &str, token: &str, path: &str, bytes: Vec<u8>) -> Reply {
        self.send_bytes(
            Method::PUT,
            &format!("/v1/pools/{pool}/files/{path}"),
            Some(token),
            &[],
            bytes,
        )
        .await
    }

    pub async fn get_file(&self, pool: &str, token: &str, path: &str) -> Reply {
        self.get(&format!("/v1/pools/{pool}/files/{path}"), Some(token))
            .await
    }

    pub async fn list_files(&self, pool: &str, token: &str, dir: &str) -> Reply {
        self.get(&format!("/v1/pools/{pool}/files?dir={dir}"), Some(token))
            .await
    }

    pub async fn delete_file(&self, pool: &str, token: &str, path: &str) -> Reply {
        self.delete(&format!("/v1/pools/{pool}/files/{path}"), Some(token))
            .await
    }

    /// Writes a segment of `writer`'s feed, at `seq`, under `path`'s own name.
    pub async fn write_segment(
        &self,
        pool: &Pool,
        token: &str,
        writer: &Dev,
        seq: u64,
        entries: &[(u8, Vec<u8>)],
    ) -> Reply {
        let bytes = segment(&pool.app, &pool.id, &writer.id, &writer.key, seq, entries);
        self.put_file(
            &pool.id,
            token,
            &format!("feeds/{}/{seq}.seg", writer.id),
            bytes,
        )
        .await
    }

    /// Writes a kit-signed recovery file: `name` is `start` or `complete`.
    /// Writes a recovery file as the kit. The server names a start or complete
    /// by the SHA-512 of its entry, so the name is made here; `label` gives only
    /// the kind, `.start` or `.complete`.
    pub async fn write_recovery(&self, pool: &Pool, label: &str, entry: Vec<u8>) -> Reply {
        let kind = &label[label.rfind('.').expect("a label names the kind")..];
        let name = format!("{}{kind}", b64u(&kodsync::auth::sha512(&entry)));
        let token = self.kit_session(pool).await;
        self.put_file(&pool.id, &token, &format!("recover/{name}"), entry)
            .await
    }

    /// A session as the recovery kit, for its own writes under `recover/` and `clock/`.
    pub async fn kit_session(&self, pool: &Pool) -> String {
        let challenge = self.challenge().await;
        let signature = sign_with(
            &pool.recovery,
            &pool.app,
            "session",
            &challenge,
            &pool.id,
            KIT_DEVICE,
        );
        let reply = self
            .post(
                "/v1/sessions",
                None,
                json!({
                    "poolId": pool.id,
                    "deviceId": KIT_DEVICE,
                    "challenge": challenge,
                    "signature": signature,
                    "client": "kit/1.0.0",
                    "library": "1.0.0",
                    "protocolMin": 2,
                    "protocolMax": 2,
                }),
            )
            .await;
        reply.expect(200);
        reply.body["session"]["token"].as_str().unwrap().to_owned()
    }

    pub async fn put_offer(
        &self,
        offer: &str,
        name: &str,
        token: Option<&str>,
        bytes: Vec<u8>,
    ) -> Reply {
        self.send_bytes(
            Method::PUT,
            &format!("/v1/offers/{offer}/{name}"),
            token,
            &[],
            bytes,
        )
        .await
    }

    pub async fn get_offer(&self, offer: &str, name: &str) -> Reply {
        self.get(&format!("/v1/offers/{offer}/{name}"), None).await
    }

    pub async fn delete_offer(&self, offer: &str, token: &str) -> Reply {
        self.delete(&format!("/v1/offers/{offer}"), Some(token))
            .await
    }
}

/// The device id the recovery kit signs in as.
pub const KIT_DEVICE: &str = "kodsyncRecoveryKitAAAA";
