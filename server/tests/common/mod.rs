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
use kodsync::chain::{CHAIN_VERSION, KIT_ACTOR, Kind, push_lp, rekey_message};
use kodsync::config::Config;
use kodsync::db::Backend;
use kodsync::ratelimit::{Clock, system_clock};
use kodsync::{AppState, routes};
use serde_json::{Value, json};
use sqlx::Connection;
use tempfile::TempDir;
use tower::ServiceExt;

pub use kodsync::sign::SignKey;

pub const ADMIN_TOKEN: &str = "admin-token-admin-token-admin-token-0123";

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

/// An epoch wrap of the profile: a P3 envelope under a 32-byte key id around a
/// P2 with 196 bytes of content. `fill` sets the key id, so two wraps differ.
pub fn wrap(fill: u8) -> String {
    let inner = envelope::p2(&[fill; 32], &[2; 1568], &[3; 40], &[4; 196], &[5; 16]);
    b64u(&envelope::p3(&[fill; 32], &[3; 40], &inner, &[5; 16]))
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

/// The rekey payload: the new keys, and a signature by `new_signer` over the
/// entry's position. A correct rekey passes the new key as `new_signer`.
#[allow(clippy::too_many_arguments)]
pub fn rekey_payload(
    app: &str,
    pool_id: &str,
    seq: u64,
    prev: &[u8; 64],
    actor: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
    new_signer: &SignKey,
) -> Vec<u8> {
    let message = rekey_message(app, pool_id, seq, prev, actor, sign_pub, box_pub, 0).unwrap();
    let new_signature = new_signer.sign(&message);
    let mut out = fields(&[sign_pub, box_pub]);
    out.extend_from_slice(&0u64.to_be_bytes());
    push_lp(&mut out, &new_signature).unwrap();
    out
}

/// The rotate payload: the epoch, then SHA-512 of the epoch's auth tag.
pub fn rotate_payload(epoch: u32, auth_hash: &[u8; 64]) -> Vec<u8> {
    let mut out = epoch.to_be_bytes().to_vec();
    out.extend_from_slice(auth_hash);
    out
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

pub fn sign_with(
    key: &SignKey,
    app: &str,
    purpose: &str,
    challenge: &str,
    pool_id: &str,
    device_id: &str,
) -> String {
    let message = challenge_message(purpose, app, challenge, pool_id, device_id)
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
            // Most tests create pools with no entitlement keys. The closed
            // default is tested by overriding this.
            open_pool_creation: true,
            // Peer routes are off by default; the rendezvous and relay tests need them.
            peers: true,
            ..Config::default()
        };
        tweak(&mut config);
        let state = AppState::open_with_clock(config, clock).await.unwrap();
        kodsync::events::spawn_relay(&state).await;
        Self {
            app: routes::router(state.clone()),
            state,
            _db: db,
            next_ip: AtomicU32::new(1),
            pools_app: Default::default(),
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
        for (name, value) in headers {
            // A caller-set address replaces the generated one.
            if name.eq_ignore_ascii_case("x-forwarded-for") {
                builder.headers_mut().unwrap().remove("x-forwarded-for");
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
        let response = self.app.clone().oneshot(request).await.unwrap();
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
        let response = self.app.clone().oneshot(request).await.unwrap();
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

    /// The pool's head, from the public head route.
    pub async fn head(&self, pool_id: &str) -> (u64, [u8; 64]) {
        let reply = self
            .get(&format!("/v1/pools/{pool_id}/chain/head"), None)
            .await;
        reply.expect(200);
        let seq = reply.body["seq"].as_u64().unwrap();
        let hash = URL_SAFE_NO_PAD
            .decode(reply.body["hash"].as_str().unwrap())
            .unwrap();
        (seq, hash.try_into().unwrap())
    }

    /// The pool's head hash, as the head route spells it.
    pub async fn head_hash(&self, pool_id: &str) -> String {
        let reply = self
            .get(&format!("/v1/pools/{pool_id}/chain/head"), None)
            .await;
        reply.body["hash"].as_str().unwrap().to_owned()
    }

    /// The next entry of the pool, as the request field `chain`: it extends
    /// the head read just now, and `signer` signs it as `actor`.
    pub async fn next_entry(
        &self,
        app: &str,
        pool_id: &str,
        kind: Kind,
        actor: &str,
        signer: &SignKey,
        payload: &[u8],
    ) -> String {
        let (seq, prev) = self.head(pool_id).await;
        b64u(&entry(
            app,
            pool_id,
            seq + 1,
            &prev,
            kind,
            actor,
            payload,
            signer,
        ))
    }

    /// A recover request for `device`. Its recover-start entry is signed by
    /// the recovery kit `kit`.
    pub async fn recover_body(
        &self,
        app: &str,
        pool_id: &str,
        device: &Dev,
        kit: &SignKey,
    ) -> Value {
        let payload = fields(&[device.id.as_bytes(), &device.key.public(), &device.box_pub]);
        let chain = self
            .next_entry(app, pool_id, Kind::RecoverStart, KIT_ACTOR, kit, &payload)
            .await;
        json!({"device": device.json(2, 2), "chain": chain})
    }

    /// `{challenge, signature}` by `signer` for `purpose` on `target`.
    pub async fn proof(&self, signer: &Dev, purpose: &str, pool_id: &str, target: &str) -> Value {
        let challenge = self.challenge().await;
        let app = self.app_of(pool_id);
        let signature = sign_with(&signer.key, &app, purpose, &challenge, pool_id, target);
        json!({ "challenge": challenge, "signature": signature })
    }

    /// Marks the pool due, the state a removal or a rekey by another member
    /// leaves it in. A rotation is refused unless the pool is due.
    pub async fn mark_due(&self, pool: &Pool) {
        sqlx::query("UPDATE pools SET rotation_due = 1 WHERE id = $1")
            .bind(&pool.id)
            .execute(&self.state.db)
            .await
            .unwrap();
    }

    /// The owner removes `device_id`, with its token and a remove entry.
    pub async fn remove(&self, pool: &Pool, device_id: &str) -> Reply {
        let body = self
            .remove_body(pool, &pool.owner, &pool.owner, device_id)
            .await;
        let uri = format!("/v1/pools/{}/devices/{device_id}", pool.id);
        self.send(Method::DELETE, &uri, Some(&pool.token), &[], Some(body))
            .await
    }

    /// The body a device sends to replace its keys. The rekey entry is signed by
    /// `entry_signer` (the device's old key when honest) and carries the new keys,
    /// signed by `new_signer` over the entry's position.
    pub async fn rekey_body(
        &self,
        pool: &Pool,
        entry_signer: &SignKey,
        new_signer: &SignKey,
        new: &Dev,
    ) -> Value {
        let (seq, prev) = self.head(&pool.id).await;
        let payload = rekey_payload(
            &pool.app,
            &pool.id,
            seq + 1,
            &prev,
            &pool.owner.id,
            &new.key.public(),
            &new.box_pub,
            new_signer,
        );
        let chain = entry(
            &pool.app,
            &pool.id,
            seq + 1,
            &prev,
            Kind::Rekey,
            &pool.owner.id,
            &payload,
            entry_signer,
        );
        json!({ "chain": b64u(&chain) })
    }

    /// The body of a remove call: a remove entry signed by `signer`, as
    /// `actor`.
    pub async fn remove_body(
        &self,
        pool: &Pool,
        actor: &Dev,
        signer: &Dev,
        device_id: &str,
    ) -> Value {
        let payload = fields(&[device_id.as_bytes()]);
        let chain = self
            .next_entry(
                &pool.app,
                &pool.id,
                Kind::Remove,
                &actor.id,
                &signer.key,
                &payload,
            )
            .await;
        json!({ "chain": chain })
    }

    /// A DELETE of `uri` with `token` and `body`.
    pub async fn delete_with(&self, uri: &str, token: &str, body: Value) -> Reply {
        self.send(Method::DELETE, uri, Some(token), &[], Some(body))
            .await
    }

    /// `signer`, holding `token`, deletes `pool_id`.
    pub async fn delete_pool(&self, pool_id: &str, token: &str, signer: &Dev) -> Reply {
        let proof = self.proof(signer, "delete-pool", pool_id, &signer.id).await;
        let uri = format!("/v1/pools/{pool_id}");
        self.send(Method::DELETE, &uri, Some(token), &[], Some(proof))
            .await
    }

    pub async fn challenge(&self) -> String {
        let reply = self.post("/v1/challenges", None, json!({})).await;
        reply.expect(201);
        reply.body["challenge"].as_str().unwrap().to_owned()
    }

    /// A create request whose genesis entry is signed by `owner`.
    pub fn create_body(&self, pool: &str, app: &str, owner: &Dev, recovery: &SignKey) -> Value {
        self.pools_app
            .lock()
            .unwrap()
            .insert(pool.to_owned(), app.to_owned());
        let kit_box = box_pub();
        let genesis = fields(&[
            owner.id.as_bytes(),
            &owner.key.public(),
            &owner.box_pub,
            &recovery.public(),
            &kit_id_for(&recovery.public()),
            &kit_package_for(&recovery.public()),
            &kit_box,
            &kit_wrap_commit(),
        ]);
        let chain = b64u(&entry(
            app,
            pool,
            0,
            &[0; 64],
            Kind::Genesis,
            &owner.id,
            &genesis,
            &owner.key,
        ));
        json!({
            "poolId": pool,
            "app": app,
            "protocol": 2,
            "recovery": {
                "signPub": b64u(&recovery.public()),
                "boxPub": b64u(&kit_box),
                "wrapCommit": b64u(&kit_wrap_commit()),
                "wraps": [{"epoch": 1, "blob": wrap(1)}],
            },
            "device": owner.json(2, 2),
            "chain": chain,
        })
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

    pub async fn create_pool(&self, app: &str) -> Pool {
        self.create_pool_owned_by(app, Dev::new()).await
    }

    /// A pool whose genesis is signed by `owner`, of whatever suite it holds.
    pub async fn create_pool_owned_by(&self, app: &str, owner: Dev) -> Pool {
        let id = pool_id();
        let recovery = signing_key();
        let reply = self
            .post(
                "/v1/pools",
                None,
                self.create_body(&id, app, &owner, &recovery),
            )
            .await;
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

    pub async fn info(&self, pool: &Pool) -> Value {
        let reply = self
            .get(&format!("/v1/pools/{}", pool.id), Some(&pool.token))
            .await;
        reply.expect(200);
        reply.body
    }

    /// The digits step of an offer: the pool's owner answers, then the new
    /// device reveals its nonce. The server takes a welcome only after both.
    pub async fn confirm_offer(&self, pool: &Pool, offer: &str) {
        self.put(
            &format!("/v1/pools/{}/offers/{offer}/answer", pool.id),
            Some(&pool.token),
            json!({"answer": b64u(b"sealed answer")}),
        )
        .await
        .expect(204);
        self.put(
            &format!("/v1/offers/{offer}/reveal"),
            Some(&owner_token(offer)),
            json!({"reveal": b64u(b"sealed nonce")}),
        )
        .await
        .expect(204);
    }

    /// The whole invite flow: the new device offers, the owner welcomes it.
    /// The new device is left `invited`.
    pub async fn invite(&self, pool: &Pool, new_device: &Dev) -> String {
        let offer = offer_id();
        self.put(
            &format!("/v1/offers/{offer}"),
            None,
            json!({"app": pool.app, "hello": b64u(b"hello")}),
        )
        .await
        .expect(201);
        self.confirm_offer(pool, &offer).await;
        let epoch = self.info(pool).await["currentEpoch"].clone();
        let payload = fields(&[
            new_device.id.as_bytes(),
            &new_device.key.public(),
            &new_device.box_pub,
        ]);
        let chain = self
            .next_entry(
                &pool.app,
                &pool.id,
                Kind::Add,
                &pool.owner.id,
                &pool.owner.key,
                &payload,
            )
            .await;
        self.put(
            &format!("/v1/pools/{}/offers/{offer}", pool.id),
            Some(&pool.token),
            json!({
                "device": new_device.json(2, 2),
                "welcome": b64u(b"welcome"),
                "epoch": epoch,
                "chain": chain,
            }),
        )
        .await
        .expect(201);
        offer
    }

    /// Invite then sign in, which activates the device. Returns its token.
    pub async fn join(&self, pool: &Pool, dev: &Dev) -> String {
        self.invite(pool, dev).await;
        self.token(&pool.id, dev).await
    }

    /// Opens the live stream of `pool` with `token`. The body is read by the
    /// caller, so a stream stays open until the test drops it.
    /// A stream request from `ip`, the address a trusted proxy reports.
    pub async fn events_from(&self, pool: &str, token: &str, ip: &str) -> Feed {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/v1/pools/{pool}/events"))
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-for", ip)
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        Feed {
            status: parts.status,
            headers: parts.headers,
            body,
            pending: String::new(),
            wait: std::time::Duration::from_secs(5),
        }
    }

    pub async fn events(&self, pool: &str, token: &str) -> Feed {
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("/v1/pools/{pool}/events"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        Feed {
            status: parts.status,
            headers: parts.headers,
            body,
            pending: String::new(),
            wait: std::time::Duration::from_secs(5),
        }
    }

    pub async fn push(&self, pool: &str, token: &str, records: Value) -> Reply {
        self.send(
            Method::POST,
            &format!("/v1/pools/{pool}/records"),
            Some(token),
            &[("Kodsync-Protocol", "2")],
            Some(json!({"records": records})),
        )
        .await
    }

    /// Inserts `n` active filler devices straight into the table, to reach the device limit.
    pub async fn fill_devices(&self, pool_id: &str, n: usize) {
        for i in 0..n {
            sqlx::query(
                "INSERT INTO devices (pool_id, id, status, sign_pub, box_pub, platform, client, library,
                    protocol_min, protocol_max, joined_on, joined_protocol, joined_library, last_seen_on)
                 VALUES ($1, $2, 'active', $3, $4, 'a', 'c', '1', 2, 2, '2026-01-01', 2, '1', '2026-01-01')",
            )
            .bind(pool_id)
            .bind(format!("filler-{i}"))
            .bind(vec![0u8])
            .bind(vec![0u8])
            .execute(&self.state.db)
            .await
            .unwrap();
        }
    }

    pub async fn sql_i64(&self, sql: &'static str, bind: &str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(bind)
            .fetch_one(&self.state.db)
            .await
            .unwrap()
    }

    /// Moves a pool's open recovery `hours` into the past, as if the wait had
    /// passed on the server's clock.
    pub async fn age_recovery(&self, pool_id: &str, hours: i64) {
        sqlx::query("UPDATE recoveries SET started_at = started_at - $1 WHERE pool_id = $2")
            .bind(hours * 3600)
            .bind(pool_id)
            .execute(&self.state.db)
            .await
            .unwrap();
    }
}

/// A live stream being read. Frames arrive as text; `next_block` splits them
/// on the blank line that ends each event or comment.
pub struct Feed {
    pub status: StatusCode,
    pub headers: HeaderMap,
    body: Body,
    pending: String,
    /// How long a read waits before the test fails.
    pub wait: std::time::Duration,
}

impl Feed {
    /// The next event or comment block, without its terminator. `None` once
    /// the server has closed the stream.
    pub async fn next_block(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.pending.find("\n\n") {
                let block = self.pending[..end].to_owned();
                self.pending.drain(..end + 2);
                return Some(block);
            }
            let frame = tokio::time::timeout(self.wait, self.body.frame())
                .await
                .expect("the stream sent nothing in time")?
                .ok()?;
            if let Ok(data) = frame.into_data() {
                self.pending.push_str(&String::from_utf8_lossy(&data));
            }
        }
    }

    /// The next event's JSON. Comments are skipped.
    pub async fn next_data(&mut self) -> Option<Value> {
        loop {
            let block = self.next_block().await?;
            if let Some(data) = block.strip_prefix("data: ") {
                return Some(serde_json::from_str(data).unwrap());
            }
        }
    }

    /// Reads to the end of a refused request, as a `Reply`.
    pub async fn reply(mut self) -> Reply {
        let mut bytes = Vec::new();
        while let Some(frame) = self.body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                bytes.extend_from_slice(&data);
            }
        }
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Reply {
            status: self.status,
            headers: self.headers,
            body,
        }
    }
}
