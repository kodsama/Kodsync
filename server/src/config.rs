// SPDX-License-Identifier: AGPL-3.0-only
//! Settings from environment variables. The admin token is read here, hashed
//! and never printed.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use sha2::{Digest, Sha512};

use crate::db::Backend;
use crate::sign::SignPub;
use crate::wire::{check_app, decode_b64u};

pub const MIN_ADMIN_TOKEN_CHARS: usize = 32;
pub const MIN_ADMIN_TOKEN_DISTINCT: usize = 16;

#[derive(Clone)]
pub struct Config {
    pub addr: String,
    /// Listens for the admin routes alone, so the public `addr` never serves
    /// them. `None` serves them on `addr`.
    pub admin_addr: Option<String>,
    /// `sqlite://` or `postgres://`. Chooses the backend.
    pub database_url: String,
    /// SHA-512 of the admin token. `None` switches the admin routes off.
    pub admin_token_hash: Option<[u8; 64]>,
    /// Read the client address from X-Forwarded-For. Turn on only behind a proxy
    /// that sets the header itself.
    pub trust_proxy: bool,
    /// Serve the OpenAPI spec at `/openapi.yaml` and Swagger UI at `/docs`.
    pub api_docs: bool,
    pub pool_bytes: i64,
    /// Refuse new challenges with `server_busy` past this many live ones.
    pub max_challenges: i64,
    /// Refuse new offers with `server_busy` past this many live ones.
    pub max_offers: i64,
    /// Refuse pool creation with `server_busy` at this many pools. 0 is no limit.
    /// Bounds the disk the pools can fill, since address rotation makes the
    /// per-address limits worth little on their own.
    pub max_pools: i64,
    /// Live challenges one address (IPv4) or /48 (IPv6) may hold. Past it that
    /// source gets `server_busy` while other sources still get challenges.
    pub max_challenges_per_address: i64,
    /// Live offers one address or /48 may hold. See `max_challenges_per_address`.
    pub max_offers_per_address: i64,
    /// Bytes of live offer files the server holds. Past it a write answers
    /// `507 quota_exceeded`. Each offer is at most about 97 KiB.
    pub max_offer_bytes: i64,
    /// Bytes of live offer files one address or /48 may hold. Past it that
    /// source's writes answer `507 quota_exceeded`.
    pub max_offer_bytes_per_address: i64,
    /// Devices one pool holds at once: its members, the invited, and the kit.
    /// Removed devices do not count. Past it the chain's adds are not admitted,
    /// so the device gets no key. A recovery is not capped: its kit admits one device.
    pub max_devices_per_pool: i64,
    /// Bytes of request bodies held at once, across all requests. A request
    /// past it gets `server_busy`. Sized to leave room under the container's
    /// 512 MiB memory limit.
    pub max_body_bytes: usize,
    /// The share of `max_body_bytes` one site (IPv6: one /48) may hold, so
    /// one source with slow bodies cannot refuse every other client. A site's
    /// /64s share it, so spreading bodies over addresses does not grow it.
    pub max_body_bytes_per_address: usize,
    /// Requests in flight at once. Past it new requests get `server_busy`.
    pub max_concurrency: usize,
    /// Connections open at once, whatever they carry. Past it the accept loop
    /// waits for one to close, so a server with no proxy in front cannot run
    /// out of descriptors. A proxy's own connection limits sit in front of this.
    pub max_connections: usize,
    /// Off makes every rate limiter allow all. For test runs from one address.
    pub rate_limits: bool,
    /// ML-DSA-87 keys of app backends that sign entitlement tokens, by app id.
    /// Empty with `open_pool_creation` off refuses pool creation outright.
    pub entitlement_keys: HashMap<String, SignPub>,
    /// Canonical origin of this server, `scheme://host[:port]`. Entitlement
    /// tokens must name it as `aud`, so a token minted for one deployment is
    /// refused by another that trusts the same app key. Required when
    /// `entitlement_keys` is set.
    pub public_origin: Option<String>,
    /// Lets anyone create a pool when no entitlement keys are set. Off by
    /// default, so a server nobody configured cannot be filled by strangers.
    pub open_pool_creation: bool,
    /// Serve the peer features: rendezvous, where peers post presences, and the
    /// WebSocket relay that pairs peers which cannot reach each other directly.
    /// Off by default. Off, their routes answer `404`, and the relay carries no
    /// bytes at all.
    pub peers: bool,
    /// Relayed pairings open at once. Past it a pairing is refused.
    pub max_relay_pairings: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8080".into(),
            admin_addr: None,
            database_url: "sqlite://./kodsync.db?mode=rwc".into(),
            admin_token_hash: None,
            trust_proxy: false,
            api_docs: false,
            pool_bytes: 268_435_456,
            max_challenges: 100_000,
            max_offers: 20_000,
            max_pools: 1_000,
            max_challenges_per_address: 200,
            max_offers_per_address: 200,
            max_offer_bytes: 256 * 1024 * 1024,
            max_offer_bytes_per_address: 16 * 1024 * 1024,
            max_devices_per_pool: 32,
            max_body_bytes: 256 * 1024 * 1024,
            max_body_bytes_per_address: 8 * 1024 * 1024,
            max_concurrency: 512,
            max_connections: 1024,
            rate_limits: true,
            entitlement_keys: HashMap::new(),
            public_origin: None,
            open_pool_creation: false,
            peers: false,
            max_relay_pairings: 64,
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    Invalid(&'static str, String),
    File(&'static str, String, String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(name, why) => write!(f, "{name} is invalid: {why}"),
            Self::File(name, path, why) => write!(f, "{name} cannot be read from {path}: {why}"),
        }
    }
}

impl std::error::Error for ConfigError {}

fn addr_host(addr: &str) -> &str {
    match addr.rsplit_once(':') {
        Some((host, _)) => host.trim_start_matches('[').trim_end_matches(']'),
        None => addr,
    }
}

fn addr_is_loopback(addr: &str) -> bool {
    let host = addr_host(addr);
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `[::ffff:0.0.0.0]` binds every IPv4 address on a dual-stack host, so the
/// mapped form counts as the wildcard it maps.
fn addr_is_unspecified(addr: &str) -> bool {
    addr_host(addr)
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_unspecified())
}

impl Config {
    pub fn backend(&self) -> Backend {
        Backend::of(&self.database_url)
    }

    /// True when the listen address is this machine only. Checked by name, so a
    /// hostname like `localhost` counts too.
    pub fn binds_loopback(&self) -> bool {
        addr_is_loopback(&self.addr)
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok(), |path| std::fs::read(path))
    }

    /// `lookup` reads variables and `read_file` reads the token file. Both are
    /// parameters so tests run without the process environment.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> Result<Self, ConfigError> {
        let set = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let flag = |name: &'static str, default: bool| -> Result<bool, ConfigError> {
            match set(name).as_deref() {
                None => Ok(default),
                Some("true" | "1") => Ok(true),
                Some("false" | "0") => Ok(false),
                Some(_) => Err(ConfigError::Invalid(name, "use true or false".into())),
            }
        };
        let whole = |name: &'static str, default: i64, min: i64| -> Result<i64, ConfigError> {
            match set(name) {
                None => Ok(default),
                Some(v) => v.parse::<i64>().ok().filter(|n| *n >= min).ok_or_else(|| {
                    let rule = if min == 0 {
                        "use a whole number, 0 or more"
                    } else {
                        "use a positive whole number"
                    };
                    ConfigError::Invalid(name, rule.into())
                }),
            }
        };
        let positive = |name: &'static str, default: i64| whole(name, default, 1);
        let rate_limits = match set("KODSYNC_RATE_LIMITS").as_deref() {
            None | Some("on") => true,
            Some("off") => false,
            Some(_) => {
                return Err(ConfigError::Invalid(
                    "KODSYNC_RATE_LIMITS",
                    "use on or off".into(),
                ));
            }
        };
        let defaults = Self::default();

        let admin_token_hash = match set("KODSYNC_ADMIN_TOKEN_FILE") {
            None => None,
            Some(path) => {
                let name = "KODSYNC_ADMIN_TOKEN_FILE";
                let bytes = read_file(Path::new(&path))
                    .map_err(|e| ConfigError::File(name, path.clone(), e.kind().to_string()))?;
                let token = String::from_utf8(bytes)
                    .map_err(|_| ConfigError::Invalid(name, "the file is not UTF-8".into()))?;
                let token = token.trim();
                if token.chars().count() < MIN_ADMIN_TOKEN_CHARS {
                    return Err(ConfigError::Invalid(
                        name,
                        format!("the token needs at least {MIN_ADMIN_TOKEN_CHARS} characters"),
                    ));
                }
                // Length alone passes a token of one repeated character. A
                // random token of 32 characters has far more distinct ones.
                let distinct: std::collections::HashSet<char> = token.chars().collect();
                if distinct.len() < MIN_ADMIN_TOKEN_DISTINCT {
                    return Err(ConfigError::Invalid(
                        name,
                        format!(
                            "the token needs at least {MIN_ADMIN_TOKEN_DISTINCT} different characters; make one with openssl rand -base64 48"
                        ),
                    ));
                }
                Some(Sha512::digest(token.as_bytes()).into())
            }
        };

        let entitlement_keys = match set("KODSYNC_ENTITLEMENT_KEYS") {
            None => HashMap::new(),
            Some(list) => parse_entitlement_keys(&list)?,
        };
        let public_origin = set("KODSYNC_PUBLIC_ORIGIN")
            .map(|origin| parse_public_origin(&origin))
            .transpose()?;
        if public_origin.is_none() && !entitlement_keys.is_empty() {
            return Err(ConfigError::Invalid(
                "KODSYNC_PUBLIC_ORIGIN",
                "required when KODSYNC_ENTITLEMENT_KEYS is set: tokens are bound to this origin"
                    .into(),
            ));
        }

        let addr = set("KODSYNC_ADDR").unwrap_or(defaults.addr);
        // Without a configured origin, a sign-in would take its origin from the
        // Host header, which any client may set. A public server must name itself.
        if public_origin.is_none() && !addr_is_loopback(&addr) {
            return Err(ConfigError::Invalid(
                "KODSYNC_PUBLIC_ORIGIN",
                "required on a public KODSYNC_ADDR: sign-ins are bound to this origin, and a loopback KODSYNC_ADDR is for development only".into(),
            ));
        }
        let admin_addr = set("KODSYNC_ADMIN_ADDR");
        // The admin routes take their token over plain http, so they stay on this
        // machine unless the operator opts in, as when a proxy on another host reaches them.
        let admin_public_bind = flag("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", false)?;
        if admin_addr.as_deref().is_some_and(|a| !addr_is_loopback(a)) && !admin_public_bind {
            return Err(ConfigError::Invalid(
                "KODSYNC_ADMIN_ADDR",
                "use a loopback address, or set KODSYNC_ADMIN_ALLOW_PUBLIC_BIND=true: the admin routes run over plain http".into(),
            ));
        }
        // A wildcard answers on every network the host joins, so the opt-in, meant
        // for one address only a proxy reaches, does not cover it.
        if admin_addr.as_deref().is_some_and(addr_is_unspecified) {
            return Err(ConfigError::Invalid(
                "KODSYNC_ADMIN_ADDR",
                "name one address, not a wildcard: the admin routes would answer on every network"
                    .into(),
            ));
        }
        // Rate limits are what stands between a public address and a flood, and
        // they also bound admin token guesses.
        if !rate_limits
            && (!addr_is_loopback(&addr)
                || admin_addr.as_deref().is_some_and(|a| !addr_is_loopback(a)))
        {
            return Err(ConfigError::Invalid(
                "KODSYNC_RATE_LIMITS",
                "off is for loopback only: a public KODSYNC_ADDR needs the limits".into(),
            ));
        }
        let open_pool_creation = flag("KODSYNC_OPEN_POOL_CREATION", defaults.open_pool_creation)?;
        // Anyone on the network could fill the pool count of a server that has
        // no keys, so such a server must stay on a private address.
        if open_pool_creation && entitlement_keys.is_empty() && !addr_is_loopback(&addr) {
            return Err(ConfigError::Invalid(
                "KODSYNC_OPEN_POOL_CREATION",
                "needs KODSYNC_ENTITLEMENT_KEYS or a loopback KODSYNC_ADDR: anyone could fill the pool count".into(),
            ));
        }

        Ok(Self {
            addr,
            admin_addr,
            database_url: database_url(&set, &read_file)?,
            admin_token_hash,
            trust_proxy: flag("KODSYNC_TRUST_PROXY", defaults.trust_proxy)?,
            api_docs: flag("KODSYNC_API_DOCS", defaults.api_docs)?,
            pool_bytes: positive("KODSYNC_POOL_BYTES", defaults.pool_bytes)?,
            max_challenges: positive("KODSYNC_MAX_CHALLENGES", defaults.max_challenges)?,
            max_offers: positive("KODSYNC_MAX_OFFERS", defaults.max_offers)?,
            max_pools: whole("KODSYNC_MAX_POOLS", defaults.max_pools, 0)?,
            open_pool_creation,
            peers: flag("KODSYNC_PEERS", defaults.peers)?,
            max_relay_pairings: usize::try_from(positive(
                "KODSYNC_MAX_RELAY_PAIRINGS",
                defaults.max_relay_pairings as i64,
            )?)
            .unwrap_or(usize::MAX),
            max_challenges_per_address: positive(
                "KODSYNC_MAX_CHALLENGES_PER_ADDRESS",
                defaults.max_challenges_per_address,
            )?,
            max_offers_per_address: positive(
                "KODSYNC_MAX_OFFERS_PER_ADDRESS",
                defaults.max_offers_per_address,
            )?,
            max_offer_bytes: positive("KODSYNC_MAX_OFFER_BYTES", defaults.max_offer_bytes)?,
            max_offer_bytes_per_address: positive(
                "KODSYNC_MAX_OFFER_BYTES_PER_ADDRESS",
                defaults.max_offer_bytes_per_address,
            )?,
            max_devices_per_pool: positive(
                "KODSYNC_MAX_DEVICES_PER_POOL",
                defaults.max_devices_per_pool,
            )?,
            max_connections: usize::try_from(positive(
                "KODSYNC_MAX_CONNECTIONS",
                defaults.max_connections as i64,
            )?)
            .unwrap_or(usize::MAX),
            max_body_bytes: usize::try_from(positive(
                "KODSYNC_MAX_BODY_BYTES",
                defaults.max_body_bytes as i64,
            )?)
            .unwrap_or(usize::MAX),
            max_body_bytes_per_address: usize::try_from(positive(
                "KODSYNC_MAX_BODY_BYTES_PER_ADDRESS",
                defaults.max_body_bytes_per_address as i64,
            )?)
            .unwrap_or(usize::MAX),
            max_concurrency: usize::try_from(positive(
                "KODSYNC_MAX_CONCURRENCY",
                defaults.max_concurrency as i64,
            )?)
            .unwrap_or(usize::MAX),
            rate_limits,
            entitlement_keys,
            public_origin,
        })
    }
}

/// Only the form a browser sends as `Origin`, lowercase and without a path, so
/// the app's mint call and this check compare the same bytes.
fn parse_public_origin(origin: &str) -> Result<String, ConfigError> {
    let name = "KODSYNC_PUBLIC_ORIGIN";
    let rest = origin.strip_prefix("https://").ok_or_else(|| {
        ConfigError::Invalid(
            name,
            "use https://host[:port]: plain http is refused".into(),
        )
    })?;
    let canonical = !rest.is_empty()
        && origin.bytes().all(|b| b.is_ascii_graphic())
        && origin == origin.to_ascii_lowercase()
        && !rest.contains(['/', '?', '#', '@']);
    if !canonical {
        return Err(ConfigError::Invalid(
            name,
            "use https://host[:port] with no path, query, user or uppercase".into(),
        ));
    }
    Ok(origin.to_owned())
}

/// `app=key,app=key`, each key base64url of an ML-DSA-87 public key.
/// `KODSYNC_DATABASE_URL` picks the backend. `KODSYNC_DATABASE_URL_FILE` names a
/// file holding that URL, so a password stays out of the process environment.
/// Unset, the SQLite file of `KODSYNC_DATABASE` is used, as before.
fn database_url(
    set: &impl Fn(&str) -> Option<String>,
    read_file: &impl Fn(&Path) -> std::io::Result<Vec<u8>>,
) -> Result<String, ConfigError> {
    let url = match (
        set("KODSYNC_DATABASE_URL"),
        set("KODSYNC_DATABASE_URL_FILE"),
    ) {
        (Some(_), Some(_)) => {
            return Err(ConfigError::Invalid(
                "KODSYNC_DATABASE_URL_FILE",
                "set KODSYNC_DATABASE_URL or this, not both".into(),
            ));
        }
        (Some(url), None) => url,
        (None, Some(path)) => {
            let name = "KODSYNC_DATABASE_URL_FILE";
            let bytes = read_file(Path::new(&path))
                .map_err(|e| ConfigError::File(name, path.clone(), e.kind().to_string()))?;
            String::from_utf8(bytes)
                .map_err(|_| ConfigError::Invalid(name, "the file is not UTF-8".into()))?
                .trim()
                .to_owned()
        }
        (None, None) => {
            let path = set("KODSYNC_DATABASE").unwrap_or_else(|| "./kodsync.db".into());
            return Ok(format!("sqlite://{path}?mode=rwc"));
        }
    };
    if url.starts_with("sqlite://")
        || url.starts_with("postgres://")
        || url.starts_with("postgresql://")
    {
        Ok(url)
    } else {
        Err(ConfigError::Invalid(
            "KODSYNC_DATABASE_URL",
            "use sqlite:// or postgres://".into(),
        ))
    }
}

fn parse_entitlement_keys(list: &str) -> Result<HashMap<String, SignPub>, ConfigError> {
    let name = "KODSYNC_ENTITLEMENT_KEYS";
    let mut keys = HashMap::new();
    for entry in list.split(',').map(str::trim) {
        let bad = |why: &str| ConfigError::Invalid(name, format!("{entry:?}: {why}"));
        let (app, key) = entry
            .split_once('=')
            .ok_or_else(|| bad("use app=base64url-key"))?;
        check_app(name, app).map_err(|_| bad("not a valid app id"))?;
        let key = decode_b64u(name, key)
            .ok()
            .and_then(|b| SignPub::from_bytes(&b))
            .ok_or_else(|| bad("not a raw ML-DSA-87 public key"))?;
        if keys.insert(app.to_owned(), key).is_some() {
            return Err(bad("app listed twice"));
        }
    }
    Ok(keys)
}

const SQLITE_PUBLIC: &str =
    "SQLite serves a public address; run KODSYNC_DATABASE_URL=postgres:// for public deployments";
const RATE_LIMITS_OFF: &str =
    "rate limits are OFF (KODSYNC_RATE_LIMITS=off); never run this in production";

/// Logs the settings the server starts with, then a warning for each setting
/// that is unsafe on a public address or in production.
pub fn log_settings(config: &Config) {
    let mut gated: Vec<&str> = config.entitlement_keys.keys().map(String::as_str).collect();
    gated.sort_unstable();
    // Each field is a local. The settings event is kept on one line, which
    // rustfmt would otherwise split: coverage does not count the split-off message.
    let admin = config.admin_token_hash.is_some();
    let pool_creation = if !gated.is_empty() {
        format!("gated: {}", gated.join(","))
    } else if config.open_pool_creation {
        "open".to_owned()
    } else {
        "closed".to_owned()
    };
    let (docs, trust_proxy, peers) = (config.api_docs, config.trust_proxy, config.peers);
    let max_pools = config.max_pools;
    #[rustfmt::skip]
    tracing::info!(admin, docs, trust_proxy, peers, pool_creation, max_pools, "settings");
    if config.backend() == Backend::Sqlite && !config.binds_loopback() {
        tracing::warn!(addr = %config.addr, "{SQLITE_PUBLIC}");
    }
    if let Some(message) = trust_proxy_warning(config) {
        tracing::warn!("{message}");
    }
    if !config.rate_limits {
        tracing::warn!("{RATE_LIMITS_OFF}");
    }
}

/// `X-Forwarded-For` names the client only behind a proxy that overwrites it.
/// Without one, a client sends a new value per request and escapes every
/// per-address limit. A loopback bind means the proxy is on this host.
pub fn trust_proxy_warning(config: &Config) -> Option<String> {
    (config.trust_proxy && !config.binds_loopback()).then(|| {
        format!(
            "trusted proxy: the client address comes from X-Forwarded-For on {}; \
             only run this behind a proxy that overwrites that header",
            config.addr
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn load(vars: &[(&str, &str)], file: &str) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(
            |name| map.get(name).cloned(),
            |_| Ok(file.as_bytes().to_vec()),
        )
    }

    #[test]
    fn defaults_apply_with_an_empty_environment() {
        let config = load(&[], "").unwrap();
        assert_eq!(config.addr, "127.0.0.1:8080");
        assert!(config.admin_token_hash.is_none());
        assert!(!config.api_docs && !config.trust_proxy);
    }

    #[test]
    fn sqlite_is_the_default_and_keeps_the_database_path() {
        let config = load(&[("KODSYNC_DATABASE", "/data/kodsync.db")], "").unwrap();
        assert_eq!(config.database_url, "sqlite:///data/kodsync.db?mode=rwc");
        assert_eq!(config.backend(), Backend::Sqlite);
    }

    #[test]
    fn a_postgres_url_selects_the_shared_backend() {
        let url = "postgres://kodsync@db.internal:5432/kodsync";
        let config = load(&[("KODSYNC_DATABASE_URL", url)], "").unwrap();
        assert_eq!(config.database_url, url);
        assert_eq!(config.backend(), Backend::Postgres);
    }

    #[test]
    fn a_database_url_file_is_read_and_trimmed() {
        let url = "postgres://kodsync:secret@db.internal:5432/kodsync";
        let config = load(
            &[("KODSYNC_DATABASE_URL_FILE", "/run/secrets/database_url")],
            &format!("{url}\n"),
        )
        .unwrap();
        assert_eq!(config.database_url, url);
        assert_eq!(config.backend(), Backend::Postgres);
    }

    #[test]
    fn a_database_url_and_its_file_together_refuse_to_start() {
        let err = load(
            &[
                ("KODSYNC_DATABASE_URL", "postgres://a/b"),
                ("KODSYNC_DATABASE_URL_FILE", "/t"),
            ],
            "postgres://c/d",
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("not both"), "{err}");
    }

    #[test]
    fn an_unreadable_database_url_file_refuses_to_start() {
        let err = Config::from_lookup(
            |name| (name == "KODSYNC_DATABASE_URL_FILE").then(|| "/missing".to_owned()),
            |_| Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        )
        .err()
        .unwrap();
        assert!(
            err.to_string()
                .contains("KODSYNC_DATABASE_URL_FILE cannot be read"),
            "{err}"
        );
    }

    #[test]
    fn a_database_url_file_that_is_not_utf8_refuses_to_start() {
        let err = Config::from_lookup(
            |name| (name == "KODSYNC_DATABASE_URL_FILE").then(|| "/run/secrets/url".to_owned()),
            |_| Ok(vec![0xff, 0xfe, b'p']),
        )
        .err()
        .expect("a file that is not UTF-8 is accepted");
        let message = err.to_string();
        assert!(message.contains("KODSYNC_DATABASE_URL_FILE"), "{message}");
        assert!(message.contains("not UTF-8"), "{message}");
    }

    #[test]
    fn a_flag_set_to_false_is_off_and_zero_is_off_too() {
        let set = |value: &'static str| {
            load(&[("KODSYNC_TRUST_PROXY", value)], "")
                .expect("a boolean flag is accepted")
                .trust_proxy
        };
        assert!(set("true"));
        assert!(!set("false"));
        assert!(!set("0"));
    }

    #[test]
    fn an_admin_token_file_that_is_not_utf8_refuses_to_start() {
        let err = Config::from_lookup(
            |name| (name == "KODSYNC_ADMIN_TOKEN_FILE").then(|| "/run/secrets/admin".to_owned()),
            |_| Ok(vec![0xff, 0xfe, b'a']),
        )
        .err()
        .expect("an admin token file that is not UTF-8 is accepted");
        let message = err.to_string();
        assert!(message.contains("KODSYNC_ADMIN_TOKEN_FILE"), "{message}");
        assert!(message.contains("not UTF-8"), "{message}");
    }

    #[test]
    fn a_database_url_of_another_engine_refuses_to_start() {
        let err = load(&[("KODSYNC_DATABASE_URL", "mysql://h/db")], "")
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("sqlite:// or postgres://"),
            "{err}"
        );
    }

    #[test]
    fn a_long_admin_token_of_few_characters_refuses_to_start() {
        let err = load(&[("KODSYNC_ADMIN_TOKEN_FILE", "/t")], &"ab".repeat(20))
            .err()
            .unwrap();
        assert!(err.to_string().contains("different characters"), "{err}");
    }

    #[test]
    fn a_plain_http_public_origin_refuses_to_start() {
        for origin in ["http://sync.example.com", "http://127.0.0.1:8080"] {
            let err = load(&[("KODSYNC_PUBLIC_ORIGIN", origin)], "")
                .err()
                .unwrap();
            assert!(err.to_string().contains("plain http"), "{err}");
        }
    }

    #[test]
    fn a_short_admin_token_refuses_to_start() {
        let err = load(&[("KODSYNC_ADMIN_TOKEN_FILE", "/t")], "short\n")
            .err()
            .unwrap();
        assert!(err.to_string().contains("at least 32"), "{err}");
    }

    #[test]
    fn the_admin_token_is_trimmed_then_hashed() {
        let token = "abcdefghijklmnopqrstuvwxyz0123456789";
        let config = load(&[("KODSYNC_ADMIN_TOKEN_FILE", "/t")], &format!("{token}\n")).unwrap();
        let expected: [u8; 64] = Sha512::digest(token.as_bytes()).into();
        assert_eq!(config.admin_token_hash, Some(expected));
    }

    #[test]
    fn rate_limits_are_on_unless_switched_off() {
        assert!(load(&[], "").unwrap().rate_limits);
        assert!(
            load(&[("KODSYNC_RATE_LIMITS", "on")], "")
                .unwrap()
                .rate_limits
        );
        assert!(
            !load(&[("KODSYNC_RATE_LIMITS", "off")], "")
                .unwrap()
                .rate_limits
        );
        assert!(load(&[("KODSYNC_RATE_LIMITS", "false")], "").is_err());
        assert!(load(&[("KODSYNC_RATE_LIMITS", "OFF")], "").is_err());
    }

    #[test]
    fn entitlement_keys_parse_and_reject_bad_entries() {
        let key = crate::sign::SignKey::from_seed(&[3; 32]).public();
        let b64 = crate::wire::b64u(&key);
        let config = load(
            &[
                (
                    "KODSYNC_ENTITLEMENT_KEYS",
                    &format!("photos={b64}, notes={b64}"),
                ),
                ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
            ],
            "",
        )
        .unwrap();
        assert_eq!(config.entitlement_keys.len(), 2);
        assert!(config.entitlement_keys.contains_key("notes"));
        for bad in [
            "photos".to_owned(),
            format!("Photos={b64}"),
            "photos=AAAA".to_owned(),
            format!("photos={b64},photos={b64}"),
        ] {
            assert!(
                load(
                    &[
                        ("KODSYNC_ENTITLEMENT_KEYS", &bad),
                        ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
                    ],
                    ""
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_gate_needs_its_public_origin_in_canonical_form() {
        let key = crate::sign::SignKey::from_seed(&[3; 32]).public();
        let gate = format!("photos={}", crate::wire::b64u(&key));
        let with = |origin: &str| {
            load(
                &[
                    ("KODSYNC_ENTITLEMENT_KEYS", &gate),
                    ("KODSYNC_PUBLIC_ORIGIN", origin),
                ],
                "",
            )
        };
        assert!(load(&[("KODSYNC_ENTITLEMENT_KEYS", &gate)], "").is_err());
        assert_eq!(
            with("https://sync.example.com")
                .unwrap()
                .public_origin
                .as_deref(),
            Some("https://sync.example.com")
        );
        assert!(with("https://sync.example.com:8443").is_ok());
        for bad in [
            "sync.example.com",
            "https://sync.example.com/",
            "https://sync.example.com/v1",
            "https://Sync.example.com",
            "https://user@sync.example.com",
            "https://",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_trusted_proxy_on_a_public_address_is_warned_about() {
        let mut config = Config {
            trust_proxy: true,
            addr: "0.0.0.0:8080".into(),
            ..Config::default()
        };
        let warning = trust_proxy_warning(&config).expect("a public bind is warned about");
        assert!(warning.contains("X-Forwarded-For"));
        config.addr = "127.0.0.1:8080".into();
        assert!(trust_proxy_warning(&config).is_none());
        config.addr = "0.0.0.0:8080".into();
        config.trust_proxy = false;
        assert!(trust_proxy_warning(&config).is_none());
    }

    #[test]
    fn an_unreadable_config_file_error_names_its_path() {
        let err = Config::from_lookup(
            |name| (name == "KODSYNC_ADMIN_TOKEN_FILE").then(|| "/secrets/admin".to_owned()),
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        )
        .err()
        .expect("the unreadable file is accepted");
        let message = err.to_string();
        assert!(message.contains("KODSYNC_ADMIN_TOKEN_FILE"), "{message}");
        assert!(message.contains("/secrets/admin"), "{message}");
    }

    #[test]
    fn pool_creation_is_closed_unless_opened_explicitly() {
        assert!(!load(&[], "").unwrap().open_pool_creation);
        assert!(
            load(&[("KODSYNC_OPEN_POOL_CREATION", "true")], "")
                .unwrap()
                .open_pool_creation
        );
        assert!(load(&[("KODSYNC_OPEN_POOL_CREATION", "yes")], "").is_err());
    }

    #[test]
    fn caps_have_defaults_and_refuse_nonsense() {
        let config = load(&[], "").unwrap();
        assert_eq!(
            (
                config.max_challenges,
                config.max_offers,
                config.max_pools,
                config.max_concurrency
            ),
            (100_000, 20_000, 1_000, 512)
        );
        assert_eq!(config.max_devices_per_pool, 32);
        assert_eq!(
            (config.max_offer_bytes, config.max_offer_bytes_per_address),
            (256 * 1024 * 1024, 16 * 1024 * 1024)
        );
        assert_eq!(
            load(&[("KODSYNC_MAX_OFFER_BYTES_PER_ADDRESS", "1024")], "")
                .unwrap()
                .max_offer_bytes_per_address,
            1024
        );
        assert_eq!(
            load(&[("KODSYNC_MAX_DEVICES_PER_POOL", "8")], "")
                .unwrap()
                .max_devices_per_pool,
            8
        );
        let none = load(&[("KODSYNC_MAX_POOLS", "0")], "").unwrap();
        assert_eq!(none.max_pools, 0, "0 means no limit");
        assert_eq!(
            load(&[("KODSYNC_MAX_POOLS", "25")], "").unwrap().max_pools,
            25
        );
        for (name, value) in [
            ("KODSYNC_MAX_POOLS", "-1"),
            ("KODSYNC_MAX_CHALLENGES", "0"),
            ("KODSYNC_MAX_OFFERS", "many"),
            ("KODSYNC_MAX_CONCURRENCY", "0"),
        ] {
            assert!(load(&[(name, value)], "").is_err(), "{name}={value}");
        }
    }

    #[test]
    fn loopback_binds_are_recognised_by_address_or_name() {
        let bind = |addr: &str| Config {
            addr: addr.into(),
            ..Config::default()
        };
        for addr in [
            "127.0.0.1:8080",
            "[::1]:8080",
            "localhost:8080",
            "127.5.5.5:1",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(bind(addr).binds_loopback(), "{addr}");
        }
        for addr in [
            "0.0.0.0:8080",
            "10.0.0.2",
            "[::]:8080",
            "10.0.0.2:8080",
            "sync.example.com:443",
        ] {
            assert!(!bind(addr).binds_loopback(), "{addr}");
        }
    }

    #[test]
    fn flags_and_numbers_are_checked() {
        assert!(load(&[("KODSYNC_TRUST_PROXY", "yes")], "").is_err());
        assert!(load(&[("KODSYNC_POOL_BYTES", "0")], "").is_err());
        let config = load(
            &[("KODSYNC_API_DOCS", "true"), ("KODSYNC_POOL_BYTES", "10")],
            "",
        )
        .unwrap();
        assert!(config.api_docs);
        assert_eq!(config.pool_bytes, 10);
    }

    #[test]
    fn peer_settings_are_checked() {
        let off = load(&[], "").unwrap();
        assert!(!off.peers);
        assert!(load(&[("KODSYNC_PEERS", "maybe")], "").is_err());
        assert!(load(&[("KODSYNC_MAX_RELAY_PAIRINGS", "0")], "").is_err());
        let config = load(
            &[
                ("KODSYNC_PEERS", "true"),
                ("KODSYNC_MAX_RELAY_PAIRINGS", "5"),
            ],
            "",
        )
        .unwrap();
        assert!(config.peers);
        assert_eq!(config.max_relay_pairings, 5);
    }

    #[test]
    fn switching_rate_limits_off_is_refused_on_a_public_address() {
        assert!(load(&[("KODSYNC_RATE_LIMITS", "off")], "").is_ok());
        assert!(
            load(
                &[
                    ("KODSYNC_RATE_LIMITS", "off"),
                    ("KODSYNC_ADDR", "0.0.0.0:8080"),
                    ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com"),
                ],
                ""
            )
            .is_err()
        );
    }

    #[test]
    fn open_pool_creation_refuses_a_public_address_without_keys() {
        let open = [("KODSYNC_OPEN_POOL_CREATION", "true")];
        assert!(load(&open, "").is_ok());
        assert!(load(&[open[0], ("KODSYNC_ADDR", "127.0.0.1:8080")], "").is_ok());
        assert!(load(&[open[0], ("KODSYNC_ADDR", "[::1]:8080")], "").is_ok());
        assert!(load(&[open[0], ("KODSYNC_ADDR", "0.0.0.0:8080")], "").is_err());
    }

    const ORIGIN: (&str, &str) = ("KODSYNC_PUBLIC_ORIGIN", "https://sync.example.com");

    #[test]
    fn a_public_address_refuses_to_start_without_its_origin() {
        let public = [("KODSYNC_ADDR", "0.0.0.0:8080")];
        let error = load(&public, "").err().expect("refused").to_string();
        assert!(
            error.contains("KODSYNC_PUBLIC_ORIGIN is invalid"),
            "{error}"
        );
        assert!(load(&[public[0], ORIGIN], "").is_ok());
        assert!(load(&[("KODSYNC_ADDR", "[::]:8080")], "").is_err());
    }

    #[test]
    fn a_loopback_development_server_may_run_without_an_origin() {
        assert!(load(&[("KODSYNC_ADDR", "127.0.0.1:8080")], "").is_ok());
        assert!(load(&[("KODSYNC_ADDR", "localhost:8080")], "").is_ok());
    }

    #[test]
    fn an_admin_address_must_be_loopback_unless_opted_in() {
        let public = [ORIGIN, ("KODSYNC_ADDR", "0.0.0.0:8080")];
        let public_admin = [public[0], public[1], ("KODSYNC_ADMIN_ADDR", "0.0.0.0:8082")];
        assert!(load(&public_admin, "").is_err());
        let loopback_admin = [
            public[0],
            public[1],
            ("KODSYNC_ADMIN_ADDR", "127.0.0.1:8082"),
        ];
        assert!(load(&loopback_admin, "").is_ok());
        let opted_in = [
            public[0],
            public[1],
            ("KODSYNC_ADMIN_ADDR", "172.30.250.2:8082"),
            ("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", "true"),
        ];
        let config = load(&opted_in, "").unwrap();
        assert_eq!(config.admin_addr.as_deref(), Some("172.30.250.2:8082"));
        // The opt-in names one address; a wildcard stays refused.
        let wildcard = [
            public_admin[0],
            public_admin[1],
            public_admin[2],
            ("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", "true"),
        ];
        assert!(load(&wildcard, "").is_err());
        let v6_wildcard = [
            public[0],
            public[1],
            ("KODSYNC_ADMIN_ADDR", "[::]:8082"),
            ("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", "true"),
        ];
        assert!(load(&v6_wildcard, "").is_err());
        let mapped_wildcard = [
            public[0],
            public[1],
            ("KODSYNC_ADMIN_ADDR", "[::ffff:0.0.0.0]:8082"),
            ("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", "true"),
        ];
        assert!(load(&mapped_wildcard, "").is_err());
        // Without rate limits, admin token guesses are unbounded: a public admin
        // address needs them even when the API itself is on loopback.
        let unlimited = [
            ("KODSYNC_ADDR", "127.0.0.1:8080"),
            ("KODSYNC_RATE_LIMITS", "off"),
            ("KODSYNC_ADMIN_ADDR", "172.30.250.2:8082"),
            ("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", "true"),
        ];
        assert!(load(&unlimited, "").is_err());
        let not_a_flag = [
            public_admin[0],
            public_admin[1],
            public_admin[2],
            ("KODSYNC_ADMIN_ALLOW_PUBLIC_BIND", "yes"),
        ];
        assert!(load(&not_a_flag, "").is_err());
    }

    #[test]
    fn the_connection_cap_defaults_and_takes_a_positive_number() {
        assert_eq!(load(&[], "").unwrap().max_connections, 1024);
        let capped = load(&[("KODSYNC_MAX_CONNECTIONS", "64")], "").unwrap();
        assert_eq!(capped.max_connections, 64);
        assert!(load(&[("KODSYNC_MAX_CONNECTIONS", "0")], "").is_err());
    }
}
