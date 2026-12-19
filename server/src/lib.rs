// SPDX-License-Identifier: AGPL-3.0-only
//! Kodsync server. Zero-knowledge: it stores public keys, sealed bytes and
//! the counters it needs to order and limit them. Spec: `docs/protocol.md`.

pub mod auth;
pub mod chain;
pub mod cms;
pub mod config;
pub mod db;
pub mod docs;
pub mod entitlement;
pub mod error;
pub mod events;
pub mod feed;
pub mod intake;
pub mod json;
pub mod maintenance;
pub mod protocol;
pub mod ratelimit;
pub mod relay;
pub mod routes;
pub mod security;
pub mod sign;
pub mod state;
pub mod wire;

pub use state::AppState;

/// Unix time in seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Unix time in milliseconds: the store clock a pool's files carry.
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The UTC day of a unix time, `YYYY-MM-DD`. Activity is kept as days, never times.
pub fn day(unix_secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .date()
        .format(time::macros::format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// `n` random bytes from the operating system.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("operating system random source");
    bytes
}

#[cfg(test)]
mod tests {
    #[test]
    fn days_are_utc_dates() {
        assert_eq!(super::day(0), "1970-01-01");
        assert_eq!(super::day(86_399), "1970-01-01");
        assert_eq!(super::day(86_400), "1970-01-02");
    }
}
