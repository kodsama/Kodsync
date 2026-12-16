// SPDX-License-Identifier: AGPL-3.0-only
//! Protocol version constants, the deprecation list and the fixed limits.
//!
//! To announce a retirement in a release: add `(protocol, sunset day, message)`
//! to `DEPRECATIONS`. Clients then see `protocol_deprecated` in `/v1/meta` and
//! pool info; from the sunset day record writes to pools on that protocol answer
//! `426 protocol_retired`. To recommend a newer protocol, raise
//! `PROTOCOL_RECOMMENDED`; pools below it get `upgrade_available`.

use axum::http::StatusCode;
use serde::Serialize;

use crate::error::ApiError;

pub const PROTOCOL_MIN: u16 = 2;
pub const PROTOCOL_MAX: u16 = 2;
pub const PROTOCOL_RECOMMENDED: u16 = 2;

pub struct Deprecation {
    pub protocol: u16,
    /// `YYYY-MM-DD`, UTC. Writes are refused from this day on.
    pub sunset: &'static str,
    pub message: &'static str,
}

pub const DEPRECATIONS: &[Deprecation] = &[];

/// The smallest record: the 78-byte clear header, then a P3 envelope under the
/// 32-byte record key (188 bytes of envelope with no content) around a 64-byte
/// minimum plaintext, which the client pads every record to.
pub const RECORD_MIN_BYTES: usize = 78 + 188 + 64;
pub const RECORD_MAX_BYTES: usize = 262_144;
/// Blob chunks: the plaintext size every chunk is sealed at. A full size for
/// every chunk, the last one included, is what keeps the server from learning
/// anything but the chunk count.
pub const BLOB_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// The most a chunk body may run: its content plus the envelope's fixed fields.
/// The envelope itself is checked in full (`cms::check_p3`).
pub const BLOB_SEALED_BYTES: usize = BLOB_CHUNK_BYTES + 4096;
/// Chunk numbers run 0 to 1023: at most 4 GiB a blob.
pub const BLOB_MAX_CHUNKS: u32 = 1024;
pub const BATCH_MAX_RECORDS: usize = 200;
pub const POOL_DEVICES_MAX: i64 = 32;
/// Epochs a pool may rotate past its record floor before the floor catches up.
/// Each unfloored epoch keeps one wrap per device, so this bounds those wraps.
pub const ROTATION_BACKLOG_MAX: i64 = 16;
/// The largest chain entry: a genesis with its kit package, under the P1 container.
pub const CHAIN_ENTRY_MAX_BYTES: usize = 20 * 1024;
/// A P1 signature: an ML-DSA-87 signature is 4627 bytes, so 8 KiB leaves room
/// for the attributes and the envelope.
pub const SIGNATURE_MAX_BYTES: usize = 8 * 1024;

/// An entitlement token is one P1 container: an ML-DSA-87 signature (4627 bytes)
/// and a few hundred bytes of claims. Past this it is refused before the verify.
pub const ENTITLEMENT_MAX_BYTES: usize = 8 * 1024;
/// A kit package is a P3 envelope around the 143-byte key package. Every
/// package has this length.
pub const KIT_PACKAGE_BYTES: usize = 366;
/// An epoch wrap is a P3 envelope whose content is an inner P2 envelope to the
/// device's box key, carrying a 196-byte key bundle. Its size is fixed by the
/// profile, so the outer check takes it exactly.
pub const WRAP_INNER_BYTES: usize = 2011;

/// Whether `bytes` is a box public key: the raw ML-KEM-1024 encapsulation key, 1568 bytes.
pub fn box_pub_ok(bytes: &[u8]) -> bool {
    bytes.len() == 1568
}

/// A hello carries three public keys (about 5.9 KB of key bytes) besides names and versions.
pub const HELLO_MAX_BYTES: usize = 16_384;
/// A welcome carries one key per epoch, so it grows with every rotation.
pub const WELCOME_MAX_BYTES: usize = 65_536;
/// A reveal is one sealed 32 byte nonce, a CMS envelope of a few hundred bytes.
pub const REVEAL_MAX_BYTES: usize = 1024;
pub const OFFER_TTL_SECS: i64 = 600;
/// An expired offer row lingers this long before the sweep removes it.
pub const OFFER_KEEP_SECS: i64 = 86_400;
pub const INVITE_TTL_SECS: i64 = 15 * 60;
pub const TOKEN_TTL_SECS: i64 = 3600;
/// Live session tokens one device may hold. A new sign-in past it ends the oldest.
pub const SESSIONS_PER_DEVICE: usize = 8;
pub const CHALLENGE_TTL_SECS: i64 = 60;

pub const REMOVED_KEEP_DAYS: i64 = 90;
/// Rendezvous topics are 32 bytes, derived on the client from the pool key.
pub const RENDEZVOUS_TOPIC_BYTES: usize = 32;
/// Sealed bytes one presence may hold.
pub const RENDEZVOUS_MAX_BYTES: usize = 1024;
/// Short: a presence only has to outlive the handshake that follows it.
pub const RENDEZVOUS_TTL_SECS: i64 = 120;
/// Live presences one topic may hold. A pool of `POOL_DEVICES_MAX` devices that
/// each post every minute keeps about two live presences apiece.
pub const RENDEZVOUS_PER_TOPIC: i64 = 64;
/// Live presences one address (IPv6: /64) may hold, across topics.
pub const RENDEZVOUS_PER_ADDRESS: i64 = 64;
/// Live presences the server holds at once. Past it a post answers `server_busy`.
pub const RENDEZVOUS_MAX_LIVE: i64 = 100_000;
/// Relay tokens are 32 bytes, as rendezvous topics are.
pub const RELAY_TOKEN_BYTES: usize = 32;
/// How long a relay listener waits for a dialer before the server drops it.
pub const RELAY_WAIT_SECS: u64 = 60;
/// Largest WebSocket message the relay accepts: one peer frame, a u32 length and
/// a body of at most 256 KiB (`kPeerWireMax`), with headroom. Larger messages
/// end the pairing before they are copied.
pub const RELAY_MAX_MESSAGE_BYTES: usize = 260 * 1024;
/// Bytes one relayed pairing may carry, both directions together.
pub const RELAY_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// A relayed pairing ends after this long, whatever it carries.
pub const RELAY_MAX_SECS: u64 = 600;
/// Open relay sockets, listeners and dialers, one address (IPv6: /64) may hold.
pub const RELAY_PER_ADDRESS: usize = 4;
/// Listeners waiting for a dialer, per relayed pairing the server allows. A
/// listener holds its socket for `RELAY_WAIT_SECS`, so this bounds the sockets
/// waiting at any time, whatever the number of sources.
pub const RELAY_WAITING_PER_PAIRING: usize = 4;
/// `Retry-After` for `server_busy` when a cap on unauthenticated rows is reached.
/// Challenges last 120 s and offers 10 min, so a short wait frees room.
pub const BUSY_RETRY_SECS: u64 = 30;
/// A pull stops adding records past this many bytes, so one response stays
/// bounded; `more` tells the client to ask again.
pub const PULL_SOFT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub code: &'static str,
    pub protocol: u16,
    pub message: String,
    pub sunset: Option<String>,
}

pub fn notices_for(protocol: u16, recommended: u16, deprecations: &[Deprecation]) -> Vec<Notice> {
    let mut out = Vec::new();
    if let Some(d) = deprecations.iter().find(|d| d.protocol == protocol) {
        out.push(Notice {
            code: "protocol_deprecated",
            protocol,
            message: d.message.to_owned(),
            sunset: Some(d.sunset.to_owned()),
        });
    }
    if protocol < recommended {
        out.push(Notice {
            code: "upgrade_available",
            protocol,
            message: format!("Protocol {recommended} is recommended. Upgrade the pool."),
            sunset: None,
        });
    }
    out
}

/// Notices for the whole supported range, for `/v1/meta`.
pub fn meta_notices(
    min: u16,
    max: u16,
    recommended: u16,
    deprecations: &[Deprecation],
) -> Vec<Notice> {
    (min..=max)
        .flat_map(|p| notices_for(p, recommended, deprecations))
        .collect()
}

/// True from the sunset day on. `today` is `YYYY-MM-DD`, which sorts as text.
pub fn is_retired(protocol: u16, deprecations: &[Deprecation], today: &str) -> bool {
    deprecations
        .iter()
        .any(|d| d.protocol == protocol && d.sunset <= today)
}

/// Refuses a write to a pool on a retired protocol with `426 protocol_retired`.
pub fn check_not_retired(
    protocol: u16,
    deprecations: &[Deprecation],
    today: &str,
) -> Result<(), ApiError> {
    if is_retired(protocol, deprecations, today) {
        return Err(ApiError::new(
            StatusCode::UPGRADE_REQUIRED,
            "protocol_retired",
            "The pool's protocol passed its sunset. Upgrade the pool.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &[Deprecation] = &[Deprecation {
        protocol: 1,
        sunset: "2027-06-01",
        message: "Protocol 1 ends on 2027-06-01.",
    }];

    #[test]
    fn today_announces_nothing() {
        assert!(notices_for(PROTOCOL_MAX, PROTOCOL_RECOMMENDED, DEPRECATIONS).is_empty());
        assert!(
            meta_notices(
                PROTOCOL_MIN,
                PROTOCOL_MAX,
                PROTOCOL_RECOMMENDED,
                DEPRECATIONS
            )
            .is_empty()
        );
    }

    #[test]
    fn a_listed_protocol_carries_its_sunset() {
        let notices = notices_for(1, 1, LIST);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, "protocol_deprecated");
        assert_eq!(notices[0].sunset.as_deref(), Some("2027-06-01"));
    }

    #[test]
    fn a_pool_below_the_recommended_protocol_gets_upgrade_available() {
        let notices = notices_for(1, 2, LIST);
        let codes: Vec<_> = notices.iter().map(|n| n.code).collect();
        assert_eq!(codes, ["protocol_deprecated", "upgrade_available"]);
        assert!(notices_for(2, 2, LIST).is_empty());
    }

    #[test]
    fn meta_lists_every_supported_protocol_that_needs_a_notice() {
        let notices = meta_notices(1, 2, 2, LIST);
        assert_eq!(notices.len(), 2);
        assert!(notices.iter().all(|n| n.protocol == 1));
    }

    #[test]
    fn writes_stop_from_the_sunset_day() {
        assert!(!is_retired(1, LIST, "2027-05-31"));
        assert!(is_retired(1, LIST, "2027-06-01"));
        assert!(is_retired(1, LIST, "2028-01-01"));
        assert!(
            !is_retired(2, LIST, "2028-01-01"),
            "only the listed protocol"
        );
    }

    #[test]
    fn a_retired_protocol_refuses_writes_with_426() {
        let refused = check_not_retired(1, LIST, "2027-06-01").unwrap_err();
        assert_eq!(refused.status, StatusCode::UPGRADE_REQUIRED);
        assert_eq!(refused.code, "protocol_retired");
        assert!(check_not_retired(1, LIST, "2027-05-31").is_ok());
    }
}
