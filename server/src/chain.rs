// SPDX-License-Identifier: AGPL-3.0-only
//! The signed membership chain: one hash-linked, signed log per pool. Entries
//! say who joined, who left, who owns the pool and which epoch came next. The
//! server checks each entry against the chain it holds and never decides
//! membership itself. Layout: `docs/protocol.md`, "Membership chain".

use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::{AnyConnection, AnyPool};

use crate::auth::sha512;
use crate::cms;
use crate::error::ApiError;
use crate::protocol::{CHAIN_ENTRY_MAX_BYTES, KIT_PACKAGE_BYTES, box_pub_ok};
#[cfg(any(test, feature = "test-support"))]
use crate::sign::SignKey;
use crate::sign::SignPub;
use crate::wire::{b64u, decode_b64u};

pub const CHAIN_VERSION: u8 = 2;
pub const HASH_BYTES: usize = 64;

/// Entry kinds. The numbers are frozen for protocol 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Genesis = 1,
    Add = 2,
    Remove = 3,
    Rotate = 4,
    Kit = 5,
    Owner = 6,
    RecoverStart = 7,
    RecoverCancel = 8,
    RecoverComplete = 9,
    Rekey = 10,
    Upgrade = 11,
    Delete = 12,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Genesis,
            2 => Self::Add,
            3 => Self::Remove,
            4 => Self::Rotate,
            5 => Self::Kit,
            6 => Self::Owner,
            7 => Self::RecoverStart,
            8 => Self::RecoverCancel,
            9 => Self::RecoverComplete,
            10 => Self::Rekey,
            11 => Self::Upgrade,
            12 => Self::Delete,
            _ => return None,
        })
    }
}

/// The actor name of a recovery kit. It is not a device id, so it cannot
/// collide with one.
pub const KIT_ACTOR: &str = "recovery";

/// A parsed entry. `raw` is the wire object: one P1 CMS container whose
/// eContent is the label-bound message, `message`. `body` is the entry's
/// fields as the signed message carries them, the part after the label, app
/// and pool.
pub struct Entry {
    pub seq: u64,
    pub prev: [u8; HASH_BYTES],
    pub kind: Kind,
    pub actor: String,
    pub payload: Vec<u8>,
    pub raw: Vec<u8>,
    pub message: Vec<u8>,
    pub body: Vec<u8>,
}

const CHAIN_LABEL: &[u8] = b"kodsync/2/chain\n";

impl Entry {
    /// Refuses anything that is not exactly one P1 entry: no CMS, a label that
    /// is not the chain's, a wrong version, unknown kind, a field past its
    /// length, or trailing bytes in the body.
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() > CHAIN_ENTRY_MAX_BYTES {
            return Err("the entry is larger than 20 KB");
        }
        let message = cms::content(raw).ok_or("the entry is not one CMS SignedData")?;
        let mut m = Reader::new(message);
        if m.take(CHAIN_LABEL.len())? != CHAIN_LABEL {
            return Err("the entry is not a chain entry");
        }
        m.lp()?;
        m.lp()?;
        let body = message[m.pos..].to_vec();
        let mut r = Reader::new(&body);
        if r.u8()? != CHAIN_VERSION {
            return Err("unknown entry version");
        }
        let seq = r.u64()?;
        let prev: [u8; HASH_BYTES] = r.take(HASH_BYTES)?.try_into().map_err(|_| "prev")?;
        let kind = Kind::from_u8(r.u8()?).ok_or("unknown entry type")?;
        let actor = String::from_utf8(r.lp()?.to_vec()).map_err(|_| "actor is not UTF-8")?;
        let payload = r.lp()?.to_vec();
        if !r.done() {
            return Err("trailing bytes after the entry");
        }
        if seq == 0 && kind != Kind::Genesis || seq != 0 && kind == Kind::Genesis {
            return Err("only the genesis entry has sequence 0");
        }
        if seq == 0 && prev != [0u8; HASH_BYTES] {
            return Err("genesis has a predecessor");
        }
        Ok(Self {
            seq,
            prev,
            kind,
            actor,
            payload,
            raw: raw.to_vec(),
            message: message.to_vec(),
            body,
        })
    }

    /// SHA-512 of the whole entry. The next entry's `prev` names it.
    pub fn hash(&self) -> [u8; HASH_BYTES] {
        sha512(&self.raw)
    }
}

/// What an entry's signature covers: a label, the pool's app and id, and the
/// entry before its signature. A signature for one pool or app is not one for
/// another.
pub fn signed_message(app: &str, pool_id: &str, prefix: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut m = b"kodsync/2/chain\n".to_vec();
    push_lp(&mut m, app.as_bytes())?;
    push_lp(&mut m, pool_id.as_bytes())?;
    m.extend_from_slice(prefix);
    Ok(m)
}

/// What the new keys of a rekey entry sign. It names the entry's position, so
/// a new-key signature cannot be moved to another entry.
#[allow(clippy::too_many_arguments)]
pub fn rekey_message(
    app: &str,
    pool_id: &str,
    seq: u64,
    prev: &[u8; HASH_BYTES],
    actor: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
    from_seq: u64,
) -> Result<Vec<u8>, ApiError> {
    let mut m = b"kodsync/2/chain-rekey\n".to_vec();
    push_lp(&mut m, app.as_bytes())?;
    push_lp(&mut m, pool_id.as_bytes())?;
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(prev);
    push_lp(&mut m, actor.as_bytes())?;
    push_lp(&mut m, &[sign_pub, box_pub].concat())?;
    m.extend_from_slice(&from_seq.to_be_bytes());
    Ok(m)
}

/// What a device's epoch acknowledgement signs. It names the app, pool, device
/// and epoch, so an ack cannot be replayed for another pool, device or epoch.
pub fn epoch_ack_message(
    app: &str,
    pool_id: &str,
    device_id: &str,
    epoch: u32,
) -> Result<Vec<u8>, ApiError> {
    let mut m = b"kodsync/2/epoch-ack\n".to_vec();
    push_lp(&mut m, app.as_bytes())?;
    push_lp(&mut m, pool_id.as_bytes())?;
    push_lp(&mut m, device_id.as_bytes())?;
    m.extend_from_slice(&epoch.to_be_bytes());
    Ok(m)
}

/// Checks the entry's P1 signature with the actor's key, and that its message
/// is the one for this app and pool.
pub fn verify_entry(entry: &Entry, app: &str, pool_id: &str, key: &[u8]) -> bool {
    signed_message(app, pool_id, &entry.body).is_ok_and(|message| {
        message == entry.message
            && SignPub::cached(key).is_some_and(|k| cms::verify_p1(&k, &message, &entry.raw))
    })
}

#[cfg(any(test, feature = "test-support"))]
/// An entry as its wire object: the actor's P1 signature over the label-bound
/// message for this app and pool, which carries the entry's fields.
pub fn seal_entry(
    key: &SignKey,
    app: &str,
    pool_id: &str,
    body: &[u8],
) -> Result<Vec<u8>, ApiError> {
    Ok(cms::sign_p1(key, &signed_message(app, pool_id, body)?))
}

/// Appends a u16 length and the bytes. A longer field is refused, because a
/// truncated length would make two different inputs encode the same way.
pub fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ApiError> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| ApiError::invalid("chain", "a field is longer than 65535 bytes"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Payload layouts, one per kind. Parsing reads exactly the fields a kind has
/// and refuses trailing bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Payload {
    Genesis {
        device_id: String,
        sign_pub: Vec<u8>,
        box_pub: Vec<u8>,
        kit_sign_pub: Vec<u8>,
        kit_id: Vec<u8>,
        kit_package: Vec<u8>,
        kit_box_pub: Vec<u8>,
        kit_wrap_commit: Vec<u8>,
    },
    Add {
        device_id: String,
        sign_pub: Vec<u8>,
        box_pub: Vec<u8>,
    },
    Remove {
        device_id: String,
    },
    Rotate {
        epoch: u32,
        auth_hash: [u8; HASH_BYTES],
    },
    Kit {
        sign_pub: Vec<u8>,
        kit_id: Vec<u8>,
        kit_package: Vec<u8>,
        box_pub: Vec<u8>,
        wrap_commit: Vec<u8>,
    },
    Owner {
        device_id: String,
    },
    RecoverStart {
        device_id: String,
        sign_pub: Vec<u8>,
        box_pub: Vec<u8>,
    },
    RecoverCancel {
        device_id: String,
    },
    RecoverComplete {
        device_id: String,
    },
    Rekey {
        sign_pub: Vec<u8>,
        box_pub: Vec<u8>,
        from_seq: u64,
        new_signature: Vec<u8>,
    },
    Upgrade {
        protocol: u32,
    },
    Delete,
}

/// A kit's id and its sealed package, both length-prefixed. The id is 32 raw
/// bytes; the package is `KIT_PACKAGE_BYTES`.
fn kit_fields(r: &mut Reader) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let id = r.lp()?;
    if id.len() != 32 {
        return Err("kit id is not 32 bytes");
    }
    let package = r.lp()?;
    if package.len() != KIT_PACKAGE_BYTES {
        return Err("kit package is not the fixed length");
    }
    Ok((id.to_vec(), package.to_vec()))
}

/// The SHA-512 commitment to a recovery kit's wrap key. The server never sees
/// the key, only this hash, and the client checks the key against it.
fn wrap_commit(r: &mut Reader) -> Result<Vec<u8>, &'static str> {
    let commit = r.lp()?;
    if commit.len() != HASH_BYTES {
        return Err("kit wrap commitment");
    }
    Ok(commit.to_vec())
}

impl Payload {
    pub fn parse(kind: Kind, bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader::new(bytes);
        let payload = match kind {
            Kind::Genesis => {
                let device_id = r.text()?;
                let sign_pub = r.lp()?.to_vec();
                let box_pub = r.lp()?.to_vec();
                let kit_sign_pub = r.lp()?.to_vec();
                let (kit_id, kit_package) = kit_fields(&mut r)?;
                let kit_box_pub = r.lp()?.to_vec();
                let kit_wrap_commit = wrap_commit(&mut r)?;
                Self::Genesis {
                    device_id,
                    sign_pub,
                    box_pub,
                    kit_sign_pub,
                    kit_id,
                    kit_package,
                    kit_box_pub,
                    kit_wrap_commit,
                }
            }
            Kind::Add => Self::Add {
                device_id: r.text()?,
                sign_pub: r.lp()?.to_vec(),
                box_pub: r.lp()?.to_vec(),
            },
            Kind::Remove => Self::Remove {
                device_id: r.text()?,
            },
            Kind::Rotate => Self::Rotate {
                epoch: r.u32()?,
                auth_hash: r.take(HASH_BYTES)?.try_into().map_err(|_| "auth hash")?,
            },
            Kind::Kit => {
                let sign_pub = r.lp()?.to_vec();
                let (kit_id, kit_package) = kit_fields(&mut r)?;
                let box_pub = r.lp()?.to_vec();
                let wrap_commit = wrap_commit(&mut r)?;
                Self::Kit {
                    sign_pub,
                    kit_id,
                    kit_package,
                    box_pub,
                    wrap_commit,
                }
            }
            Kind::Owner => Self::Owner {
                device_id: r.text()?,
            },
            Kind::RecoverStart => Self::RecoverStart {
                device_id: r.text()?,
                sign_pub: r.lp()?.to_vec(),
                box_pub: r.lp()?.to_vec(),
            },
            Kind::RecoverCancel => Self::RecoverCancel {
                device_id: r.text()?,
            },
            Kind::RecoverComplete => Self::RecoverComplete {
                device_id: r.text()?,
            },
            Kind::Rekey => Self::Rekey {
                sign_pub: r.lp()?.to_vec(),
                box_pub: r.lp()?.to_vec(),
                from_seq: r.u64()?,
                new_signature: r.lp()?.to_vec(),
            },
            Kind::Upgrade => Self::Upgrade { protocol: r.u32()? },
            Kind::Delete => Self::Delete,
        };
        if !r.done() {
            return Err("trailing bytes in the payload");
        }
        Ok(payload)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let out = self.bytes.get(self.pos..end).ok_or("entry is too short")?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| "u32")?;
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| "u64")?;
        Ok(u64::from_be_bytes(b))
    }

    fn lp(&mut self) -> Result<&'a [u8], &'static str> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| "u16")?;
        self.take(usize::from(u16::from_be_bytes(b)))
    }

    /// A length-prefixed device id: UTF-8, 22 characters of canonical base64url.
    fn text(&mut self) -> Result<String, &'static str> {
        String::from_utf8(self.lp()?.to_vec()).map_err(|_| "text is not UTF-8")
    }

    fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

/// Who signed the entry, and the key the signature must verify with.
pub enum Actor<'a> {
    /// An active device of the pool, checked against its stored key.
    Device(&'a str),
    /// The recovery kit, checked against the pool's kit key.
    Kit,
    /// The creator of a new pool, checked against the key in its request.
    /// The pool has no device row yet, so the request supplies the key and app.
    Genesis {
        app: &'a str,
        device_id: &'a str,
        sign_pub: &'a [u8],
    },
}

/// The last entry of a pool's chain.
pub struct Head {
    pub seq: u64,
    pub hash: [u8; HASH_BYTES],
}

pub async fn head(conn: &mut AnyConnection, pool_id: &str) -> Result<Option<Head>, ApiError> {
    let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, hash FROM chain_entries WHERE pool_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(pool_id)
    .fetch_optional(conn)
    .await?;
    row.map(|(seq, hash)| {
        let hash = hash
            .try_into()
            .map_err(|_| ApiError::internal("a stored chain hash is not 64 bytes"))?;
        Ok(Head {
            seq: seq as u64,
            hash,
        })
    })
    .transpose()
}

/// The head is returned so the signer can extend it and try again.
fn conflict(head: Option<&Head>) -> ApiError {
    let head = match head {
        None => Value::Null,
        Some(h) => json!({ "seq": h.seq, "hash": b64u(&h.hash) }),
    };
    ApiError::conflict(
        "chain_conflict",
        "The entry does not extend the pool's chain. Read the chain and sign again.",
    )
    .with("head", head)
}

pub fn invalid_entry(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "chain_invalid", message)
}

pub fn not_permitted() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "not_permitted",
        "This device may not make this change.",
    )
}

/// An entry whose signature verified against the signer's key as read outside
/// the write transaction. [`accept`] rereads that key and every state rule
/// inside the transaction, so a key or status changed in between refuses it.
pub struct Checked {
    entry: Entry,
    signer: Signer,
    key: Vec<u8>,
}

impl Checked {
    /// The entry that passed the check.
    pub fn entry(&self) -> &Entry {
        &self.entry
    }
}

enum Signer {
    Device(String),
    Kit,
    Genesis,
}

/// Decodes an entry and checks what needs no lock: its kind, its actor field
/// and its signature. The signature is the slow part, so it runs before the
/// write transaction starts; a bad one never waits behind other writers.
pub async fn check(
    db: &AnyPool,
    pool_id: &str,
    text: &str,
    expect: Kind,
    actor: Actor<'_>,
) -> Result<Checked, ApiError> {
    let raw = decode_b64u("chain", text)?;
    let entry = Entry::parse(&raw).map_err(invalid_entry)?;
    if entry.kind != expect {
        return Err(invalid_entry(
            "The entry is of another type than this request.",
        ));
    }
    let (app, signer, key) = match actor {
        Actor::Device(device_id) => {
            let (app, sign_pub): (String, Vec<u8>) = sqlx::query_as(
                "SELECT p.app, d.sign_pub FROM devices d JOIN pools p ON p.id = d.pool_id
                 WHERE d.pool_id = $1 AND d.id = $2",
            )
            .bind(pool_id)
            .bind(device_id)
            .fetch_optional(db)
            .await?
            .ok_or_else(ApiError::device_not_found)?;
            if entry.actor != device_id {
                return Err(not_permitted());
            }
            (app, Signer::Device(device_id.to_owned()), sign_pub)
        }
        Actor::Kit => {
            if entry.actor != KIT_ACTOR {
                return Err(not_permitted());
            }
            // An unknown pool is a 404 like every other route, not an internal error.
            let (app, sign_pub): (String, Vec<u8>) =
                sqlx::query_as("SELECT app, recovery_sign_pub FROM pools WHERE id = $1")
                    .bind(pool_id)
                    .fetch_optional(db)
                    .await?
                    .ok_or_else(ApiError::pool_not_found)?;
            (app, Signer::Kit, sign_pub)
        }
        Actor::Genesis {
            app,
            device_id,
            sign_pub,
        } => {
            if entry.actor != device_id {
                return Err(not_permitted());
            }
            (app.to_owned(), Signer::Genesis, sign_pub.to_vec())
        }
    };
    // A stale head is answered before the signature, as clients rely on
    // chain_conflict to read the chain again. The head is read again in accept.
    let mut conn = db.acquire().await?;
    let current = head(&mut conn, pool_id).await?;
    let (seq, prev) = match &current {
        None => (0, [0u8; HASH_BYTES]),
        Some(h) => (h.seq + 1, h.hash),
    };
    if entry.seq != seq || entry.prev != prev {
        return Err(conflict(current.as_ref()));
    }
    if !verify_entry(&entry, &app, pool_id, &key) {
        return Err(ApiError::signature_invalid());
    }
    Ok(Checked { entry, signer, key })
}

/// Applies a checked entry inside the write transaction. Rereads the signer's
/// key and status and the head the entry extends, so the state the signature
/// was checked against still holds when the entry is stored. The caller checks
/// the permission and the payload, applies its change and calls [`append`]
/// in the same transaction, so a refused request leaves no entry behind.
pub async fn accept(
    conn: &mut AnyConnection,
    pool_id: &str,
    checked: Checked,
) -> Result<Entry, ApiError> {
    let Checked { entry, signer, key } = checked;
    match signer {
        Signer::Device(device_id) => {
            let row: Option<(Vec<u8>, String)> = sqlx::query_as(
                "SELECT sign_pub, status FROM devices WHERE pool_id = $1 AND id = $2",
            )
            .bind(pool_id)
            .bind(&device_id)
            .fetch_optional(&mut *conn)
            .await?;
            let (sign_pub, status) = row.ok_or_else(ApiError::device_not_found)?;
            if sign_pub != key {
                return Err(ApiError::signature_invalid());
            }
            // A removed device's old key still verifies, so the status is what refuses it.
            match status.as_str() {
                "active" => {}
                "removed" => return Err(device_removed(conn, pool_id, &device_id).await?),
                _ => return Err(not_permitted()),
            }
        }
        Signer::Kit => {
            sqlx::query_scalar::<_, i64>(
                "SELECT 1 FROM pools WHERE id = $1 AND recovery_sign_pub = $2",
            )
            .bind(pool_id)
            .bind(&key)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(ApiError::signature_invalid)?;
        }
        Signer::Genesis => {}
    }
    let current = head(conn, pool_id).await?;
    let (seq, prev) = match &current {
        None => (0, [0u8; HASH_BYTES]),
        Some(h) => (h.seq + 1, h.hash),
    };
    if entry.seq != seq || entry.prev != prev {
        return Err(conflict(current.as_ref()));
    }
    check_admission(conn, pool_id, &entry).await?;
    Ok(entry)
}

/// The admission rules of chain_rules.dart for an add and a recover start. A
/// device id joins once: an id that a genesis, an add or a completed recovery
/// named is refused, even after its removal. A recover start alone does not
/// join, so a cancelled recovery may start again. An add also refuses an id
/// that differs from a known one only by case, and any id that is not
/// canonical base64url of 16 bytes. A recover start refuses a case variant too,
/// as the client does. The row of a removed device can be swept,
/// so the chain alone decides.
async fn check_admission(
    conn: &mut AnyConnection,
    pool_id: &str,
    entry: &Entry,
) -> Result<(), ApiError> {
    if !matches!(entry.kind, Kind::Add | Kind::RecoverStart) {
        return Ok(());
    }
    if let Some((device_id, is_add)) = joining(payload_of(entry)?) {
        check_joining(conn, pool_id, &device_id, is_add).await?;
    }
    Ok(())
}

/// The device an entry brings in, and whether it is an add. A recover start
/// names a device without joining it.
fn joining(payload: Payload) -> Option<(String, bool)> {
    match payload {
        Payload::Add { device_id, .. } => Some((device_id, true)),
        Payload::RecoverStart { device_id, .. } => Some((device_id, false)),
        _ => None,
    }
}

/// The device a genesis, an add or a completed recovery has admitted.
fn member_of(payload: Payload) -> Option<String> {
    match payload {
        Payload::Genesis { device_id, .. }
        | Payload::Add { device_id, .. }
        | Payload::RecoverComplete { device_id } => Some(device_id),
        _ => None,
    }
}

async fn check_joining(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
    is_add: bool,
) -> Result<(), ApiError> {
    if is_add && !is_device_id(device_id) {
        return Err(invalid_entry("The device id is not canonical."));
    }
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT raw FROM chain_entries WHERE pool_id = $1 AND (kind = $2 OR kind = $3 OR kind = $4)
         ORDER BY seq",
    )
    .bind(pool_id)
    .bind(Kind::Genesis as i64)
    .bind(Kind::Add as i64)
    .bind(Kind::RecoverComplete as i64)
    .fetch_all(conn)
    .await?;
    let folded = device_id.to_lowercase();
    let mut case_variant = false;
    for (raw,) in rows {
        if let Some(known) = member_of(payload_of(&Entry::parse(&raw).map_err(invalid_entry)?)?) {
            if known == device_id {
                return Err(invalid_entry("The device is already a member."));
            }
            case_variant |= known.to_lowercase() == folded;
        }
    }
    if case_variant {
        return Err(invalid_entry("The device id collides with a member id."));
    }
    Ok(())
}

/// Canonical base64url of 16 bytes: the text is exactly what encoding the
/// decoded bytes gives back, as isValidDeviceId in members.dart requires.
fn is_device_id(text: &str) -> bool {
    text.len() == 22 && decode_b64u("device", text).is_ok_and(|bytes| b64u(&bytes) == text)
}

/// Stores an accepted entry as the pool's new head, with the time the server
/// received it. A recovery's wait counts from that time, so clients never
/// have to trust their own clock for it.
pub async fn append(
    conn: &mut AnyConnection,
    pool_id: &str,
    entry: &Entry,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO chain_entries (pool_id, seq, hash, raw, kind, received_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(pool_id)
    .bind(entry.seq as i64)
    .bind(entry.hash().to_vec())
    .bind(&entry.raw)
    .bind(entry.kind as i64)
    .bind(crate::now())
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether the newest entry is the recovery of `device_id`. Until a kit is
/// replaced or a rotation follows, that device alone holds the kit's wraps:
/// it completed the recovery and keeps the words the kit wraps open for.
pub async fn recovery_completed_by(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    let raw: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT raw FROM chain_entries WHERE pool_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(pool_id)
    .fetch_optional(conn)
    .await?;
    let Some(raw) = raw else { return Ok(false) };
    let entry = Entry::parse(&raw).map_err(invalid_entry)?;
    Ok(matches!(
        payload_of(&entry)?,
        Payload::RecoverComplete { device_id: done } if done == device_id
    ))
}

/// Whether the pool's kit is spent: a recover-cancel or a recover-complete
/// came after the last kit entry. A vetoed kit is refused, and words that
/// recovered once must not recover again. While it is spent the pool starts
/// no recovery, and any active member may replace the kit.
pub async fn kit_spent(conn: &mut AnyConnection, pool_id: &str) -> Result<bool, ApiError> {
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT kind FROM chain_entries WHERE pool_id = $1 AND kind IN ($2, $3, $4)
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(pool_id)
    .bind(Kind::Kit as i64)
    .bind(Kind::RecoverCancel as i64)
    .bind(Kind::RecoverComplete as i64)
    .fetch_optional(conn)
    .await?;
    Ok(last.is_some_and(|k| k != Kind::Kit as i64))
}

/// The stored entry that removed `device_id`, raw, or None when there is none.
/// A removed device checks it against its own verified chain: the server's
/// word alone never makes a device forget its keys.
pub async fn removal_entry(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<Option<Vec<u8>>, ApiError> {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT raw FROM chain_entries WHERE pool_id = $1 AND kind = $2 ORDER BY seq",
    )
    .bind(pool_id)
    .bind(Kind::Remove as i64)
    .fetch_all(conn)
    .await?;
    for (raw,) in rows {
        let entry = Entry::parse(&raw).map_err(invalid_entry)?;
        if payload_of(&entry)?
            == (Payload::Remove {
                device_id: device_id.to_owned(),
            })
        {
            return Ok(Some(raw));
        }
    }
    Ok(None)
}

/// Whether the chain admits [device_id] and holds no remove for it since. The
/// row of a device the sweep deleted is gone, so only the chain can say this.
pub async fn admitted_and_not_removed(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<bool, ApiError> {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT raw FROM chain_entries WHERE pool_id = $1 AND (kind = $2 OR kind = $3) ORDER BY seq",
    )
    .bind(pool_id)
    .bind(Kind::Add as i64)
    .bind(Kind::Remove as i64)
    .fetch_all(conn)
    .await?;
    let mut admitted = false;
    for (raw,) in rows {
        let entry = Entry::parse(&raw).map_err(invalid_entry)?;
        match payload_of(&entry)? {
            Payload::Add { device_id: id, .. } if id == device_id => admitted = true,
            Payload::Remove { device_id: id } if id == device_id => return Ok(false),
            _ => {}
        }
    }
    Ok(admitted)
}

/// The `410 device_removed` that refuses a removed device. It carries the entry
/// that removed it as `removal`, base64url, so the device can prove the removal.
pub async fn device_removed(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<ApiError, ApiError> {
    let error = ApiError::device_removed();
    Ok(match removal_entry(conn, pool_id, device_id).await? {
        Some(raw) => error.with("removal", b64u(&raw)),
        None => error,
    })
}

/// The payload of an accepted entry, checked against what the request names.
pub fn payload_of(entry: &Entry) -> Result<Payload, ApiError> {
    Payload::parse(entry.kind, &entry.payload).map_err(invalid_entry)
}

/// Destructures the payload of an accepted entry. `check` already refused any
/// other kind than the request names; the fallback stays an error, not a
/// panic, so a broken invariant refuses the request instead of dropping it.
macro_rules! expect_payload {
    ($entry:expr, $pat:pat => $out:expr) => {
        match $crate::chain::payload_of($entry)? {
            $pat => $out,
            _ => return Err($crate::chain::payload_mismatch().into()),
        }
    };
}
pub(crate) use expect_payload;

pub fn payload_mismatch() -> ApiError {
    invalid_entry("The entry does not describe this request.")
}

/// A key in a payload is checked like a key in a request: both halves must
/// be of the right length, or no signature could ever verify against it.
pub fn check_keys(sign_pub: &[u8], box_pub: &[u8]) -> Result<(), ApiError> {
    let sign_ok = SignPub::from_bytes(sign_pub).is_some();
    let box_ok = box_pub_ok(box_pub);
    if sign_ok && box_ok {
        Ok(())
    } else {
        Err(invalid_entry(
            "The entry carries a key of the wrong length.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::SignKey;

    /// The body of an entry, with no signature.
    fn body(seq: u64, prev: [u8; HASH_BYTES], kind: u8, actor: &str) -> Vec<u8> {
        let mut out = vec![CHAIN_VERSION];
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&prev);
        out.push(kind);
        push_lp(&mut out, actor.as_bytes()).unwrap();
        push_lp(&mut out, b"").unwrap();
        out
    }

    /// An entry sealed by key 7 over a body, as the wire carries it.
    fn sealed(body: &[u8]) -> Vec<u8> {
        seal_entry(&SignKey::from_seed(&[7; 32]), "app", "P", body).unwrap()
    }

    fn raw(seq: u64, prev: [u8; HASH_BYTES], kind: u8, actor: &str) -> Vec<u8> {
        sealed(&body(seq, prev, kind, actor))
    }

    /// A kit's id must be 32 bytes, and a genesis ends after its kit wrap commit.
    #[test]
    fn kit_fields_have_their_lengths() {
        let key = SignKey::from_seed(&[5; 32]);
        let public = key.public();
        let fields = |id: &[u8], trailing: Option<&[u8]>| {
            let mut out = Vec::new();
            let mut parts: Vec<&[u8]> = vec![
                b"device",
                &public,
                &[2u8; 1568],
                &public,
                id,
                &[4u8; KIT_PACKAGE_BYTES],
                &[2u8; 1568],
                &[5u8; HASH_BYTES],
            ];
            if let Some(c) = trailing {
                parts.push(c);
            }
            for p in parts {
                push_lp(&mut out, p).unwrap();
            }
            out
        };
        assert!(Payload::parse(Kind::Genesis, &fields(&[3u8; 32], None)).is_ok());
        assert!(Payload::parse(Kind::Genesis, &fields(&[3u8; 31], None)).is_err());
        assert!(Payload::parse(Kind::Genesis, &fields(&[3u8; 32], Some(&public))).is_err());
        let mut kit = Vec::new();
        for p in [
            &public[..],
            &[3u8; 31][..],
            &[4u8; KIT_PACKAGE_BYTES][..],
            &[2u8; 1568][..],
            &[5u8; HASH_BYTES][..],
        ] {
            push_lp(&mut kit, p).unwrap();
        }
        assert!(Payload::parse(Kind::Kit, &kit).is_err());
    }

    /// The largest genesis, with the biggest kit package, fits under the entry cap.
    #[test]
    fn the_largest_genesis_fits_the_entry_cap() {
        let key = SignKey::from_seed(&[5; 32]);
        let kit = SignKey::from_seed(&[6; 32]).public();
        let mut payload = Vec::new();
        for field in [
            b"device".as_slice(),
            &key.public(),
            &[2u8; 1568],
            &kit,
            &[3u8; 32],
            &vec![4u8; KIT_PACKAGE_BYTES],
            &[2u8; 1568],
            &[5u8; HASH_BYTES],
        ] {
            push_lp(&mut payload, field).unwrap();
        }
        let mut body = vec![CHAIN_VERSION];
        body.extend_from_slice(&0u64.to_be_bytes());
        body.extend_from_slice(&[0; HASH_BYTES]);
        body.push(Kind::Genesis as u8);
        push_lp(&mut body, b"device").unwrap();
        push_lp(&mut body, &payload).unwrap();
        assert!(Payload::parse(Kind::Genesis, &payload).is_ok());
        let sealed = seal_entry(&key, "app", "P", &body).unwrap();
        assert!(sealed.len() <= CHAIN_ENTRY_MAX_BYTES);
        assert!(Entry::parse(&sealed).is_ok());
    }

    #[test]
    fn the_wire_entry_is_one_p1_container_that_carries_the_body() {
        let e = Entry::parse(&raw(3, [1; HASH_BYTES], 3, "abc")).unwrap();
        assert_eq!(e.body, body(3, [1; HASH_BYTES], 3, "abc")[..]);
        assert_eq!(cms::content(&e.raw), Some(&e.message[..]));
        let mut trailing = raw(3, [1; HASH_BYTES], 3, "abc");
        trailing.push(0);
        assert!(Entry::parse(&trailing).is_err());
        let whole = raw(3, [1; HASH_BYTES], 3, "abc");
        assert!(Entry::parse(&whole[..whole.len() - 1]).is_err());
        assert!(Entry::parse(&[0x04, 0x00]).is_err());
    }

    /// An entry over the cap is refused before it is read.
    #[test]
    fn an_entry_over_the_cap_is_refused() {
        let big = vec![0u8; CHAIN_ENTRY_MAX_BYTES + 1];
        assert_eq!(
            Entry::parse(&big).err(),
            Some("the entry is larger than 20 KB")
        );
        let payload = vec![7u8; CHAIN_ENTRY_MAX_BYTES];
        let mut body = body(3, [1; HASH_BYTES], 3, "abc");
        body.truncate(body.len() - 2);
        push_lp(&mut body, &[]).unwrap();
        body.extend_from_slice(&payload);
        assert!(Entry::parse(&sealed(&body)).is_err());
    }

    #[test]
    fn parses_a_well_formed_entry_and_hashes_its_bytes() {
        let bytes = raw(3, [1; HASH_BYTES], 3, "abc");
        let e = Entry::parse(&bytes).unwrap();
        assert_eq!((e.seq, e.kind, e.actor.as_str()), (3, Kind::Remove, "abc"));
        assert_eq!(e.hash(), sha512(&bytes));
    }

    /// An entry verifies only for the pool, app and signer it was made for,
    /// and not once a byte of it changes.
    #[test]
    fn an_entry_verifies_only_for_its_pool_app_and_signer() {
        let key = SignKey::from_seed(&[3; 32]);
        let bytes = seal_entry(
            &key,
            "app",
            "P",
            &body(0, [0; HASH_BYTES], Kind::Genesis as u8, "D"),
        )
        .unwrap();
        let public = key.public();
        let entry = Entry::parse(&bytes).unwrap();
        assert!(verify_entry(&entry, "app", "P", &public));
        assert!(!verify_entry(&entry, "app", "Q", &public), "another pool");
        assert!(!verify_entry(&entry, "other", "P", &public), "another app");
        let stranger = SignKey::from_seed(&[4; 32]).public();
        assert!(
            !verify_entry(&entry, "app", "P", &stranger),
            "another signer"
        );
        let mut bent = bytes.clone();
        let at = bent.len() - 100;
        bent[at] ^= 1;
        let bent = Entry::parse(&bent).unwrap();
        assert!(!verify_entry(&bent, "app", "P", &public), "a changed byte");
    }

    #[test]
    fn refuses_malformed_entries() {
        let mut version = body(3, [1; HASH_BYTES], 3, "abc");
        version[0] = CHAIN_VERSION + 1;
        assert!(Entry::parse(&sealed(&version)).is_err());
        assert!(Entry::parse(&raw(3, [1; HASH_BYTES], 99, "abc")).is_err());
        let mut trailing = body(3, [1; HASH_BYTES], 3, "abc");
        trailing.push(0);
        assert!(Entry::parse(&sealed(&trailing)).is_err());
        assert!(Entry::parse(&raw(0, [1; HASH_BYTES], 1, "abc")).is_err());
        assert!(Entry::parse(&raw(4, [0; HASH_BYTES], 1, "abc")).is_err());
        assert!(Entry::parse(&raw(0, [0; HASH_BYTES], 2, "abc")).is_err());
    }

    #[test]
    fn recover_complete_reads_its_countersign() {
        let mut p = Vec::new();
        push_lp(&mut p, b"DEV").unwrap();
        assert_eq!(
            Payload::parse(Kind::RecoverComplete, &p).unwrap(),
            Payload::RecoverComplete {
                device_id: "DEV".into(),
            }
        );
        // The countersign fields of protocol 1 are gone: trailing fields are refused.
        push_lp(&mut p, b"MEM").unwrap();
        assert!(Payload::parse(Kind::RecoverComplete, &p).is_err());
    }

    #[test]
    fn payloads_read_exactly_their_fields() {
        let mut p = Vec::new();
        push_lp(&mut p, b"DEV").unwrap();
        push_lp(&mut p, b"sig").unwrap();
        push_lp(&mut p, b"box").unwrap();
        assert_eq!(
            Payload::parse(Kind::Add, &p).unwrap(),
            Payload::Add {
                device_id: "DEV".into(),
                sign_pub: b"sig".to_vec(),
                box_pub: b"box".to_vec(),
            }
        );
        p.push(0);
        assert!(Payload::parse(Kind::Add, &p).is_err());
        assert!(Payload::parse(Kind::Remove, &[0, 9]).is_err());
    }

    #[test]
    fn an_oversized_field_is_refused_not_truncated() {
        let mut out = Vec::new();
        push_lp(&mut out, &[0u8; 65_535]).unwrap();
        assert_eq!(out.len(), 2 + 65_535);
        let mut out = Vec::new();
        assert!(push_lp(&mut out, &[0u8; 65_536]).is_err());
        assert!(out.is_empty(), "nothing written for a refused field");
        assert!(signed_message("notes", "P1", b"x").is_ok());
        assert!(signed_message(&"a".repeat(65_536), "P1", b"x").is_err());
    }

    #[test]
    fn messages_bind_the_pool_app_and_position() {
        let a = signed_message("notes", "P1", b"x").unwrap();
        assert_ne!(a, signed_message("photos", "P1", b"x").unwrap());
        assert_ne!(a, signed_message("notes", "P2", b"x").unwrap());
        assert_ne!(a, signed_message("notes", "P1", b"y").unwrap());
        let prev = [0u8; HASH_BYTES];
        let r = rekey_message("notes", "P1", 2, &prev, "D", b"s", b"b", 0).unwrap();
        assert_ne!(
            r,
            rekey_message("notes", "P1", 3, &prev, "D", b"s", b"b", 0).unwrap()
        );
        assert_ne!(
            r,
            rekey_message("notes", "P1", 2, &prev, "E", b"s", b"b", 0).unwrap()
        );
        assert_ne!(
            r,
            rekey_message("notes", "P1", 2, &prev, "D", b"s", b"b", 1).unwrap()
        );
    }

    /// A removed device's key still verifies its entries, so the status check
    /// in `accept` is the only thing that refuses it.
    /// Checks the entry, then accepts it, as a route does across its write lock.
    async fn run(
        db: &AnyPool,
        conn: &mut AnyConnection,
        text: &str,
        expect: Kind,
        actor: Actor<'_>,
    ) -> Result<Entry, ApiError> {
        let checked = check(db, "P", text, expect, actor).await?;
        accept(conn, "P", checked).await
    }

    #[tokio::test]
    async fn a_removed_device_is_refused_as_an_actor() {
        use crate::sign::SignKey;
        use base64::Engine;

        let dir = tempfile::TempDir::new().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("chain.db").display()
        );
        let db = crate::db::open(&url).await.unwrap();
        let key = SignKey::from_seed(&[3; 32]);
        sqlx::query(
            "INSERT INTO pools (id, app, owner_id, protocol, recovery_sign_pub, recovery_box_pub,
                                created_on, last_write_on, last_session_on)
             VALUES ('P', 'app', 'D', 1, $1, $2, '2026-12-02', '2026-12-02', '2026-12-02')",
        )
        .bind(vec![0u8])
        .bind(vec![0u8])
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO devices (pool_id, id, status, sign_pub, box_pub, platform, client, library,
                                  protocol_min, protocol_max, joined_on, joined_protocol,
                                  joined_library, last_seen_on)
             VALUES ('P', 'D', 'removed', $1, $2, 'android', 'c', 'l', 1, 1,
                     '2026-12-02', 1, 'l', '2026-12-02')",
        )
        .bind(key.public())
        .bind(vec![0u8])
        .execute(&db)
        .await
        .unwrap();

        // A genesis entry needs no head, so the only thing left to refuse is the actor.
        let mut prefix = vec![CHAIN_VERSION];
        prefix.extend_from_slice(&0u64.to_be_bytes());
        prefix.extend_from_slice(&[0; HASH_BYTES]);
        prefix.push(Kind::Genesis as u8);
        push_lp(&mut prefix, b"D").unwrap();
        push_lp(&mut prefix, b"").unwrap();
        let prefix = seal_entry(&key, "app", "P", &prefix).unwrap();
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&prefix);

        let mut conn = db.acquire().await.unwrap();
        let refused = run(&db, &mut conn, &text, Kind::Genesis, Actor::Device("D")).await;
        assert_eq!(refused.err().map(|e| e.code), Some("device_removed"));

        sqlx::query("UPDATE devices SET status = 'active' WHERE id = 'D'")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(
            run(&db, &mut conn, &text, Kind::Genesis, Actor::Device("D"))
                .await
                .is_ok()
        );
    }

    /// Hosted pools delete through their route, which also drops the records. A
    /// member's validly signed delete entry is refused by `check` and leaves no entry.
    #[tokio::test]
    async fn a_signed_delete_entry_is_refused_and_not_stored() {
        use crate::sign::SignKey;
        use base64::Engine;

        let key = SignKey::from_seed(&[3; 32]);
        let (_dir, db) = pool_with_active_device(&key).await;
        let head_hash = [1u8; HASH_BYTES];
        sqlx::query(
            "INSERT INTO chain_entries (pool_id, seq, hash, raw, kind, received_at)
             VALUES ('P', 0, $1, $2, $3, 0)",
        )
        .bind(head_hash.to_vec())
        .bind(vec![0u8])
        .bind(Kind::Genesis as i64)
        .execute(&db)
        .await
        .unwrap();
        let mut prefix = vec![CHAIN_VERSION];
        prefix.extend_from_slice(&1u64.to_be_bytes());
        prefix.extend_from_slice(&head_hash);
        prefix.push(Kind::Delete as u8);
        push_lp(&mut prefix, b"D").unwrap();
        push_lp(&mut prefix, b"").unwrap();
        let prefix = seal_entry(&key, "app", "P", &prefix).unwrap();
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&prefix);

        let mut conn = db.acquire().await.unwrap();
        // No route expects a delete entry, so a route's check refuses one as a
        // type it did not ask for.
        let refused = run(&db, &mut conn, &text, Kind::Rekey, Actor::Device("D")).await;
        assert_eq!(refused.err().map(|e| e.code), Some("chain_invalid"));
        let stored: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM chain_entries WHERE pool_id = 'P'")
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        assert_eq!(stored, 1, "only the genesis entry");
        let pools: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pools WHERE id = 'P'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(pools, 1, "the pool still stands");
        assert!(matches!(
            Payload::parse(Kind::Delete, b""),
            Ok(Payload::Delete)
        ));
        assert!(Payload::parse(Kind::Delete, b"x").is_err());
    }

    /// A genesis entry names its creator, so a request for another creator
    /// is refused before the signature is looked at.
    #[tokio::test]
    async fn a_genesis_entry_for_another_creator_is_refused() {
        use crate::sign::SignKey;

        let key = SignKey::from_seed(&[3; 32]);
        let (_dir, db) = pool_with_active_device(&key).await;
        let refused = check(
            &db,
            "P",
            &signed_entry(&key),
            Kind::Genesis,
            Actor::Genesis {
                app: "app",
                device_id: "X",
                sign_pub: &key.public(),
            },
        )
        .await;
        assert_eq!(refused.err().map(|e| e.code), Some("not_permitted"));
    }

    /// An invited device holds a key but may not act until it is activated. The
    /// status is read in the write transaction, so this goes through `run`.
    #[tokio::test]
    async fn an_invited_device_cannot_sign_an_entry() {
        use crate::sign::SignKey;

        let key = SignKey::from_seed(&[3; 32]);
        let (_dir, db) = pool_with_active_device(&key).await;
        sqlx::query("UPDATE devices SET status = 'invited' WHERE pool_id = 'P' AND id = 'D'")
            .execute(&db)
            .await
            .unwrap();
        let mut conn = db.acquire().await.unwrap();
        let refused = run(
            &db,
            &mut conn,
            &signed_entry(&key),
            Kind::Genesis,
            Actor::Device("D"),
        )
        .await;
        assert_eq!(refused.err().map(|e| e.code), Some("not_permitted"));
    }

    /// Both halves are checked, so one wrong-length half refuses the pair.
    #[test]
    fn keys_must_be_of_the_right_length() {
        use crate::sign::SignKey;

        let key = SignKey::from_seed(&[3; 32]);
        let mut box_pub = vec![2u8; 1568];
        assert!(check_keys(&key.public(), &box_pub).is_ok());
        box_pub.push(3);
        let refused = check_keys(&key.public(), &box_pub);
        assert_eq!(refused.err().map(|e| e.code), Some("chain_invalid"));
    }

    #[test]
    fn a_conflict_without_a_head_names_no_head() {
        assert_eq!(conflict(None).code, "chain_conflict");
    }

    #[test]
    fn only_joins_and_members_name_a_device() {
        let remove = || Payload::Remove {
            device_id: "D".to_owned(),
        };
        assert_eq!(joining(remove()), None);
        assert_eq!(member_of(remove()), None);
    }

    #[tokio::test]
    async fn a_joining_device_id_must_be_canonical() {
        let key = SignKey::from_seed(&[4; 32]);
        let (_dir, db) = pool_with_active_device(&key).await;
        let mut conn = db.acquire().await.unwrap();
        let refused = check_joining(&mut conn, "P", "not-canonical", true).await;
        assert_eq!(refused.err().map(|e| e.code), Some("chain_invalid"));
    }

    /// A pool `P` owned by device `D`, whose key is `key`. The device is active.
    async fn pool_with_active_device(key: &crate::sign::SignKey) -> (tempfile::TempDir, AnyPool) {
        let dir = tempfile::TempDir::new().unwrap();
        let url = format!("sqlite://{}?mode=rwc", dir.path().join("race.db").display());
        let db = crate::db::open(&url).await.unwrap();
        sqlx::query(
            "INSERT INTO pools (id, app, owner_id, protocol, recovery_sign_pub, recovery_box_pub,
                                created_on, last_write_on, last_session_on)
             VALUES ('P', 'app', 'D', 1, $1, $2, '2026-12-02', '2026-12-02', '2026-12-02')",
        )
        .bind(vec![0u8])
        .bind(vec![0u8])
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO devices (pool_id, id, status, sign_pub, box_pub, platform, client, library,
                                  protocol_min, protocol_max, joined_on, joined_protocol,
                                  joined_library, last_seen_on)
             VALUES ('P', 'D', 'active', $1, $2, 'android', 'c', 'l', 1, 1,
                     '2026-12-02', 1, 'l', '2026-12-02')",
        )
        .bind(key.public())
        .bind(vec![0u8])
        .execute(&db)
        .await
        .unwrap();
        (dir, db)
    }

    /// A genesis-shaped entry by `D`, signed by `key`, as text.
    fn signed_entry(key: &crate::sign::SignKey) -> String {
        signed_entry_at(key, 0)
    }

    /// Like `signed_entry`, at an arbitrary sequence number.
    fn signed_entry_at(key: &crate::sign::SignKey, seq: u64) -> String {
        use base64::Engine;
        let mut prefix = vec![CHAIN_VERSION];
        prefix.extend_from_slice(&seq.to_be_bytes());
        prefix.extend_from_slice(&[0; HASH_BYTES]);
        prefix.push(Kind::Genesis as u8);
        push_lp(&mut prefix, b"D").unwrap();
        push_lp(&mut prefix, b"").unwrap();
        let prefix = seal_entry(key, "app", "P", &prefix).unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&prefix)
    }

    /// A bad signature is refused by `check`, which needs no write lock, so it
    /// comes back while another connection holds one.
    #[tokio::test]
    async fn a_bad_signature_is_refused_while_a_writer_holds_the_lock() {
        use crate::sign::SignKey;
        use std::time::Duration;

        let key = SignKey::from_seed(&[3; 32]);
        let stranger = SignKey::from_seed(&[8; 32]);
        let (_dir, db) = pool_with_active_device(&key).await;
        let forged = signed_entry(&stranger);

        let mut writer = db.acquire().await.unwrap();
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut *writer)
            .await
            .unwrap();
        let refused = tokio::time::timeout(
            Duration::from_secs(2),
            check(&db, "P", &forged, Kind::Genesis, Actor::Device("D")),
        )
        .await
        .expect("the check waited for the write lock");
        sqlx::query("ROLLBACK").execute(&mut *writer).await.unwrap();
        assert_eq!(refused.err().map(|e| e.code), Some("signature_invalid"));
    }

    /// A key rotated after `check` and before `accept` refuses the entry it
    /// signed, because `accept` rereads the key inside the transaction.
    #[tokio::test]
    async fn a_rekey_between_check_and_accept_is_refused() {
        use crate::sign::SignKey;

        let key = SignKey::from_seed(&[3; 32]);
        let rotated = SignKey::from_seed(&[7; 32]);
        let (_dir, db) = pool_with_active_device(&key).await;
        let text = signed_entry(&key);
        let mut conn = db.acquire().await.unwrap();

        let checked = check(&db, "P", &text, Kind::Genesis, Actor::Device("D"))
            .await
            .unwrap();
        sqlx::query("UPDATE devices SET sign_pub = $1 WHERE id = 'D'")
            .bind(rotated.public())
            .execute(&mut *conn)
            .await
            .unwrap();
        let refused = accept(&mut conn, "P", checked).await;
        assert_eq!(refused.err().map(|e| e.code), Some("signature_invalid"));

        sqlx::query("UPDATE devices SET sign_pub = $1 WHERE id = 'D'")
            .bind(key.public())
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(
            run(&db, &mut conn, &text, Kind::Genesis, Actor::Device("D"))
                .await
                .is_ok()
        );
    }
}
