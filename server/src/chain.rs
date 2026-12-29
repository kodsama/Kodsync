// SPDX-License-Identifier: AGPL-3.0-only
//! The signed membership chain as a feed carries it. An entry says who joined,
//! who left, which keys a device now uses and which kit may recover it. The
//! server reads an entry only to learn who may write, and checks its signature
//! against the signer's key; it never decides membership itself. Layout:
//! `docs/protocol.md`, "Membership chain".

use axum::http::StatusCode;
use sqlx::AnyConnection;

use crate::cms;
use crate::error::ApiError;
use crate::protocol::{CHAIN_ENTRY_MAX_BYTES, KIT_PACKAGE_BYTES, box_pub_ok};
use crate::reader::Reader;
#[cfg(any(test, feature = "test-support"))]
use crate::sign::SignKey;
use crate::sign::SignPub;
use crate::wire::b64u;

pub const CHAIN_VERSION: u8 = 2;
pub const HASH_BYTES: usize = 64;

/// Entry kinds. The numbers are frozen for protocol 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Genesis = 1,
    Add = 2,
    Remove = 3,
    Kit = 5,
    // 6 was the owner entry. It is retired, and its number is never reused, so a
    // stored entry of that number cannot read as another kind.
    RecoverStart = 7,
    RecoverCancel = 8,
    RecoverComplete = 9,
    Rekey = 10,
    Delete = 12,
}

impl Kind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Genesis,
            2 => Self::Add,
            3 => Self::Remove,
            5 => Self::Kit,
            7 => Self::RecoverStart,
            8 => Self::RecoverCancel,
            9 => Self::RecoverComplete,
            10 => Self::Rekey,
            12 => Self::Delete,
            _ => return None,
        })
    }
}

/// The actor name of a recovery kit. It is not a device id, so it cannot
/// collide with one.
pub const KIT_ACTOR: &str = "recovery";

/// A parsed entry. `raw` is the wire object: one P1 CMS container whose
/// eContent is the label-bound message. `message` is that content and `body`
/// the entry's fields after the label, app and pool, which the signature covers.
pub struct Entry {
    pub seq: u64,
    /// The hash of the entry before this one; zero for the genesis.
    pub prev: Vec<u8>,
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
    /// is not the chain's, a wrong version, an unknown kind, a field past its
    /// length, or trailing bytes in the body.
    pub fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.len() > CHAIN_ENTRY_MAX_BYTES {
            return Err("the entry is larger than 20 KB");
        }
        let message = cms::content(raw).ok_or("the entry is not one CMS SignedData")?;
        let mut m = Reader::new(message, "entry is too short");
        if m.take(CHAIN_LABEL.len())? != CHAIN_LABEL {
            return Err("the entry is not a chain entry");
        }
        m.lp()?;
        m.lp()?;
        let body = m.rest().to_vec();
        let mut r = Reader::new(&body, "entry is too short");
        if r.u8()? != CHAIN_VERSION {
            return Err("unknown entry version");
        }
        let seq = r.u64()?;
        // Stored and compared as a signed 64-bit column, so a larger seq could
        // not be ordered against the others.
        if i64::try_from(seq).is_err() {
            return Err("the entry's sequence is past 2^63 - 1");
        }
        let prev = r.take(HASH_BYTES)?;
        let kind = Kind::from_u8(r.u8()?).ok_or("unknown entry type")?;
        let actor = String::from_utf8(r.lp()?.to_vec()).map_err(|_| "actor is not UTF-8")?;
        let payload = r.lp()?.to_vec();
        if !r.done() {
            return Err("trailing bytes after the entry");
        }
        if (seq == 0) != (kind == Kind::Genesis) {
            return Err("only the genesis entry has sequence 0");
        }
        if seq == 0 && prev.iter().any(|b| *b != 0) {
            return Err("genesis has a predecessor");
        }
        Ok(Self {
            seq,
            prev: prev.to_vec(),
            kind,
            actor,
            payload,
            raw: raw.to_vec(),
            message: message.to_vec(),
            body,
        })
    }
}

/// What an entry's signature covers: a label, the pool's app and id, and the
/// entry's fields. A signature for one pool or app is not one for another.
pub fn signed_message(app: &str, pool_id: &str, body: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut m = CHAIN_LABEL.to_vec();
    push_lp(&mut m, app.as_bytes())?;
    push_lp(&mut m, pool_id.as_bytes())?;
    m.extend_from_slice(body);
    Ok(m)
}

const RECOVER_ATTEST_LABEL: &[u8] = b"kodsync/2/recover-attest\n";

/// What a member signs to countersign a recovery: the pool, the recovering
/// device and the hash of the recover-start it saw wait. Layout:
/// `docs/protocol.md`, "Membership chain".
pub fn recover_attest_message(
    app: &str,
    pool_id: &str,
    device_id: &str,
    start_hash: &[u8],
) -> Result<Vec<u8>, ApiError> {
    let mut m = RECOVER_ATTEST_LABEL.to_vec();
    push_lp(&mut m, app.as_bytes())?;
    push_lp(&mut m, pool_id.as_bytes())?;
    push_lp(&mut m, device_id.as_bytes())?;
    m.extend_from_slice(start_hash);
    Ok(m)
}

const REKEY_LABEL: &[u8] = b"kodsync/2/chain-rekey\n";

/// What a rekey's new key signs: the rekey's place in the chain, its actor and
/// the keys it moves to. The new key signs it, so an old key alone cannot move a
/// device to a key the device does not hold. Layout: `docs/protocol.md`,
/// "Membership chain".
#[allow(clippy::too_many_arguments)]
pub fn rekey_message(
    app: &str,
    pool_id: &str,
    seq: u64,
    prev: &[u8],
    actor: &str,
    sign_pub: &[u8],
    box_pub: &[u8],
    from_seq: u64,
) -> Result<Vec<u8>, ApiError> {
    let mut m = REKEY_LABEL.to_vec();
    push_lp(&mut m, app.as_bytes())?;
    push_lp(&mut m, pool_id.as_bytes())?;
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(prev);
    push_lp(&mut m, actor.as_bytes())?;
    push_lp(&mut m, &[sign_pub, box_pub].concat())?;
    m.extend_from_slice(&from_seq.to_be_bytes());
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

/// An entry as its wire object: the actor's P1 signature over the label-bound
/// message for this app and pool, which carries the entry's fields.
#[cfg(any(test, feature = "test-support"))]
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

/// The payload of a genesis entry. Only a genesis creates a pool, so it has its
/// own type: no other entry reads it, and no caller has to refuse it.
#[derive(Debug, PartialEq, Eq)]
pub struct Genesis {
    pub device_id: String,
    pub sign_pub: Vec<u8>,
    pub box_pub: Vec<u8>,
    pub kit_sign_pub: Vec<u8>,
    pub kit_id: Vec<u8>,
    pub kit_package: Vec<u8>,
    pub kit_box_pub: Vec<u8>,
    pub kit_wrap_commit: Vec<u8>,
}

impl Genesis {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader::new(bytes, "entry is too short");
        let device_id = device_id(&mut r)?;
        let sign_pub = r.lp()?.to_vec();
        let box_pub = r.lp()?.to_vec();
        let kit_sign_pub = r.lp()?.to_vec();
        let (kit_id, kit_package) = kit_fields(&mut r)?;
        let kit_box_pub = r.lp()?.to_vec();
        let kit_wrap_commit = wrap_commit(&mut r)?;
        if !r.done() {
            return Err("trailing bytes in the payload");
        }
        let genesis = Self {
            device_id,
            sign_pub,
            box_pub,
            kit_sign_pub,
            kit_id,
            kit_package,
            kit_box_pub,
            kit_wrap_commit,
        };
        if !genesis.keys_ok() {
            return Err("a key in the payload has the wrong length");
        }
        Ok(genesis)
    }

    fn keys_ok(&self) -> bool {
        SignPub::from_bytes(&self.sign_pub).is_some()
            && box_pub_ok(&self.box_pub)
            && SignPub::from_bytes(&self.kit_sign_pub).is_some()
            && box_pub_ok(&self.kit_box_pub)
    }
}

/// Payload layouts, one per kind. Parsing reads exactly the fields a kind has
/// and refuses trailing bytes. A genesis payload is read by `Genesis::parse`.
#[derive(Debug, PartialEq, Eq)]
pub enum Payload {
    Add {
        device_id: String,
        sign_pub: Vec<u8>,
        box_pub: Vec<u8>,
    },
    Remove {
        device_id: String,
    },
    Kit {
        sign_pub: Vec<u8>,
        kit_id: Vec<u8>,
        kit_package: Vec<u8>,
        box_pub: Vec<u8>,
        wrap_commit: Vec<u8>,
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
        /// A member's countersign: its device id and its P1 signature of
        /// [`recover_attest_message`] for this recovery's start.
        countersign: Option<(String, Vec<u8>)>,
    },
    Rekey {
        sign_pub: Vec<u8>,
        box_pub: Vec<u8>,
        from_seq: u64,
        new_signature: Vec<u8>,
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

/// A device id in a payload: 16 random bytes as 22 base64url characters, as
/// everywhere else, so a payload cannot plant an id no route would accept.
fn device_id(r: &mut Reader<'_>) -> Result<String, &'static str> {
    let id = r.text()?;
    crate::wire::check_id22("deviceId", &id)
        .map_err(|_| "a device id is not 22 base64url characters")?;
    Ok(id)
}

impl Payload {
    pub fn parse(kind: Kind, bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader::new(bytes, "entry is too short");
        let payload = match kind {
            Kind::Genesis => return Err("a genesis payload is read by Genesis::parse"),
            Kind::Add => Self::Add {
                device_id: device_id(&mut r)?,
                sign_pub: r.lp()?.to_vec(),
                box_pub: r.lp()?.to_vec(),
            },
            Kind::Remove => Self::Remove {
                device_id: device_id(&mut r)?,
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
            Kind::RecoverStart => Self::RecoverStart {
                device_id: device_id(&mut r)?,
                sign_pub: r.lp()?.to_vec(),
                box_pub: r.lp()?.to_vec(),
            },
            Kind::RecoverCancel => Self::RecoverCancel {
                device_id: device_id(&mut r)?,
            },
            Kind::RecoverComplete => {
                let device_id = device_id(&mut r)?;
                // A member's countersign may follow the device id: its attester
                // and signature. The wait applies either way, because clients
                // keep it on top of a countersign.
                let countersign = if r.done() {
                    None
                } else {
                    let attester = std::str::from_utf8(r.lp()?)
                        .map_err(|_| "countersign attester is not text")?
                        .to_owned();
                    Some((attester, r.lp()?.to_vec()))
                };
                Self::RecoverComplete {
                    device_id,
                    countersign,
                }
            }
            Kind::Rekey => Self::Rekey {
                sign_pub: r.lp()?.to_vec(),
                box_pub: r.lp()?.to_vec(),
                from_seq: r.u64()?,
                new_signature: r.lp()?.to_vec(),
            },
            Kind::Delete => Self::Delete,
        };
        if !r.done() {
            return Err("trailing bytes in the payload");
        }
        if !keys_ok(&payload) {
            return Err("a key in the payload has the wrong length");
        }
        Ok(payload)
    }
}

/// A key a payload names is checked when it is read, as a key in a request is:
/// a key of the wrong length could never verify, so the entry is refused whole.
fn keys_ok(payload: &Payload) -> bool {
    let sign = |k: &[u8]| SignPub::from_bytes(k).is_some();
    let both = |s: &[u8], b: &[u8]| sign(s) && box_pub_ok(b);
    match payload {
        Payload::Add {
            sign_pub, box_pub, ..
        }
        | Payload::RecoverStart {
            sign_pub, box_pub, ..
        }
        | Payload::Kit {
            sign_pub, box_pub, ..
        }
        | Payload::Rekey {
            sign_pub, box_pub, ..
        } => both(sign_pub, box_pub),
        Payload::Remove { .. }
        | Payload::RecoverCancel { .. }
        | Payload::RecoverComplete { .. }
        | Payload::Delete => true,
    }
}

/// The genesis entry of a new feed pool, checked against the key it carries:
/// it must be a genesis, signed by the device it names. Its payload is returned
/// so the caller can register the pool's members and kit.
pub fn genesis(app: &str, pool_id: &str, raw: &[u8]) -> Result<(Entry, Genesis), ApiError> {
    let entry = Entry::parse(raw).map_err(invalid_entry)?;
    if entry.kind != Kind::Genesis {
        return Err(invalid_entry("The entry is not a genesis entry."));
    }
    let genesis = Genesis::parse(&entry.payload).map_err(invalid_entry)?;
    if entry.actor != genesis.device_id || !verify_entry(&entry, app, pool_id, &genesis.sign_pub) {
        return Err(ApiError::signature_invalid());
    }
    Ok((entry, genesis))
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

/// The `410 device_removed` that refuses a removed device. It carries the entry
/// that removed it as `removal`, base64url, so the device can prove the removal.
pub async fn device_removed(
    conn: &mut AnyConnection,
    pool_id: &str,
    device_id: &str,
) -> Result<ApiError, ApiError> {
    let removal: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT entry FROM removals WHERE pool_id = $1 AND device_id = $2")
            .bind(pool_id)
            .bind(device_id)
            .fetch_optional(conn)
            .await?;
    let error = ApiError::device_removed();
    Ok(match removal {
        Some(raw) => error.with("removal", b64u(&raw)),
        None => error,
    })
}

#[cfg(test)]
mod tests {
    /// A device id of the form every payload needs.
    const DEV: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    use super::*;

    /// An entry body with no signature: version, seq, prev, kind, actor, payload.
    fn body(seq: u64, prev: [u8; HASH_BYTES], kind: u8, actor: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![CHAIN_VERSION];
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&prev);
        out.push(kind);
        push_lp(&mut out, actor.as_bytes()).unwrap();
        push_lp(&mut out, payload).unwrap();
        out
    }

    fn sealed(body: &[u8]) -> Vec<u8> {
        seal_entry(&SignKey::from_seed(&[7; 32]), "app", "P", body).unwrap()
    }

    #[test]
    fn an_entry_must_be_one_chain_entry_of_the_right_shape() {
        let good = body(1, [1; HASH_BYTES], Kind::Remove as u8, DEV, &[]);
        assert!(Entry::parse(&sealed(&good)).is_ok());
        assert_eq!(
            Entry::parse(&vec![0; CHAIN_ENTRY_MAX_BYTES + 1]).err(),
            Some("the entry is larger than 20 KB")
        );
        let not_cms = b"plainly not a signed object".to_vec();
        assert!(Entry::parse(&not_cms).is_err());
        let other_label = cms::sign_p1(&SignKey::from_seed(&[7; 32]), b"other label\n\0\0\0\0");
        assert_eq!(
            Entry::parse(&other_label).err(),
            Some("the entry is not a chain entry")
        );
        let mut wrong_version = good.clone();
        wrong_version[0] = 9;
        assert!(Entry::parse(&sealed(&wrong_version)).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(Entry::parse(&sealed(&trailing)).is_err());
        let unknown_kind = body(1, [1; HASH_BYTES], 200, DEV, &[]);
        assert!(Entry::parse(&sealed(&unknown_kind)).is_err());
    }

    #[test]
    fn kind_six_is_retired_and_its_entries_do_not_parse() {
        let mut payload = Vec::new();
        push_lp(&mut payload, DEV.as_bytes()).unwrap();
        let retired = body(1, [1; HASH_BYTES], 6, DEV, &payload);
        assert_eq!(
            Entry::parse(&sealed(&retired)).err(),
            Some("unknown entry type")
        );
    }

    /// Delete is kind 12 with an empty payload. Rotate (4) and upgrade (11) are
    /// client-only and stay unknown to the server.
    #[test]
    fn a_delete_is_kind_twelve_with_an_empty_payload() {
        let delete = body(1, [1; HASH_BYTES], 12, DEV, &[]);
        let parsed = Entry::parse(&sealed(&delete)).unwrap();
        assert_eq!(parsed.kind, Kind::Delete);
        assert_eq!(Payload::parse(Kind::Delete, &[]), Ok(Payload::Delete));
        assert_eq!(
            Payload::parse(Kind::Delete, &[0]).err(),
            Some("trailing bytes in the payload")
        );
        for client_only in [4u8, 11] {
            let entry = body(1, [1; HASH_BYTES], client_only, DEV, &[]);
            assert_eq!(
                Entry::parse(&sealed(&entry)).err(),
                Some("unknown entry type")
            );
        }
    }

    #[test]
    fn only_the_genesis_has_sequence_zero_and_no_predecessor() {
        let genesis_at_one = body(1, [0; HASH_BYTES], Kind::Genesis as u8, DEV, &[]);
        assert_eq!(
            Entry::parse(&sealed(&genesis_at_one)).err(),
            Some("only the genesis entry has sequence 0")
        );
        let zero_not_genesis = body(0, [0; HASH_BYTES], Kind::Add as u8, DEV, &[]);
        assert_eq!(
            Entry::parse(&sealed(&zero_not_genesis)).err(),
            Some("only the genesis entry has sequence 0")
        );
        let genesis_with_prev = body(0, [1; HASH_BYTES], Kind::Genesis as u8, DEV, &[]);
        assert_eq!(
            Entry::parse(&sealed(&genesis_with_prev)).err(),
            Some("genesis has a predecessor")
        );
    }

    #[test]
    fn a_payload_reads_exactly_its_fields() {
        let id = [3u8; 32];
        let package = [4u8; KIT_PACKAGE_BYTES];
        let commit = [5u8; HASH_BYTES];
        let mut kit = Vec::new();
        for field in [&[1u8; 8][..], &id, &package, &[2u8; 4], &commit] {
            push_lp(&mut kit, field).unwrap();
        }
        assert!(
            Payload::parse(Kind::Kit, &kit).is_err(),
            "a box key of 4 bytes is still parsed, the length is checked later"
        );
        let mut short_id = Vec::new();
        for field in [&[1u8; 8][..], &[3u8; 31], &package, &[2u8; 4], &commit] {
            push_lp(&mut short_id, field).unwrap();
        }
        assert_eq!(
            Payload::parse(Kind::Kit, &short_id).err(),
            Some("kit id is not 32 bytes")
        );
        let mut bad_commit = Vec::new();
        for field in [&[1u8; 8][..], &id, &package, &[2u8; 4], &[5u8; 3]] {
            push_lp(&mut bad_commit, field).unwrap();
        }
        assert_eq!(
            Payload::parse(Kind::Kit, &bad_commit).err(),
            Some("kit wrap commitment")
        );
        let mut short_package = Vec::new();
        for field in [
            &[1u8; 8][..],
            &id,
            &[4u8; KIT_PACKAGE_BYTES - 1],
            &[2u8; 4],
            &commit,
        ] {
            push_lp(&mut short_package, field).unwrap();
        }
        assert_eq!(
            Payload::parse(Kind::Kit, &short_package).err(),
            Some("kit package is not the fixed length")
        );
        let mut genesis = Vec::new();
        for field in [
            DEV.as_bytes(),
            &[1u8; 8][..],
            &[2u8; 8][..],
            &[6u8; 8][..],
            &id[..],
            &package[..],
            &[7u8; 8][..],
            &commit[..],
        ] {
            push_lp(&mut genesis, field).unwrap();
        }
        assert_eq!(
            Genesis::parse(&genesis).err(),
            Some("a key in the payload has the wrong length"),
            "every field was read before the keys were checked"
        );
        genesis.push(0);
        assert_eq!(
            Genesis::parse(&genesis).err(),
            Some("trailing bytes in the payload")
        );
        let mut remove = Vec::new();
        push_lp(&mut remove, DEV.as_bytes()).unwrap();
        remove.push(0);
        assert_eq!(
            Payload::parse(Kind::Remove, &remove).err(),
            Some("trailing bytes in the payload")
        );
        assert!(
            Payload::parse(Kind::Rekey, &[0, 1]).is_err(),
            "a rekey that is cut short"
        );
    }

    #[test]
    fn a_field_past_its_length_is_refused_not_truncated() {
        let mut out = Vec::new();
        assert!(push_lp(&mut out, &vec![0u8; 70_000]).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn a_genesis_must_be_signed_by_the_device_it_names_and_carry_valid_keys() {
        let owner = SignKey::from_seed(&[8; 32]);
        let kit_box = vec![2u8; 1568];
        let payload = |device: &str, box_pub: &[u8], kit_box_pub: &[u8]| {
            let mut out = Vec::new();
            for field in [
                device.as_bytes(),
                &owner.public()[..],
                box_pub,
                &SignKey::from_seed(&[9; 32]).public()[..],
                &[3u8; 32],
                &[4u8; KIT_PACKAGE_BYTES][..],
                kit_box_pub,
                &[5u8; HASH_BYTES][..],
            ] {
                push_lp(&mut out, field).unwrap();
            }
            out
        };
        let entry_of = |payload: &[u8], actor: &str| {
            sealed_as(
                &owner,
                &body(0, [0; HASH_BYTES], Kind::Genesis as u8, actor, payload),
            )
        };
        let good = entry_of(&payload(DEV, &kit_box, &kit_box), DEV);
        assert!(genesis("app", "P", &good).is_ok());
        assert_eq!(
            genesis(
                "app",
                "P",
                &entry_of(&payload(DEV, &[2u8; 4], &kit_box), DEV)
            )
            .err()
            .map(|e| e.code),
            Some("chain_invalid"),
            "a short device box key"
        );
        assert_eq!(
            genesis(
                "app",
                "P",
                &entry_of(&payload(DEV, &kit_box, &[2u8; 4]), DEV)
            )
            .err()
            .map(|e| e.code),
            Some("chain_invalid"),
            "a short kit box key"
        );
        let mismatched = entry_of(&payload(DEV, &kit_box, &kit_box), "someone-else");
        assert_eq!(
            genesis("app", "P", &mismatched).err().map(|e| e.code),
            Some("signature_invalid"),
            "an actor other than the named device"
        );
        let add = sealed_as(&owner, &body(1, [1; HASH_BYTES], Kind::Add as u8, DEV, &[]));
        assert_eq!(
            genesis("app", "P", &add).err().map(|e| e.code),
            Some("chain_invalid"),
            "not a genesis at all"
        );
    }

    fn sealed_as(key: &SignKey, body: &[u8]) -> Vec<u8> {
        seal_entry(key, "app", "P", body).unwrap()
    }
}
