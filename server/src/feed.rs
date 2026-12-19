// SPDX-License-Identifier: AGPL-3.0-only
//! Feed segments as a pool's files carry them. The server reads only the
//! envelope: who wrote the segment, for which pool, and the chain entries in
//! it, so it can keep removed devices from writing. Records stay sealed; the
//! server never holds a key that opens them.

use crate::cms;
use crate::sign::SignPub;

/// The largest segment a device writes.
pub const SEGMENT_MAX_BYTES: usize = 8 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"KSFD";
const VERSION: u8 = 2;
const ENTRIES_MAX: u32 = 1024;
const HASH_BYTES: usize = 64;

/// What an entry of a segment holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Record,
    Chain,
    Cut,
    Seen,
    Generation,
}

impl EntryKind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Record,
            2 => Self::Chain,
            3 => Self::Cut,
            4 => Self::Seen,
            5 => Self::Generation,
            _ => return None,
        })
    }
}

/// A parsed segment. `raw` is the stored P1 object; its signature is checked
/// with [`Segment::verify`].
pub struct Segment<'a> {
    pub raw: &'a [u8],
    pub app: String,
    pub pool_id: String,
    pub device_id: String,
    pub seq: u64,
    pub entries: Vec<(EntryKind, &'a [u8])>,
}

impl<'a> Segment<'a> {
    /// Structure only: one P1 container whose content is a feed segment, with
    /// no field past its length and nothing after the last entry.
    pub fn parse(raw: &'a [u8]) -> Result<Self, &'static str> {
        if raw.len() > SEGMENT_MAX_BYTES {
            return Err("the segment is larger than 8 MiB");
        }
        let body = cms::content(raw).ok_or("the segment is not one CMS SignedData")?;
        let mut r = Reader {
            bytes: body,
            pos: 0,
        };
        if r.take(4)? != MAGIC {
            return Err("not a feed segment");
        }
        if r.u8()? != VERSION {
            return Err("unknown feed version");
        }
        let app = r.text()?;
        let pool_id = r.text()?;
        let device_id = r.text()?;
        let seq = r.u64()?;
        let prev = r.take(HASH_BYTES)?;
        if seq == 0 && prev.iter().any(|b| *b != 0) {
            return Err("segment 0 has a predecessor");
        }
        let count = r.u32()?;
        if count > ENTRIES_MAX {
            return Err("too many entries");
        }
        let mut entries = Vec::new();
        for _ in 0..count {
            let kind = EntryKind::from_u8(r.u8()?).ok_or("unknown entry kind")?;
            let len = r.u32()? as usize;
            entries.push((kind, r.take(len)?));
        }
        if r.pos != body.len() {
            return Err("trailing bytes in the segment");
        }
        Ok(Self {
            raw,
            app,
            pool_id,
            device_id,
            seq,
            entries,
        })
    }

    /// Whether the segment is signed by `key`, the raw key of its device.
    pub fn verify(&self, key: &[u8]) -> bool {
        cms::content(self.raw).is_some_and(|content| {
            SignPub::cached(key).is_some_and(|k| cms::verify_p1(&k, content, self.raw))
        })
    }

    /// The chain entries the segment carries, in order.
    pub fn chain_entries(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.entries
            .iter()
            .filter(|(kind, _)| *kind == EntryKind::Chain)
            .map(|(_, bytes)| *bytes)
    }
}

/// The seq a feed file name carries: `<seq>.seg`, canonical decimal.
pub fn segment_seq(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".seg")?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or("the segment is too short")?;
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

    fn text(&mut self) -> Result<String, &'static str> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| "u16")?;
        let s = self.take(usize::from(u16::from_be_bytes(b)))?;
        String::from_utf8(s.to_vec()).map_err(|_| "text is not UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_feed_name_is_canonical_decimal() {
        assert_eq!(segment_seq("0.seg"), Some(0));
        assert_eq!(segment_seq("12.seg"), Some(12));
        assert_eq!(segment_seq("012.seg"), None);
        assert_eq!(segment_seq("1.tmp"), None);
        assert_eq!(segment_seq(".seg"), None);
        assert_eq!(segment_seq("1a.seg"), None);
    }

    #[test]
    fn bytes_that_are_not_a_signed_object_are_refused() {
        assert!(Segment::parse(b"not cms").is_err());
        assert!(Segment::parse(&vec![0u8; SEGMENT_MAX_BYTES + 1]).is_err());
    }

    /// A segment body with the header fields and `entries` as (kind, bytes) pairs.
    fn body(version: u8, magic: &[u8], seq: u64, prev: &[u8], entries: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = magic.to_vec();
        out.push(version);
        for field in [&b"notes"[..], b"POOL", b"device"] {
            out.extend_from_slice(&(field.len() as u16).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(prev);
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (kind, bytes) in entries {
            out.push(*kind);
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }

    fn signed(body: &[u8]) -> Vec<u8> {
        cms::sign_p1(&crate::sign::SignKey::from_seed(&[1; 32]), body)
    }

    #[test]
    fn a_well_formed_segment_parses_and_its_fields_are_read() {
        let raw = signed(&body(2, MAGIC, 3, &[0; HASH_BYTES], &[(2, &b"entry"[..])]));
        let segment = Segment::parse(&raw).expect("a segment");
        assert_eq!(
            (
                segment.app.as_str(),
                segment.pool_id.as_str(),
                segment.device_id.as_str()
            ),
            ("notes", "POOL", "device")
        );
        assert_eq!(segment.seq, 3);
        assert_eq!(
            segment.chain_entries().collect::<Vec<_>>(),
            vec![&b"entry"[..]]
        );
    }

    #[test]
    fn a_segment_with_a_bad_envelope_or_header_is_refused() {
        let zero = [0; HASH_BYTES];
        let refused = |body: Vec<u8>| Segment::parse(&signed(&body)).err();
        assert_eq!(
            refused(body(2, b"NOPE", 0, &zero, &[])),
            Some("not a feed segment")
        );
        assert_eq!(
            refused(body(9, MAGIC, 0, &zero, &[])),
            Some("unknown feed version")
        );
        assert_eq!(
            refused(body(2, MAGIC, 0, &[1; HASH_BYTES], &[])),
            Some("segment 0 has a predecessor")
        );
        assert_eq!(
            refused(body(2, MAGIC, 0, &zero, &[(42, b"x")])),
            Some("unknown entry kind")
        );
        let mut trailing = body(2, MAGIC, 0, &zero, &[]);
        trailing.push(0);
        assert_eq!(refused(trailing), Some("trailing bytes in the segment"));
        // The entry count follows the magic, version, three fields, seq and prev.
        let mut too_many = body(2, MAGIC, 0, &zero, &[]);
        let count_at = 4 + 1 + (2 + 5) + (2 + 4) + (2 + 6) + 8 + 64;
        too_many[count_at..count_at + 4].copy_from_slice(&2000u32.to_be_bytes());
        assert_eq!(refused(too_many), Some("too many entries"));
        assert_eq!(
            Segment::parse(&vec![0u8; SEGMENT_MAX_BYTES + 1]).err(),
            Some("the segment is larger than 8 MiB")
        );
        assert_eq!(
            Segment::parse(&signed(&body(2, MAGIC, 0, &zero, &[(1, b"x")]))[..10]).err(),
            Some("the segment is not one CMS SignedData")
        );
    }

    #[test]
    fn a_feed_file_name_with_a_leading_zero_or_no_digits_is_not_a_seq() {
        assert_eq!(segment_seq(".seg"), None);
        assert_eq!(segment_seq("7.seg"), Some(7));
    }
}
