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
        let mut r = Reader { bytes: body, pos: 0 };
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
        let out = self.bytes.get(self.pos..end).ok_or("the segment is too short")?;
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
}
