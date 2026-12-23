// SPDX-License-Identifier: AGPL-3.0-only
//! Big-endian fields read from untrusted bytes: chain entries and feed
//! segments share one layout of lengths and integers.

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    /// What a read past the end reports, naming the thing being read.
    short: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8], short: &'static str) -> Self {
        Self {
            bytes,
            pos: 0,
            short,
        }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos.checked_add(n).ok_or("length overflow")?;
        let out = self.bytes.get(self.pos..end).ok_or(self.short)?;
        self.pos = end;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32, &'static str> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| "u32")?;
        Ok(u32::from_be_bytes(b))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, &'static str> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| "u64")?;
        Ok(u64::from_be_bytes(b))
    }

    /// A field with a u16 length before it.
    pub(crate) fn lp(&mut self) -> Result<&'a [u8], &'static str> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| "u16")?;
        self.take(usize::from(u16::from_be_bytes(b)))
    }

    pub(crate) fn text(&mut self) -> Result<String, &'static str> {
        String::from_utf8(self.lp()?.to_vec()).map_err(|_| "text is not UTF-8")
    }

    /// Everything not read yet.
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    pub(crate) fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}
