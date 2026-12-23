// SPDX-License-Identifier: Apache-2.0

use crate::Error;

/// A cursor over untrusted bytes. Every read checks the remaining length.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Truncated(field));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], Error> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N, field)?);
        Ok(out)
    }

    pub fn u8(&mut self, field: &'static str) -> Result<u8, Error> {
        Ok(self.array::<1>(field)?[0])
    }

    pub fn u16(&mut self, field: &'static str) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array(field)?))
    }

    pub fn u24(&mut self, field: &'static str) -> Result<usize, Error> {
        let [a, b, c] = self.array(field)?;
        Ok(usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c))
    }

    pub fn u32(&mut self, field: &'static str) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array(field)?))
    }

    /// A QUIC variable-length integer (RFC 9000 section 16).
    pub fn varint(&mut self, field: &'static str) -> Result<u64, Error> {
        let first = self.u8(field)?;
        let len = 1usize << (first >> 6);
        let mut v = u64::from(first & 0x3f);
        for &b in self.take(len - 1, field)? {
            v = v << 8 | u64::from(b);
        }
        Ok(v)
    }

    pub fn vec8(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let n = self.u8(field)?;
        self.take(n.into(), field)
    }

    pub fn vec16(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let n = self.u16(field)?;
        self.take(n.into(), field)
    }

    pub fn vec24(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let n = self.u24(field)?;
        self.take(n, field)
    }

    pub fn vec32(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let n = self.u32(field)?;
        self.take(usize::try_from(n).unwrap_or(usize::MAX), field)
    }

    pub fn vec_varint(&mut self, field: &'static str) -> Result<&'a [u8], Error> {
        let n = self.varint(field)?;
        self.take(usize::try_from(n).unwrap_or(usize::MAX), field)
    }

    /// Fails unless the reader is at the end of its input.
    pub fn end(&self, field: &'static str) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::Invalid(field))
        }
    }
}

/// Reassembles a byte stream from pieces at stream offsets. It keeps the first `cap`
/// stream bytes, and the first copy of a byte wins.
pub(crate) struct Reassembler {
    data: Vec<u8>,
    have: Vec<u64>,
    contiguous: usize,
    cap: usize,
}

impl Reassembler {
    pub fn new(cap: usize) -> Self {
        Reassembler {
            data: Vec::new(),
            have: Vec::new(),
            contiguous: 0,
            cap,
        }
    }

    pub fn insert(&mut self, offset: u64, bytes: &[u8]) {
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        let end = start.saturating_add(bytes.len()).min(self.cap);
        if start >= end {
            return;
        }
        if self.data.len() < end {
            self.data.resize(end, 0);
            self.have.resize(end.div_ceil(64), 0);
        }
        for (i, &b) in (start..end).zip(bytes) {
            let (word, bit) = (i / 64, 1u64 << (i % 64));
            if self.have[word] & bit == 0 {
                self.have[word] |= bit;
                self.data[i] = b;
            }
        }
        while self.contiguous < self.data.len()
            && self.have[self.contiguous / 64] & (1 << (self.contiguous % 64)) != 0
        {
            self.contiguous += 1;
        }
    }

    /// The stream bytes before the first gap.
    pub fn bytes(&self) -> &[u8] {
        &self.data[..self.contiguous]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reassembler_orders_overlaps_and_caps() {
        let mut r = Reassembler::new(8);
        r.insert(4, b"efgh");
        assert_eq!(r.bytes(), b"");
        r.insert(1, b"XcdZ");
        r.insert(0, b"ab");
        assert_eq!(r.bytes(), b"aXcdefgh");
        r.insert(6, b"overflow");
        r.insert(u64::MAX, b"x");
        assert_eq!(r.bytes(), b"aXcdefgh");
    }

    #[test]
    fn varint_lengths() {
        for (enc, v) in [
            (&[0x25][..], 37),
            (&[0x7b, 0xbd], 15293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494878333),
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151288809941952652,
            ),
        ] {
            assert_eq!(Reader(enc).varint("v"), Ok(v));
        }
        assert_eq!(Reader(&[0x40]).varint("v"), Err(Error::Truncated("v")));
    }
}
