//! The SSH wire encoding (RFC 4251, section 5): big-endian integers, length-prefixed strings
//! and mpints. The reader checks every length against what is left and never panics.

use crate::{Error, Result};

fn err(what: &str) -> Error {
    Error::Ssh(what.to_string())
}

#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Writer(Vec::new())
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// A length-prefixed byte string. Callers keep their inputs far below 4 GiB.
    pub fn string(&mut self, v: &[u8]) -> &mut Self {
        self.u32(u32::try_from(v.len()).expect("SSH string longer than 4 GiB"));
        self.0.extend_from_slice(v);
        self
    }

    /// Bytes already in wire format (copied as they are).
    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }

    /// A non-negative mpint from unsigned big-endian bytes: leading zeros stripped, and one
    /// zero byte added back when the top bit is set.
    pub fn mpint(&mut self, v: &[u8]) -> &mut Self {
        let first = v.iter().position(|b| *b != 0).unwrap_or(v.len());
        let v = &v[first..];
        if v.first().is_some_and(|b| b & 0x80 != 0) {
            let mut padded = Vec::with_capacity(v.len() + 1);
            padded.push(0);
            padded.extend_from_slice(v);
            self.string(&padded)
        } else {
            self.string(v)
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.buf.len() {
            return Err(err("truncated data"));
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    pub fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    pub fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.string()?).map_err(|_| err("string is not UTF-8"))
    }

    /// A positive, minimally encoded mpint; returns its magnitude without the sign byte.
    pub fn positive_mpint(&mut self) -> Result<&'a [u8]> {
        let v = self.string()?;
        match v {
            [] => Err(err("mpint is zero")),
            [b, ..] if b & 0x80 != 0 => Err(err("mpint is negative")),
            [0, b, ..] if b & 0x80 != 0 => Ok(&v[1..]),
            [0, ..] => Err(err("mpint is not minimally encoded")),
            _ => Ok(v),
        }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Fail unless everything was read.
    pub fn finish(&self) -> Result<()> {
        if self.buf.is_empty() { Ok(()) } else { Err(err("trailing data")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpint_encoding() {
        let enc = |v: &[u8]| {
            let mut w = Writer::new();
            w.mpint(v);
            w.into_vec()
        };
        assert_eq!(enc(&[]), [0, 0, 0, 0]);
        assert_eq!(enc(&[0, 0]), [0, 0, 0, 0]);
        assert_eq!(enc(&[0x01, 0x00]), [0, 0, 0, 2, 0x01, 0x00]);
        assert_eq!(enc(&[0, 0x80]), [0, 0, 0, 2, 0x00, 0x80]);
        assert_eq!(enc(&[0xff]), [0, 0, 0, 2, 0x00, 0xff]);
    }

    #[test]
    fn reader_bounds() {
        assert!(Reader::new(&[0, 0, 0]).u32().is_err());
        assert!(Reader::new(&[0, 0, 0, 5, 1, 2]).string().is_err());
        assert!(Reader::new(&[0xff, 0xff, 0xff, 0xff]).string().is_err());
        let mut r = Reader::new(&[0, 0, 0, 1, b'a', 9]);
        assert_eq!(r.str().unwrap(), "a");
        assert!(r.finish().is_err());
    }

    #[test]
    fn mpint_reading() {
        let read = |v: &[u8]| {
            let mut w = Writer::new();
            w.string(v);
            let buf = w.into_vec();
            Reader::new(&buf).positive_mpint().map(<[u8]>::to_vec)
        };
        assert_eq!(read(&[0x01, 0x00]).unwrap(), [0x01, 0x00]);
        assert_eq!(read(&[0x00, 0x80]).unwrap(), [0x80]);
        assert!(read(&[]).is_err());
        assert!(read(&[0x80]).is_err());
        assert!(read(&[0x00, 0x01]).is_err());
    }
}
