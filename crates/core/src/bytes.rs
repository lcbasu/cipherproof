//! Bounds-checked byte cursors for building and reading wire formats.
//!
//! Every read and write is checked; running out of room or input is an
//! [`Error`], never a panic.

/// Why a byte cursor stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The output buffer is too small.
    BufferTooSmall,
    /// The input ended before the structure did.
    Truncated,
    /// A length field does not fit its prefix or the surrounding structure.
    BadLength,
}

/// Writes big-endian fields into a caller-provided buffer.
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

/// A reserved length prefix, filled in by [`Writer::finish`].
#[must_use]
#[derive(Clone, Copy)]
pub(crate) struct Mark {
    at: usize,
    width: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub(crate) fn len(&self) -> usize {
        self.pos
    }

    pub(crate) fn bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self
            .pos
            .checked_add(data.len())
            .ok_or(Error::BufferTooSmall)?;
        self.buf
            .get_mut(self.pos..end)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    pub(crate) fn u8(&mut self, v: u8) -> Result<(), Error> {
        self.bytes(&[v])
    }

    pub(crate) fn u16(&mut self, v: u16) -> Result<(), Error> {
        self.bytes(&v.to_be_bytes())
    }

    /// Reserves a `width`-byte length prefix (1, 2 or 3 bytes).
    pub(crate) fn begin(&mut self, width: usize) -> Result<Mark, Error> {
        let at = self.pos;
        let zeros = [0u8; 3]
            .get(..width)
            .filter(|z| !z.is_empty())
            .ok_or(Error::BadLength)?;
        self.bytes(zeros)?;
        Ok(Mark { at, width })
    }

    /// Writes the number of bytes written since `mark` into its prefix.
    pub(crate) fn finish(&mut self, mark: Mark) -> Result<(), Error> {
        let body_start = mark.at.checked_add(mark.width).ok_or(Error::BadLength)?;
        let len = self.pos.checked_sub(body_start).ok_or(Error::BadLength)?;
        let len = u32::try_from(len).map_err(|_| Error::BadLength)?;
        let full = len.to_be_bytes();
        let skip = 4usize.checked_sub(mark.width).ok_or(Error::BadLength)?;
        let (high, low) = full.split_at(skip);
        if high.iter().any(|&b| b != 0) {
            return Err(Error::BadLength);
        }
        self.buf
            .get_mut(mark.at..body_start)
            .ok_or(Error::BadLength)?
            .copy_from_slice(low);
        Ok(())
    }
}

/// Reads big-endian fields from a byte slice.
#[derive(Clone)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Everything left, consuming it.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.rest)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.rest.len() {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let [b] = *self.take(1)? else {
            return Err(Error::Truncated);
        };
        Ok(b)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        let [a, b] = *self.take(2)? else {
            return Err(Error::Truncated);
        };
        Ok(u16::from_be_bytes([a, b]))
    }

    pub(crate) fn u24(&mut self) -> Result<u32, Error> {
        let [a, b, c] = *self.take(3)? else {
            return Err(Error::Truncated);
        };
        Ok(u32::from_be_bytes([0, a, b, c]))
    }

    /// Splits off a sub-reader whose length is given by a `width`-byte prefix.
    pub(crate) fn nested(&mut self, width: usize) -> Result<Reader<'a>, Error> {
        let len = match width {
            1 => usize::from(self.u8()?),
            2 => usize::from(self.u16()?),
            3 => usize::try_from(self.u24()?).map_err(|_| Error::BadLength)?,
            _ => return Err(Error::BadLength),
        };
        Ok(Reader::new(self.take(len)?))
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Reader, Writer};

    #[test]
    fn nested_lengths_round_trip() {
        let mut buf = [0u8; 16];
        let mut w = Writer::new(&mut buf);
        let outer = w.begin(2).unwrap();
        let inner = w.begin(1).unwrap();
        w.bytes(b"abc").unwrap();
        w.finish(inner).unwrap();
        w.u16(0xbeef).unwrap();
        w.finish(outer).unwrap();
        let n = w.len();
        assert_eq!(&buf[..n], &[0, 6, 3, b'a', b'b', b'c', 0xbe, 0xef]);

        let mut r = Reader::new(&buf[..n]);
        let mut outer = r.nested(2).unwrap();
        assert_eq!(outer.nested(1).unwrap().take(3).unwrap(), b"abc");
        assert_eq!(outer.u16().unwrap(), 0xbeef);
        assert!(outer.is_empty() && r.is_empty());
    }

    #[test]
    fn writer_refuses_to_overflow() {
        let mut buf = [0u8; 2];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.bytes(b"abc"), Err(Error::BufferTooSmall));
        assert_eq!(w.len(), 0);
    }

    #[test]
    fn length_that_does_not_fit_its_prefix_is_an_error() {
        let mut buf = [0u8; 300];
        let mut w = Writer::new(&mut buf);
        let m = w.begin(1).unwrap();
        w.bytes(&[0; 256]).unwrap();
        assert_eq!(w.finish(m), Err(Error::BadLength));
    }

    #[test]
    fn reader_reports_truncation() {
        let mut r = Reader::new(&[0, 5, 1, 2]);
        assert_eq!(r.nested(2).err(), Some(Error::Truncated));
        assert_eq!(Reader::new(&[]).u8(), Err(Error::Truncated));
    }
}
