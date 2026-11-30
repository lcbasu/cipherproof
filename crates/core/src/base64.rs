//! Standard Base64 (RFC 4648 §4) decoding into a caller-provided buffer.

use crate::bytes::Error;

fn value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes `text` into `out` and returns the number of bytes written.
/// ASCII whitespace is skipped; padding is optional but must be correct when
/// present.
///
/// # Errors
///
/// [`Error::BadLength`] for a character outside the alphabet, misplaced
/// padding or a dangling final character; [`Error::BufferTooSmall`] if `out`
/// is too short.
pub(crate) fn decode(text: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut n = 0usize;
    let mut padding = 0usize;
    for &c in text {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return Err(Error::BadLength); // data after padding
        }
        let v = value(c).ok_or(Error::BadLength)?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = (acc >> bits).to_le_bytes()[0];
            *out.get_mut(n).ok_or(Error::BufferTooSmall)? = byte;
            n += 1;
            acc &= (1 << bits) - 1;
        }
    }
    // 0, 2 or 4 leftover bits are the only possible tails; 6 means a lone
    // character that can't encode a byte.
    // 3 chars leave 2 bits (one '='); 2 chars leave 4 bits (two '=').
    let ok = matches!((bits, padding), (0, 0) | (2, 0 | 1) | (4, 0 | 2));
    if !ok || acc != 0 {
        return Err(Error::BadLength);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::decode;
    use crate::bytes::Error;

    fn dec(s: &str) -> Result<std::vec::Vec<u8>, Error> {
        let mut buf = [0u8; 64];
        decode(s.as_bytes(), &mut buf).map(|n| buf[..n].to_vec())
    }

    // RFC 4648 §10 test vectors.
    #[test]
    fn rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ];
        for (enc, plain) in cases {
            assert_eq!(dec(enc).unwrap(), plain.as_bytes(), "{enc}");
        }
        assert_eq!(dec("Zm9v\n YmFy").unwrap(), b"foobar");
        assert_eq!(dec("Zg").unwrap(), b"f");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in ["Z", "Zg=a", "Z===", "Zh==", "Zm9v!", "Zg==="] {
            assert!(dec(bad).is_err(), "{bad}");
        }
        let mut tiny = [0u8; 2];
        assert_eq!(decode(b"Zm9v", &mut tiny), Err(Error::BufferTooSmall));
    }
}
