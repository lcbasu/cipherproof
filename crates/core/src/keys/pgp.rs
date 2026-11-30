//! OpenPGP public keys (RFC 4880, RFC 9580, `LibrePGP` v5, RFC 9980 PQC).

use super::{Algorithm, Curve, KeyError, KeyInfo, Role};
use crate::base64;
use crate::bytes::Reader;

const BEGIN_PUBLIC: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----";
const BEGIN_PRIVATE: &[u8] = b"-----BEGIN PGP PRIVATE KEY BLOCK-----";

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00b7_04ce;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4cfb;
            }
        }
    }
    crc & 0x00ff_ffff
}

/// Decodes an ASCII-armored public key block into `out` and returns the
/// length. Verifies the CRC-24 checksum when one is present.
///
/// # Errors
///
/// [`KeyError::PrivateKey`] for a private key block (nothing past the
/// header is read), [`KeyError::Malformed`] for a damaged block or failed
/// checksum, [`KeyError::TooLarge`] if `out` is too small.
pub fn dearmor(text: &[u8], out: &mut [u8]) -> Result<usize, KeyError> {
    if find(text, BEGIN_PRIVATE).is_some() {
        return Err(KeyError::PrivateKey);
    }
    let start = find(text, BEGIN_PUBLIC).ok_or(KeyError::Malformed)? + BEGIN_PUBLIC.len();
    let rest = text.get(start..).ok_or(KeyError::Malformed)?;

    // Skip the rest of the BEGIN line and any "Key: value" headers up to the
    // blank line. Some tools omit the headers (and the blank line).
    let mut body_start = None;
    let mut pos = 0;
    let mut first = true;
    for line in rest.split(|&c| c == b'\n') {
        let here = pos;
        pos += line.len() + 1;
        if first {
            first = false;
            continue;
        }
        let t = line.trim_ascii();
        if t.is_empty() {
            body_start = Some(pos);
            break;
        }
        if !t.contains(&b':') {
            body_start = Some(here);
            break;
        }
    }
    let body = rest
        .get(body_start.ok_or(KeyError::Malformed)?..)
        .ok_or(KeyError::Malformed)?;

    // The body runs until the "=XXXX" checksum line or the END line.
    let mut end = body.len();
    let mut checksum = None;
    let mut pos = 0;
    for line in body.split(|&c| c == b'\n') {
        let t = line.trim_ascii();
        if t.starts_with(b"-----END") {
            end = pos;
            break;
        }
        if let Some(c) = t.strip_prefix(b"=") {
            end = pos;
            checksum = Some(c);
            break;
        }
        pos += line.len() + 1;
    }
    let data = body.get(..end).ok_or(KeyError::Malformed)?;
    let n = base64::decode(data, out).map_err(|e| match e {
        crate::bytes::Error::BufferTooSmall => KeyError::TooLarge,
        _ => KeyError::Malformed,
    })?;
    if let Some(c) = checksum {
        let mut sum = [0u8; 3];
        if base64::decode(c, &mut sum) != Ok(3) {
            return Err(KeyError::Malformed);
        }
        let decoded = out.get(..n).ok_or(KeyError::Malformed)?;
        if crc24(decoded).to_be_bytes().get(1..) != Some(&sum[..]) {
            return Err(KeyError::Malformed);
        }
    }
    Ok(n)
}

/// One thing found while walking a key's packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgpItem<'a> {
    /// A primary key (`primary`) or subkey.
    Key {
        /// Algorithm, size and (initial) role.
        info: KeyInfo,
        /// Primary key rather than subkey.
        primary: bool,
    },
    /// A user id, usually `Name <email>`.
    UserId(&'a [u8]),
    /// Key flags from a signature: they refine the role of the key just
    /// before (0x04 or 0x08 = encryption, 0x02 or 0x20 = signing/auth).
    KeyFlags(u8),
}

/// Walks the packets of a binary (de-armored) OpenPGP key. Yields keys,
/// user ids and key flags; skips everything else. Stops at the first error.
pub struct PgpPackets<'a> {
    r: Reader<'a>,
    done: bool,
}

impl<'a> PgpPackets<'a> {
    /// Starts at the first packet of `data`.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            r: Reader::new(data),
            done: false,
        }
    }

    fn next_packet(&mut self) -> Result<(u8, &'a [u8]), KeyError> {
        let m = |_| KeyError::Malformed;
        let b0 = self.r.u8().map_err(m)?;
        if b0 & 0x80 == 0 {
            return Err(KeyError::Malformed);
        }
        let (tag, len) = if b0 & 0x40 != 0 {
            let o1 = usize::from(self.r.u8().map_err(m)?);
            let len = match o1 {
                0..=191 => o1,
                192..=223 => ((o1 - 192) << 8) + usize::from(self.r.u8().map_err(m)?) + 192,
                255 => usize::try_from(u32::from_be_bytes(
                    self.r
                        .take(4)
                        .map_err(m)?
                        .try_into()
                        .map_err(|_| KeyError::Malformed)?,
                ))
                .map_err(|_| KeyError::Malformed)?,
                _ => return Err(KeyError::Malformed), // partial lengths: never in keys
            };
            (b0 & 0x3f, len)
        } else {
            let len = match b0 & 3 {
                0 => usize::from(self.r.u8().map_err(m)?),
                1 => usize::from(self.r.u16().map_err(m)?),
                2 => usize::try_from(u32::from_be_bytes(
                    self.r
                        .take(4)
                        .map_err(m)?
                        .try_into()
                        .map_err(|_| KeyError::Malformed)?,
                ))
                .map_err(|_| KeyError::Malformed)?,
                // Indeterminate length: the packet runs to the end.
                _ => return Ok(((b0 >> 2) & 0x0f, self.r.rest())),
            };
            ((b0 >> 2) & 0x0f, len)
        };
        Ok((tag, self.r.take(len).map_err(m)?))
    }
}

impl<'a> Iterator for PgpPackets<'a> {
    type Item = Result<PgpItem<'a>, KeyError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done || self.r.is_empty() {
                return None;
            }
            let item = match self.next_packet() {
                Err(e) => Err(e),
                Ok((5 | 7, _)) => Err(KeyError::PrivateKey),
                Ok((6, body)) => key(body, true).map(Some),
                Ok((14, body)) => key(body, false).map(Some),
                Ok((13, body)) => Ok(Some(PgpItem::UserId(body))),
                Ok((2, body)) => Ok(key_flags(body).map(PgpItem::KeyFlags)),
                Ok(_) => Ok(None),
            };
            match item {
                Ok(Some(i)) => return Some(Ok(i)),
                Ok(None) => {}
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

fn mpi_bits(r: &mut Reader<'_>) -> Result<u32, KeyError> {
    let bits = r.u16().map_err(|_| KeyError::Malformed)?;
    r.take(usize::from(bits).div_ceil(8))
        .map_err(|_| KeyError::Malformed)?;
    Ok(u32::from(bits))
}

fn curve(r: &mut Reader<'_>) -> Result<Curve, KeyError> {
    let bytes = r.nested(1).map_err(|_| KeyError::Malformed)?.rest();
    Ok(match bytes {
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => Curve::P256,
        [0x2b, 0x81, 0x04, 0x00, 0x22] => Curve::P384,
        [0x2b, 0x81, 0x04, 0x00, 0x23] => Curve::P521,
        [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07] => Curve::Brainpool256,
        [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b] => Curve::Brainpool384,
        [0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d] => Curve::Brainpool512,
        [0x2b, 0x81, 0x04, 0x00, 0x0a] => Curve::Secp256k1,
        [0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01] => Curve::Ed25519,
        [0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01] => Curve::Curve25519,
        _ => Curve::Other,
    })
}

fn key(body: &[u8], primary: bool) -> Result<PgpItem<'_>, KeyError> {
    let m = |_| KeyError::Malformed;
    let mut r = Reader::new(body);
    let version = r.u8().map_err(m)?;
    r.take(4).map_err(m)?; // creation time
    match version {
        3 => {
            r.u16().map_err(m)?; // validity days
        }
        4..=6 => {}
        _ => return Err(KeyError::Malformed),
    }
    let algo = r.u8().map_err(m)?;
    if version >= 5 {
        r.take(4).map_err(m)?; // key material length
    }
    let algorithm = match algo {
        1..=3 => Algorithm::Rsa {
            bits: mpi_bits(&mut r)?,
        },
        16 | 20 => Algorithm::ElGamal {
            bits: mpi_bits(&mut r)?,
        },
        17 => Algorithm::Dsa {
            bits: mpi_bits(&mut r)?,
        },
        18 => Algorithm::Ecdh(curve(&mut r)?),
        19 => Algorithm::Ecdsa(curve(&mut r)?),
        22 => Algorithm::EdDsa(curve(&mut r)?),
        25 => Algorithm::X25519,
        26 => Algorithm::X448,
        27 => Algorithm::EdDsa(Curve::Ed25519),
        28 => Algorithm::Ed448,
        8 | 30..=36 => Algorithm::PostQuantum(algo),
        _ => Algorithm::Unknown,
    };
    let role = match algo {
        2 | 8 | 16 | 18 | 20 | 25 | 26 | 35 | 36 => Role::Encryption,
        1 if !primary => Role::Encryption, // refined by key flags if present
        _ => Role::Signing,
    };
    Ok(PgpItem::Key {
        info: KeyInfo { algorithm, role },
        primary,
    })
}

/// The key-flags subpacket (type 27) from a signature's hashed area.
fn key_flags(body: &[u8]) -> Option<u8> {
    let mut r = Reader::new(body);
    let version = r.u8().ok()?;
    r.take(3).ok()?; // type, public-key algo, hash algo
    let hashed_len = match version {
        4 => usize::from(r.u16().ok()?),
        5 | 6 => usize::try_from(u32::from_be_bytes(r.take(4).ok()?.try_into().ok()?)).ok()?,
        _ => return None,
    };
    let mut sub = Reader::new(r.take(hashed_len).ok()?);
    while !sub.is_empty() {
        let o1 = usize::from(sub.u8().ok()?);
        let len = match o1 {
            0..=191 => o1,
            192..=254 => ((o1 - 192) << 8) + usize::from(sub.u8().ok()?) + 192,
            _ => usize::try_from(u32::from_be_bytes(sub.take(4).ok()?.try_into().ok()?)).ok()?,
        };
        let data = sub.take(len).ok()?;
        if let [kind, flags, ..] = data {
            if kind & 0x7f == 27 {
                return Some(*flags);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{PgpItem, PgpPackets, crc24, dearmor};
    use crate::keys::{Algorithm, Curve, KeyError, KeyInfo, Role};
    use std::vec::Vec;

    /// (algorithm, role, primary) for every key, with key flags applied to
    /// the key before them, the way the CLI does.
    fn keys(armored: &str) -> Vec<(Algorithm, Role, bool)> {
        let mut buf = std::vec![0u8; 1 << 16];
        let n = dearmor(armored.as_bytes(), &mut buf).unwrap();
        let mut out: Vec<(Algorithm, Role, bool)> = Vec::new();
        for item in PgpPackets::new(&buf[..n]) {
            match item.unwrap() {
                PgpItem::Key {
                    info: KeyInfo { algorithm, role },
                    primary,
                } => {
                    out.push((algorithm, role, primary));
                }
                PgpItem::KeyFlags(f) => {
                    if let Some(last) = out.last_mut() {
                        if f & 0x0c != 0 {
                            last.1 = Role::Encryption;
                        } else if f & 0x22 != 0 {
                            last.1 = Role::Signing;
                        }
                    }
                }
                PgpItem::UserId(_) => {}
            }
        }
        out
    }

    #[test]
    fn rfc9980_sample_v4_ed25519_with_mlkem768() {
        // Appendix A.2 of the document published as RFC 9980.
        let k = keys(include_str!("testdata/rfc9980-v4-ed25519-mlkem768.asc"));
        assert_eq!(
            k,
            [
                (Algorithm::EdDsa(Curve::Ed25519), Role::Signing, true),
                (Algorithm::PostQuantum(35), Role::Encryption, false),
            ]
        );
    }

    #[test]
    fn gnupg_25_kyber_subkeys() {
        // GnuPG 2.5.18: legacy EdDSA primary, three LibrePGP v5 Kyber
        // subkeys (algorithm 8) and a cv25519 ECDH subkey.
        let k = keys(include_str!("testdata/gnupg25-ed25519-kyber.asc"));
        assert_eq!(
            k,
            [
                (Algorithm::EdDsa(Curve::Ed25519), Role::Signing, true),
                (Algorithm::PostQuantum(8), Role::Encryption, false),
                (Algorithm::PostQuantum(8), Role::Encryption, false),
                (Algorithm::PostQuantum(8), Role::Encryption, false),
                (Algorithm::Ecdh(Curve::Curve25519), Role::Encryption, false),
            ]
        );
    }

    #[test]
    fn gnupg_rsa_sizes() {
        assert_eq!(
            keys(include_str!("testdata/gnupg25-rsa1024.asc")),
            [(Algorithm::Rsa { bits: 1024 }, Role::Signing, true)]
        );
        assert_eq!(
            keys(include_str!("testdata/gnupg25-rsa3072.asc")),
            [(Algorithm::Rsa { bits: 3072 }, Role::Signing, true)]
        );
    }

    #[test]
    fn crc24_detects_corruption() {
        let good = include_str!("testdata/gnupg25-rsa1024.asc");
        // Flip one base64 character in the body.
        let i = good.find("\n\n").or_else(|| good.find("\r\n\r\n")).unwrap() + 10;
        let mut bad = good.as_bytes().to_vec();
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        let mut buf = [0u8; 4096];
        assert_eq!(dearmor(&bad, &mut buf), Err(KeyError::Malformed));
        assert_eq!(crc24(b""), 0x00b7_04ce);
    }

    #[test]
    fn crlf_armor_parses_the_same() {
        // Windows tools and mail clients often turn armor into CRLF.
        let lf = include_str!("testdata/gnupg25-rsa3072.asc");
        let crlf = lf.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_eq!(keys(&crlf), keys(lf));
    }

    #[test]
    fn refuses_private_material() {
        let mut buf = [0u8; 64];
        assert_eq!(
            dearmor(b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA", &mut buf),
            Err(KeyError::PrivateKey)
        );
        // A binary secret-key packet (tag 5, new format).
        let secret = [0xc5, 0x01, 0x04];
        assert_eq!(
            PgpPackets::new(&secret).next(),
            Some(Err(KeyError::PrivateKey))
        );
    }

    #[test]
    fn junk_is_an_error_not_a_panic() {
        assert!(PgpPackets::new(&[0x00, 1, 2]).next().unwrap().is_err());
        assert!(
            PgpPackets::new(&[0xc6, 0xff, 0, 0])
                .next()
                .unwrap()
                .is_err()
        );
        let mut buf = [0u8; 16];
        assert_eq!(
            dearmor(b"no armor here", &mut buf),
            Err(KeyError::Malformed)
        );
    }
}
