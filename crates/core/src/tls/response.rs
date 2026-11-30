//! Reading a server's first answer to a probe hello.

use super::NamedGroup;
use crate::bytes::{Error as ByteError, Reader};

const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
/// Largest plaintext record allowed (RFC 8446 §5.1).
const MAX_RECORD_LEN: usize = 1 << 14;

/// `ServerHello.random` value that marks a `HelloRetryRequest`
/// (SHA-256 of `"HelloRetryRequest"`, RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// What the server said first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerResponse {
    /// The server picked a group and asked for a share in it. This is the
    /// normal answer to a probe.
    HelloRetry {
        /// The group the server wants.
        group: NamedGroup,
    },
    /// A full `ServerHello`. With TLS 1.3 this carries the chosen group; with
    /// TLS 1.2 there is no group in the hello.
    Hello {
        /// Negotiated version (`0x0304` for TLS 1.3).
        version: u16,
        /// Group from the key share, if the hello had one.
        group: Option<NamedGroup>,
    },
    /// The server refused, typically `handshake_failure` (40) when it
    /// supports none of the offered groups.
    Alert {
        /// Alert level: 1 warning, 2 fatal.
        level: u8,
        /// Alert description code.
        description: u8,
    },
}

/// Why a response couldn't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The bytes end mid-structure; read more and try again.
    Incomplete,
    /// Not a TLS response we understand.
    Malformed,
}

impl From<ByteError> for ParseError {
    fn from(e: ByteError) -> Self {
        match e {
            ByteError::Truncated => Self::Incomplete,
            ByteError::BufferTooSmall | ByteError::BadLength => Self::Malformed,
        }
    }
}

/// Parses the first record a server sends back.
///
/// Feed it everything received so far. [`ParseError::Incomplete`] means more
/// bytes are needed; anything after the first message is ignored.
///
/// # Errors
///
/// [`ParseError::Incomplete`] until a whole first message has arrived, and
/// [`ParseError::Malformed`] if the bytes aren't a TLS hello or alert.
///
/// ```
/// use cipherproof_core::tls::{parse_server_response, ServerResponse};
/// // A fatal handshake_failure alert.
/// let r = parse_server_response(&[21, 3, 3, 0, 2, 2, 40]);
/// assert_eq!(r, Ok(ServerResponse::Alert { level: 2, description: 40 }));
/// ```
pub fn parse_server_response(data: &[u8]) -> Result<ServerResponse, ParseError> {
    let mut r = Reader::new(data);
    // Validate the header before trusting its length, so a non-TLS reply
    // (an HTTP error page, say) is rejected at once instead of looking like
    // a record that hasn't fully arrived.
    let content_type = r.u8()?;
    if content_type != RECORD_ALERT && content_type != RECORD_HANDSHAKE {
        return Err(ParseError::Malformed);
    }
    let [major, _minor] = r.u16()?.to_be_bytes();
    if major != 3 {
        return Err(ParseError::Malformed);
    }
    let mut header = r.clone();
    if usize::from(header.u16()?) > MAX_RECORD_LEN {
        return Err(ParseError::Malformed);
    }
    let mut record = r.nested(2)?;

    if content_type == RECORD_ALERT {
        Ok(ServerResponse::Alert {
            level: record.u8()?,
            description: record.u8()?,
        })
    } else {
        parse_handshake(&mut record)
    }
}

fn parse_handshake(record: &mut Reader<'_>) -> Result<ServerResponse, ParseError> {
    if record.u8()? != HANDSHAKE_SERVER_HELLO {
        return Err(ParseError::Malformed);
    }
    // A ServerHello split across records would show up here as truncation;
    // probe hellos never get one that large, so treat it as malformed rather
    // than waiting for bytes that are in a different record.
    let mut hello = record.nested(3).map_err(|_| ParseError::Malformed)?;

    let legacy_version = hello.u16()?;
    let random = hello.take(32)?;
    let _session_id = hello.nested(1)?;
    let _cipher_suite = hello.u16()?;
    let _compression = hello.u8()?;
    let is_retry = random == HRR_RANDOM;

    let mut version = legacy_version;
    let mut group = None;
    if !hello.is_empty() {
        let mut exts = hello.nested(2)?;
        while !exts.is_empty() {
            let ty = exts.u16()?;
            let mut body = exts.nested(2)?;
            match ty {
                EXT_SUPPORTED_VERSIONS => version = body.u16()?,
                // HRR carries just the selected group; a ServerHello carries
                // group + share. Either way the group comes first.
                EXT_KEY_SHARE => group = Some(NamedGroup(body.u16()?)),
                _ => {}
            }
        }
    }

    if is_retry {
        group
            .map(|group| ServerResponse::HelloRetry { group })
            .ok_or(ParseError::Malformed)
    } else {
        Ok(ServerResponse::Hello { version, group })
    }
}

#[cfg(test)]
mod tests {
    use super::{HRR_RANDOM, ParseError, ServerResponse, parse_server_response};
    use crate::tls::NamedGroup;
    use std::{vec, vec::Vec};

    /// Builds a `ServerHello` record with the given random and extensions.
    fn server_hello(random: [u8; 32], exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext_bytes = Vec::new();
        for (ty, body) in exts {
            ext_bytes.extend_from_slice(&ty.to_be_bytes());
            ext_bytes.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            ext_bytes.extend_from_slice(body);
        }
        let mut sh = Vec::new();
        sh.extend_from_slice(&[3, 3]);
        sh.extend_from_slice(&random);
        sh.push(0); // empty session id
        sh.extend_from_slice(&[0x13, 0x01, 0]);
        sh.extend_from_slice(&u16::try_from(ext_bytes.len()).unwrap().to_be_bytes());
        sh.extend_from_slice(&ext_bytes);

        let mut hs = vec![2];
        hs.extend_from_slice(&u32::try_from(sh.len()).unwrap().to_be_bytes()[1..]);
        hs.extend_from_slice(&sh);
        let mut rec = vec![22, 3, 3];
        rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn hello_retry_request_names_the_group() {
        let rec = server_hello(HRR_RANDOM, &[(43, &[3, 4]), (51, &[0x11, 0xec])]);
        assert_eq!(
            parse_server_response(&rec),
            Ok(ServerResponse::HelloRetry {
                group: NamedGroup::X25519_MLKEM768
            })
        );
    }

    #[test]
    fn tls13_server_hello_reports_version_and_group() {
        let rec = server_hello([1; 32], &[(43, &[3, 4]), (51, &[0, 0x1d, 0, 32])]);
        assert_eq!(
            parse_server_response(&rec),
            Ok(ServerResponse::Hello {
                version: 0x0304,
                group: Some(NamedGroup::X25519)
            })
        );
    }

    #[test]
    fn tls12_server_hello_has_no_group() {
        let rec = server_hello([1; 32], &[]);
        assert_eq!(
            parse_server_response(&rec),
            Ok(ServerResponse::Hello {
                version: 0x0303,
                group: None
            })
        );
    }

    #[test]
    fn retry_without_key_share_is_malformed() {
        let rec = server_hello(HRR_RANDOM, &[(43, &[3, 4])]);
        assert_eq!(parse_server_response(&rec), Err(ParseError::Malformed));
    }

    #[test]
    fn every_prefix_is_incomplete_not_a_panic() {
        let rec = server_hello(HRR_RANDOM, &[(43, &[3, 4]), (51, &[0x11, 0xec])]);
        for n in 0..5 {
            assert_eq!(
                parse_server_response(&rec[..n]),
                Err(ParseError::Incomplete)
            );
        }
        for n in 5..rec.len() {
            assert!(parse_server_response(&rec[..n]).is_err());
        }
    }

    #[test]
    fn oversized_record_length_is_malformed() {
        assert_eq!(
            parse_server_response(&[22, 3, 3, 0xff, 0xff]),
            Err(ParseError::Malformed)
        );
    }

    #[test]
    fn non_tls_bytes_are_malformed() {
        assert_eq!(
            parse_server_response(b"HTTP/1.1 400 Bad Request\r\n"),
            Err(ParseError::Malformed)
        );
    }
}
