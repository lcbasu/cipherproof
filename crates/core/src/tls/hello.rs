//! A minimal TLS 1.3 `ClientHello` for probing which key-exchange group a
//! server picks.
//!
//! The hello lists groups in `supported_groups` but sends **no key shares**.
//! RFC 8446 §4.1.1 then requires a server that supports one of the groups to
//! answer with a `HelloRetryRequest` naming the group it wants. Reading that
//! answer tells us the server's choice without any cryptography, so the probe
//! needs no key generation, no randomness beyond the hello's own nonce, and
//! no dependencies.

use super::NamedGroup;
use crate::bytes::{Error, Writer};

/// Upper bound on the size of any hello this module writes.
pub const MAX_CLIENT_HELLO_LEN: usize = 512;

const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SUPPORTED_GROUPS: u16 = 10;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
const EXT_KEY_SHARE: u16 = 51;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// TLS 1.3 cipher suites: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305.
const CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// TLS 1.2 suites offered only with [`ClientHello::allow_tls12`]: ECDHE with
/// AES-GCM and ChaCha20-Poly1305, then plain RSA key transport for old servers.
const TLS12_CIPHER_SUITES: [u16; 8] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d,
];

/// Signature schemes a modern client offers, so servers don't refuse the
/// hello before choosing a group.
const SIGNATURE_SCHEMES: [u16; 9] = [
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0807, // ed25519
    0x0401, // rsa_pkcs1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0601, // rsa_pkcs1_sha512
];

/// What to put in a probe hello.
#[derive(Clone, Copy, Debug)]
pub struct ClientHello<'a> {
    /// DNS name for SNI. Empty to send no SNI (e.g. when probing an IP).
    pub server_name: &'a [u8],
    /// Groups to offer, in preference order. Must not be empty.
    pub groups: &'a [NamedGroup],
    /// The hello's 32-byte random. Use fresh random bytes per probe.
    pub random: [u8; 32],
    /// Legacy session id; 32 bytes keeps middleboxes that expect TLS 1.2
    /// resumption happy.
    pub session_id: [u8; 32],
    /// Also offer TLS 1.2 with ECDHE and RSA suites. Use this as a second
    /// probe when a server rejects the TLS 1.3-only hello, to tell "TLS 1.2
    /// only" apart from "no common group".
    pub allow_tls12: bool,
}

impl ClientHello<'_> {
    /// Writes the hello as one TLS record into `out` and returns its length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` can't hold the record, and
    /// [`Error::BadLength`] if there are no groups or the server name is
    /// longer than DNS allows.
    ///
    /// ```
    /// use cipherproof_core::tls::{ClientHello, NamedGroup, MAX_CLIENT_HELLO_LEN};
    ///
    /// let hello = ClientHello {
    ///     server_name: b"example.com",
    ///     groups: &[NamedGroup::X25519_MLKEM768],
    ///     random: [7; 32],
    ///     session_id: [9; 32],
    ///     allow_tls12: false,
    /// };
    /// let mut buf = [0u8; MAX_CLIENT_HELLO_LEN];
    /// let n = hello.write(&mut buf)?;
    /// assert_eq!(&buf[..3], &[22, 3, 1]); // handshake record, TLS 1.0 record version
    /// # Ok::<(), cipherproof_core::bytes::Error>(())
    /// ```
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        if self.groups.is_empty() || self.groups.len() > 32 || self.server_name.len() > 253 {
            return Err(Error::BadLength);
        }
        let mut w = Writer::new(out);

        // Record header. 0x0301 is what every major client sends here.
        w.u8(RECORD_HANDSHAKE)?;
        w.u16(0x0301)?;
        let record = w.begin(2)?;

        w.u8(HANDSHAKE_CLIENT_HELLO)?;
        let handshake = w.begin(3)?;
        w.u16(TLS12)?; // legacy_version
        w.bytes(&self.random)?;
        let sid = w.begin(1)?;
        w.bytes(&self.session_id)?;
        w.finish(sid)?;

        let suites = w.begin(2)?;
        for suite in CIPHER_SUITES {
            w.u16(suite)?;
        }
        if self.allow_tls12 {
            for suite in TLS12_CIPHER_SUITES {
                w.u16(suite)?;
            }
        }
        w.finish(suites)?;
        w.bytes(&[1, 0])?; // legacy_compression_methods: [null]

        let extensions = w.begin(2)?;
        if !self.server_name.is_empty() {
            w.u16(EXT_SERVER_NAME)?;
            let ext = w.begin(2)?;
            let list = w.begin(2)?;
            w.u8(0)?; // host_name
            let name = w.begin(2)?;
            w.bytes(self.server_name)?;
            w.finish(name)?;
            w.finish(list)?;
            w.finish(ext)?;
        }

        w.u16(EXT_SUPPORTED_GROUPS)?;
        let ext = w.begin(2)?;
        let list = w.begin(2)?;
        for group in self.groups {
            w.u16(group.0)?;
        }
        w.finish(list)?;
        w.finish(ext)?;

        w.u16(EXT_SIGNATURE_ALGORITHMS)?;
        let ext = w.begin(2)?;
        let list = w.begin(2)?;
        for scheme in SIGNATURE_SCHEMES {
            w.u16(scheme)?;
        }
        w.finish(list)?;
        w.finish(ext)?;

        w.u16(EXT_SUPPORTED_VERSIONS)?;
        let ext = w.begin(2)?;
        let list = w.begin(1)?;
        w.u16(TLS13)?;
        if self.allow_tls12 {
            w.u16(TLS12)?;
        }
        w.finish(list)?;
        w.finish(ext)?;

        if self.allow_tls12 {
            w.u16(EXT_EC_POINT_FORMATS)?;
            w.bytes(&[0, 2, 1, 0])?; // uncompressed only
            w.u16(EXT_RENEGOTIATION_INFO)?;
            w.bytes(&[0, 1, 0])?; // empty, initial handshake
        }

        w.u16(EXT_PSK_KEY_EXCHANGE_MODES)?;
        w.bytes(&[0, 2, 1, 1])?; // psk_dhe_ke

        // An empty key_share: the heart of the probe.
        w.u16(EXT_KEY_SHARE)?;
        w.bytes(&[0, 2, 0, 0])?;

        w.finish(extensions)?;
        w.finish(handshake)?;
        w.finish(record)?;
        Ok(w.len())
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientHello, MAX_CLIENT_HELLO_LEN};
    use crate::bytes::{Error, Reader};
    use crate::tls::NamedGroup;
    use std::{vec, vec::Vec};

    fn hello(
        name: &[u8],
        groups: &[NamedGroup],
        tls12: bool,
    ) -> ([u8; MAX_CLIENT_HELLO_LEN], usize) {
        let mut buf = [0u8; MAX_CLIENT_HELLO_LEN];
        let n = ClientHello {
            server_name: name,
            groups,
            random: [0xaa; 32],
            session_id: [0xbb; 32],
            allow_tls12: tls12,
        }
        .write(&mut buf)
        .unwrap();
        (buf, n)
    }

    /// Walks the record and returns (extension type, body) pairs.
    fn extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut r = Reader::new(record);
        assert_eq!(r.u8().unwrap(), 22);
        assert_eq!(r.u16().unwrap(), 0x0301);
        let mut body = r.nested(2).unwrap();
        assert!(r.is_empty(), "one record, nothing after it");
        assert_eq!(body.u8().unwrap(), 1);
        let mut ch = body.nested(3).unwrap();
        assert!(body.is_empty());
        assert_eq!(ch.u16().unwrap(), 0x0303);
        assert_eq!(ch.take(32).unwrap(), &[0xaa; 32]);
        assert_eq!(ch.nested(1).unwrap().take(32).unwrap(), &[0xbb; 32]);
        ch.nested(2).unwrap();
        assert_eq!(ch.nested(1).unwrap().take(1).unwrap(), &[0]);
        let mut exts = ch.nested(2).unwrap();
        assert!(ch.is_empty());
        let mut out = Vec::new();
        while !exts.is_empty() {
            let ty = exts.u16().unwrap();
            let mut data = exts.nested(2).unwrap();
            let mut v = Vec::new();
            while !data.is_empty() {
                v.push(data.u8().unwrap());
            }
            out.push((ty, v));
        }
        out
    }

    #[test]
    fn well_formed_with_sni_groups_and_empty_key_share() {
        let groups = [NamedGroup::X25519_MLKEM768, NamedGroup::X25519];
        let (buf, n) = hello(b"example.com", &groups, false);
        let exts = extensions(&buf[..n]);
        let get = |ty| exts.iter().find(|(t, _)| *t == ty).map(|(_, v)| v.clone());

        let mut sni = b"\x00\x0e\x00\x00\x0b".to_vec();
        sni.extend_from_slice(b"example.com");
        assert_eq!(get(0), Some(sni));
        assert_eq!(get(10), Some(vec![0, 4, 0x11, 0xec, 0x00, 0x1d]));
        assert_eq!(get(43), Some(vec![2, 3, 4]));
        assert_eq!(get(51), Some(vec![0, 0]));
    }

    #[test]
    fn tls12_fallback_adds_version_suites_and_extensions() {
        let groups = [NamedGroup::X25519];
        let (buf, n) = hello(b"example.com", &groups, true);
        let exts = extensions(&buf[..n]);
        let get = |ty| exts.iter().find(|(t, _)| *t == ty).map(|(_, v)| v.clone());
        assert_eq!(get(43), Some(vec![4, 3, 4, 3, 3]));
        assert_eq!(get(11), Some(vec![1, 0]));
        assert_eq!(get(0xff01), Some(vec![0]));
        // Without the flag none of that is sent.
        let (buf, n) = hello(b"example.com", &groups, false);
        let exts = extensions(&buf[..n]);
        assert!(exts.iter().all(|(t, _)| *t != 11 && *t != 0xff01));
    }

    #[test]
    fn no_sni_when_name_is_empty() {
        let (buf, n) = hello(b"", &[NamedGroup::X25519], false);
        assert!(extensions(&buf[..n]).iter().all(|(t, _)| *t != 0));
    }

    #[test]
    fn largest_hello_fits_the_advertised_bound() {
        let name = [b'a'; 253];
        let groups = [NamedGroup::X25519; 32];
        let (_, n) = hello(&name, &groups, true);
        assert!(n <= MAX_CLIENT_HELLO_LEN);
    }

    #[test]
    fn rejects_empty_groups_and_tiny_buffers() {
        let mut buf = [0u8; 8];
        let h = ClientHello {
            server_name: b"x",
            groups: &[],
            random: [0; 32],
            session_id: [0; 32],
            allow_tls12: false,
        };
        assert_eq!(h.write(&mut buf), Err(Error::BadLength));
        let h = ClientHello {
            groups: &[NamedGroup::X25519],
            ..h
        };
        assert_eq!(h.write(&mut buf), Err(Error::BufferTooSmall));
    }
}
