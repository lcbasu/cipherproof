//! OpenSSH public key lines: `*.pub`, `authorized_keys` and `known_hosts`.

use super::{Algorithm, Curve, KeyError, KeyInfo, Role, bit_length};
use crate::base64;
use crate::bytes::Reader;

#[derive(Clone, Copy)]
enum Kind {
    Rsa,
    Dss,
    Ecdsa(&'static [u8], Curve),
    Ed25519,
    SkEcdsa,
    SkEd25519,
}

/// Key types by name; certificates carry the same key after a nonce.
const TYPES: [(&str, Kind, bool); 14] = [
    ("ssh-rsa", Kind::Rsa, false),
    ("ssh-dss", Kind::Dss, false),
    (
        "ecdsa-sha2-nistp256",
        Kind::Ecdsa(b"nistp256", Curve::P256),
        false,
    ),
    (
        "ecdsa-sha2-nistp384",
        Kind::Ecdsa(b"nistp384", Curve::P384),
        false,
    ),
    (
        "ecdsa-sha2-nistp521",
        Kind::Ecdsa(b"nistp521", Curve::P521),
        false,
    ),
    ("ssh-ed25519", Kind::Ed25519, false),
    ("sk-ecdsa-sha2-nistp256@openssh.com", Kind::SkEcdsa, false),
    ("sk-ssh-ed25519@openssh.com", Kind::SkEd25519, false),
    ("ssh-rsa-cert-v01@openssh.com", Kind::Rsa, true),
    ("ssh-dss-cert-v01@openssh.com", Kind::Dss, true),
    (
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        Kind::Ecdsa(b"nistp256", Curve::P256),
        true,
    ),
    (
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        Kind::Ecdsa(b"nistp384", Curve::P384),
        true,
    ),
    (
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        Kind::Ecdsa(b"nistp521", Curve::P521),
        true,
    ),
    ("ssh-ed25519-cert-v01@openssh.com", Kind::Ed25519, true),
];

/// An SSH wire-format `string`: a 4-byte length, then that many bytes.
fn string<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], KeyError> {
    let len = r.take(4).map_err(|_| KeyError::Malformed)?;
    let len = u32::from_be_bytes(len.try_into().map_err(|_| KeyError::Malformed)?);
    let len = usize::try_from(len).map_err(|_| KeyError::Malformed)?;
    r.take(len).map_err(|_| KeyError::Malformed)
}

fn parse_blob(name: &str, kind: Kind, cert: bool, blob: &[u8]) -> Result<Algorithm, KeyError> {
    let mut r = Reader::new(blob);
    if string(&mut r)? != name.as_bytes() {
        return Err(KeyError::Malformed);
    }
    if cert {
        string(&mut r)?; // nonce
    }
    Ok(match kind {
        Kind::Rsa => {
            string(&mut r)?; // e
            Algorithm::Rsa {
                bits: bit_length(string(&mut r)?),
            }
        }
        Kind::Dss => Algorithm::Dsa {
            bits: bit_length(string(&mut r)?),
        },
        Kind::Ecdsa(id, curve) => {
            if string(&mut r)? != id {
                return Err(KeyError::Malformed);
            }
            string(&mut r)?; // public point
            Algorithm::Ecdsa(curve)
        }
        Kind::Ed25519 => {
            if string(&mut r)?.len() != 32 {
                return Err(KeyError::Malformed);
            }
            Algorithm::EdDsa(Curve::Ed25519)
        }
        Kind::SkEcdsa => {
            if string(&mut r)? != b"nistp256" {
                return Err(KeyError::Malformed);
            }
            Algorithm::SecurityKey(Curve::P256)
        }
        Kind::SkEd25519 => Algorithm::SecurityKey(Curve::Ed25519),
    })
}

/// Parses one line of a `.pub`, `authorized_keys` or `known_hosts` file.
///
/// Returns `Ok(None)` for blank lines, comments and lines with no key.
/// `scratch` holds the decoded key blob; 4 KiB fits a 16384-bit RSA key.
/// Every SSH key is a signing (authentication) key.
///
/// # Errors
///
/// [`KeyError::PrivateKey`] for a private key header, [`KeyError::Malformed`]
/// for a known key type whose data doesn't parse, and [`KeyError::TooLarge`]
/// if `scratch` is too small.
///
/// ```
/// use cipherproof_core::keys::{parse_ssh_line, Algorithm, Curve};
/// let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOQf30Sb4lmJo8tslj8HIZ1b2un/RiC0KZftofTf/+pS lab-ed25519";
/// let mut scratch = [0u8; 4096];
/// let key = parse_ssh_line(line, &mut scratch)?.unwrap();
/// assert_eq!(key.algorithm, Algorithm::EdDsa(Curve::Ed25519));
/// # Ok::<(), cipherproof_core::keys::KeyError>(())
/// ```
pub fn parse_ssh_line(line: &str, scratch: &mut [u8]) -> Result<Option<KeyInfo>, KeyError> {
    let line = line.trim();
    if line.contains("PRIVATE KEY-----") {
        return Err(KeyError::PrivateKey);
    }
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    // Options (authorized_keys) and host patterns (known_hosts) come first,
    // so look for a known type name followed by a blob of the same type.
    let mut tokens = line.split_ascii_whitespace().peekable();
    let mut seen_type = false;
    while let Some(tok) = tokens.next() {
        let Some(&(name, kind, cert)) = TYPES.iter().find(|(n, _, _)| *n == tok) else {
            continue;
        };
        seen_type = true;
        let Some(data) = tokens.peek() else { break };
        let n = match base64::decode(data.as_bytes(), scratch) {
            Ok(n) => n,
            Err(crate::bytes::Error::BufferTooSmall) => return Err(KeyError::TooLarge),
            Err(_) => continue,
        };
        let blob = scratch.get(..n).ok_or(KeyError::Malformed)?;
        if let Ok(algorithm) = parse_blob(name, kind, cert, blob) {
            return Ok(Some(KeyInfo {
                algorithm,
                role: Role::Signing,
            }));
        }
    }
    if seen_type {
        Err(KeyError::Malformed)
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::parse_ssh_line;
    use crate::keys::{Algorithm, Curve, KeyError};

    fn algo(line: &str) -> Result<Option<Algorithm>, KeyError> {
        let mut scratch = [0u8; 4096];
        parse_ssh_line(line, &mut scratch).map(|k| k.map(|k| k.algorithm))
    }

    // Generated with OpenSSH 10.3 (ssh-keygen) for these tests; sizes checked
    // with `ssh-keygen -l`.
    const RSA_1024: &str = include_str!("testdata/id_rsa_1024.pub");
    const RSA_2048: &str = include_str!("testdata/id_rsa_2048.pub");
    const RSA_4096: &str = include_str!("testdata/id_rsa_4096.pub");
    const ECDSA_256: &str = include_str!("testdata/id_ecdsa_256.pub");
    const ECDSA_384: &str = include_str!("testdata/id_ecdsa_384.pub");
    const ECDSA_521: &str = include_str!("testdata/id_ecdsa_521.pub");
    const ED25519: &str = include_str!("testdata/id_ed25519.pub");

    #[test]
    fn real_keys() {
        assert_eq!(algo(RSA_1024), Ok(Some(Algorithm::Rsa { bits: 1024 })));
        assert_eq!(algo(RSA_2048), Ok(Some(Algorithm::Rsa { bits: 2048 })));
        assert_eq!(algo(RSA_4096), Ok(Some(Algorithm::Rsa { bits: 4096 })));
        assert_eq!(algo(ECDSA_256), Ok(Some(Algorithm::Ecdsa(Curve::P256))));
        assert_eq!(algo(ECDSA_384), Ok(Some(Algorithm::Ecdsa(Curve::P384))));
        assert_eq!(algo(ECDSA_521), Ok(Some(Algorithm::Ecdsa(Curve::P521))));
        assert_eq!(algo(ED25519), Ok(Some(Algorithm::EdDsa(Curve::Ed25519))));
    }

    #[test]
    fn authorized_keys_options_and_known_hosts_patterns() {
        let ed = ED25519.trim();
        let with_opts = std::format!(r#"no-pty,command="echo ssh-rsa hi" {ed}"#);
        assert_eq!(algo(&with_opts), Ok(Some(Algorithm::EdDsa(Curve::Ed25519))));
        let known = std::format!("github.com,140.82.112.3 {ed}");
        assert_eq!(algo(&known), Ok(Some(Algorithm::EdDsa(Curve::Ed25519))));
    }

    #[test]
    fn blanks_comments_and_noise() {
        assert_eq!(algo(""), Ok(None));
        assert_eq!(algo("   # a comment ssh-rsa AAAA"), Ok(None));
        assert_eq!(algo("just some words"), Ok(None));
    }

    #[test]
    fn type_and_blob_must_agree() {
        // An ed25519 blob labelled as ssh-rsa.
        let blob = ED25519.split_ascii_whitespace().nth(1).unwrap();
        assert_eq!(
            algo(&std::format!("ssh-rsa {blob}")),
            Err(KeyError::Malformed)
        );
        assert_eq!(algo("ssh-rsa !!!notbase64"), Err(KeyError::Malformed));
    }

    #[test]
    fn refuses_private_keys() {
        assert_eq!(
            algo("-----BEGIN OPENSSH PRIVATE KEY-----"),
            Err(KeyError::PrivateKey)
        );
        assert_eq!(
            algo("-----BEGIN RSA PRIVATE KEY-----"),
            Err(KeyError::PrivateKey)
        );
    }

    #[test]
    fn small_scratch_is_reported() {
        let mut tiny = [0u8; 64];
        assert_eq!(parse_ssh_line(RSA_4096, &mut tiny), Err(KeyError::TooLarge));
    }
}
