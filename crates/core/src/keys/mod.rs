//! Public keys (OpenSSH and OpenPGP): what they are and how they hold up.
//!
//! Only public keys are parsed. Input that looks like a private key is
//! refused with [`KeyError::PrivateKey`] before any key material is read.

mod pgp;
mod ssh;

pub use pgp::{PgpItem, PgpPackets, dearmor};
pub use ssh::parse_ssh_line;

use crate::Verdict;

/// Elliptic curves that show up in SSH and OpenPGP keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Curve {
    /// NIST P-256.
    P256,
    /// NIST P-384.
    P384,
    /// NIST P-521.
    P521,
    /// brainpoolP256r1.
    Brainpool256,
    /// brainpoolP384r1.
    Brainpool384,
    /// brainpoolP512r1.
    Brainpool512,
    /// secp256k1.
    Secp256k1,
    /// Ed25519 (legacy OpenPGP `EdDSA` OID).
    Ed25519,
    /// Curve25519 (legacy OpenPGP ECDH OID).
    Curve25519,
    /// An OID or name this crate doesn't know.
    Other,
}

/// A public-key algorithm, with its size where size matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// RSA with an `bits`-bit modulus.
    Rsa {
        /// Modulus size.
        bits: u32,
    },
    /// DSA with a `bits`-bit prime.
    Dsa {
        /// Prime size.
        bits: u32,
    },
    /// `ElGamal` with a `bits`-bit prime (OpenPGP encryption).
    ElGamal {
        /// Prime size.
        bits: u32,
    },
    /// ECDSA on a named curve.
    Ecdsa(Curve),
    /// ECDH on a named curve (OpenPGP encryption).
    Ecdh(Curve),
    /// `EdDSA`: Ed25519, or a legacy OpenPGP `EdDSA` curve.
    EdDsa(Curve),
    /// Ed448.
    Ed448,
    /// X25519 key agreement.
    X25519,
    /// X448 key agreement.
    X448,
    /// A FIDO security-key backed ECDSA or Ed25519 key (`sk-…`).
    SecurityKey(Curve),
    /// A post-quantum or hybrid post-quantum algorithm, by OpenPGP id: 8 is
    /// `LibrePGP`'s Kyber composite (`GnuPG` 2.5), 30–34 are RFC 9980
    /// signatures and 35–36 RFC 9980 ML-KEM encryption.
    PostQuantum(u8),
    /// Something this crate doesn't recognise.
    Unknown,
}

/// What the key is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Signing or authentication: a quantum attacker could forge with it
    /// later, but can't read anything recorded today.
    Signing,
    /// Encryption: anything encrypted to it can be recorded now and read once
    /// the key breaks.
    Encryption,
}

/// A parsed public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// Algorithm and size.
    pub algorithm: Algorithm,
    /// Signing or encryption.
    pub role: Role,
}

/// Why a key couldn't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// This is a private key. Nothing past the header was read.
    PrivateKey,
    /// The encoding is damaged.
    Malformed,
    /// The scratch buffer is too small for this key.
    TooLarge,
}

/// How urgent a key is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyAssessment {
    /// `Ready`, `QuantumVulnerable`, `Weak` or `Unknown`.
    pub verdict: Verdict,
    /// True for a classical encryption key: harvest-now-decrypt-later applies.
    pub harvestable: bool,
}

impl KeyAssessment {
    /// Whether to act now: weak keys today, and encryption keys whose
    /// traffic can be harvested. Classical signing keys break only when a
    /// quantum computer exists, so they don't fail a check yet.
    #[must_use]
    pub const fn act_now(self) -> bool {
        matches!(self.verdict, Verdict::Weak) || self.harvestable
    }
}

/// Rates a key.
///
/// - Weak today: DSA (any size), RSA or `ElGamal` under 2048 bits.
/// - Ready: post-quantum and hybrid post-quantum algorithms.
/// - Everything else classical is quantum-vulnerable; encryption keys are
///   also harvestable.
///
/// ```
/// use cipherproof_core::keys::{assess_key, Algorithm, KeyInfo, Role};
/// use cipherproof_core::Verdict;
/// let k = KeyInfo { algorithm: Algorithm::Rsa { bits: 1024 }, role: Role::Signing };
/// assert_eq!(assess_key(k).verdict, Verdict::Weak);
/// ```
#[must_use]
pub fn assess_key(key: KeyInfo) -> KeyAssessment {
    let weak = match key.algorithm {
        Algorithm::Dsa { .. } => true,
        Algorithm::Rsa { bits } | Algorithm::ElGamal { bits } => bits < 2048,
        _ => false,
    };
    let verdict = if weak {
        Verdict::Weak
    } else {
        match key.algorithm {
            Algorithm::PostQuantum(8 | 30..=36) => Verdict::Ready,
            Algorithm::PostQuantum(_) | Algorithm::Unknown => Verdict::Unknown,
            _ => Verdict::QuantumVulnerable,
        }
    };
    KeyAssessment {
        verdict,
        harvestable: verdict == Verdict::QuantumVulnerable && key.role == Role::Encryption,
    }
}

/// Big-endian bit length of a magnitude (leading zero bytes and bits
/// ignored).
pub(crate) fn bit_length(magnitude: &[u8]) -> u32 {
    let mut it = magnitude.iter().skip_while(|&&b| b == 0);
    let Some(&first) = it.next() else { return 0 };
    let rest = u32::try_from(it.count()).unwrap_or(u32::MAX / 8);
    rest.saturating_mul(8)
        .saturating_add(8 - first.leading_zeros())
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, Curve, KeyInfo, Role, assess_key, bit_length};
    use crate::Verdict;

    fn rate(algorithm: Algorithm, role: Role) -> (Verdict, bool) {
        let a = assess_key(KeyInfo { algorithm, role });
        (a.verdict, a.act_now())
    }

    #[test]
    fn verdicts() {
        use Algorithm::{Dsa, EdDsa, ElGamal, PostQuantum, Rsa, X25519};
        assert_eq!(
            rate(Dsa { bits: 2048 }, Role::Signing),
            (Verdict::Weak, true)
        );
        assert_eq!(
            rate(Rsa { bits: 1024 }, Role::Signing),
            (Verdict::Weak, true)
        );
        assert_eq!(
            rate(Rsa { bits: 2047 }, Role::Encryption),
            (Verdict::Weak, true)
        );
        assert_eq!(
            rate(Rsa { bits: 2048 }, Role::Signing),
            (Verdict::QuantumVulnerable, false)
        );
        assert_eq!(
            rate(Rsa { bits: 4096 }, Role::Encryption),
            (Verdict::QuantumVulnerable, true)
        );
        assert_eq!(
            rate(ElGamal { bits: 1024 }, Role::Encryption),
            (Verdict::Weak, true)
        );
        assert_eq!(
            rate(EdDsa(Curve::Ed25519), Role::Signing),
            (Verdict::QuantumVulnerable, false)
        );
        assert_eq!(
            rate(X25519, Role::Encryption),
            (Verdict::QuantumVulnerable, true)
        );
        assert_eq!(
            rate(PostQuantum(8), Role::Encryption),
            (Verdict::Ready, false)
        );
        assert_eq!(
            rate(PostQuantum(35), Role::Encryption),
            (Verdict::Ready, false)
        );
        assert_eq!(
            rate(PostQuantum(30), Role::Signing),
            (Verdict::Ready, false)
        );
        assert_eq!(
            rate(Algorithm::Unknown, Role::Signing),
            (Verdict::Unknown, false)
        );
    }

    #[test]
    fn bit_lengths() {
        assert_eq!(bit_length(&[]), 0);
        assert_eq!(bit_length(&[0, 0]), 0);
        assert_eq!(bit_length(&[1]), 1);
        assert_eq!(bit_length(&[0, 0x80, 0]), 16);
        assert_eq!(bit_length(&[0x7f, 0xff]), 15);
    }
}
