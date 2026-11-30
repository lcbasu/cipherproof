//! TLS key-exchange groups and how quantum-safe each one is.

use crate::Verdict;

/// A TLS `NamedGroup` code point (IANA "TLS Supported Groups").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamedGroup(pub u16);

impl NamedGroup {
    /// NIST P-256.
    pub const SECP256R1: Self = Self(0x0017);
    /// NIST P-384.
    pub const SECP384R1: Self = Self(0x0018);
    /// NIST P-521.
    pub const SECP521R1: Self = Self(0x0019);
    /// Curve25519.
    pub const X25519: Self = Self(0x001d);
    /// Curve448.
    pub const X448: Self = Self(0x001e);
    /// Finite-field Diffie-Hellman, 2048-bit.
    pub const FFDHE2048: Self = Self(0x0100);
    /// ML-KEM-512 on its own.
    pub const MLKEM512: Self = Self(0x0200);
    /// ML-KEM-768 on its own.
    pub const MLKEM768: Self = Self(0x0201);
    /// ML-KEM-1024 on its own.
    pub const MLKEM1024: Self = Self(0x0202);
    /// Hybrid P-256 + ML-KEM-768.
    pub const SECP256R1_MLKEM768: Self = Self(0x11eb);
    /// Hybrid X25519 + ML-KEM-768: the group browsers and CDNs deploy today.
    pub const X25519_MLKEM768: Self = Self(0x11ec);
    /// Hybrid P-384 + ML-KEM-1024.
    pub const SECP384R1_MLKEM1024: Self = Self(0x11ed);
    /// Pre-standard hybrid X25519 + Kyber768. Superseded by
    /// [`Self::X25519_MLKEM768`].
    pub const X25519_KYBER768_DRAFT00: Self = Self(0x6399);

    /// Groups a probe offers, strongest first.
    pub const PROBE_ORDER: [Self; 8] = [
        Self::X25519_MLKEM768,
        Self::SECP256R1_MLKEM768,
        Self::SECP384R1_MLKEM1024,
        Self::MLKEM768,
        Self::MLKEM1024,
        Self::X25519,
        Self::SECP256R1,
        Self::SECP384R1,
    ];

    /// The IANA name, or `None` for a code point this crate doesn't know.
    ///
    /// ```
    /// use cipherproof_core::tls::NamedGroup;
    /// assert_eq!(NamedGroup::X25519_MLKEM768.name(), Some("X25519MLKEM768"));
    /// assert_eq!(NamedGroup(0x1234).name(), None);
    /// ```
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::SECP256R1 => "secp256r1",
            Self::SECP384R1 => "secp384r1",
            Self::SECP521R1 => "secp521r1",
            Self::X25519 => "x25519",
            Self::X448 => "x448",
            Self::FFDHE2048 => "ffdhe2048",
            Self::MLKEM512 => "MLKEM512",
            Self::MLKEM768 => "MLKEM768",
            Self::MLKEM1024 => "MLKEM1024",
            Self::SECP256R1_MLKEM768 => "SecP256r1MLKEM768",
            Self::X25519_MLKEM768 => "X25519MLKEM768",
            Self::SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024",
            Self::X25519_KYBER768_DRAFT00 => "X25519Kyber768Draft00",
            _ => return None,
        })
    }

    /// How a session negotiated with this group holds up.
    ///
    /// Hybrid and pure ML-KEM groups are [`Verdict::Ready`]. The pre-standard
    /// Kyber draft still protects recorded traffic, but servers should move to
    /// the standard group, so it counts as ready too. Elliptic-curve and
    /// finite-field groups fall to a large quantum computer.
    ///
    /// ```
    /// use cipherproof_core::{tls::NamedGroup, Verdict};
    /// assert_eq!(NamedGroup::X25519_MLKEM768.verdict(), Verdict::Ready);
    /// assert_eq!(NamedGroup::X25519.verdict(), Verdict::QuantumVulnerable);
    /// ```
    #[must_use]
    pub const fn verdict(self) -> Verdict {
        match self {
            Self::MLKEM512
            | Self::MLKEM768
            | Self::MLKEM1024
            | Self::SECP256R1_MLKEM768
            | Self::X25519_MLKEM768
            | Self::SECP384R1_MLKEM1024
            | Self::X25519_KYBER768_DRAFT00 => Verdict::Ready,
            Self::SECP256R1
            | Self::SECP384R1
            | Self::SECP521R1
            | Self::X25519
            | Self::X448
            | Self(0x0100..=0x0104) => Verdict::QuantumVulnerable,
            _ => Verdict::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NamedGroup;
    use crate::Verdict;

    #[test]
    fn probe_order_puts_post_quantum_first() {
        let first_classical = NamedGroup::PROBE_ORDER
            .iter()
            .position(|g| g.verdict() != Verdict::Ready)
            .unwrap();
        assert!(
            NamedGroup::PROBE_ORDER[first_classical..]
                .iter()
                .all(|g| g.verdict() == Verdict::QuantumVulnerable)
        );
    }

    #[test]
    fn every_probed_group_has_a_name() {
        assert!(NamedGroup::PROBE_ORDER.iter().all(|g| g.name().is_some()));
    }
}
