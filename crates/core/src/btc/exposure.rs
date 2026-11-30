//! Whether an address's public key is visible to a future quantum attacker.
//!
//! Shor's algorithm recovers a private key from a public key. Most address
//! types publish only a *hash* of the key until the first spend, which
//! reveals it. Taproot publishes the key itself in the output.
//!
//! The check sees one address's history. A key can also be public for other
//! reasons: the same key used in an old pay-to-public-key output (the genesis
//! block's, for one), in another address type, or posted somewhere. So
//! `HiddenBehindHash` means "this address hasn't revealed it", not "nobody
//! knows it".

use super::AddressKind;
use crate::Verdict;

/// What a block explorer reports for an address (confirmed plus mempool).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressStats {
    /// Outputs paid to the address that have been spent. Any spend reveals
    /// the public key (or the script holding it).
    pub spent_txo_count: u64,
    /// Unspent value still at the address, in satoshis.
    pub balance_sat: u64,
}

/// Why the key is or isn't exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exposure {
    /// Taproot: the output itself is the public key.
    KeyInOutput,
    /// An earlier spend from this address published the key.
    RevealedBySpend,
    /// This address has only published a hash; its key appears at the first
    /// spend. The same key could still be public through some other output.
    HiddenBehindHash,
    /// Needs the address's history, which wasn't looked up.
    NeedsHistory,
    /// A witness version this crate doesn't interpret.
    UnknownType,
}

/// The verdict for one address, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// `Ready`, `QuantumVulnerable` or `Unknown`.
    pub verdict: Verdict,
    /// The reason.
    pub exposure: Exposure,
    /// Satoshis sitting behind an exposed key, when history was checked.
    pub at_risk_sat: Option<u64>,
}

/// Decides whether coins at an address are exposed.
///
/// Without `stats`, only the address type is known: Taproot is exposed by
/// design, and everything else needs its history. With `stats`, an exposed
/// key over an empty address is not a risk (nothing left to steal), but it
/// shouldn't be reused.
///
/// ```
/// use cipherproof_core::btc::{assess, AddressKind, AddressStats, Exposure};
/// use cipherproof_core::Verdict;
/// let a = assess(AddressKind::P2wpkh, Some(AddressStats { spent_txo_count: 3, balance_sat: 50_000 }));
/// assert_eq!((a.verdict, a.exposure), (Verdict::QuantumVulnerable, Exposure::RevealedBySpend));
/// ```
#[must_use]
pub fn assess(kind: AddressKind, stats: Option<AddressStats>) -> Assessment {
    let key_in_output = matches!(kind, AddressKind::P2tr);
    let known = matches!(
        kind,
        AddressKind::P2pkh
            | AddressKind::P2sh
            | AddressKind::P2wpkh
            | AddressKind::P2wsh
            | AddressKind::P2tr
    );
    if !known {
        return Assessment {
            verdict: Verdict::Unknown,
            exposure: Exposure::UnknownType,
            at_risk_sat: None,
        };
    }

    match stats {
        None if key_in_output => Assessment {
            verdict: Verdict::QuantumVulnerable,
            exposure: Exposure::KeyInOutput,
            at_risk_sat: None,
        },
        None => Assessment {
            verdict: Verdict::Unknown,
            exposure: Exposure::NeedsHistory,
            at_risk_sat: None,
        },
        Some(s) => {
            let exposure = if key_in_output {
                Exposure::KeyInOutput
            } else if s.spent_txo_count > 0 {
                Exposure::RevealedBySpend
            } else {
                Exposure::HiddenBehindHash
            };
            let exposed = exposure != Exposure::HiddenBehindHash;
            let verdict = if exposed && s.balance_sat > 0 {
                Verdict::QuantumVulnerable
            } else {
                Verdict::Ready
            };
            Assessment {
                verdict,
                exposure,
                at_risk_sat: Some(if exposed { s.balance_sat } else { 0 }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressStats, Exposure, assess};
    use crate::Verdict;
    use crate::btc::AddressKind;

    fn stats(spent: u64, balance: u64) -> AddressStats {
        AddressStats {
            spent_txo_count: spent,
            balance_sat: balance,
        }
    }

    #[test]
    fn offline_only_taproot_is_decided() {
        assert_eq!(
            assess(AddressKind::P2tr, None).verdict,
            Verdict::QuantumVulnerable
        );
        for k in [
            AddressKind::P2pkh,
            AddressKind::P2sh,
            AddressKind::P2wpkh,
            AddressKind::P2wsh,
        ] {
            let a = assess(k, None);
            assert_eq!(
                (a.verdict, a.exposure),
                (Verdict::Unknown, Exposure::NeedsHistory)
            );
        }
    }

    #[test]
    fn never_spent_hash_address_is_ready() {
        let a = assess(AddressKind::P2pkh, Some(stats(0, 1_000_000)));
        assert_eq!(
            (a.verdict, a.exposure, a.at_risk_sat),
            (Verdict::Ready, Exposure::HiddenBehindHash, Some(0))
        );
    }

    #[test]
    fn spent_from_with_balance_is_vulnerable() {
        let a = assess(AddressKind::P2sh, Some(stats(2, 7)));
        assert_eq!(
            (a.verdict, a.at_risk_sat),
            (Verdict::QuantumVulnerable, Some(7))
        );
    }

    #[test]
    fn exposed_but_empty_is_not_at_risk() {
        let a = assess(AddressKind::P2wpkh, Some(stats(1, 0)));
        assert_eq!(
            (a.verdict, a.exposure),
            (Verdict::Ready, Exposure::RevealedBySpend)
        );
        let a = assess(AddressKind::P2tr, Some(stats(0, 0)));
        assert_eq!(
            (a.verdict, a.exposure),
            (Verdict::Ready, Exposure::KeyInOutput)
        );
    }

    #[test]
    fn funded_taproot_is_vulnerable_even_if_never_spent() {
        let a = assess(AddressKind::P2tr, Some(stats(0, 21)));
        assert_eq!(
            (a.verdict, a.at_risk_sat),
            (Verdict::QuantumVulnerable, Some(21))
        );
    }

    #[test]
    fn future_witness_versions_are_unknown() {
        assert_eq!(
            assess(AddressKind::FutureWitness(2), Some(stats(0, 5))).verdict,
            Verdict::Unknown
        );
    }
}
