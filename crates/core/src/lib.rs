//! Parsers and verdicts behind `cipherproof`.
//!
//! The crate is `no_std`, allocates nothing and contains no `unsafe` code, so
//! it runs anywhere from a server to a 32-bit microcontroller or a browser.
//! It never performs I/O: callers hand it bytes and get a [`Verdict`] back.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod base64;
pub mod btc;
pub mod bytes;
pub mod keys;
mod sha256;
pub mod tls;

#[cfg(kani)]
mod proofs;

/// How ready one thing (a key, a site, a dependency) is for a cryptographic
/// break.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Verdict {
    /// Protected today and against a future quantum computer.
    Ready,
    /// Safe today, but would fall to a large quantum computer.
    QuantumVulnerable,
    /// Weak even against classical attacks; replace now.
    Weak,
    /// Not enough information to decide.
    Unknown,
}

impl Verdict {
    /// Short, stable label used in reports and JSON output.
    ///
    /// ```
    /// use cipherproof_core::Verdict;
    /// assert_eq!(Verdict::Ready.label(), "ready");
    /// ```
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::QuantumVulnerable => "quantum-vulnerable",
            Self::Weak => "weak",
            Self::Unknown => "unknown",
        }
    }

    /// Whether this verdict needs action from the user.
    ///
    /// ```
    /// use cipherproof_core::Verdict;
    /// assert!(Verdict::Weak.needs_action());
    /// assert!(!Verdict::Ready.needs_action());
    /// ```
    #[must_use]
    pub const fn needs_action(self) -> bool {
        matches!(self, Self::QuantumVulnerable | Self::Weak)
    }
}

#[cfg(test)]
mod tests {
    use super::Verdict;

    #[test]
    fn labels_are_unique() {
        let all = [
            Verdict::Ready,
            Verdict::QuantumVulnerable,
            Verdict::Weak,
            Verdict::Unknown,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert_ne!(a.label(), b.label());
            }
        }
    }
}
