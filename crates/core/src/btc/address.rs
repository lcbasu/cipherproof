//! Bitcoin address parsing: Base58Check (BIP-13 era) and Bech32/Bech32m
//! (BIP-173, BIP-350). Every checksum is verified; a typo is an error, not a
//! different address.

use crate::sha256::sha256d;

/// Which chain an address belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// Bitcoin mainnet.
    Mainnet,
    /// testnet3, testnet4 and signet share prefixes.
    Testnet,
    /// Local regtest (`bcrt1…`).
    Regtest,
}

/// What kind of output script an address pays to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressKind {
    /// Pay to public key hash (`1…`).
    P2pkh,
    /// Pay to script hash (`3…`), including wrapped SegWit.
    P2sh,
    /// Native SegWit v0 key hash (`bc1q…`, 20-byte program).
    P2wpkh,
    /// Native SegWit v0 script hash (`bc1q…`, 32-byte program).
    P2wsh,
    /// Taproot (`bc1p…`): the 32-byte program *is* a public key.
    P2tr,
    /// A witness version this crate doesn't interpret yet (2 to 16).
    FutureWitness(u8),
}

/// A parsed, checksum-verified address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    /// Chain.
    pub network: Network,
    /// Output type.
    pub kind: AddressKind,
}

/// Why a string isn't a valid address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// Empty, or longer than any address can be.
    BadLength,
    /// A character outside the address alphabet.
    BadCharacter,
    /// The checksum doesn't match: usually a typo.
    BadChecksum,
    /// Valid encoding, but not a prefix or version Bitcoin uses.
    UnknownType,
    /// Bech32 mixing upper and lower case.
    MixedCase,
    /// Bech32 where Bech32m is required, or the reverse.
    WrongChecksumVariant,
}

/// Parses and verifies a Bitcoin address.
///
/// # Errors
///
/// Any [`AddressError`]: wrong length or characters, a failed checksum, or an
/// unknown version or prefix.
///
/// ```
/// use cipherproof_core::btc::{parse_address, AddressKind, Network};
/// let a = parse_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")?;
/// assert_eq!((a.network, a.kind), (Network::Mainnet, AddressKind::P2wpkh));
/// # Ok::<(), cipherproof_core::btc::AddressError>(())
/// ```
pub fn parse_address(s: &str) -> Result<Address, AddressError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 90 {
        return Err(AddressError::BadLength);
    }
    let lower_prefix = |p: &[u8]| {
        b.len() > p.len()
            && b.iter()
                .zip(p)
                .all(|(c, want)| c.to_ascii_lowercase() == *want)
    };
    if lower_prefix(b"bcrt1") {
        decode_segwit(b, 4, Network::Regtest)
    } else if lower_prefix(b"bc1") {
        decode_segwit(b, 2, Network::Mainnet)
    } else if lower_prefix(b"tb1") {
        decode_segwit(b, 2, Network::Testnet)
    } else {
        decode_base58check(b)
    }
}

// ---------------------------------------------------------------- Base58Check

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn decode_base58check(s: &[u8]) -> Result<Address, AddressError> {
    // 25 bytes: version, 20-byte hash, 4-byte checksum.
    if s.len() < 26 || s.len() > 35 {
        return Err(AddressError::BadLength);
    }
    let mut out = [0u8; 25];
    for &c in s {
        let digit = BASE58
            .iter()
            .position(|&a| a == c)
            .ok_or(AddressError::BadCharacter)?;
        let mut carry = u32::try_from(digit).map_err(|_| AddressError::BadCharacter)?;
        for byte in out.iter_mut().rev() {
            let v = u32::from(*byte) * 58 + carry;
            *byte = v.to_le_bytes()[0];
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(AddressError::BadLength);
        }
    }
    // Each leading '1' stands for one leading zero byte, and the payload must
    // fill all 25 bytes exactly.
    let ones = s.iter().take_while(|&&c| c == b'1').count();
    let zeros = out.iter().take_while(|&&b| b == 0).count();
    if zeros != ones {
        return Err(AddressError::BadLength);
    }
    let (payload, checksum) = out.split_at(21);
    if sha256d(payload).get(..4) != Some(checksum) {
        return Err(AddressError::BadChecksum);
    }
    let (network, kind) = match payload.first() {
        Some(0x00) => (Network::Mainnet, AddressKind::P2pkh),
        Some(0x05) => (Network::Mainnet, AddressKind::P2sh),
        Some(0x6f) => (Network::Testnet, AddressKind::P2pkh),
        Some(0xc4) => (Network::Testnet, AddressKind::P2sh),
        _ => return Err(AddressError::UnknownType),
    };
    Ok(Address { network, kind })
}

// ------------------------------------------------------------ Bech32/Bech32m

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn polymod_step(chk: u32, v: u8) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let top = chk >> 25;
    let mut chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
    for (i, g) in GEN.iter().enumerate() {
        if (top >> i) & 1 == 1 {
            chk ^= g;
        }
    }
    chk
}

fn decode_segwit(s: &[u8], hrp_len: usize, network: Network) -> Result<Address, AddressError> {
    let has_lower = s.iter().any(u8::is_ascii_lowercase);
    let has_upper = s.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return Err(AddressError::MixedCase);
    }
    let (hrp, rest) = s.split_at(hrp_len);
    // rest starts with the '1' separator; then data, of which the last 6 are
    // the checksum. At least a version and the checksum.
    let data = rest.get(1..).ok_or(AddressError::BadLength)?;
    if data.len() < 7 {
        return Err(AddressError::BadLength);
    }

    let mut chk = 1u32;
    for c in hrp {
        chk = polymod_step(chk, c.to_ascii_lowercase() >> 5);
    }
    chk = polymod_step(chk, 0);
    for c in hrp {
        chk = polymod_step(chk, c.to_ascii_lowercase() & 31);
    }

    let mut values = [0u8; 90];
    for (slot, c) in values.iter_mut().zip(data) {
        let lc = c.to_ascii_lowercase();
        let v = CHARSET
            .iter()
            .position(|&a| a == lc)
            .ok_or(AddressError::BadCharacter)?;
        *slot = u8::try_from(v).map_err(|_| AddressError::BadCharacter)?;
        chk = polymod_step(chk, *slot);
    }
    let values = values.get(..data.len()).ok_or(AddressError::BadLength)?;
    let (&version, rest) = values.split_first().ok_or(AddressError::BadLength)?;
    let program5 = rest
        .get(..rest.len().saturating_sub(6))
        .ok_or(AddressError::BadLength)?;

    let want = match version {
        0 => BECH32_CONST,
        1..=16 => BECH32M_CONST,
        _ => return Err(AddressError::UnknownType),
    };
    if chk != want {
        return Err(if chk == BECH32_CONST || chk == BECH32M_CONST {
            AddressError::WrongChecksumVariant
        } else {
            AddressError::BadChecksum
        });
    }

    // 5-bit groups to bytes, no padding allowed beyond 4 zero bits.
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut len = 0usize;
    for &v in program5 {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            len += 1;
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 5 || acc != 0 {
        return Err(AddressError::BadLength);
    }

    let kind = match (version, len) {
        (0, 20) => AddressKind::P2wpkh,
        (0, 32) => AddressKind::P2wsh,
        (0, _) => return Err(AddressError::BadLength),
        (1, 32) => AddressKind::P2tr,
        (_, 2..=40) if version >= 1 => AddressKind::FutureWitness(version),
        _ => return Err(AddressError::BadLength),
    };
    Ok(Address { network, kind })
}

#[cfg(test)]
mod tests {
    use super::{AddressError, AddressKind, Network, parse_address};

    fn kind(s: &str) -> Result<(Network, AddressKind), AddressError> {
        parse_address(s).map(|a| (a.network, a.kind))
    }

    #[test]
    fn base58check() {
        // The genesis coinbase key's P2PKH address.
        assert_eq!(
            kind("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            Ok((Network::Mainnet, AddressKind::P2pkh))
        );
        // BIP-13 era P2SH example.
        assert_eq!(
            kind("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"),
            Ok((Network::Mainnet, AddressKind::P2sh))
        );
        assert_eq!(
            kind("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"),
            Ok((Network::Testnet, AddressKind::P2pkh))
        );
        // One character changed: checksum must catch it.
        assert_eq!(
            kind("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            Err(AddressError::BadChecksum)
        );
        assert_eq!(
            kind("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf0a"),
            Err(AddressError::BadCharacter)
        );
        assert_eq!(kind("1A1z"), Err(AddressError::BadLength));
    }

    // BIP-173 and BIP-350 valid vectors.
    #[test]
    fn bech32_valid() {
        let cases = [
            (
                "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                Network::Mainnet,
                AddressKind::P2wpkh,
            ),
            (
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
                Network::Testnet,
                AddressKind::P2wsh,
            ),
            (
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                Network::Mainnet,
                AddressKind::P2tr,
            ),
            (
                "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
                Network::Testnet,
                AddressKind::P2tr,
            ),
            (
                "BC1SW50QGDZ25J",
                Network::Mainnet,
                AddressKind::FutureWitness(16),
            ),
            (
                "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
                Network::Mainnet,
                AddressKind::FutureWitness(2),
            ),
        ];
        for (s, net, k) in cases {
            assert_eq!(kind(s), Ok((net, k)), "{s}");
        }
    }

    // BIP-350 invalid vectors (and BIP-173 ones still invalid).
    #[test]
    fn bech32_invalid() {
        let cases = [
            "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut", // bad hrp
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", // bech32 for v1
            "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", // bech32 for v2
            "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // bech32 for v16
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",                     // bech32m for v0
            "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", // bech32m for v0
            "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", // bad char
            "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", // version 17
            "bc1pw5dgrnzv",                                                   // program too short
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", // too long
            "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P", // v0 length 16
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq", // mixed case
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf", // zero padding > 4 bits
            "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",   // non-zero padding
            "bc1gmk9yu",                                                        // empty data
        ];
        for s in cases {
            assert!(parse_address(s).is_err(), "{s} should be rejected");
        }
    }

    #[test]
    fn regtest() {
        assert_eq!(
            kind("bcrt1q6rhpng9evdsfnn833a4f4vej0asu6dk5srld6x").map(|k| k.0),
            Ok(Network::Regtest)
        );
    }
}
