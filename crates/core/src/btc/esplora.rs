//! Reading the `GET /address/:address` reply of an Esplora server
//! (mempool.space, blockstream.info, or your own electrs).
//!
//! Only four integer fields are needed from each of `chain_stats` and
//! `mempool_stats`, so this is a small, strict scanner rather than a JSON
//! library: unexpected shapes are errors, not guesses.

use super::AddressStats;

/// Why an Esplora reply couldn't be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatsError {
    /// A stats object or field is missing, or a value isn't an integer.
    Missing,
    /// Spent more than funded, or a sum overflowed: not a sane reply.
    Inconsistent,
}

/// Parses an Esplora address reply into [`AddressStats`].
///
/// # Errors
///
/// [`StatsError::Missing`] for a reply without both stats objects and their
/// fields; [`StatsError::Inconsistent`] when the numbers don't add up.
///
/// ```
/// use cipherproof_core::btc::parse_esplora_stats;
/// let json = br#"{"address":"x","chain_stats":{"funded_txo_count":2,"funded_txo_sum":900,"spent_txo_count":1,"spent_txo_sum":400,"tx_count":3},"mempool_stats":{"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0,"tx_count":0}}"#;
/// let s = parse_esplora_stats(json)?;
/// assert_eq!((s.spent_txo_count, s.balance_sat), (1, 500));
/// # Ok::<(), cipherproof_core::btc::StatsError>(())
/// ```
pub fn parse_esplora_stats(json: &[u8]) -> Result<AddressStats, StatsError> {
    let chain = object(json, b"\"chain_stats\"")?;
    let mempool = object(json, b"\"mempool_stats\"")?;

    let funded = field(chain, b"\"funded_txo_sum\"")?
        .checked_add(field(mempool, b"\"funded_txo_sum\"")?)
        .ok_or(StatsError::Inconsistent)?;
    let spent = field(chain, b"\"spent_txo_sum\"")?
        .checked_add(field(mempool, b"\"spent_txo_sum\"")?)
        .ok_or(StatsError::Inconsistent)?;
    let spent_count = field(chain, b"\"spent_txo_count\"")?
        .checked_add(field(mempool, b"\"spent_txo_count\"")?)
        .ok_or(StatsError::Inconsistent)?;
    // Require the funded count too, so a truncated object can't pass.
    field(chain, b"\"funded_txo_count\"")?;

    Ok(AddressStats {
        spent_txo_count: spent_count,
        balance_sat: funded.checked_sub(spent).ok_or(StatsError::Inconsistent)?,
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The `{…}` body that follows `key:`. Stats objects are flat, so the first
/// `}` closes it.
fn object<'a>(json: &'a [u8], key: &[u8]) -> Result<&'a [u8], StatsError> {
    let at = find(json, key).ok_or(StatsError::Missing)?;
    let rest = json.get(at + key.len()..).ok_or(StatsError::Missing)?;
    let rest = skip_ws(rest);
    let rest = rest.strip_prefix(b":").ok_or(StatsError::Missing)?;
    let rest = skip_ws(rest);
    let body = rest.strip_prefix(b"{").ok_or(StatsError::Missing)?;
    let end = body
        .iter()
        .position(|&c| c == b'}')
        .ok_or(StatsError::Missing)?;
    let inner = body.get(..end).ok_or(StatsError::Missing)?;
    if inner.contains(&b'{') {
        return Err(StatsError::Missing);
    }
    Ok(inner)
}

fn field(obj: &[u8], key: &[u8]) -> Result<u64, StatsError> {
    let at = find(obj, key).ok_or(StatsError::Missing)?;
    let rest = obj.get(at + key.len()..).ok_or(StatsError::Missing)?;
    let rest = skip_ws(rest)
        .strip_prefix(b":")
        .ok_or(StatsError::Missing)?;
    let digits = skip_ws(rest);
    let n = digits.iter().take_while(|c| c.is_ascii_digit()).count();
    if n == 0 || n > 20 {
        return Err(StatsError::Missing);
    }
    let mut v: u64 = 0;
    for &d in digits.get(..n).ok_or(StatsError::Missing)? {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or(StatsError::Inconsistent)?;
    }
    Ok(v)
}

fn skip_ws(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|c| c.is_ascii_whitespace()).count();
    s.get(n..).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{StatsError, parse_esplora_stats};

    // Shape copied from a real mempool.space reply (values changed).
    const REAL: &[u8] = br#"{"address":"34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo","chain_stats":{"funded_txo_count":5012,"funded_txo_sum":1200000000000,"spent_txo_count":4100,"spent_txo_sum":1000000000000,"tx_count":8000},"mempool_stats":{"funded_txo_count":1,"funded_txo_sum":5,"spent_txo_count":2,"spent_txo_sum":3,"tx_count":2}}"#;

    #[test]
    fn sums_chain_and_mempool() {
        let s = parse_esplora_stats(REAL).unwrap();
        assert_eq!(s.spent_txo_count, 4102);
        assert_eq!(s.balance_sat, 200_000_000_002);
    }

    #[test]
    fn whitespace_is_fine() {
        let pretty = br#"{ "chain_stats" : { "funded_txo_count" : 1, "funded_txo_sum" : 10, "spent_txo_count" : 0, "spent_txo_sum" : 0 },
                          "mempool_stats" : { "funded_txo_count" : 0, "funded_txo_sum" : 0, "spent_txo_count" : 0, "spent_txo_sum" : 0 } }"#;
        assert_eq!(parse_esplora_stats(pretty).unwrap().balance_sat, 10);
    }

    #[test]
    fn rejects_bad_shapes() {
        assert_eq!(parse_esplora_stats(b"Not Found"), Err(StatsError::Missing));
        assert_eq!(
            parse_esplora_stats(br#"{"chain_stats":{"funded_txo_sum":1}}"#),
            Err(StatsError::Missing)
        );
        let overspent = br#"{"chain_stats":{"funded_txo_count":1,"funded_txo_sum":1,"spent_txo_count":1,"spent_txo_sum":2},"mempool_stats":{"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}}"#;
        assert_eq!(
            parse_esplora_stats(overspent),
            Err(StatsError::Inconsistent)
        );
        let huge = br#"{"chain_stats":{"funded_txo_count":1,"funded_txo_sum":99999999999999999999999,"spent_txo_count":0,"spent_txo_sum":0},"mempool_stats":{"funded_txo_count":0,"funded_txo_sum":0,"spent_txo_count":0,"spent_txo_sum":0}}"#;
        assert!(parse_esplora_stats(huge).is_err());
    }
}
