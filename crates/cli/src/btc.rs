//! `cipherproof btc`: is a Bitcoin address's public key exposed?
//!
//! Offline by default: the address type alone decides Taproot. With
//! `--online`, the address history comes from an Esplora server through the
//! system's `curl`, so this binary links no TLS stack.

use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use cipherproof_core::Verdict;
use cipherproof_core::btc::{
    Address, AddressKind, Assessment, Exposure, Network, assess, parse_address, parse_esplora_stats,
};

/// Default Esplora API for mainnet. Override with `--esplora`.
pub(crate) const DEFAULT_ESPLORA: &str = "https://mempool.space/api";

/// Largest reply we'll accept from the explorer.
const MAX_REPLY: usize = 64 * 1024;

/// One checked address.
pub(crate) struct Report {
    pub(crate) address: String,
    pub(crate) assessment: Assessment,
}

/// Why an address couldn't be checked.
pub(crate) enum CheckError {
    Invalid(cipherproof_core::btc::AddressError),
    Lookup(String),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "not a valid address ({e:?})"),
            Self::Lookup(why) => write!(f, "lookup failed: {why}"),
        }
    }
}

/// Checks one address, optionally fetching its history from `esplora`.
pub(crate) fn check(
    input: &str,
    esplora: Option<&str>,
    timeout: Duration,
) -> Result<Report, CheckError> {
    let address = parse_address(input).map_err(CheckError::Invalid)?;
    let stats = match esplora {
        None => None,
        Some(base) => Some(lookup(base, input, address, timeout)?),
    };
    Ok(Report {
        address: input.to_owned(),
        assessment: assess(address.kind, stats),
    })
}

fn lookup(
    base: &str,
    input: &str,
    address: Address,
    timeout: Duration,
) -> Result<cipherproof_core::btc::AddressStats, CheckError> {
    if address.network != Network::Mainnet && base == DEFAULT_ESPLORA {
        return Err(CheckError::Lookup(
            "not a mainnet address; pass --esplora for testnet or regtest".into(),
        ));
    }
    // `input` passed parse_address, so it is only [0-9A-Za-z]: safe to put in
    // a URL path. It goes to curl as one argv entry, never through a shell.
    let url = format!("{}/address/{}", base.trim_end_matches('/'), input);
    // https only, unless the user explicitly pointed at a plain-http node of
    // their own. Redirects can never downgrade to http.
    let proto = if base.starts_with("http://") {
        "=http,https"
    } else {
        "=https"
    };
    let out = Command::new("curl")
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", proto, "--proto-redir", "=https"])
        .args(["--max-filesize", "65536"])
        .args(["--max-time", &timeout.as_secs().to_string()])
        .args(["-H", "Accept: application/json", "--"])
        .arg(&url)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| CheckError::Lookup(format!("could not run curl: {e}")))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(CheckError::Lookup(why.trim().to_owned()));
    }
    if out.stdout.len() > MAX_REPLY {
        return Err(CheckError::Lookup("reply too large".into()));
    }
    parse_esplora_stats(&out.stdout)
        .map_err(|e| CheckError::Lookup(format!("unexpected reply ({e:?})")))
}

fn kind_name(kind: AddressKind) -> String {
    match kind {
        AddressKind::P2pkh => "P2PKH".into(),
        AddressKind::P2sh => "P2SH".into(),
        AddressKind::P2wpkh => "P2WPKH".into(),
        AddressKind::P2wsh => "P2WSH".into(),
        AddressKind::P2tr => "Taproot".into(),
        AddressKind::FutureWitness(v) => format!("witness v{v}"),
        _ => "unknown type".into(),
    }
}

fn btc(sat: u64) -> String {
    format!("{}.{:08} BTC", sat / 100_000_000, sat % 100_000_000)
}

/// One line: address, verdict, and why in plain words.
pub(crate) fn print(out: &mut impl Write, r: &Report) -> io::Result<()> {
    let a = r.assessment;
    let kind = parse_address(&r.address)
        .map(|x| kind_name(x.kind))
        .unwrap_or_default();
    let why = match (a.exposure, a.at_risk_sat) {
        (Exposure::KeyInOutput, None) => format!("{kind}: the output is a public key"),
        (Exposure::KeyInOutput, Some(0)) => {
            format!("{kind}: key on-chain, but the address is empty")
        }
        (Exposure::KeyInOutput, Some(s)) => format!("{kind}: key on-chain, {} exposed", btc(s)),
        (Exposure::RevealedBySpend, Some(0)) => {
            format!("{kind}: key revealed by a past spend; empty now, don't reuse it")
        }
        (Exposure::RevealedBySpend, Some(s)) => {
            format!("{kind}: key revealed by a past spend, {} exposed", btc(s))
        }
        (Exposure::HiddenBehindHash, _) => {
            format!("{kind}: never spent from, so this address hasn't revealed its key")
        }
        (Exposure::NeedsHistory, _) => {
            format!("{kind}: the address holds only a hash; use --online to check history")
        }
        _ => format!("{kind}: not interpreted yet"),
    };
    let verdict = match a.verdict {
        Verdict::Ready => "ready",
        Verdict::QuantumVulnerable => "quantum-vulnerable",
        _ => "unknown",
    };
    writeln!(out, "{:<62} {:<19} {}", r.address, verdict, why)
}

#[cfg(test)]
mod tests {
    use super::{btc, check};
    use std::time::Duration;

    #[test]
    fn formats_satoshis_as_btc() {
        assert_eq!(btc(0), "0.00000000 BTC");
        assert_eq!(btc(123_456_789), "1.23456789 BTC");
    }

    #[test]
    fn offline_taproot_is_decided_without_network() {
        let r = check(
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            None,
            Duration::from_secs(1),
        );
        assert!(r.is_ok_and(|r| r.assessment.verdict.needs_action()));
    }

    #[test]
    fn invalid_addresses_never_reach_curl() {
        // Characters a shell or URL would care about can't pass the parser.
        for bad in [
            "1A1z;rm -rf /",
            "bc1q$(id)",
            "../../etc/passwd",
            "bc1q w508",
        ] {
            assert!(check(bad, Some("http://127.0.0.1:9"), Duration::from_secs(1)).is_err());
        }
    }
}
