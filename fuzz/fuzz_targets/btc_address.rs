//! Any string must parse to an address or an error, never panic. A parsed
//! address must survive a round of case-folding exactly when Bech32 allows it.

#![no_main]

use cipherproof_core::btc::parse_address;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = core::str::from_utf8(data) else { return };
    if let Ok(a) = parse_address(s) {
        // Every valid address is plain ASCII alphanumerics: safe in a URL path.
        assert!(s.bytes().all(|b| b.is_ascii_alphanumeric()));
        // Bech32 is case-insensitive as a whole string.
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
            assert_eq!(parse_address(&lower), Ok(a));
            assert_eq!(parse_address(&s.to_ascii_uppercase()), Ok(a));
        }
    }
});
