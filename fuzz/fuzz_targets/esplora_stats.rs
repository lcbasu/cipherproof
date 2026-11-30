//! Any explorer reply, however hostile, must parse or fail cleanly.

#![no_main]

use cipherproof_core::btc::parse_esplora_stats;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_esplora_stats(data);
});
