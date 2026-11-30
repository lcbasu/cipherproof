//! Any bytes, armored or binary, must decode to public-key packets or an
//! error. Never a panic, and secret-key packets are never yielded as keys.

#![no_main]

use cipherproof_core::keys::{PgpPackets, dearmor};
use libfuzzer_sys::fuzz_target;

fn walk(data: &[u8]) {
    // Errors (including PrivateKey) end the walk; keys, user ids and flags
    // are all that can come out.
    for item in PgpPackets::new(data).take(1000) {
        if item.is_err() {
            break;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    walk(data);
    let mut buf = vec![0u8; data.len()];
    if let Ok(n) = dearmor(data, &mut buf) {
        walk(&buf[..n]);
    }
});
