//! Any text line must parse to a key, nothing, or an error. Never a panic,
//! and a private-key header is always refused.

#![no_main]

use cipherproof_core::keys::{KeyError, parse_ssh_line};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(line) = core::str::from_utf8(data) else { return };
    let mut scratch = [0u8; 4096];
    let r = parse_ssh_line(line, &mut scratch);
    if line.contains("PRIVATE KEY-----") {
        assert_eq!(r, Err(KeyError::PrivateKey));
    }
});
