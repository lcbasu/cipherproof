//! Arbitrary bytes from a "server" must never make the parser panic, and a
//! complete answer must not change when more bytes arrive after it.

#![no_main]

use cipherproof_core::tls::{ParseError, parse_server_response};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match parse_server_response(data) {
        Ok(first) => {
            // Only the first record is read; trailing bytes are ignored.
            let mut longer = data.to_vec();
            longer.extend_from_slice(&[0xa5; 9]);
            assert_eq!(parse_server_response(&longer), Ok(first));
        }
        Err(ParseError::Incomplete) => {
            // Incomplete must mean "a TLS record header was plausible": an
            // empty or tiny input, or a handshake/alert record. Anything else
            // has to be rejected outright so the CLI never waits on junk.
            if let Some(&ty) = data.first() {
                assert!(ty == 21 || ty == 22, "incomplete on content type {ty}");
            }
        }
        Err(_) => {}
    }
});
