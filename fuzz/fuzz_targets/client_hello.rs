//! Any server name, group list and buffer size must produce either an error
//! or a well-framed record that fits the buffer. Never a panic.

#![no_main]

use cipherproof_core::tls::{ClientHello, MAX_CLIENT_HELLO_LEN, NamedGroup};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else { return };
    let Some((&name_len, rest)) = rest.split_first() else { return };
    let name_len = usize::from(name_len).min(rest.len());
    let (name, rest) = rest.split_at(name_len);
    let groups: Vec<NamedGroup> = rest
        .chunks_exact(2)
        .take(40)
        .map(|c| NamedGroup(u16::from_be_bytes([c[0], c[1]])))
        .collect();
    let buf_len = usize::from(flags >> 1) * 8; // 0..=1016 bytes

    let hello = ClientHello {
        server_name: name,
        groups: &groups,
        random: [flags; 32],
        session_id: [!flags; 32],
        allow_tls12: flags & 1 == 1,
    };
    let mut buf = vec![0u8; buf_len];
    if let Ok(n) = hello.write(&mut buf) {
        assert!(n <= buf.len() && n <= MAX_CLIENT_HELLO_LEN);
        assert_eq!(&buf[..3], &[22, 3, 1]);
        let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        assert_eq!(record_len + 5, n, "record length must cover the hello exactly");
        let hs_len = usize::from(buf[6]) << 16 | usize::from(buf[7]) << 8 | usize::from(buf[8]);
        assert_eq!(hs_len + 4, record_len, "handshake length must cover the body exactly");
    }
});
