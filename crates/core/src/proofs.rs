//! Kani bounded proofs. Built only under `cargo kani`; see `evidence/README.md`.
//!
//! Each harness gives Kani symbolic input: every byte value and every length
//! up to the stated bound at once. Kani checks every path for panics,
//! out-of-bounds slicing and arithmetic overflow, plus the assertions below.
//! The proofs hold only within those bounds.

use crate::bytes::{Error, Reader, Writer};
use crate::tls::{
    ClientHello, MAX_CLIENT_HELLO_LEN, NamedGroup, ParseError, parse_server_response,
};

/// Longest server response `parse_server_response` is checked against.
const RESPONSE_MAX: usize = 128;

/// `parse_server_response` never panics on any input up to `RESPONSE_MAX`
/// bytes, and only reports `Incomplete` for a handshake or alert record. 128 bytes covers the record header, a `ServerHello` with its
/// 32-byte random and session id, and up to 19 extensions.
/// The unwind bound covers the 32-byte random comparison.
#[kani::proof]
#[kani::unwind(34)]
fn parse_server_response_never_panics() {
    let input: [u8; RESPONSE_MAX] = kani::any();
    let len: usize = kani::any_where(|&l| l <= RESPONSE_MAX);
    let Some(data) = input.get(..len) else {
        return;
    };
    // Besides never panicking: "incomplete" is only ever said about something
    // that starts like a handshake or alert record, so the CLI can't end up
    // waiting for more bytes of a reply that isn't TLS at all.
    if parse_server_response(data) == Err(ParseError::Incomplete) {
        if let Some(&content_type) = data.first() {
            assert!(content_type == 21 || content_type == 22);
        }
    }
}

/// Input size and number of chained calls in the `Reader` harness.
const READER_LEN: usize = 12;
const READER_OPS: usize = 4;

/// Checks that `got` is exactly `data[pos..pos + n]`: the same memory, not a
/// copy, so a `Reader` can only ever hand back bytes of its own input.
fn is_input_at(got: &[u8], data: &[u8], pos: usize, n: usize) -> bool {
    got.len() == n && core::ptr::eq(got.as_ptr(), data.as_ptr().wrapping_add(pos))
}

/// Any sequence of `READER_OPS` calls to `u8`, `u16`, `u24`, `take` and
/// `nested` (any `n`, any `width`) on any input up to `READER_LEN` bytes
/// never panics, returns exactly the next bytes of the input, and errors
/// exactly when a reference model says it should.
#[kani::proof]
#[kani::unwind(5)]
fn reader_matches_model() {
    let input: [u8; READER_LEN] = kani::any();
    let len: usize = kani::any_where(|&l| l <= READER_LEN);
    let Some(data) = input.get(..len) else {
        return;
    };
    let mut r = Reader::new(data);
    let mut pos = 0usize;
    for _ in 0..READER_OPS {
        let left = len - pos;
        let at = |i: usize| u32::from(data[pos + i]);
        match kani::any::<u8>() % 5 {
            0 => match r.u8() {
                Ok(v) => {
                    assert!(left >= 1);
                    assert!(u32::from(v) == at(0));
                    pos += 1;
                }
                Err(e) => {
                    assert!(left < 1 && e == Error::Truncated);
                    return;
                }
            },
            1 => match r.u16() {
                Ok(v) => {
                    assert!(left >= 2);
                    assert!(u32::from(v) == (at(0) << 8 | at(1)));
                    pos += 2;
                }
                Err(e) => {
                    assert!(left < 2 && e == Error::Truncated);
                    return;
                }
            },
            2 => match r.u24() {
                Ok(v) => {
                    assert!(left >= 3);
                    assert!(v == (at(0) << 16 | at(1) << 8 | at(2)));
                    pos += 3;
                }
                Err(e) => {
                    assert!(left < 3 && e == Error::Truncated);
                    return;
                }
            },
            3 => {
                let n: usize = kani::any();
                match r.take(n) {
                    Ok(s) => {
                        assert!(n <= left);
                        assert!(is_input_at(s, data, pos, n));
                        pos += n;
                    }
                    Err(e) => {
                        assert!(n > left && e == Error::Truncated);
                        return;
                    }
                }
            }
            _ => {
                let width: usize = kani::any();
                let res = r.nested(width);
                if !(1..=3).contains(&width) {
                    assert!(res.err() == Some(Error::BadLength));
                    return;
                }
                if left < width {
                    assert!(res.err() == Some(Error::Truncated));
                    return;
                }
                let mut body = 0usize;
                for i in 0..width {
                    body = body << 8 | usize::from(data[pos + i]);
                }
                match res {
                    Ok(mut sub) => {
                        assert!(body <= left - width);
                        let Ok(s) = sub.take(body) else {
                            panic!("sub-reader shorter than its prefix");
                        };
                        assert!(is_input_at(s, data, pos + width, body));
                        assert!(sub.is_empty());
                        pos += width + body;
                    }
                    Err(e) => {
                        assert!(body > left - width && e == Error::Truncated);
                        return;
                    }
                }
            }
        }
        assert!(r.is_empty() == (pos == len));
    }
}

/// Buffer size in the nested `Writer` harness.
const WRITER_LEN: usize = 12;

/// Reads a big-endian prefix of `width` bytes at `at`.
fn prefix(buf: &[u8], at: usize, width: usize) -> usize {
    let mut v = 0usize;
    for i in 0..width {
        v = v << 8 | usize::from(buf[at + i]);
    }
    v
}

/// Writes `n` bytes and checks the result against the remaining room.
fn put(w: &mut Writer<'_>, cap: usize, fill: &[u8], n: usize) -> bool {
    let before = w.len();
    let res = w.bytes(&fill[..n]);
    if before + n <= cap {
        assert!(res.is_ok() && w.len() == before + n);
        true
    } else {
        assert!(res == Err(Error::BufferTooSmall) && w.len() == before);
        false
    }
}

/// Opens a prefix and checks the result against the width and the room.
fn open(w: &mut Writer<'_>, cap: usize, width: usize) -> Option<crate::bytes::Mark> {
    let before = w.len();
    let res = w.begin(width);
    match res {
        Ok(m) => {
            assert!((1..=3).contains(&width) && before + width <= cap);
            assert!(w.len() == before + width);
            Some(m)
        }
        Err(e) => {
            assert!(w.len() == before);
            if (1..=3).contains(&width) {
                assert!(e == Error::BufferTooSmall && before + width > cap);
            } else {
                assert!(e == Error::BadLength);
            }
            None
        }
    }
}

/// `begin`/`finish`, nested two deep with any widths, any body sizes and any
/// buffer up to `WRITER_LEN` bytes, never panic. Every successful `finish`
/// writes exactly the number of bytes written since its `begin`, and later
/// writes don't disturb earlier prefixes.
#[kani::proof]
#[kani::unwind(13)]
fn writer_prefixes_hold_their_lengths() {
    let mut buf = [0u8; WRITER_LEN];
    let fill: [u8; WRITER_LEN] = kani::any();
    let cap: usize = kani::any_where(|&c| c <= WRITER_LEN);
    let [a, b, c, d]: [usize; 4] = [
        kani::any_where(|&n| n <= WRITER_LEN),
        kani::any_where(|&n| n <= WRITER_LEN),
        kani::any_where(|&n| n <= WRITER_LEN),
        kani::any_where(|&n| n <= WRITER_LEN),
    ];
    let (ow, iw): (usize, usize) = (kani::any(), kani::any());
    let (outer_at, inner_at, end) = {
        let Some(out) = buf.get_mut(..cap) else {
            return;
        };
        let mut w = Writer::new(out);
        if !put(&mut w, cap, &fill, a) {
            return;
        }
        let outer_at = w.len();
        let Some(outer) = open(&mut w, cap, ow) else {
            return;
        };
        if !put(&mut w, cap, &fill, b) {
            return;
        }
        let inner_at = w.len();
        let Some(inner) = open(&mut w, cap, iw) else {
            return;
        };
        if !put(&mut w, cap, &fill, c) {
            return;
        }
        // Bodies here are at most 12 bytes, so every width fits them.
        assert!(w.finish(inner).is_ok());
        if !put(&mut w, cap, &fill, d) {
            return;
        }
        assert!(w.finish(outer).is_ok());
        (outer_at, inner_at, w.len())
    };
    assert!(prefix(&buf, inner_at, iw) == c);
    assert!(prefix(&buf, outer_at, ow) == end - outer_at - ow);
    assert!(end - outer_at - ow == b + iw + c + d);
}

/// Buffer size in the overflowing `Writer` harness: room for a body that
/// doesn't fit a one-byte prefix.
const OVERFLOW_LEN: usize = 260;

/// For each prefix width and every body of 0..=257 bytes: a body too long
/// for its prefix is refused with `BadLength` and leaves the zeroed prefix in
/// place; one that fits is written exactly.
#[kani::proof]
#[kani::unwind(5)]
fn writer_rejects_lengths_that_overflow_the_prefix() {
    // Widths are concrete: with a symbolic width CBMC needed over 8 GB.
    overflow_at_width(1);
    overflow_at_width(2);
    overflow_at_width(3);
}

fn overflow_at_width(width: usize) {
    let mut buf = [0u8; OVERFLOW_LEN];
    let body: usize = kani::any_where(|&n| n <= OVERFLOW_LEN - 3);
    let res = {
        let mut w = Writer::new(&mut buf);
        let Ok(m) = w.begin(width) else {
            panic!("begin failed with room to spare");
        };
        assert!(w.bytes(&[0xa5; OVERFLOW_LEN][..body]).is_ok());
        w.finish(m)
    };
    if width == 1 && body > 255 {
        assert!(res == Err(Error::BadLength));
        assert!(buf[0] == 0);
    } else {
        assert!(res.is_ok());
        assert!(prefix(&buf, 0, width) == body);
    }
}

/// Writes a hello of the given shape with symbolic contents: any random,
/// session id, server-name bytes and group code points.
fn write_hello(name_len: usize, group_count: usize, tls12: bool, out_len: usize) {
    let name: [u8; 254] = kani::any();
    let codes: [u16; 33] = kani::any();
    let groups = codes.map(NamedGroup);
    let mut out = [0u8; MAX_CLIENT_HELLO_LEN];
    let hello = ClientHello {
        server_name: &name[..name_len],
        groups: &groups[..group_count],
        random: kani::any(),
        session_id: kani::any(),
        allow_tls12: tls12,
    };
    let res = hello.write(&mut out[..out_len]);
    if group_count == 0 || group_count > 32 || name_len > 253 {
        assert!(res == Err(Error::BadLength));
        return;
    }
    // Header and fixed fields, SNI, groups, then the TLS 1.2 extras.
    let sni = if name_len == 0 { 0 } else { 9 + name_len };
    let need = 137 + sni + 2 * group_count + if tls12 { 29 } else { 0 };
    if out_len < need {
        assert!(res == Err(Error::BufferTooSmall));
        return;
    }
    assert!(res == Ok(need) && need <= MAX_CLIENT_HELLO_LEN);
    assert!(out[0] == 22);
    assert!(usize::from(u16::from_be_bytes([out[3], out[4]])) == need - 5);
    assert!(out[5] == 1 && prefix(&out, 6, 3) == need - 9);
}

/// `ClientHello::write` at its boundary shapes, for every random, session
/// id, server-name byte and group code point: the smallest and largest
/// hellos fit exactly with correct record and handshake lengths, one byte
/// less is `BufferTooSmall`, and out-of-range shapes are `BadLength`.
///
/// Shapes and buffer lengths are concrete here. Making them symbolic makes
/// every write offset symbolic, and CBMC ran out of memory (over 10 GB) even
/// at a 4-byte name and 2 groups; see `evidence/README.md`.
#[kani::proof]
#[kani::unwind(34)]
fn client_hello_write_boundary_shapes() {
    // Smallest: no SNI, one group, TLS 1.3 only (139 bytes).
    write_hello(0, 1, false, 139);
    write_hello(0, 1, false, 138);
    // Largest: 253-byte name, 32 groups, TLS 1.2 fallback (492 bytes).
    write_hello(253, 32, true, MAX_CLIENT_HELLO_LEN);
    write_hello(253, 32, true, 491);
    // Rejected shapes.
    write_hello(254, 1, false, MAX_CLIENT_HELLO_LEN);
    write_hello(0, 0, false, MAX_CLIENT_HELLO_LEN);
    write_hello(0, 33, false, MAX_CLIENT_HELLO_LEN);
}
