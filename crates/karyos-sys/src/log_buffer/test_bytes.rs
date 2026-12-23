// SPDX-License-Identifier: Apache-2.0

//! Payload patterns of the log buffer tests.
//!
//! Every pattern is a function of the low byte of the index, so it repeats
//! every 256 bytes. Building one period and copying it gives the same bytes
//! as mapping every index, and under Miri, which interprets each mapped
//! byte, it costs a small fraction of it: the mapping was most of the run
//! time of the tests with large messages (karyos#1518).

/// Bytes after which a pattern repeats.
const PERIOD: usize = 256;

/// `len` bytes where byte `i` is `byte(i as u8)`.
pub(super) fn pattern(len: usize, byte: impl Fn(u8) -> u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    out.extend((0..=u8::MAX).take(len).map(byte));
    // The length is a whole number of periods until the last copy.
    while out.len() < len {
        let more = (len - out.len()).min(out.len());
        out.extend_from_within(..more);
    }
    out
}

#[test]
fn a_pattern_equals_the_byte_by_byte_one() {
    for len in [0, 1, 255, PERIOD, 257, 2 * PERIOD, 700, 4 * PERIOD + 1] {
        let expected: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31) ^ 5).collect();
        assert_eq!(
            pattern(len, |i| i.wrapping_mul(31) ^ 5),
            expected,
            "length {len}"
        );
    }
}
