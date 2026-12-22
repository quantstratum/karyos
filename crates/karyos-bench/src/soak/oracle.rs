// SPDX-License-Identifier: Apache-2.0

//! Deterministic workload generator and receiver oracle for functional soak
//! runs (karyos#1470).

use std::fmt;

/// Byte length of the payload header (`sequence`, `length`, `checksum`).
pub const HEADER_BYTES: usize = 16;

/// Minimum payload length in bytes.
pub const MIN_PAYLOAD_BYTES: usize = HEADER_BYTES;

/// Maximum unfragmented payload length in bytes (below the default MTU payload).
pub const MAX_UNFRAGMENTED_BYTES: usize = 1200;

/// Minimum fragmented payload length in bytes (above the default MTU payload).
pub const MIN_FRAGMENTED_BYTES: usize = 1600;

/// Maximum fragmented payload length in bytes (fits within 64 KiB term limits).
pub const MAX_FRAGMENTED_BYTES: usize = 4096;

/// Salt mixed with the seed when choosing payload lengths.
const LENGTH_SALT: u64 = 0x9e37_79b9_7f4a_7c15;

/// Salt mixed with the seed when computing payload checksums.
const CHECKSUM_SALT: u64 = 0xbf58_476d_1ce4_e5b9;

/// Initial rolling digest value for an empty stream.
pub const INITIAL_DIGEST: u64 = 0xcbf2_9ce4_8422_2325;

/// SplitMix64 pseudorandom generator used for deterministic soak payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a generator seeded with `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Produces the next 64-bit pseudorandom word.
    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        // Modular arithmetic is the definition of SplitMix64 (SPEC.md §14).
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Deterministic payload length in bytes for `(seed, sequence)`.
///
/// Roughly 90 percent of messages stay below the default MTU and roughly 10
/// percent are fragmented across multiple frames.
#[must_use]
pub fn payload_length(seed: u64, sequence: u64) -> usize {
    let mut rng = SplitMix64::new(seed ^ sequence ^ LENGTH_SALT);
    let bucket = rng.next_u64() % 10;
    let pick = rng.next_u64();
    if bucket == 0 {
        let span = MAX_FRAGMENTED_BYTES - MIN_FRAGMENTED_BYTES + 1;
        let offset = usize::try_from(pick % (span as u64)).unwrap_or(0);
        MIN_FRAGMENTED_BYTES + offset
    } else {
        let span = MAX_UNFRAGMENTED_BYTES - MIN_PAYLOAD_BYTES + 1;
        let offset = usize::try_from(pick % (span as u64)).unwrap_or(0);
        MIN_PAYLOAD_BYTES + offset
    }
}

/// Whether a payload of `len` bytes exceeds the unfragmented ceiling.
#[must_use]
pub const fn is_fragmented(len: usize) -> bool {
    len > MAX_UNFRAGMENTED_BYTES
}

/// Computes the 32-bit checksum over the payload header metadata and body.
#[must_use]
pub fn compute_checksum(seed: u64, sequence: u64, length: u32, body: &[u8]) -> u32 {
    // Modular arithmetic is the definition of FNV-1a and SplitMix64 mixing.
    let mut hash = CHECKSUM_SALT ^ seed ^ sequence ^ u64::from(length);
    for &byte in body {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= hash >> 32;
    (hash & 0xffff_ffff) as u32
}

/// Advances a rolling stream digest with one verified message.
#[must_use]
pub fn advance_digest(digest: u64, sequence: u64, length: u32, checksum: u32) -> u64 {
    // Modular arithmetic is the definition of the rolling digest hash.
    let mixed =
        SplitMix64::new(digest ^ sequence ^ (u64::from(length) << 32) ^ u64::from(checksum))
            .next_u64();
    digest.rotate_left(13) ^ mixed
}

/// Writes the deterministic payload for `(seed, sequence)` into `buffer` and
/// returns its `(length, checksum)`.
#[must_use]
pub fn fill_payload(seed: u64, sequence: u64, buffer: &mut Vec<u8>) -> (u32, u32) {
    let total_len = payload_length(seed, sequence);
    buffer.clear();
    buffer.resize(total_len, 0);

    let length_u32 = u32::try_from(total_len).unwrap_or(u32::MAX);
    let mut rng = SplitMix64::new(seed ^ sequence);

    if let Some(body) = buffer.get_mut(HEADER_BYTES..) {
        let (chunks, rem) = body.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = rng.next_u64().to_le_bytes();
        }
        if !rem.is_empty() {
            let word = rng.next_u64().to_le_bytes();
            for (dst, &src) in rem.iter_mut().zip(word.iter()) {
                *dst = src;
            }
        }
    }

    let checksum = buffer
        .get(HEADER_BYTES..)
        .map_or(0, |body| compute_checksum(seed, sequence, length_u32, body));

    if let Some(header) = buffer.get_mut(..HEADER_BYTES) {
        let seq_bytes = sequence.to_le_bytes();
        let len_bytes = length_u32.to_le_bytes();
        let sum_bytes = checksum.to_le_bytes();
        for (dst, &src) in header.iter_mut().zip(
            seq_bytes
                .iter()
                .chain(len_bytes.iter())
                .chain(sum_bytes.iter()),
        ) {
            *dst = src;
        }
    }

    (length_u32, checksum)
}

/// Failure detected by the receiver oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleFailure {
    /// Payload shorter than the fixed header.
    TruncatedHeader {
        /// Actual payload length in bytes.
        actual: usize,
    },
    /// Sequence number jumped ahead of the expected next value.
    Gap {
        /// Expected sequence number.
        expected: u64,
        /// Observed sequence number.
        got: u64,
    },
    /// Immediate repeat of the previously verified sequence number.
    Duplicate {
        /// Expected sequence number.
        expected: u64,
        /// Observed sequence number.
        got: u64,
    },
    /// Sequence number moved backwards past the previous value.
    Reorder {
        /// Expected sequence number.
        expected: u64,
        /// Observed sequence number.
        got: u64,
    },
    /// Header length did not match the actual or regenerated payload length.
    LengthMismatch {
        /// Sequence number of the message.
        sequence: u64,
        /// Expected byte length.
        expected: usize,
        /// Declared header length.
        header_len: u32,
        /// Actual slice length.
        actual_len: usize,
    },
    /// Checksum did not match the regenerated value.
    ChecksumMismatch {
        /// Sequence number of the message.
        sequence: u64,
        /// Expected checksum.
        expected: u32,
        /// Observed checksum.
        got: u32,
    },
    /// Body byte differed from the regenerated payload.
    PayloadMismatch {
        /// Sequence number of the message.
        sequence: u64,
        /// First differing byte offset.
        offset: usize,
        /// Expected byte value.
        expected: u8,
        /// Observed byte value.
        got: u8,
    },
}

impl OracleFailure {
    /// Short machine readable verdict rule name.
    #[must_use]
    pub const fn rule(&self) -> &'static str {
        match self {
            Self::TruncatedHeader { .. } => "oracle_truncated",
            Self::Gap { .. } => "oracle_gap",
            Self::Duplicate { .. } => "oracle_duplicate",
            Self::Reorder { .. } => "oracle_reorder",
            Self::LengthMismatch { .. } => "oracle_length",
            Self::ChecksumMismatch { .. } => "oracle_checksum",
            Self::PayloadMismatch { .. } => "oracle_payload",
        }
    }
}

impl fmt::Display for OracleFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { actual } => {
                write!(
                    f,
                    "truncated header with {actual} bytes below {HEADER_BYTES}"
                )
            }
            Self::Gap { expected, got } => {
                write!(f, "sequence gap expected {expected} got {got}")
            }
            Self::Duplicate { expected, got } => {
                write!(f, "duplicate sequence expected {expected} got {got}")
            }
            Self::Reorder { expected, got } => {
                write!(f, "reordered sequence expected {expected} got {got}")
            }
            Self::LengthMismatch {
                sequence,
                expected,
                header_len,
                actual_len,
            } => {
                write!(
                    f,
                    "length mismatch at sequence {sequence} expected {expected} header {header_len} actual {actual_len}"
                )
            }
            Self::ChecksumMismatch {
                sequence,
                expected,
                got,
            } => {
                write!(
                    f,
                    "checksum mismatch at sequence {sequence} expected {expected:#010x} got {got:#010x}"
                )
            }
            Self::PayloadMismatch {
                sequence,
                offset,
                expected,
                got,
            } => {
                write!(
                    f,
                    "payload mismatch at sequence {sequence} offset {offset} expected {expected:#04x} got {got:#04x}"
                )
            }
        }
    }
}

/// Stateful receiver oracle that regenerates and verifies every payload.
#[derive(Debug, Clone)]
pub struct Oracle {
    seed: u64,
    next_sequence: u64,
    received: u64,
    bytes: u64,
    fragmented: u64,
    digest: u64,
    expected_buf: Vec<u8>,
}

impl Oracle {
    /// Creates an oracle for `seed` with a preallocated verification buffer.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            next_sequence: 0,
            received: 0,
            bytes: 0,
            fragmented: 0,
            digest: INITIAL_DIGEST,
            expected_buf: Vec::with_capacity(MAX_FRAGMENTED_BYTES),
        }
    }

    /// Number of verified messages.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Total verified payload bytes.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Number of verified fragmented messages.
    #[must_use]
    pub const fn fragmented(&self) -> u64 {
        self.fragmented
    }

    /// Rolling digest of all verified messages.
    #[must_use]
    pub const fn digest(&self) -> u64 {
        self.digest
    }

    /// Verifies one received payload against the regenerated expectation.
    ///
    /// # Errors
    ///
    /// Returns [`OracleFailure`] on any sequence, length, checksum or byte
    /// mismatch.
    pub fn verify(&mut self, payload: &[u8]) -> Result<(), OracleFailure> {
        let Some(header) = payload.get(..HEADER_BYTES) else {
            return Err(OracleFailure::TruncatedHeader {
                actual: payload.len(),
            });
        };

        let seq = read_u64_le(header, 0);
        let header_len = read_u32_le(header, 8);
        let got_checksum = read_u32_le(header, 12);

        if seq > self.next_sequence {
            return Err(OracleFailure::Gap {
                expected: self.next_sequence,
                got: seq,
            });
        }
        if seq < self.next_sequence {
            if self.next_sequence.checked_sub(1) == Some(seq) {
                return Err(OracleFailure::Duplicate {
                    expected: self.next_sequence,
                    got: seq,
                });
            }
            return Err(OracleFailure::Reorder {
                expected: self.next_sequence,
                got: seq,
            });
        }

        let (expected_len_u32, expected_checksum) =
            fill_payload(self.seed, seq, &mut self.expected_buf);
        let expected_len = self.expected_buf.len();

        if payload.len() != expected_len || header_len != expected_len_u32 {
            return Err(OracleFailure::LengthMismatch {
                sequence: seq,
                expected: expected_len,
                header_len,
                actual_len: payload.len(),
            });
        }

        if got_checksum != expected_checksum {
            return Err(OracleFailure::ChecksumMismatch {
                sequence: seq,
                expected: expected_checksum,
                got: got_checksum,
            });
        }

        if payload != self.expected_buf.as_slice() {
            for (offset, (&exp, &got)) in self.expected_buf.iter().zip(payload.iter()).enumerate() {
                if exp != got {
                    return Err(OracleFailure::PayloadMismatch {
                        sequence: seq,
                        offset,
                        expected: exp,
                        got,
                    });
                }
            }
        }

        self.next_sequence = self.next_sequence.saturating_add(1);
        self.received = self.received.saturating_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(payload.len()).unwrap_or(u64::MAX));
        if is_fragmented(payload.len()) {
            self.fragmented = self.fragmented.saturating_add(1);
        }
        self.digest = advance_digest(self.digest, seq, expected_len_u32, expected_checksum);
        Ok(())
    }
}

/// Reads a little-endian `u64` from `bytes` at `offset`, returning 0 if short.
#[inline]
fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    bytes
        .get(offset..offset + 8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .map_or(0, u64::from_le_bytes)
}

/// Reads a little-endian `u32` from `bytes` at `offset`, returning 0 if short.
#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .map_or(0, u32::from_le_bytes)
}
