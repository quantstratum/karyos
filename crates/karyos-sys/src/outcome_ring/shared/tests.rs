// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use super::*;
use crate::outcome_ring::ring_words;

/// O-1's binding: `H = 3`, `C_m = 4`, `max_receivers = 2`, one lane.
const O1: SharedBinding = SharedBinding {
    messages: 4,
    ranges: 3,
    guard_index: 5,
    epoch: 7 + 1,
    handles: 3,
};

fn ring(binding: &SharedBinding) -> Vec<AtomicU64> {
    let capacity = usize::try_from(binding.capacity().unwrap()).unwrap();
    (0..ring_words(capacity).unwrap())
        .map(|_| AtomicU64::new(0))
        .collect()
}

fn words(ring: &[AtomicU64]) -> Vec<u64> {
    ring.iter()
        .take(HEADER_WORDS)
        .map(|word| word.load(Ordering::Relaxed))
        .collect()
}

fn le_bytes(words: &[u64]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// ADR-0092 O-1: the header of a version 4 ring (3 until ADR-0141). The vector's epoch is 7;
/// a ring's epoch is open (even), so the header test writes 7 directly and
/// the binding check is exercised with the open epoch 8.
#[test]
fn o1_the_header_of_a_version_4_ring() {
    let binding = SharedBinding { epoch: 7, ..O1 };
    let ring = ring(&O1);
    init(&ring, &binding).unwrap();
    let header = words(&ring);
    assert_eq!(header, [4, 18, 4, 3, 5, 7, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0]);
    let expected: Vec<u8> = "04 00 00 00 00 00 00 00 12 00 00 00 00 00 00 00 \
        04 00 00 00 00 00 00 00 03 00 00 00 00 00 00 00 \
        05 00 00 00 00 00 00 00 07 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
        03 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
        .split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect();
    assert_eq!(le_bytes(&header), expected);
    // The client's check: an open epoch binds, the slot count must match.
    let ring = self::ring(&O1);
    init(&ring, &O1).unwrap();
    assert_eq!(binding_of(&ring), Ok(O1));
    ring[CAPACITY].store(17, Ordering::Relaxed);
    assert_eq!(binding_of(&ring), Err(OutcomeError::Layout));
}

fn binding_of(ring: &[AtomicU64]) -> Result<SharedBinding, OutcomeError> {
    super::binding(&ring, 8)
}

/// ADR-0092 O-2: word 1 of the `OutcomesLost` record naming slot 1.
#[test]
fn o2_the_outcomes_lost_word_names_its_slot() {
    assert_eq!(lost_word1(1), Some(0x0000_0002_0000_0013));
    assert_eq!(
        lost_word1(1).unwrap().to_le_bytes(),
        [0x13, 0, 0, 0, 0x02, 0, 0, 0]
    );
    assert_eq!(lost_fields(1).unwrap()[6], LOST_UNKNOWN);
    assert_eq!(lost_word1(MAX_HANDLES), None);
}

fn message(start: u64) -> Record {
    Record {
        kind: Kind::Submitted,
        lane: 0,
        receiver: 0,
        incarnation: 1,
        start,
        end: start + 64,
        epoch: 8,
        reason: 0,
        lost: 0,
    }
}

/// A writer over O-1's ring with every slot attached, `written` records
/// already written, and each cell at its count of `counts`.
fn writer_at(
    written: u64,
    counts: [u64; 3],
) -> (SharedOutcomeWriter, Vec<AtomicU64>, [AtomicU64; 3]) {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    for sequence in 1..=written {
        // Each cell moves on to its target count and stays there, so the
        // counts are monotonic and the setup never faults.
        for (cell, count) in cells.iter().zip(counts) {
            cell.store((sequence - 1).min(count), Ordering::Relaxed);
        }
        let refs = [&cells[0], &cells[1], &cells[2]];
        assert_eq!(
            writer.produce(&ring, &refs, message(sequence * 64)),
            Ok(SharedProduced::Written(sequence))
        );
    }
    (writer, ring, cells)
}

/// The kind and handle field of record `sequence`.
fn kind_and_handle(ring: &[AtomicU64], sequence: u64) -> (u64, u64) {
    let base = slot_base(18, sequence).unwrap();
    assert_eq!(ring[base].load(Ordering::Relaxed), sequence);
    let word1 = ring[base + 1].load(Ordering::Relaxed);
    (word1 & 0xFF, word1 >> 32)
}

/// ADR-0092 O-3a: unread 14 is below 15, so record 19 is written.
#[test]
fn o3a_a_record_with_room_is_written() {
    let (mut writer, ring, cells) = writer_at(18, [10, 4, 12]);
    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(0)),
        Ok(SharedProduced::Written(19))
    );
    assert!(!(0..3).any(|slot| writer.faulted(slot)));
}

/// ADR-0092 O-3b: no room at 15 unread; slot 1 is faulted with record 20,
/// and the pending record is 21 against the new minimum 10.
#[test]
fn o3b_the_handle_at_the_minimum_is_faulted_first() {
    let (mut writer, ring, cells) = writer_at(19, [10, 4, 12]);
    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(0)),
        Ok(SharedProduced::Written(21))
    );
    assert_eq!(kind_and_handle(&ring, 20), (19, 2));
    assert_eq!(kind_and_handle(&ring, 21), (1, 0));
    assert_eq!(
        (writer.faulted(0), writer.faulted(1), writer.faulted(2)),
        (false, true, false)
    );
}

/// ADR-0092 O-3c: a tie at the minimum faults both, in slot order (records
/// 20 and 21), and the pending record is 22.
#[test]
fn o3c_a_tie_at_the_minimum_faults_every_tied_handle() {
    let (mut writer, ring, cells) = writer_at(19, [4, 4, 12]);
    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(0)),
        Ok(SharedProduced::Written(22))
    );
    assert_eq!(kind_and_handle(&ring, 20), (19, 1));
    assert_eq!(kind_and_handle(&ring, 21), (19, 2));
    assert_eq!(kind_and_handle(&ring, 22), (1, 0));
}

/// An invalid consumed count faults its handle at once; with no handle
/// left a record is counted, not written; a slot is never reused.
#[test]
fn invalid_counts_detach_and_slot_reuse() {
    let (mut writer, ring, cells) = writer_at(2, [2, 2, 2]);
    cells[0].store(9, Ordering::Relaxed);
    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(0)),
        Ok(SharedProduced::Written(4))
    );
    assert_eq!(kind_and_handle(&ring, 3), (19, 1));
    writer.detach(1);
    writer.detach(2);
    assert_eq!(
        writer.produce(&ring, &refs, message(0)),
        Ok(SharedProduced::Unread)
    );
    assert_eq!(writer.unread(), 1);
    assert_eq!(writer.attach(1), Err(OutcomeError::Layout));
    let lost = Record {
        kind: Kind::OutcomesLost,
        ..message(0)
    };
    assert_eq!(
        writer.produce(&ring, &refs, lost),
        Err(OutcomeError::Layout)
    );
}

/// A lapped walker abandons every live handle, in slot order, at a full
/// ring: each `OutcomesLost` record fits the extra `H`; a detached handle
/// is left alone.
#[test]
fn abandon_faults_every_live_handle_within_the_extra_room() {
    let (mut writer, ring, cells) = writer_at(19, [4, 4, 4]);
    let refs = [&cells[0], &cells[1], &cells[2]];
    writer.detach(2);
    // 15 unread against the minimum 4: no ordinary room left.
    writer.abandon(&ring).unwrap();
    assert_eq!(kind_and_handle(&ring, 20), (19, 1));
    assert_eq!(kind_and_handle(&ring, 21), (19, 2));
    assert_eq!(
        (writer.faulted(0), writer.faulted(1), writer.faulted(2)),
        (true, true, false)
    );
    assert_eq!(
        writer.produce(&ring, &refs, message(0)),
        Ok(SharedProduced::Unread)
    );
}

fn write_record(ring: &[AtomicU64], sequence: u64, word1: u64, start: u64) {
    let fields = [
        word1,
        1,
        start,
        start + 64,
        8,
        0,
        if word1 & 0xFF == 19 { LOST_UNKNOWN } else { 0 },
    ];
    assert!(write_shared(
        ring,
        18,
        sequence,
        fields,
        ReuseSteps::default()
    ));
}

fn delivered(reader: &mut SharedOutcomeReader, ring: &[AtomicU64]) -> Vec<u64> {
    let cell = AtomicU64::new(0);
    let mut out = Vec::new();
    let _ = reader
        .poll(&ring, &cell, 16, |sequence, record| {
            if matches!(record, SharedRecord::Delivered(_)) {
                out.push(sequence);
            }
        })
        .unwrap();
    out
}

/// ADR-0092 O-4: A (slot 0) reserved lane 0 starts 0 and 128, B (slot 1)
/// start 64; records 1 `Submitted` 0, 2 `Submitted` 64, 3 `Aborted` 128,
/// 4 `Range`, 5 `OutcomesLost` naming slot 1, 6 `Ended`.
#[test]
fn o4_each_handle_delivers_its_own_records() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    write_record(&ring, 1, 1, 0);
    write_record(&ring, 2, 1, 64);
    write_record(&ring, 3, 5, 128);
    write_record(&ring, 4, 16, 0);
    write_record(&ring, 5, 19 | (2 << 32), 0);
    write_record(&ring, 6, 18, 0);
    let mut a = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert!(a.reserve(0, 0) && a.reserve(0, 128));
    let mut b = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    assert!(b.reserve(0, 64));
    assert_eq!(delivered(&mut a, &ring), [1, 3, 4, 6]);
    assert_eq!((a.outstanding(), a.ended()), (0, false));
    assert_eq!(delivered(&mut b, &ring), [2, 4, 5]);
    assert!(b.ended());
}

/// The quota bounds a handle's reserved set; an `OutcomesLost` record
/// naming no slot, or a handle field on another kind, is corrupt.
#[test]
fn the_quota_and_corrupt_handle_fields() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 2, 0).unwrap();
    for start in 0..4 {
        assert!(reader.reserve(0, start));
    }
    assert!(!reader.reserve(0, 4));
    assert_eq!(
        SharedOutcomeReader::attach(&ring.as_slice(), 1, 3, 0).err(),
        Some(OutcomeError::Layout)
    );
    write_record(&ring, 1, 19 | (4 << 32), 0);
    let cell = AtomicU64::new(0);
    assert_eq!(
        reader.poll(&ring.as_slice(), &cell, 4, |_, _| {}),
        Err(OutcomeError::Corrupt { sequence: 1 })
    );
    let ring = self::ring(&O1);
    init(&ring, &O1).unwrap();
    write_record(&ring, 1, 1 | (1 << 32), 0);
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert_eq!(
        reader.poll(&ring.as_slice(), &cell, 4, |_, _| {}),
        Err(OutcomeError::Corrupt { sequence: 1 })
    );
}

/// rev-claude's case on #1105: the other handles run a full ring past a
/// faulted handle that has not polled. Its `OutcomesLost` record is written
/// over, and its poll still ends cleanly, as at that record (lost count
/// unknown), never `Corrupt`; a head that is not a later round of the
/// expected sequence stays corrupt.
#[test]
fn a_faulted_handle_lapped_by_the_others_ends_cleanly() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    // Slot 1 never polls; slots 0 and 2 read every record at once. Two full
    // rings of records: slot 1 is faulted after 15, then lapped.
    for _ in 0..36 {
        let refs = [&cells[0], &cells[1], &cells[2]];
        let _ = writer.produce(&ring, &refs, message(0)).unwrap();
        let written = writer.written();
        cells[0].store(written, Ordering::Relaxed);
        cells[2].store(written, Ordering::Relaxed);
    }
    assert!(writer.faulted(1) && !writer.faulted(0) && !writer.faulted(2));
    assert!(
        writer.written() > 16 + 18,
        "slot 1's OutcomesLost was overwritten"
    );
    let mut lapped = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    let mut seen = Vec::new();
    let read = lapped
        .poll(&ring.as_slice(), &cells[1], 64, |sequence, record| {
            seen.push((sequence, record));
        })
        .unwrap();
    assert_eq!(read, 1);
    assert!(lapped.ended());
    let [(_, SharedRecord::Delivered(end))] = seen.as_slice() else {
        panic!("one delivered end: {seen:?}");
    };
    assert_eq!((end.kind, end.lost), (Kind::OutcomesLost, LOST_UNKNOWN));
    // A head that is no later round of the expected sequence is corrupt.
    let ring = self::ring(&O1);
    init(&ring, &O1).unwrap();
    // Sequence 4's slot holds 7: neither pending (0) nor a later round.
    ring[slot_base(18, 4).unwrap()].store(7, Ordering::Relaxed);
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 3).unwrap();
    let cell = AtomicU64::new(0);
    assert_eq!(
        reader.poll(&ring.as_slice(), &cell, 4, |_, _| {}),
        Err(OutcomeError::Corrupt { sequence: 4 })
    );
}

/// karyos#1102 review of #1153: a slot attached for a handle whose setup
/// then failed is taken back, and the next handle gets it; a detached or
/// never attached slot is not.
#[test]
fn a_slot_never_issued_is_taken_back() {
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    assert!(writer.revoke(0));
    assert_eq!(writer.attach(0), Ok(0));
    writer.detach(0);
    assert!(!writer.revoke(0));
    assert_eq!(writer.attach(0), Err(OutcomeError::Layout));
    assert!(!writer.revoke(1));
}

/// Sentinel payload used to distinguish an intentional user-callback unwind
/// from an incidental panic.
struct HandlerPanic;

#[test]
fn shared_panic_control_owned_reserved_pair_redelivers_after_unwind() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];

    let first = Record {
        kind: Kind::Submitted,
        lane: 1,
        receiver: 0,
        incarnation: 7,
        start: 128,
        end: 192,
        epoch: 8,
        reason: 0,
        lost: 0,
    };
    let second = Record {
        kind: Kind::Rejected,
        lane: 0,
        receiver: 0,
        incarnation: 7,
        start: 256,
        end: 320,
        epoch: 8,
        reason: 3,
        lost: 0,
    };
    assert_eq!(
        writer.produce(&ring, &refs, first),
        Ok(SharedProduced::Written(1))
    );
    assert_eq!(
        writer.produce(&ring, &refs, second),
        Ok(SharedProduced::Written(2))
    );

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 2, 0, 0).unwrap();
    assert!(reader.reserve(1, 128));
    assert!(reader.reserve(0, 256));
    assert_eq!(reader.outstanding(), 2);

    let mut first_seen = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring.as_slice(), &cells[0], 2, |sequence, outcome| {
            first_seen.push((sequence, outcome));
            std::panic::panic_any(HandlerPanic);
        })
    }));
    let payload = caught.expect_err("user callback must unwind");
    assert!(
        payload.is::<HandlerPanic>(),
        "caught panic must be the intentional HandlerPanic sentinel"
    );
    assert_eq!(first_seen, [(1, SharedRecord::Delivered(first))]);

    let post_consumed = cells[0].load(Ordering::Acquire);
    let post_outstanding = reader.outstanding();
    let post_ended = reader.ended();

    let mut redelivered = Vec::new();
    let retry_count = reader
        .poll(&ring.as_slice(), &cells[0], 1, |sequence, outcome| {
            redelivered.push((sequence, outcome));
        })
        .unwrap();

    assert_eq!(post_consumed, 0, "record must not be consumed on unwind");
    assert!(!post_ended, "reader must not end on non-terminal unwind");
    assert_eq!(
        (post_outstanding, retry_count, redelivered.as_slice()),
        (2, 1, &[(1, SharedRecord::Delivered(first))][..]),
        "unwinding must keep reservation intact and redeliver the exact record once"
    );
    assert_eq!(cells[0].load(Ordering::Acquire), 1);
    assert_eq!(reader.outstanding(), 1);
    assert!(!reader.ended());

    let mut next_seen = Vec::new();
    let next_count = reader
        .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            next_seen.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(next_count, 1);
    assert_eq!(next_seen, [(2, SharedRecord::Delivered(second))]);
    assert_eq!(cells[0].load(Ordering::Acquire), 2);
    assert_eq!(reader.outstanding(), 0);
    assert!(!reader.ended());

    let mut after = Vec::new();
    let after_count = reader
        .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            after.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(after_count, 0);
    assert!(after.is_empty());
}

#[test]
fn shared_panic_control_own_outcomes_lost_redelivers_after_unwind() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];

    let first = message(64);
    assert_eq!(
        writer.produce(&ring, &refs, first),
        Ok(SharedProduced::Written(1))
    );

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert!(reader.reserve(0, 64));
    let mut initial = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
                initial.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(initial, [(1, SharedRecord::Delivered(first))]);
    assert_eq!(cells[0].load(Ordering::Acquire), 1);
    assert!(!reader.ended());

    writer.abandon(&ring).unwrap();
    assert!(writer.faulted(0));

    let expected_lost = Record {
        kind: Kind::OutcomesLost,
        lane: 0,
        receiver: 0,
        incarnation: 0,
        start: 0,
        end: 0,
        epoch: 0,
        reason: 0,
        lost: LOST_UNKNOWN,
    };

    let mut first_seen = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            first_seen.push((sequence, outcome));
            std::panic::panic_any(HandlerPanic);
        })
    }));
    let payload = caught.expect_err("user callback must unwind");
    assert!(
        payload.is::<HandlerPanic>(),
        "caught panic must be the intentional HandlerPanic sentinel"
    );
    assert_eq!(first_seen, [(2, SharedRecord::Delivered(expected_lost))]);

    let post_consumed = cells[0].load(Ordering::Acquire);
    let post_ended = reader.ended();

    let mut redelivered = Vec::new();
    let retry_count = reader
        .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            redelivered.push((sequence, outcome));
        })
        .unwrap();

    assert_eq!(
        post_consumed, 1,
        "own OutcomesLost must not be consumed on unwind"
    );
    assert_eq!(
        (post_ended, retry_count, redelivered.as_slice()),
        (false, 1, &[(2, SharedRecord::Delivered(expected_lost))][..]),
        "unwinding on own OutcomesLost must keep reader unended and redeliver once"
    );
    assert_eq!(cells[0].load(Ordering::Acquire), 2);
    assert!(reader.ended());

    let mut after = Vec::new();
    let after_count = reader
        .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            after.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(after_count, 0);
    assert!(after.is_empty());
}

#[test]
fn shared_panic_control_lapped_terminal_redelivers_after_unwind() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    for _ in 0..36 {
        let refs = [&cells[0], &cells[1], &cells[2]];
        let _ = writer.produce(&ring, &refs, message(0)).unwrap();
        let written = writer.written();
        cells[0].store(written, Ordering::Release);
        cells[2].store(written, Ordering::Release);
    }
    assert!(writer.faulted(1) && !writer.faulted(0) && !writer.faulted(2));
    assert!(
        writer.written() > 16 + 18,
        "slot 1's OutcomesLost must be overwritten by later rounds"
    );

    let expected_lost = lapped_end();
    let mut lapped = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();

    let mut first_seen = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lapped.poll(&ring.as_slice(), &cells[1], 64, |sequence, outcome| {
            first_seen.push((sequence, outcome));
            std::panic::panic_any(HandlerPanic);
        })
    }));
    let payload = caught.expect_err("user callback must unwind");
    assert!(
        payload.is::<HandlerPanic>(),
        "caught panic must be the intentional HandlerPanic sentinel"
    );
    assert_eq!(first_seen, [(1, SharedRecord::Delivered(expected_lost))]);

    let post_consumed = cells[1].load(Ordering::Acquire);
    let post_ended = lapped.ended();

    let mut redelivered = Vec::new();
    let retry_count = lapped
        .poll(&ring.as_slice(), &cells[1], 64, |sequence, outcome| {
            redelivered.push((sequence, outcome));
        })
        .unwrap();

    assert_eq!(
        post_consumed, 0,
        "lapped terminal record must not advance consumed on unwind"
    );
    assert_eq!(
        (post_ended, retry_count, redelivered.as_slice()),
        (false, 1, &[(1, SharedRecord::Delivered(expected_lost))][..]),
        "unwinding on lapped terminal must keep reader unended and redeliver once"
    );
    assert!(lapped.ended());

    let mut after = Vec::new();
    let after_count = lapped
        .poll(&ring.as_slice(), &cells[1], 64, |sequence, outcome| {
            after.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(after_count, 0);
    assert!(after.is_empty());
}

#[test]
fn shared_panic_control_non_owner_skipped_redelivers_after_unwind() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    assert_eq!(writer.attach(1), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];

    let other = message(64);
    let owned = message(128);
    assert_eq!(
        writer.produce(&ring, &refs, other),
        Ok(SharedProduced::Written(1))
    );
    assert_eq!(
        writer.produce(&ring, &refs, owned),
        Ok(SharedProduced::Written(2))
    );

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert!(reader.reserve(0, 128));
    assert_eq!(reader.outstanding(), 1);

    let mut first_seen = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring.as_slice(), &cells[0], 2, |sequence, outcome| {
            first_seen.push((sequence, outcome));
            std::panic::panic_any(HandlerPanic);
        })
    }));
    let payload = caught.expect_err("user callback must unwind");
    assert!(
        payload.is::<HandlerPanic>(),
        "caught panic must be the intentional HandlerPanic sentinel"
    );
    assert_eq!(first_seen, [(1, SharedRecord::Skipped)]);
    assert_eq!(cells[0].load(Ordering::Acquire), 0);
    assert_eq!(reader.outstanding(), 1);
    assert!(!reader.ended());

    let mut retry_seen = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 1, |sequence, outcome| {
                retry_seen.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(retry_seen, [(1, SharedRecord::Skipped)]);
    assert_eq!(cells[0].load(Ordering::Acquire), 1);
    assert_eq!(reader.outstanding(), 1);
    assert!(!reader.ended());

    let mut next_seen = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
                next_seen.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(next_seen, [(2, SharedRecord::Delivered(owned))]);
    assert_eq!(cells[0].load(Ordering::Acquire), 2);
    assert_eq!(reader.outstanding(), 0);
    assert!(!reader.ended());
}

#[test]
fn shared_panic_control_non_owner_filtering_and_limit_positive() {
    let binding = SharedBinding {
        messages: 1,
        ranges: 1,
        guard_index: 5,
        epoch: 8,
        handles: 2,
    };
    let ring = ring(&binding);
    init(&ring, &binding).unwrap();
    let mut writer = SharedOutcomeWriter::new(&binding).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    assert_eq!(writer.attach(1), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1]];

    let other_msg = message(64);
    let owned_first = message(128);
    let range_rec = Record {
        kind: Kind::Range,
        lane: 0,
        receiver: 1,
        incarnation: 1,
        start: 0,
        end: 192,
        epoch: 8,
        reason: 2,
        lost: 0,
    };
    assert_eq!(
        writer.produce(&ring, &refs, other_msg),
        Ok(SharedProduced::Written(1))
    );
    assert_eq!(
        writer.produce(&ring, &refs, owned_first),
        Ok(SharedProduced::Written(2))
    );
    assert_eq!(
        writer.produce(&ring, &refs, range_rec),
        Ok(SharedProduced::Written(3))
    );

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert!(reader.reserve(0, 128));

    // Limit 2 stops after seq 2, leaving seq 3 unread.
    let mut batch1 = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 2, |sequence, outcome| {
                batch1.push((sequence, outcome));
            })
            .unwrap(),
        2
    );
    assert_eq!(
        batch1,
        [
            (1, SharedRecord::Skipped),
            (2, SharedRecord::Delivered(owned_first)),
        ]
    );
    assert_eq!(cells[0].load(Ordering::Acquire), 2);
    assert_eq!(reader.outstanding(), 0);
    assert!(!reader.ended());

    // Limit 1 reads the range record at seq 3.
    let mut batch2 = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 1, |sequence, outcome| {
                batch2.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(batch2, [(3, SharedRecord::Delivered(range_rec))]);
    assert_eq!(cells[0].load(Ordering::Acquire), 3);

    // Slot 1 still sits at 0 (3 unread == ordinary_bound), so the next produce
    // faults slot 1 at seq 4 and writes the new record at seq 5.
    let owned_second = message(192);
    assert_eq!(
        writer.produce(&ring, &refs, owned_second),
        Ok(SharedProduced::Written(5))
    );
    assert!(!writer.faulted(0) && writer.faulted(1));
    assert!(reader.reserve(0, 192));

    // Limit 1 skips slot 1's OutcomesLost at seq 4 without ending slot 0.
    let mut batch3 = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 1, |sequence, outcome| {
                batch3.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(batch3, [(4, SharedRecord::Skipped)]);
    assert_eq!(cells[0].load(Ordering::Acquire), 4);
    assert_eq!(reader.outstanding(), 1);
    assert!(!reader.ended());

    // Next poll delivers seq 5 and releases the reservation.
    let mut batch4 = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
                batch4.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(batch4, [(5, SharedRecord::Delivered(owned_second))]);
    assert_eq!(cells[0].load(Ordering::Acquire), 5);
    assert_eq!(reader.outstanding(), 0);
    assert!(!reader.ended());
}

#[test]
fn shared_panic_control_successful_callback_positive_owned_and_own_lost() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];

    let owned = Record {
        kind: Kind::Submitted,
        lane: 1,
        receiver: 0,
        incarnation: 9,
        start: 256,
        end: 320,
        epoch: 8,
        reason: 0,
        lost: 0,
    };
    let range_rec = Record {
        kind: Kind::Ended,
        lane: 0,
        receiver: 0,
        incarnation: 9,
        start: 0,
        end: 320,
        epoch: 8,
        reason: 1,
        lost: 0,
    };
    assert_eq!(
        writer.produce(&ring, &refs, owned),
        Ok(SharedProduced::Written(1))
    );
    assert_eq!(
        writer.produce(&ring, &refs, range_rec),
        Ok(SharedProduced::Written(2))
    );
    writer.abandon(&ring).unwrap();

    let expected_lost = Record {
        kind: Kind::OutcomesLost,
        lane: 0,
        receiver: 0,
        incarnation: 0,
        start: 0,
        end: 0,
        epoch: 0,
        reason: 0,
        lost: LOST_UNKNOWN,
    };

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 2, 0, 0).unwrap();
    assert!(reader.reserve(1, 256));
    assert_eq!(reader.outstanding(), 1);

    let mut seen = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 8, |sequence, outcome| {
                seen.push((sequence, outcome));
            })
            .unwrap(),
        3
    );
    assert_eq!(
        seen,
        [
            (1, SharedRecord::Delivered(owned)),
            (2, SharedRecord::Delivered(range_rec)),
            (3, SharedRecord::Delivered(expected_lost)),
        ]
    );
    assert_eq!(cells[0].load(Ordering::Acquire), 3);
    assert_eq!(reader.outstanding(), 0);
    assert!(reader.ended());

    let mut after = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 8, |sequence, outcome| {
                after.push((sequence, outcome));
            })
            .unwrap(),
        0
    );
    assert!(after.is_empty());
}

#[test]
fn shared_panic_control_successful_callback_positive_lapped_terminal() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    for _ in 0..36 {
        let refs = [&cells[0], &cells[1], &cells[2]];
        let _ = writer.produce(&ring, &refs, message(0)).unwrap();
        let written = writer.written();
        cells[0].store(written, Ordering::Release);
        cells[2].store(written, Ordering::Release);
    }
    assert!(writer.faulted(1) && !writer.faulted(0) && !writer.faulted(2));

    let mut lapped = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    let mut seen = Vec::new();
    assert_eq!(
        lapped
            .poll(&ring.as_slice(), &cells[1], 64, |sequence, outcome| {
                seen.push((sequence, outcome));
            })
            .unwrap(),
        1
    );
    assert_eq!(seen, [(1, SharedRecord::Delivered(lapped_end()))]);
    assert!(lapped.ended());

    let mut after = Vec::new();
    assert_eq!(
        lapped
            .poll(&ring.as_slice(), &cells[1], 64, |sequence, outcome| {
                after.push((sequence, outcome));
            })
            .unwrap(),
        0
    );
    assert!(after.is_empty());
}

#[test]
fn shared_panic_control_mid_batch_unwind_commits_prior_and_redelivers_failed() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];

    let first = Record {
        kind: Kind::Submitted,
        lane: 0,
        receiver: 0,
        incarnation: 11,
        start: 64,
        end: 128,
        epoch: 8,
        reason: 0,
        lost: 0,
    };
    let second = Record {
        kind: Kind::Rejected,
        lane: 1,
        receiver: 0,
        incarnation: 11,
        start: 192,
        end: 256,
        epoch: 8,
        reason: 4,
        lost: 0,
    };
    assert_eq!(
        writer.produce(&ring, &refs, first),
        Ok(SharedProduced::Written(1))
    );
    assert_eq!(
        writer.produce(&ring, &refs, second),
        Ok(SharedProduced::Written(2))
    );
    writer.abandon(&ring).unwrap();

    let expected_lost = Record {
        kind: Kind::OutcomesLost,
        lane: 0,
        receiver: 0,
        incarnation: 0,
        start: 0,
        end: 0,
        epoch: 0,
        reason: 0,
        lost: LOST_UNKNOWN,
    };

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 2, 0, 0).unwrap();
    assert!(reader.reserve(0, 64));
    assert!(reader.reserve(1, 192));
    assert_eq!(reader.outstanding(), 2);

    let mut first_batch = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            first_batch.push((sequence, outcome));
            if sequence == 2 {
                std::panic::panic_any(HandlerPanic);
            }
        })
    }));
    let payload = caught.expect_err("second callback must unwind");
    assert!(
        payload.is::<HandlerPanic>(),
        "caught panic must be the intentional HandlerPanic sentinel"
    );
    assert_eq!(
        first_batch,
        [
            (1, SharedRecord::Delivered(first)),
            (2, SharedRecord::Delivered(second)),
        ]
    );
    assert_eq!(cells[0].load(Ordering::Acquire), 1);
    assert_eq!(reader.outstanding(), 1);
    assert!(!reader.ended());

    let mut retry_batch = Vec::new();
    let retry_count = reader
        .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            retry_batch.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(retry_count, 2);
    assert_eq!(
        retry_batch,
        [
            (2, SharedRecord::Delivered(second)),
            (3, SharedRecord::Delivered(expected_lost)),
        ]
    );
    assert_eq!(cells[0].load(Ordering::Acquire), 3);
    assert_eq!(reader.outstanding(), 0);
    assert!(reader.ended());

    let mut after = Vec::new();
    assert_eq!(
        reader
            .poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
                after.push((sequence, outcome));
            })
            .unwrap(),
        0
    );
    assert!(after.is_empty());
}

#[test]
fn shared_panic_control_owned_reserved_unwind_then_fault_and_wrap_delivers_lapped_terminal() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];

    let first = Record {
        kind: Kind::Submitted,
        lane: 0,
        receiver: 0,
        incarnation: 7,
        start: 64,
        end: 128,
        epoch: 8,
        reason: 0,
        lost: 0,
    };
    assert_eq!(
        writer.produce(&ring, &refs, first),
        Ok(SharedProduced::Written(1))
    );

    let mut reader0 = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    let mut reader1 = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    let mut reader2 = SharedOutcomeReader::attach(&ring.as_slice(), 1, 2, 0).unwrap();
    assert!(reader0.reserve(0, 64));
    assert_eq!(reader0.outstanding(), 1);

    // Slot 0 unwinds on its first owned reserved delivery at sequence 1.
    let mut first_seen = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader0.poll(&ring.as_slice(), &cells[0], 4, |sequence, outcome| {
            first_seen.push((sequence, outcome));
            std::panic::panic_any(HandlerPanic);
        })
    }));
    let payload = caught.expect_err("user callback must unwind");
    assert!(
        payload.is::<HandlerPanic>(),
        "caught panic must be the intentional HandlerPanic sentinel"
    );
    assert_eq!(first_seen, [(1, SharedRecord::Delivered(first))]);
    assert_eq!(cells[0].load(Ordering::Acquire), 0);
    assert_eq!(reader0.outstanding(), 1);
    assert!(!reader0.ended());
    assert!(!writer.faulted(0));

    // Other readers consume sequence 1 and keep progressing while the writer
    // faults slot 0 for falling behind and wraps past slot 1's ring entry.
    assert_eq!(
        reader1
            .poll(&ring.as_slice(), &cells[1], 4, |_, _| {})
            .unwrap(),
        1
    );
    assert_eq!(
        reader2
            .poll(&ring.as_slice(), &cells[2], 4, |_, _| {})
            .unwrap(),
        1
    );

    let capacity = O1.capacity().unwrap();
    for step in 1..=20u64 {
        let next_record = message(step * 64 + 64);
        let produced = writer.produce(&ring, &refs, next_record).unwrap();
        assert!(matches!(produced, SharedProduced::Written(_)));
        let _ = reader1
            .poll(&ring.as_slice(), &cells[1], 4, |_, _| {})
            .unwrap();
        let _ = reader2
            .poll(&ring.as_slice(), &cells[2], 4, |_, _| {})
            .unwrap();
    }

    assert!(writer.faulted(0) && !writer.faulted(1) && !writer.faulted(2));
    assert!(!reader1.ended() && !reader2.ended());
    assert!(
        writer.written() > capacity,
        "writer must wrap past sequence 1's slot"
    );
    let slot1_head = ring[slot_base(capacity, 1).unwrap()].load(Ordering::Acquire);
    assert!(
        slot1_head > 1 && (slot1_head - 1).is_multiple_of(capacity),
        "sequence 1's slot must hold a later round's record"
    );

    // Retry observes exactly one synthetic terminal OutcomesLost and no
    // spurious delivery of the original Submitted record.
    let mut retry_seen = Vec::new();
    let retry_count = reader0
        .poll(&ring.as_slice(), &cells[0], 64, |sequence, outcome| {
            retry_seen.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(retry_count, 1);
    assert_eq!(retry_seen, [(1, SharedRecord::Delivered(lapped_end()))]);
    assert!(reader0.ended());
    assert_eq!(reader0.outstanding(), 1);
    assert_eq!(cells[0].load(Ordering::Acquire), 0);

    let mut after = Vec::new();
    let after_count = reader0
        .poll(&ring.as_slice(), &cells[0], 64, |sequence, outcome| {
            after.push((sequence, outcome));
        })
        .unwrap();
    assert_eq!(after_count, 0);
    assert!(after.is_empty());
}

/// Polls `reader` with a handler that unwinds, and returns what it saw.
fn poll_unwinding(
    reader: &mut SharedOutcomeReader,
    ring: &[AtomicU64],
    cell: &AtomicU64,
) -> Vec<(u64, SharedRecord)> {
    let mut seen = Vec::new();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring, cell, 4, |sequence, outcome| {
            seen.push((sequence, outcome));
            std::panic::resume_unwind(Box::new(HandlerPanic));
        })
    }));
    assert!(caught.is_err_and(|payload| payload.is::<HandlerPanic>()));
    seen
}

#[test]
fn shared_panic_control_repeated_unwinds_keep_every_kind_of_record_pending() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    assert_eq!(writer.attach(0), Ok(0));
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let refs = [&cells[0], &cells[1], &cells[2]];
    let foreign = message(64);
    let owned = message(128);
    for record in [foreign, owned] {
        let _ = writer.produce(&ring, &refs, record).unwrap();
    }
    writer.abandon(&ring).unwrap();

    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert!(reader.reserve(0, 128));
    let expected = [
        (1, SharedRecord::Skipped, 1),
        (2, SharedRecord::Delivered(owned), 0),
        (3, SharedRecord::Delivered(lapped_end()), 0),
    ];
    for (sequence, outcome, outstanding_after) in expected {
        let outstanding = reader.outstanding();
        for _ in 0..3 {
            assert_eq!(
                poll_unwinding(&mut reader, &ring, &cells[0]),
                [(sequence, outcome)]
            );
            assert_eq!(cells[0].load(Ordering::Acquire), sequence - 1);
            assert_eq!(reader.outstanding(), outstanding);
            assert!(!reader.ended());
        }
        let mut seen = Vec::new();
        assert_eq!(
            reader.poll(&ring.as_slice(), &cells[0], 1, |sequence, outcome| {
                seen.push((sequence, outcome));
            }),
            Ok(1)
        );
        assert_eq!(seen, [(sequence, outcome)]);
        assert_eq!(cells[0].load(Ordering::Acquire), sequence);
        assert_eq!(reader.outstanding(), outstanding_after);
    }
    assert!(reader.ended());
}

#[test]
fn shared_panic_control_repeated_unwinds_keep_a_lapped_terminal_pending() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let cell = AtomicU64::new(0);
    // A later round's record in the slot of sequence 1.
    write_record(&ring, O1.capacity().unwrap() + 1, 1, 64);
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    for _ in 0..3 {
        assert_eq!(
            poll_unwinding(&mut reader, &ring, &cell),
            [(1, SharedRecord::Delivered(lapped_end()))]
        );
        assert!(!reader.ended());
    }
    assert_eq!(reader.poll(&ring.as_slice(), &cell, 4, |_, _| {}), Ok(1));
    assert!(reader.ended());
    assert_eq!(cell.load(Ordering::Acquire), 0);
}

fn shared_range_record(start: u64) -> Record {
    Record {
        kind: Kind::Range,
        receiver: 1,
        ..message(start)
    }
}

/// Synthetic boundary fixture: initializes a real O-1 shared ring, writer,
/// cells and three readers, fast-forwards private writer and cell cursors to
/// `target - capacity`, then runs one full ring of real `produce` and `poll`
/// cycles so every slot head, cursor and consumed count is consistent at
/// `target`.
fn shared_fixture_at(
    target: u64,
) -> (
    Vec<AtomicU64>,
    SharedOutcomeWriter,
    [AtomicU64; 3],
    [SharedOutcomeReader; 3],
) {
    let capacity = O1.capacity().unwrap();
    let seed = target.checked_sub(capacity).unwrap();
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    writer.written = seed;
    for state in &mut writer.handles {
        state.consumed = seed;
    }
    let cells = [
        AtomicU64::new(seed),
        AtomicU64::new(seed),
        AtomicU64::new(seed),
    ];
    let mut readers = [
        SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, seed).unwrap(),
        SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, seed).unwrap(),
        SharedOutcomeReader::attach(&ring.as_slice(), 1, 2, seed).unwrap(),
    ];
    for step in 0..capacity {
        let expected = seed + 1 + step;
        let refs = [&cells[0], &cells[1], &cells[2]];
        assert_eq!(
            writer.produce(&ring, &refs, message(step * 64)),
            Ok(SharedProduced::Written(expected))
        );
        for slot in 0..3 {
            let mut seen = Vec::new();
            assert_eq!(
                readers[slot]
                    .poll(&ring.as_slice(), &cells[slot], 1, |seq, rec| {
                        seen.push((seq, rec));
                    })
                    .unwrap(),
                1
            );
            assert_eq!(seen, [(expected, SharedRecord::Skipped)]);
        }
    }
    assert_eq!(writer.written(), target);
    for slot in 0..3 {
        assert!(!writer.faulted(slot));
        assert_eq!(cells[slot].load(Ordering::Relaxed), target);
        assert_eq!(readers[slot].next, target + 1);
        assert!(!readers[slot].ended());
        assert_eq!(readers[slot].outstanding(), 0);
        assert_eq!(
            readers[slot].poll(&ring.as_slice(), &cells[slot], 4, |_, _| {}),
            Ok(0)
        );
    }
    (ring, writer, cells, readers)
}

/// Synthetic control at `u64::MAX - 1`: both a delivered range record and a
/// foreign skipped record are observed once, a follow-up poll is pending with
/// no duplicate callback, and the writer can still append `u64::MAX`.
#[test]
fn final_ordinal_control_shared_range_and_foreign_skip_at_max_minus_one_are_stable() {
    // Control 1: range record at u64::MAX - 1.
    {
        let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 2);
        let refs = [&cells[0], &cells[1], &cells[2]];
        let expected = shared_range_record(1024);
        assert_eq!(
            writer.produce(&ring, &refs, expected),
            Ok(SharedProduced::Written(u64::MAX - 1))
        );
        let mut first_seen = Vec::new();
        assert_eq!(
            readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
                first_seen.push((seq, rec));
            }),
            Ok(1)
        );
        assert_eq!(
            first_seen,
            [(u64::MAX - 1, SharedRecord::Delivered(expected))]
        );
        assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX - 1);
        assert_eq!(readers[0].next, u64::MAX);

        let mut second_seen = Vec::new();
        assert_eq!(
            readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
                second_seen.push((seq, rec));
            }),
            Ok(0)
        );
        assert!(second_seen.is_empty());
        assert_eq!(
            writer.produce(&ring, &refs, shared_range_record(1088)),
            Ok(SharedProduced::Written(u64::MAX))
        );
    }

    // Control 2: foreign message skipped by slot 0 and delivered to slot 1 at u64::MAX - 1.
    {
        let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 2);
        assert!(readers[1].reserve(0, 512));
        let foreign = message(512);
        let refs = [&cells[0], &cells[1], &cells[2]];
        assert_eq!(
            writer.produce(&ring, &refs, foreign),
            Ok(SharedProduced::Written(u64::MAX - 1))
        );

        let mut skipped_seen = Vec::new();
        assert_eq!(
            readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
                skipped_seen.push((seq, rec));
            }),
            Ok(1)
        );
        assert_eq!(skipped_seen, [(u64::MAX - 1, SharedRecord::Skipped)]);
        assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX - 1);
        assert_eq!(
            readers[0].poll(&ring.as_slice(), &cells[0], 4, |_, _| {
                panic!("unexpected duplicate callback at u64::MAX - 1");
            }),
            Ok(0)
        );

        let mut owner_seen = Vec::new();
        assert_eq!(
            readers[1].poll(&ring.as_slice(), &cells[1], 4, |seq, rec| {
                owner_seen.push((seq, rec));
            }),
            Ok(1)
        );
        assert_eq!(
            owner_seen,
            [(u64::MAX - 1, SharedRecord::Delivered(foreign))]
        );
        assert_eq!(cells[1].load(Ordering::Relaxed), u64::MAX - 1);
        assert_eq!(
            writer.produce(&ring, &refs, message(576)),
            Ok(SharedProduced::Written(u64::MAX))
        );
    }
}

/// Synthetic reproduction at `u64::MAX`: once a shared reader handles the
/// final range record, the poll returns `Ok(1)`, its credit reaches
/// `u64::MAX`, zero budget returns `Ok(0)`, subsequent positive polls return
/// `OutcomeError::Exhausted` without invoking the callback again, the cursor
/// never wraps, and the writer cannot append.
#[test]
fn final_ordinal_control_shared_range_at_max_is_not_redelivered() {
    let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 1);
    let refs = [&cells[0], &cells[1], &cells[2]];
    let expected = shared_range_record(2048);
    assert_eq!(
        writer.produce(&ring, &refs, expected),
        Ok(SharedProduced::Written(u64::MAX))
    );
    assert_eq!(
        writer.produce(&ring, &refs, shared_range_record(2112)),
        Err(OutcomeError::Exhausted)
    );

    let mut first_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            first_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(first_seen, [(u64::MAX, SharedRecord::Delivered(expected))]);
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_ne!(readers[0].next, 0, "reader cursor must never wrap");
    assert_eq!(readers[0].next, u64::MAX);

    let mut zero_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 0, |seq, rec| {
            zero_seen.push((seq, rec));
        }),
        Ok(0)
    );
    assert!(zero_seen.is_empty());
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());

    let mut second_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            second_seen.push((seq, rec));
        }),
        Err(OutcomeError::Exhausted)
    );
    assert!(
        second_seen.is_empty(),
        "final shared range at u64::MAX must not be delivered again: {second_seen:?}"
    );
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_ne!(readers[0].next, 0, "reader cursor must never wrap");
    assert_eq!(
        writer.produce(&ring, &refs, shared_range_record(2176)),
        Err(OutcomeError::Exhausted)
    );
}

/// Synthetic reproduction at `u64::MAX`: a foreign message record skipped by
/// slot 0 at the final ordinal returns `Ok(1)` and invokes the `Skipped`
/// callback once, publishes `u64::MAX` credit, returns `Ok(0)` for zero
/// budget, returns `OutcomeError::Exhausted` on subsequent positive polls,
/// never wraps, and keeps the writer unable to append.
#[test]
fn final_ordinal_control_shared_foreign_skipped_at_max_is_not_redelivered() {
    let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 1);
    assert!(readers[1].reserve(0, 1024));
    let refs = [&cells[0], &cells[1], &cells[2]];
    let foreign = message(1024);
    assert_eq!(
        writer.produce(&ring, &refs, foreign),
        Ok(SharedProduced::Written(u64::MAX))
    );
    assert_eq!(
        writer.produce(&ring, &refs, message(1088)),
        Err(OutcomeError::Exhausted)
    );

    let mut first_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            first_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(first_seen, [(u64::MAX, SharedRecord::Skipped)]);
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_ne!(readers[0].next, 0, "reader cursor must never wrap");
    assert_eq!(readers[0].next, u64::MAX);

    let mut zero_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 0, |seq, rec| {
            zero_seen.push((seq, rec));
        }),
        Ok(0)
    );
    assert!(zero_seen.is_empty());
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());

    let mut second_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            second_seen.push((seq, rec));
        }),
        Err(OutcomeError::Exhausted)
    );
    assert!(
        second_seen.is_empty(),
        "foreign skipped callback at u64::MAX must not fire again: {second_seen:?}"
    );
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_ne!(readers[0].next, 0, "reader cursor must never wrap");
    assert_eq!(
        writer.produce(&ring, &refs, message(1152)),
        Err(OutcomeError::Exhausted)
    );
}

/// Synthetic reproduction at `u64::MAX`: a panicking handler on the final
/// shared range record publishes no new credit and keeps the writer unable to
/// append; retrying returns `Ok(1)` and delivers the range once, publishes
/// `u64::MAX` credit, zero budget returns `Ok(0)`, and a later positive poll
/// returns `OutcomeError::Exhausted` without redelivering.
#[test]
fn final_ordinal_control_shared_range_panic_then_retry_at_max() {
    let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 1);
    let refs = [&cells[0], &cells[1], &cells[2]];
    let expected = shared_range_record(3072);
    assert_eq!(
        writer.produce(&ring, &refs, expected),
        Ok(SharedProduced::Written(u64::MAX))
    );

    let mut panic_attempts = 0usize;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            panic_attempts += 1;
            assert_eq!((seq, rec), (u64::MAX, SharedRecord::Delivered(expected)));
            panic!("final shared handler failure");
        })
    }));
    assert!(panicked.is_err());
    assert_eq!(panic_attempts, 1);
    assert_eq!(
        cells[0].load(Ordering::Relaxed),
        u64::MAX - 1,
        "no new credit after handler failure"
    );
    assert_eq!(readers[0].next, u64::MAX);
    assert_eq!(
        writer.produce(&ring, &refs, shared_range_record(3136)),
        Err(OutcomeError::Exhausted)
    );

    let mut retry_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            retry_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(retry_seen, [(u64::MAX, SharedRecord::Delivered(expected))]);
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_ne!(readers[0].next, 0, "reader cursor must never wrap");
    assert_eq!(readers[0].next, u64::MAX);

    let mut after_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 0, |seq, rec| {
            after_seen.push((seq, rec));
        }),
        Ok(0)
    );
    assert!(after_seen.is_empty());
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());

    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            after_seen.push((seq, rec));
        }),
        Err(OutcomeError::Exhausted)
    );
    assert!(
        after_seen.is_empty(),
        "final shared range at u64::MAX must not be delivered again after retry: {after_seen:?}"
    );
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_ne!(readers[0].next, 0, "reader cursor must never wrap");
    assert_eq!(
        writer.produce(&ring, &refs, shared_range_record(3200)),
        Err(OutcomeError::Exhausted)
    );
}

/// A delivered reserved message and a foreign skipped message at `u64::MAX`
/// each earn one consumed credit, keep `ended` false, do nothing on zero
/// budget, and return `OutcomeError::Exhausted` on repeated non-zero polls
/// without accessing the ring, reclassifying, or publishing credit again.
#[test]
fn final_ordinal_control_shared_exhausted_delivered_reservation_and_zero_budget() {
    let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 1);
    assert!(readers[1].reserve(0, 1024));
    let refs = [&cells[0], &cells[1], &cells[2]];
    let record = message(1024);
    assert_eq!(
        writer.produce(&ring, &refs, record),
        Ok(SharedProduced::Written(u64::MAX))
    );

    let mut owner_seen = Vec::new();
    assert_eq!(
        readers[1].poll(&ring.as_slice(), &cells[1], 4, |seq, rec| {
            owner_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(owner_seen, [(u64::MAX, SharedRecord::Delivered(record))]);
    assert_eq!(readers[1].outstanding(), 0);
    assert_eq!(cells[1].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[1].ended());

    let empty: &[AtomicU64] = &[];
    cells[1].store(42, Ordering::Relaxed);
    assert_eq!(
        readers[1].poll(&empty, &cells[1], 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    assert_eq!(cells[1].load(Ordering::Relaxed), 42);
    for source in [&empty, &ring.as_slice()] {
        assert_eq!(
            readers[1].poll(source, &cells[1], 4, |_, _| {
                panic!("exhausted reader must not reclassify or redeliver");
            }),
            Err(OutcomeError::Exhausted)
        );
        assert_eq!(cells[1].load(Ordering::Relaxed), 42);
        assert!(!readers[1].ended());
    }

    let mut skipped_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            skipped_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(skipped_seen, [(u64::MAX, SharedRecord::Skipped)]);
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());

    cells[0].store(42, Ordering::Relaxed);
    assert_eq!(
        readers[0].poll(&empty, &cells[0], 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    for _ in 0..2 {
        assert_eq!(
            readers[0].poll(&empty, &cells[0], 4, |_, _| {
                panic!("exhausted skipped reader must not invoke callback");
            }),
            Err(OutcomeError::Exhausted)
        );
        assert_eq!(cells[0].load(Ordering::Relaxed), 42);
        assert!(!readers[0].ended());
    }
}

/// Terminal `OutcomesLost` at `u64::MAX` with live attached handles: abandoning
/// at `u64::MAX - 1` writes slot 0's `OutcomesLost` at `u64::MAX`, marks slot 0
/// faulted, and returns `OutcomeError::Exhausted` on slot 1 while leaving slot 1
/// attached and live. Slot 0 ends its stream (`ended() == true`, subsequent
/// polls `Ok(0)`), while the genuinely still attached slot 1 reader sees slot
/// 0's `OutcomesLost` as `Skipped`, keeps `ended() == false`, and surfaces
/// `OutcomeError::Exhausted` on subsequent non-zero polls without accessing the
/// ring or publishing credit again.
#[test]
fn final_ordinal_control_shared_outcomes_lost_at_max_ends_own_and_exhausts_skipped() {
    let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 1);
    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(writer.abandon(&ring), Err(OutcomeError::Exhausted));
    assert_eq!(writer.written(), u64::MAX);
    assert_eq!(
        (writer.faulted(0), writer.faulted(1), writer.faulted(2)),
        (true, false, false)
    );
    assert_eq!(
        writer.produce(&ring, &refs, message(4096)),
        Err(OutcomeError::Exhausted)
    );

    let mut own_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            own_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(own_seen.len(), 1);
    assert_eq!(own_seen[0].0, u64::MAX);
    let SharedRecord::Delivered(lost) = own_seen[0].1 else {
        panic!("expected delivered OutcomesLost: {own_seen:?}");
    };
    assert_eq!((lost.kind, lost.lost), (Kind::OutcomesLost, LOST_UNKNOWN));
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(readers[0].ended());

    let empty: &[AtomicU64] = &[];
    cells[0].store(42, Ordering::Relaxed);
    assert_eq!(
        readers[0].poll(&empty, &cells[0], 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    for _ in 0..2 {
        assert_eq!(
            readers[0].poll(&empty, &cells[0], 4, |_, _| {
                panic!("ended shared reader must not invoke callback");
            }),
            Ok(0)
        );
    }
    assert_eq!(cells[0].load(Ordering::Relaxed), 42);
    assert!(readers[0].ended());

    let mut foreign_seen = Vec::new();
    assert_eq!(
        readers[1].poll(&ring.as_slice(), &cells[1], 4, |seq, rec| {
            foreign_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(foreign_seen, [(u64::MAX, SharedRecord::Skipped)]);
    assert_eq!(cells[1].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[1].ended());

    cells[1].store(42, Ordering::Relaxed);
    assert_eq!(
        readers[1].poll(&empty, &cells[1], 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    for _ in 0..2 {
        assert_eq!(
            readers[1].poll(&empty, &cells[1], 4, |_, _| {
                panic!("exhausted shared reader must not invoke callback");
            }),
            Err(OutcomeError::Exhausted)
        );
        assert_eq!(cells[1].load(Ordering::Relaxed), 42);
        assert!(!readers[1].ended());
    }
}

/// A real two-item batch reaching `u64::MAX - 1` then `u64::MAX` with a poll
/// limit of at least 3 delivers both records in order to the owning reader and
/// skips then delivers for a peer reader, returns `Ok(2)`, publishes `u64::MAX`
/// credit, never wraps, keeps zero-budget polls inert, and returns
/// `OutcomeError::Exhausted` on subsequent positive polls with no further
/// delivery.
#[test]
fn final_ordinal_control_shared_two_item_batch_reaches_max_without_wrap() {
    let (ring, mut writer, cells, mut readers) = shared_fixture_at(u64::MAX - 2);
    assert!(readers[1].reserve(0, 5120));
    let refs = [&cells[0], &cells[1], &cells[2]];
    let first = message(5120);
    let second = shared_range_record(5184);
    assert_eq!(
        writer.produce(&ring, &refs, first),
        Ok(SharedProduced::Written(u64::MAX - 1))
    );
    assert_eq!(
        writer.produce(&ring, &refs, second),
        Ok(SharedProduced::Written(u64::MAX))
    );
    assert_eq!(
        writer.produce(&ring, &refs, shared_range_record(5248)),
        Err(OutcomeError::Exhausted)
    );

    let mut owner_seen = Vec::new();
    assert_eq!(
        readers[1].poll(&ring.as_slice(), &cells[1], 4, |seq, rec| {
            owner_seen.push((seq, rec));
        }),
        Ok(2)
    );
    assert_eq!(
        owner_seen,
        [
            (u64::MAX - 1, SharedRecord::Delivered(first)),
            (u64::MAX, SharedRecord::Delivered(second)),
        ]
    );
    assert_eq!(readers[1].outstanding(), 0);
    assert_eq!(cells[1].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[1].ended());
    assert_eq!(readers[1].next, u64::MAX);

    assert_eq!(
        readers[1].poll(&ring.as_slice(), &cells[1], 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    assert_eq!(cells[1].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[1].ended());

    assert_eq!(
        readers[1].poll(&ring.as_slice(), &cells[1], 4, |_, _| {
            panic!("exhausted owner reader must not deliver again");
        }),
        Err(OutcomeError::Exhausted)
    );
    assert_eq!(cells[1].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[1].ended());
    assert_eq!(readers[1].next, u64::MAX);

    let mut peer_seen = Vec::new();
    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |seq, rec| {
            peer_seen.push((seq, rec));
        }),
        Ok(2)
    );
    assert_eq!(
        peer_seen,
        [
            (u64::MAX - 1, SharedRecord::Skipped),
            (u64::MAX, SharedRecord::Delivered(second)),
        ]
    );
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_eq!(readers[0].next, u64::MAX);

    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());

    assert_eq!(
        readers[0].poll(&ring.as_slice(), &cells[0], 4, |_, _| {
            panic!("exhausted peer reader must not deliver again");
        }),
        Err(OutcomeError::Exhausted)
    );
    assert_eq!(cells[0].load(Ordering::Relaxed), u64::MAX);
    assert!(!readers[0].ended());
    assert_eq!(readers[0].next, u64::MAX);
}

fn advance_and_lap_slot_zero(
    writer: &mut SharedOutcomeWriter,
    ring: &[AtomicU64],
    cells: &[AtomicU64; 3],
    replacement: Record,
) {
    // Advance handles 0 and 2 until handle 1 is faulted and slot 0 is reused
    // for sequence 19.
    let mut seq = 2u64;
    while writer.written() < 18 {
        let refs = [&cells[0], &cells[1], &cells[2]];
        let msg = message(seq * 100);
        let _ = writer.produce(ring, &refs, msg).unwrap();
        let written = writer.written();
        cells[0].store(written, Ordering::Relaxed);
        cells[2].store(written, Ordering::Relaxed);
        seq += 1;
    }
    assert_eq!(writer.written(), 18);
    assert!(writer.faulted(1));
    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(ring, &refs, replacement).unwrap(),
        SharedProduced::Written(19)
    );
    assert_eq!(writer.written(), 19);
}

#[test]
fn real_writer_overlap_before_payload_copy_does_not_deliver_replacement_as_old_sequence() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let mut slow = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    assert!(slow.reserve(0, 64));

    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(64)).unwrap(),
        SharedProduced::Written(1)
    );
    cells[0].store(1, Ordering::Relaxed);
    cells[2].store(1, Ordering::Relaxed);

    let mut seen = Vec::new();
    let mut lapped_once = false;
    let read = slow
        .poll_with_probe(
            &ring.as_slice(),
            &cells[1],
            4,
            |seq, rec| seen.push((seq, rec)),
            |stage| {
                if stage == 0 && !lapped_once {
                    lapped_once = true;
                    advance_and_lap_slot_zero(
                        &mut writer,
                        &ring,
                        &cells,
                        Record {
                            start: 19_000,
                            end: 19_064,
                            ..message(19_000)
                        },
                    );
                }
            },
        )
        .unwrap();
    assert_eq!(read, 1);
    assert!(slow.ended());
    let [(_, SharedRecord::Delivered(end))] = seen.as_slice() else {
        panic!("expected one lapped OutcomesLost record, got {seen:?}");
    };
    assert_eq!((end.kind, end.lost), (Kind::OutcomesLost, LOST_UNKNOWN));
}

#[test]
fn real_writer_overlap_mid_payload_copy_does_not_deliver_torn_record() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let mut slow = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    assert!(slow.reserve(0, 64));

    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(64)).unwrap(),
        SharedProduced::Written(1)
    );
    cells[0].store(1, Ordering::Relaxed);
    cells[2].store(1, Ordering::Relaxed);

    let mut seen = Vec::new();
    let mut lapped_once = false;
    let read = slow
        .poll_with_probe(
            &ring.as_slice(),
            &cells[1],
            4,
            |seq, rec| seen.push((seq, rec)),
            |stage| {
                // Pause after copying the first 3 payload words (including start=64).
                if stage == 3 && !lapped_once {
                    lapped_once = true;
                    advance_and_lap_slot_zero(&mut writer, &ring, &cells, message(19_000));
                }
            },
        )
        .unwrap();
    assert_eq!(read, 1);
    assert!(slow.ended());
    let [(_, SharedRecord::Delivered(end))] = seen.as_slice() else {
        panic!("expected one lapped OutcomesLost record, got {seen:?}");
    };
    assert_eq!((end.kind, end.lost), (Kind::OutcomesLost, LOST_UNKNOWN));
}

#[test]
fn real_writer_overlap_during_in_flight_zero_head_interval() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let mut slow = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    assert!(slow.reserve(0, 64));

    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(64)).unwrap(),
        SharedProduced::Written(1)
    );

    let mut seen = Vec::new();
    let mut zeroed_once = false;
    let read = slow
        .poll_with_probe(
            &ring.as_slice(),
            &cells[1],
            4,
            |seq, rec| seen.push((seq, rec)),
            |stage| {
                if stage == 3 && !zeroed_once {
                    zeroed_once = true;
                    // Simulate the interval after write_shared clears head to 0
                    // before publishing sequence 19.
                    let base = slot_base(18, 19).unwrap();
                    ring[base].store(0, Ordering::Relaxed);
                    fence(Ordering::Release);
                    ring[base + 4].store(19_064, Ordering::Relaxed);
                }
            },
        )
        .unwrap();
    assert_eq!(read, 1);
    assert!(slow.ended());
    let [(_, SharedRecord::Delivered(end))] = seen.as_slice() else {
        panic!("expected lapped OutcomesLost when head2 == 0, got {seen:?}");
    };
    assert_eq!((end.kind, end.lost), (Kind::OutcomesLost, LOST_UNKNOWN));

    // When a later-round reader (next == 19) encounters head1 == 0 during an
    // in-flight overwrite, it treats it as pending (Ok(0)) rather than Corrupt.
    let ring = self::ring(&O1);
    init(&ring, &O1).unwrap();
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 18).unwrap();
    let cell = AtomicU64::new(18);
    assert_eq!(
        reader.poll(&ring.as_slice(), &cell, 4, |_, _| {
            panic!("in-flight zero head must not deliver");
        }),
        Ok(0)
    );
    assert!(!reader.ended());
    write_record(&ring, 37, 1 << 32, 37_000);
    let mut seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &cell, 4, |seq, rec| seen.push((seq, rec))),
        Ok(1)
    );
    assert!(reader.ended());
    assert_eq!(seen.len(), 1);
}

#[test]
fn real_writer_overlap_with_terminal_outcomes_lost_write() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let mut slow = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    assert!(slow.reserve(0, 64));

    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(64)).unwrap(),
        SharedProduced::Written(1)
    );
    cells[0].store(1, Ordering::Relaxed);
    cells[2].store(1, Ordering::Relaxed);

    let mut seen = Vec::new();
    let mut faulted_once = false;
    let read = slow
        .poll_with_probe(
            &ring.as_slice(),
            &cells[1],
            4,
            |seq, rec| seen.push((seq, rec)),
            |stage| {
                if stage == 3 && !faulted_once {
                    faulted_once = true;
                    let mut seq = 2u64;
                    while writer.written() < 18 {
                        let refs = [&cells[0], &cells[1], &cells[2]];
                        let _ = writer.produce(&ring, &refs, message(seq * 100)).unwrap();
                        let written = writer.written();
                        cells[0].store(written, Ordering::Relaxed);
                        cells[2].store(written, Ordering::Relaxed);
                        seq += 1;
                    }
                    // Fault handle 0 at sequence 19 (slot 0) via terminal OutcomesLost write.
                    cells[0].store(u64::MAX, Ordering::Relaxed);
                    let refs = [&cells[0], &cells[1], &cells[2]];
                    let _ = writer.produce(&ring, &refs, message(19_000)).unwrap();
                    assert!(writer.faulted(0));
                    assert_eq!(kind_and_handle(&ring, 19), (19, 1));
                    assert_eq!(writer.written(), 20);
                }
            },
        )
        .unwrap();
    assert_eq!(read, 1);
    assert!(slow.ended());
    let [(_, SharedRecord::Delivered(end))] = seen.as_slice() else {
        panic!("expected lapped OutcomesLost, got {seen:?}");
    };
    assert_eq!((end.kind, end.lost), (Kind::OutcomesLost, LOST_UNKNOWN));
}

/// Synthetic control: if a writer mutates payload words while leaving `head == 1`
/// visible (bypassing `write_shared`'s two-phase `head = 0` clear), a second
/// `head` load alone cannot detect that synthetic mutation.
#[test]
fn synthetic_partial_replacement_while_old_head_stays_visible_control() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    let mut writer = SharedOutcomeWriter::new(&O1).unwrap();
    for slot in 0..3 {
        assert_eq!(writer.attach(slot), Ok(0));
    }
    let cells = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
    assert!(reader.reserve(0, 64));

    let refs = [&cells[0], &cells[1], &cells[2]];
    assert_eq!(
        writer.produce(&ring, &refs, message(64)).unwrap(),
        SharedProduced::Written(1)
    );

    let mut seen = Vec::new();
    let mut mutated_once = false;
    let read = reader
        .poll_with_probe(
            &ring.as_slice(),
            &cells[0],
            4,
            |seq, rec| seen.push((seq, rec)),
            |stage| {
                if stage == 3 && !mutated_once {
                    mutated_once = true;
                    // Synthetic violation: mutate word 4 (`end`) while leaving head == 1.
                    let base = slot_base(18, 1).unwrap();
                    ring[base + 4].store(19_064, Ordering::Relaxed);
                }
            },
        )
        .unwrap();
    assert_eq!(read, 1);
    let [(1, SharedRecord::Delivered(rec))] = seen.as_slice() else {
        panic!("expected synthetic torn record when head stays 1, got {seen:?}");
    };
    assert_eq!((rec.start, rec.end), (64, 19_064));
}

/// Polls `reader` with `handler`, running `during` once, after the first
/// three fields were copied.
fn poll_during(
    reader: &mut SharedOutcomeReader,
    ring: &[AtomicU64],
    cell: &AtomicU64,
    handler: impl FnMut(u64, SharedRecord),
    during: impl FnOnce(),
) -> Result<usize, OutcomeError> {
    let mut during = Some(during);
    reader.poll_with_probe(&ring, cell, 4, handler, |stage| {
        if stage == 3
            && let Some(during) = during.take()
        {
            during();
        }
    })
}

/// ADR-0141, decision 5, on the loss the second load of the head finds: a
/// handler that unwinds gets it again, however often, and nothing is
/// credited, released or ended until it returns; nor is the count then. The
/// second round is the last sequence, over the record it replaces.
#[test]
fn a_loss_found_after_the_copy_is_delivered_until_its_handler_returns() {
    let capacity = O1.capacity().unwrap();
    for after in [0, u64::MAX - capacity - 1] {
        let sequence = after + 1;
        let ring = ring(&O1);
        init(&ring, &O1).unwrap();
        write_record(&ring, sequence, 1, 64);
        let cell = AtomicU64::new(after);
        let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, after).unwrap();
        assert!(reader.reserve(0, 64));

        let mut seen = Vec::new();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            poll_during(
                &mut reader,
                &ring,
                &cell,
                |sequence, outcome| {
                    seen.push((sequence, outcome));
                    std::panic::resume_unwind(Box::new(HandlerPanic));
                },
                || write_record(&ring, sequence + capacity, 1, 19_000),
            )
        }));
        assert!(caught.is_err_and(|payload| payload.is::<HandlerPanic>()));
        let lost = (sequence, SharedRecord::Delivered(lapped_end()));
        assert_eq!(seen, [lost]);
        for _ in 0..3 {
            assert_eq!(cell.load(Ordering::Relaxed), after);
            assert_eq!((reader.outstanding(), reader.ended()), (1, false));
            assert_eq!(poll_unwinding(&mut reader, &ring, &cell), [lost]);
        }
        let mut seen = Vec::new();
        assert_eq!(
            reader.poll(&ring.as_slice(), &cell, 4, |sequence, outcome| {
                seen.push((sequence, outcome));
            }),
            Ok(1)
        );
        assert_eq!(seen, [lost]);
        assert_eq!(cell.load(Ordering::Relaxed), after);
        assert_eq!((reader.outstanding(), reader.ended()), (1, true));
        assert_eq!(
            reader.poll(&ring.as_slice(), &cell, 4, |_, _| panic!("ended")),
            Ok(0)
        );
    }
}

/// The same loss, to a handler that returns: the stream ends, and the
/// sequence is neither credited nor its reservation released.
#[test]
fn a_loss_found_after_the_copy_credits_and_releases_nothing() {
    for head in [0, 19, 37] {
        let ring = ring(&O1);
        init(&ring, &O1).unwrap();
        write_record(&ring, 1, 1, 64);
        let cell = AtomicU64::new(0);
        let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
        assert!(reader.reserve(0, 64));
        let mut seen = Vec::new();
        assert_eq!(
            poll_during(
                &mut reader,
                &ring,
                &cell,
                |sequence, outcome| seen.push((sequence, outcome)),
                || ring[slot_base(18, 1).unwrap()].store(head, Ordering::Relaxed),
            ),
            Ok(1)
        );
        assert_eq!(seen, [(1, SharedRecord::Delivered(lapped_end()))]);
        assert_eq!(cell.load(Ordering::Relaxed), 0);
        assert_eq!((reader.outstanding(), reader.ended()), (1, true));
    }
}

/// The same unwind while the writer has only invalidated the slot: polls
/// then read nothing, for as long as the writer is stopped there, and the
/// loss is delivered once the new record is published.
#[test]
fn a_loss_found_in_an_invalidated_slot_waits_for_the_new_record_after_an_unwind() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    write_record(&ring, 1, 1, 64);
    let cell = AtomicU64::new(0);
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();
    assert!(reader.reserve(0, 64));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        poll_during(
            &mut reader,
            &ring,
            &cell,
            |sequence, outcome| {
                assert_eq!(
                    (sequence, outcome),
                    (1, SharedRecord::Delivered(lapped_end()))
                );
                std::panic::resume_unwind(Box::new(HandlerPanic));
            },
            || ring[slot_base(18, 1).unwrap()].store(0, Ordering::Relaxed),
        )
    }));
    assert!(caught.is_err_and(|payload| payload.is::<HandlerPanic>()));
    for _ in 0..3 {
        assert_eq!(
            reader.poll(&ring.as_slice(), &cell, 4, |_, _| panic!("not written")),
            Ok(0)
        );
        assert_eq!(cell.load(Ordering::Relaxed), 0);
        assert_eq!((reader.outstanding(), reader.ended()), (1, false));
    }
    write_record(&ring, 19, 1, 19_000);
    assert_eq!(
        poll_unwinding(&mut reader, &ring, &cell),
        [(1, SharedRecord::Delivered(lapped_end()))]
    );
    assert_eq!(reader.poll(&ring.as_slice(), &cell, 4, |_, _| {}), Ok(1));
    assert!(reader.ended());
    assert_eq!(cell.load(Ordering::Relaxed), 0);
}

/// A head that changes during the copy to anything but 0 or a later
/// sequence of the slot is corrupt, the record it replaced included:
/// nothing is delivered, and nothing changes.
#[test]
fn a_head_that_changes_to_no_later_round_is_corrupt() {
    for head in [1, 2, 18, 20, 36, 38, u64::MAX] {
        let ring = ring(&O1);
        init(&ring, &O1).unwrap();
        write_record(&ring, 19, 1, 64);
        let cell = AtomicU64::new(18);
        let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 18).unwrap();
        assert!(reader.reserve(0, 64));
        assert_eq!(
            poll_during(
                &mut reader,
                &ring,
                &cell,
                |_, _| panic!("delivered under head {head}"),
                || ring[slot_base(18, 19).unwrap()].store(head, Ordering::Relaxed),
            ),
            Err(OutcomeError::Corrupt { sequence: 19 }),
            "{head}"
        );
        assert_eq!(cell.load(Ordering::Relaxed), 18);
        assert_eq!((reader.outstanding(), reader.ended()), (1, false));
    }
}

/// ADR-0141, the second check behind the admission version: neither side
/// of layout 3, which has the same words, nor a layout this build does not
/// know is read.
#[test]
fn a_ring_of_another_layout_is_refused() {
    let ring = ring(&O1);
    init(&ring, &O1).unwrap();
    assert_eq!(binding_of(&ring), Ok(O1));
    for version in [0, 1, super::super::OUTCOME_LAYOUT_VERSION, 3, 5, u64::MAX] {
        ring[VERSION].store(version, Ordering::Relaxed);
        assert_eq!(binding_of(&ring), Err(OutcomeError::Version(version)));
        assert_eq!(
            SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).err(),
            Some(OutcomeError::Version(version))
        );
    }
}
