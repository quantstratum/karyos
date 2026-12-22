// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use super::*;

fn ring(capacity: u64) -> Vec<AtomicU64> {
    let words = ring_words(usize::try_from(capacity).unwrap()).unwrap();
    let ring: Vec<AtomicU64> = (0..words).map(|_| AtomicU64::new(0)).collect();
    init(&ring, &bound(capacity - 2, 1)).unwrap();
    ring
}

/// A binding of `messages` and `ranges` to guard word 0 at epoch 2.
fn bound(messages: u64, ranges: u64) -> Binding {
    Binding {
        messages,
        ranges,
        guard_index: 0,
        epoch: 2,
    }
}

fn message(kind: Kind, start: u64) -> Record {
    Record {
        kind,
        lane: 1,
        receiver: 0,
        incarnation: 7,
        start,
        end: start + 64,
        epoch: 2,
        reason: 0,
        lost: 0,
    }
}

fn read_all(
    reader: &mut OutcomeReader,
    ring: &[AtomicU64],
    consumed: &AtomicU64,
) -> Vec<(u64, Record)> {
    let mut seen = Vec::new();
    let _ = reader
        .poll(&ring, consumed, usize::MAX, |sequence, record| {
            seen.push((sequence, record));
        })
        .unwrap();
    seen
}

#[test]
fn records_round_trip_in_sequence_order() {
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(4).unwrap();
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    let records = [
        message(Kind::Submitted, 0),
        message(Kind::Rejected, 64),
        Record {
            kind: Kind::Range,
            receiver: 3,
            ..message(Kind::Range, 128)
        },
    ];
    for (index, record) in records.iter().enumerate() {
        let sequence = u64::try_from(index).unwrap() + 1;
        assert_eq!(
            writer.produce(&ring, &consumed, *record).unwrap(),
            Produced::Written(sequence)
        );
    }
    let seen = read_all(&mut reader, &ring, &consumed);
    assert_eq!(seen.len(), 3);
    for ((sequence, record), (index, expected)) in seen.iter().zip(records.iter().enumerate()) {
        assert_eq!(*sequence, u64::try_from(index).unwrap() + 1);
        assert_eq!(record, expected);
    }
    assert_eq!(consumed.load(Ordering::Relaxed), 3);
}

#[test]
fn the_ring_wraps_once_records_are_consumed() {
    let ring = ring(3);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(3).unwrap();
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    for round in 0..5u64 {
        for step in 0..2u64 {
            let start = (round * 2 + step) * 64;
            assert!(matches!(
                writer
                    .produce(&ring, &consumed, message(Kind::Submitted, start))
                    .unwrap(),
                Produced::Written(_)
            ));
        }
        assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 2);
    }
    assert_eq!(consumed.load(Ordering::Relaxed), 10);
    assert_eq!(writer.faulted(), None);
}

#[test]
fn the_reserved_slot_is_never_used_by_an_ordinary_record() {
    // Capacity 3: two ordinary records fill the room; the third would make
    // the unread records exceed C_m + C_r and faults the lagging client.
    let ring = ring(3);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(3).unwrap();
    for start in [0, 64] {
        assert!(matches!(
            writer
                .produce(&ring, &consumed, message(Kind::Submitted, start))
                .unwrap(),
            Produced::Written(_)
        ));
    }
    assert_eq!(
        writer
            .produce(&ring, &consumed, message(Kind::Submitted, 128))
            .unwrap(),
        Produced::Lost
    );
    assert_eq!(writer.faulted(), Some(1));
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    let seen = read_all(&mut reader, &ring, &consumed);
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[2].1.kind, Kind::OutcomesLost);
    assert_eq!(seen[2].1.lost, 1, "the record that faulted the client");
    assert!(reader.ended());
    // Later records are only counted.
    assert_eq!(
        writer
            .produce(&ring, &consumed, message(Kind::Submitted, 192))
            .unwrap(),
        Produced::Lost
    );
    assert_eq!(writer.faulted(), Some(2));
}

#[test]
fn an_invalid_consumed_count_faults_the_client() {
    for bad in [9, u64::MAX] {
        let ring = ring(4);
        let consumed = AtomicU64::new(0);
        let mut writer = OutcomeWriter::new(4).unwrap();
        assert_eq!(
            writer
                .produce(&ring, &consumed, message(Kind::Submitted, 0))
                .unwrap(),
            Produced::Written(1)
        );
        // Ahead of what was written.
        consumed.store(bad, Ordering::Relaxed);
        assert_eq!(
            writer
                .produce(&ring, &consumed, message(Kind::Submitted, 64))
                .unwrap(),
            Produced::Lost
        );
        assert!(writer.faulted().is_some());
        // The final record sits after the last validated count.
        consumed.store(0, Ordering::Relaxed);
        let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
        let seen = read_all(&mut reader, &ring, &consumed);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].1.kind, Kind::OutcomesLost);
        assert_eq!(seen[1].1.lost, 1);
        assert_eq!(writer.faulted(), Some(1));
    }
}

#[test]
fn a_late_consumed_count_faults_with_the_exact_count() {
    // Capacity 4: three records fill the room. The client read them but
    // has not published its count, so the fourth faults it.
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(4).unwrap();
    for start in [0, 64, 128] {
        assert!(matches!(
            writer
                .produce(&ring, &consumed, message(Kind::Submitted, start))
                .unwrap(),
            Produced::Written(_)
        ));
    }
    for start in [192, 256] {
        assert_eq!(
            writer
                .produce(&ring, &consumed, message(Kind::Submitted, start))
                .unwrap(),
            Produced::Lost
        );
    }
    assert_eq!(writer.faulted(), Some(2));
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    let seen = read_all(&mut reader, &ring, &consumed);
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[3].0, 4, "the reserved slot");
    assert_eq!(seen[3].1.kind, Kind::OutcomesLost);
    assert_eq!(seen[3].1.lost, 1, "counted when it was written");
    // Nothing follows it, even once the count is published.
    assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 0);
}

#[test]
fn a_count_that_goes_back_faults_the_client() {
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(4).unwrap();
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    for start in [0, 64] {
        let _ = writer
            .produce(&ring, &consumed, message(Kind::Submitted, start))
            .unwrap();
    }
    assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 2);
    let _ = writer
        .produce(&ring, &consumed, message(Kind::Submitted, 128))
        .unwrap();
    consumed.store(1, Ordering::Relaxed);
    assert_eq!(
        writer
            .produce(&ring, &consumed, message(Kind::Submitted, 192))
            .unwrap(),
        Produced::Lost
    );
    assert!(writer.faulted().is_some());
}

#[test]
fn a_panicking_handler_gets_the_record_again() {
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(4).unwrap();
    let _ = writer
        .produce(&ring, &consumed, message(Kind::Submitted, 0))
        .unwrap();
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring.as_slice(), &consumed, 1, |_, _| panic!("handler"))
    }));
    assert!(result.is_err());
    assert_eq!(consumed.load(Ordering::Relaxed), 0, "not consumed");
    let seen = read_all(&mut reader, &ring, &consumed);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, 1);
}

#[test]
fn a_reader_refuses_another_layout_version() {
    let ring = ring(4);
    ring[VERSION].store(1, Ordering::Relaxed);
    assert_eq!(
        OutcomeReader::attach(&ring.as_slice(), 2).unwrap_err(),
        OutcomeError::Version(1)
    );
    assert_eq!(
        binding(&ring.as_slice(), 1).unwrap_err(),
        OutcomeError::Version(1)
    );
}

#[test]
fn layouts_are_checked() {
    let short: Vec<AtomicU64> = (0..HEADER_WORDS).map(|_| AtomicU64::new(0)).collect();
    assert_eq!(init(&short, &bound(1, 0)), Err(OutcomeError::Layout));
    let ring = ring(4);
    assert_eq!(init(&ring, &bound(0, 0)), Err(OutcomeError::Layout));
    assert_eq!(init(&ring, &bound(u64::MAX, 1)), Err(OutcomeError::Layout));
    assert_eq!(OutcomeWriter::new(1).unwrap_err(), OutcomeError::Layout);
    assert_eq!(
        OutcomeReader::attach(&ring.as_slice(), 0).unwrap_err(),
        OutcomeError::Layout
    );
    assert_eq!(capacity(4, 5), Some(10));
    assert_eq!(capacity(u64::MAX, 1), None);
}

#[test]
fn a_record_that_breaks_the_layout_is_refused_before_assignment() {
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(4).unwrap();
    for record in [
        Record {
            lane: 4,
            ..message(Kind::Submitted, 0)
        },
        Record {
            receiver: 1,
            ..message(Kind::Submitted, 0)
        },
        Record {
            lost: 1,
            ..message(Kind::Aborted, 0)
        },
    ] {
        assert_eq!(
            writer.produce(&ring, &consumed, record),
            Err(OutcomeError::Layout)
        );
    }
    assert_eq!(
        writer
            .produce(&ring, &consumed, message(Kind::Submitted, 0))
            .unwrap(),
        Produced::Written(1),
        "no sequence was consumed"
    );
}

#[test]
fn a_corrupt_record_is_an_error_never_skipped() {
    let consumed = AtomicU64::new(0);
    for (word, value) in [
        (1, 99),            // unknown kind
        (1, 1 | (2 << 8)),  // lane 2 of a two-lane publication
        (1, 1 | (1 << 16)), // a receiver on a message record
        (1, 1 | (1 << 40)), // reserved bits
        (7, 5),             // a lost count on a message record
        (0, 2),             // a sequence ahead of the expected one
        (0, u64::MAX),      // a sequence no round can hold
    ] {
        let ring = ring(4);
        let mut writer = OutcomeWriter::new(4).unwrap();
        let _ = writer
            .produce(&ring, &consumed, message(Kind::Submitted, 0))
            .unwrap();
        ring[HEADER_WORDS + word].store(value, Ordering::Relaxed);
        let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
        assert_eq!(
            reader.poll(&ring.as_slice(), &consumed, 4, |_, _| {}),
            Err(OutcomeError::Corrupt { sequence: 1 }),
            "word {word} = {value:#x}"
        );
    }
}

#[test]
fn an_unwritten_slot_is_pending() {
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 0);
}

#[test]
fn only_the_replaced_record_is_pending() {
    // Capacity 2: record 2 lives in slot 1, which holds 0 before it is
    // written; record 3 lives in slot 0, which holds record 1 until then.
    let ring = ring(2);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(2).unwrap();
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    let _ = writer
        .produce(&ring, &consumed, message(Kind::Submitted, 0))
        .unwrap();
    assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 1);
    // Slot 1 holding anything but 0 or 2 is corrupt.
    ring[HEADER_WORDS + RECORD_WORDS].store(1, Ordering::Relaxed);
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 1, |_, _| {}),
        Err(OutcomeError::Corrupt { sequence: 2 })
    );
    ring[HEADER_WORDS + RECORD_WORDS].store(0, Ordering::Relaxed);
    let _ = writer
        .produce(&ring, &consumed, message(Kind::Submitted, 64))
        .unwrap();
    assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 1);
    // Slot 0 still holds record 1: pending.
    assert_eq!(read_all(&mut reader, &ring, &consumed).len(), 0);
}

#[test]
fn an_abandoned_ring_ends_with_an_unknown_count() {
    let ring = ring(4);
    let consumed = AtomicU64::new(0);
    let mut writer = OutcomeWriter::new(4).unwrap();
    let _ = writer
        .produce(&ring, &consumed, message(Kind::Submitted, 0))
        .unwrap();
    writer.abandon(&ring, LOST_UNKNOWN).unwrap();
    assert_eq!(writer.faulted(), Some(LOST_UNKNOWN));
    // Later records stay unknown, and a second abandon changes nothing.
    assert_eq!(
        writer
            .produce(&ring, &consumed, message(Kind::Submitted, 64))
            .unwrap(),
        Produced::Lost
    );
    writer.abandon(&ring, 3).unwrap();
    assert_eq!(writer.faulted(), Some(LOST_UNKNOWN));
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    let seen = read_all(&mut reader, &ring, &consumed);
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].1.kind, Kind::OutcomesLost);
    assert_eq!(seen[1].1.lost, LOST_UNKNOWN);
}

/// The header names the handle's binding (G-x1): written at creation,
/// read back, and refused when it breaks the slot count, the guard index
/// or the open epoch.
#[test]
fn the_header_names_the_binding() {
    let binding_of = |messages, ranges, guard_index, epoch| Binding {
        messages,
        ranges,
        guard_index,
        epoch,
    };
    let written = binding_of(3, 2, 5, 8);
    let words = ring_words(6).unwrap();
    // Reserved words dirty before init: it zeroes them.
    let ring: Vec<AtomicU64> = (0..words).map(|_| AtomicU64::new(u64::MAX)).collect();
    init(&ring, &written).unwrap();
    assert_eq!(ring[VERSION].load(Ordering::Relaxed), 2);
    assert_eq!(ring[CAPACITY].load(Ordering::Relaxed), 6);
    for (word, cell) in ring.iter().enumerate().take(HEADER_WORDS).skip(EPOCH + 1) {
        assert_eq!(cell.load(Ordering::Relaxed), 0, "reserved word {word}");
    }
    assert_eq!(binding(&ring.as_slice(), 6), Ok(written));
    // The guard index must fall within the client's guard words.
    assert_eq!(binding(&ring.as_slice(), 5), Err(OutcomeError::Layout));
    // A slot count other than C_m + C_r + 1.
    ring[RANGES].store(1, Ordering::Relaxed);
    assert_eq!(binding(&ring.as_slice(), 6), Err(OutcomeError::Layout));
    ring[RANGES].store(2, Ordering::Relaxed);
    // An epoch that is not open: odd, or 0.
    for epoch in [7, 0] {
        ring[EPOCH].store(epoch, Ordering::Relaxed);
        assert_eq!(binding(&ring.as_slice(), 6), Err(OutcomeError::Layout));
    }
    ring[EPOCH].store(8, Ordering::Relaxed);
    assert_eq!(binding(&ring.as_slice(), 6), Ok(written));
    // A header whose C_m + C_r + 1 overflows.
    ring[MESSAGES].store(u64::MAX, Ordering::Relaxed);
    assert_eq!(binding(&ring.as_slice(), 6), Err(OutcomeError::Layout));
}

fn range_record(start: u64) -> Record {
    Record {
        kind: Kind::Range,
        receiver: 1,
        ..message(Kind::Range, start)
    }
}

/// Synthetic boundary fixture: starts a real ring, writer and reader,
/// fast-forwards private cursors to `target - capacity`, then runs one full
/// ring of real `produce` and `poll` calls so every slot head, writer cursor,
/// reader cursor and consumed credit is consistent at `target`.
fn exclusive_fixture_at(
    target: u64,
    capacity: u64,
) -> (Vec<AtomicU64>, AtomicU64, OutcomeWriter, OutcomeReader) {
    let ring = ring(capacity);
    let seed = target.checked_sub(capacity).unwrap();
    let consumed = AtomicU64::new(seed);
    let mut writer = OutcomeWriter::new(capacity).unwrap();
    writer.written = seed;
    writer.consumed = seed;
    let mut reader = OutcomeReader::attach(&ring.as_slice(), 2).unwrap();
    reader.next = seed + 1;
    for step in 0..capacity {
        let expected = seed + 1 + step;
        assert_eq!(
            writer
                .produce(&ring, &consumed, message(Kind::Submitted, step * 64))
                .unwrap(),
            Produced::Written(expected)
        );
        let mut seen = Vec::new();
        assert_eq!(
            reader
                .poll(&ring.as_slice(), &consumed, 1, |seq, _| seen.push(seq))
                .unwrap(),
            1
        );
        assert_eq!(seen, [expected]);
    }
    assert_eq!(writer.written, target);
    assert_eq!(consumed.load(Ordering::Relaxed), target);
    assert_eq!(reader.next, target + 1);
    assert!(!reader.ended());
    assert_eq!(writer.faulted(), None);
    // The next slot holds `target + 1 - capacity`, so polling before the next
    // write is cleanly pending.
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |_, _| {}),
        Ok(0)
    );
    (ring, consumed, writer, reader)
}

/// Synthetic control at `u64::MAX - 1`: one range record is delivered once,
/// a follow-up poll is pending with no duplicate callback, and the writer can
/// still append the final ordinal `u64::MAX`.
#[test]
fn final_ordinal_control_exclusive_range_at_max_minus_one_is_stable() {
    let (ring, consumed, mut writer, mut reader) = exclusive_fixture_at(u64::MAX - 2, 4);
    let expected = range_record(1024);
    assert_eq!(
        writer.produce(&ring, &consumed, expected),
        Ok(Produced::Written(u64::MAX - 1))
    );

    let mut first_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            first_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(first_seen, [(u64::MAX - 1, expected)]);
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX - 1);
    assert_eq!(reader.next, u64::MAX);
    assert!(!reader.ended());

    let mut second_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            second_seen.push((seq, rec));
        }),
        Ok(0)
    );
    assert!(second_seen.is_empty());
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX - 1);
    assert_eq!(
        writer.produce(&ring, &consumed, range_record(1088)),
        Ok(Produced::Written(u64::MAX))
    );
}

/// Synthetic reproduction at `u64::MAX`: once the final range record is
/// handled, the poll returns `Ok(1)`, credit reaches `u64::MAX`, zero budget
/// returns `Ok(0)`, subsequent positive polls return
/// `OutcomeError::Exhausted` without invoking the callback again, the cursor
/// never wraps, and the writer cannot append.
#[test]
fn final_ordinal_control_exclusive_range_at_max_is_not_redelivered() {
    let (ring, consumed, mut writer, mut reader) = exclusive_fixture_at(u64::MAX - 1, 4);
    let expected = range_record(2048);
    assert_eq!(
        writer.produce(&ring, &consumed, expected),
        Ok(Produced::Written(u64::MAX))
    );
    assert_eq!(
        writer.produce(&ring, &consumed, range_record(2112)),
        Err(OutcomeError::Exhausted)
    );

    let mut first_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            first_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(first_seen, [(u64::MAX, expected)]);
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_ne!(reader.next, 0, "reader cursor must never wrap");
    assert_eq!(reader.next, u64::MAX);

    let mut zero_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 0, |seq, rec| {
            zero_seen.push((seq, rec));
        }),
        Ok(0)
    );
    assert!(zero_seen.is_empty());
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());

    let mut second_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            second_seen.push((seq, rec));
        }),
        Err(OutcomeError::Exhausted)
    );
    assert!(
        second_seen.is_empty(),
        "final range at u64::MAX must not be delivered again: {second_seen:?}"
    );
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_ne!(reader.next, 0, "reader cursor must never wrap");
    assert_eq!(
        writer.produce(&ring, &consumed, range_record(2176)),
        Err(OutcomeError::Exhausted)
    );
}

/// Synthetic reproduction at `u64::MAX`: a panicking handler on the final
/// range record publishes no new credit and keeps the writer unable to append;
/// retrying returns `Ok(1)` and delivers the range once, publishes `u64::MAX`
/// credit, zero budget returns `Ok(0)`, and a later positive poll returns
/// `OutcomeError::Exhausted` without redelivering.
#[test]
fn final_ordinal_control_exclusive_range_panic_then_retry_at_max() {
    let (ring, consumed, mut writer, mut reader) = exclusive_fixture_at(u64::MAX - 1, 4);
    let expected = range_record(3072);
    assert_eq!(
        writer.produce(&ring, &consumed, expected),
        Ok(Produced::Written(u64::MAX))
    );

    let mut panic_attempts = 0usize;
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            panic_attempts += 1;
            assert_eq!((seq, rec), (u64::MAX, expected));
            panic!("final handler failure");
        })
    }));
    assert!(panicked.is_err());
    assert_eq!(panic_attempts, 1);
    assert_eq!(
        consumed.load(Ordering::Relaxed),
        u64::MAX - 1,
        "no new credit after handler failure"
    );
    assert_eq!(reader.next, u64::MAX);
    assert_eq!(
        writer.produce(&ring, &consumed, range_record(3136)),
        Err(OutcomeError::Exhausted)
    );

    let mut retry_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            retry_seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(retry_seen, [(u64::MAX, expected)]);
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_ne!(reader.next, 0, "reader cursor must never wrap");
    assert_eq!(reader.next, u64::MAX);

    let mut after_seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 0, |seq, rec| {
            after_seen.push((seq, rec));
        }),
        Ok(0)
    );
    assert!(after_seen.is_empty());
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());

    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            after_seen.push((seq, rec));
        }),
        Err(OutcomeError::Exhausted)
    );
    assert!(
        after_seen.is_empty(),
        "final range at u64::MAX must not be delivered again after retry: {after_seen:?}"
    );
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_ne!(reader.next, 0, "reader cursor must never wrap");
    assert_eq!(
        writer.produce(&ring, &consumed, range_record(3200)),
        Err(OutcomeError::Exhausted)
    );
}

/// After an ordinary record at `u64::MAX` is consumed, `ended` stays false,
/// zero budget does nothing, and repeated non-zero polls return
/// `OutcomeError::Exhausted` without accessing the ring, invoking the
/// callback, or publishing consumed credit again.
#[test]
fn final_ordinal_control_exclusive_exhausted_repeated_polls_and_zero_budget_do_not_access_ring() {
    let (ring, consumed, mut writer, mut reader) = exclusive_fixture_at(u64::MAX - 1, 4);
    let expected = range_record(4096);
    assert_eq!(
        writer.produce(&ring, &consumed, expected),
        Ok(Produced::Written(u64::MAX))
    );

    let mut seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(seen, [(u64::MAX, expected)]);
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_eq!(reader.next, u64::MAX);

    let empty: &[AtomicU64] = &[];
    consumed.store(42, Ordering::Relaxed);
    assert_eq!(
        reader.poll(&empty, &consumed, 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    assert_eq!(consumed.load(Ordering::Relaxed), 42);
    assert!(!reader.ended());

    for _ in 0..2 {
        assert_eq!(
            reader.poll(&empty, &consumed, 4, |_, _| {
                panic!("exhausted reader must not invoke callback");
            }),
            Err(OutcomeError::Exhausted)
        );
        assert_eq!(consumed.load(Ordering::Relaxed), 42);
        assert!(!reader.ended());
    }
}

/// Terminal `OutcomesLost` at `u64::MAX` ends the stream (`ended() == true`),
/// publishes `u64::MAX` credit once, and subsequent polls (zero or non-zero
/// budget) return `Ok(0)` without touching the ring, callback, or credit.
#[test]
fn final_ordinal_control_exclusive_outcomes_lost_at_max_ends_stream() {
    let (ring, consumed, mut writer, mut reader) = exclusive_fixture_at(u64::MAX - 1, 4);
    assert_eq!(writer.abandon(&ring, 7), Ok(()));

    let mut seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            seen.push((seq, rec));
        }),
        Ok(1)
    );
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, u64::MAX);
    assert_eq!((seen[0].1.kind, seen[0].1.lost), (Kind::OutcomesLost, 7));
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(reader.ended());

    let empty: &[AtomicU64] = &[];
    consumed.store(42, Ordering::Relaxed);
    assert_eq!(
        reader.poll(&empty, &consumed, 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    for _ in 0..2 {
        assert_eq!(
            reader.poll(&empty, &consumed, 4, |_, _| {
                panic!("ended reader must not invoke callback");
            }),
            Ok(0)
        );
    }
    assert_eq!(consumed.load(Ordering::Relaxed), 42);
    assert!(reader.ended());
}

/// A real two-item batch reaching `u64::MAX - 1` then `u64::MAX` with a poll
/// limit of at least 3 delivers both records in order, returns `Ok(2)`,
/// publishes `u64::MAX` credit, never wraps, keeps zero-budget polls inert,
/// and returns `OutcomeError::Exhausted` on subsequent positive polls with no
/// further delivery.
#[test]
fn final_ordinal_control_exclusive_two_item_batch_reaches_max_without_wrap() {
    let (ring, consumed, mut writer, mut reader) = exclusive_fixture_at(u64::MAX - 2, 4);
    let first = message(Kind::Submitted, 5120);
    let second = range_record(5184);
    assert_eq!(
        writer.produce(&ring, &consumed, first),
        Ok(Produced::Written(u64::MAX - 1))
    );
    assert_eq!(
        writer.produce(&ring, &consumed, second),
        Ok(Produced::Written(u64::MAX))
    );
    assert_eq!(
        writer.produce(&ring, &consumed, range_record(5248)),
        Err(OutcomeError::Exhausted)
    );

    let mut seen = Vec::new();
    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |seq, rec| {
            seen.push((seq, rec));
        }),
        Ok(2)
    );
    assert_eq!(seen, [(u64::MAX - 1, first), (u64::MAX, second)]);
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_eq!(reader.next, u64::MAX);

    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 0, |_, _| {
            panic!("zero budget must not invoke callback");
        }),
        Ok(0)
    );
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());

    assert_eq!(
        reader.poll(&ring.as_slice(), &consumed, 4, |_, _| {
            panic!("exhausted reader must not deliver again");
        }),
        Err(OutcomeError::Exhausted)
    );
    assert_eq!(consumed.load(Ordering::Relaxed), u64::MAX);
    assert!(!reader.ended());
    assert_eq!(reader.next, u64::MAX);
}
