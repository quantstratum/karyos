// SPDX-License-Identifier: Apache-2.0

//! Loom models of the shared outcome ring's slot reuse (karyos#1497,
//! ADR-0141), on the production writer and reader: the writer reuses a slot
//! while a faulted handle copies the record it held, and while a live
//! handle waits for the record it will hold.
//!
//! Each negative control leaves out one step of the protocol through
//! `without_step` and must deliver a wrong record: `wrong record` is raised
//! only by the handler, on a record the reader accepted.
//!
//! Run with `make loom`.

#![cfg(loom)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test model, as ADR-0007 allows in tests"
)]

use std::sync::atomic::{AtomicUsize as Tally, Ordering as TallyOrdering};

use karyos_sys::outcome_ring::shared::{
    self, ReuseStep, SharedBinding, SharedOutcomeReader, SharedOutcomeWriter, SharedProduced,
    SharedRecord,
};
use karyos_sys::outcome_ring::{Kind, LOST_UNKNOWN, Record, ring_words};
use karyos_sys::sync::{AtomicU64, Ordering};
use loom::sync::Arc;
use loom::thread;

/// Two handles of quota 1 and no range: four slots, two ordinary records
/// unread at most.
const BINDING: SharedBinding = SharedBinding {
    messages: 1,
    ranges: 0,
    guard_index: 0,
    epoch: 2,
    handles: 2,
};
/// The sequence whose record is replaced, and the one that replaces it.
const OLD: u64 = 1;
const NEW: u64 = 5;

/// The range record of `sequence`, which every handle delivers: each field
/// that may differ between two records does.
fn range(sequence: u64) -> Record {
    Record {
        kind: Kind::Range,
        lane: 0,
        receiver: 0,
        incarnation: sequence,
        start: sequence * 64,
        end: sequence * 64 + 64,
        epoch: 2,
        reason: sequence,
        lost: 0,
    }
}

/// Which handle polls while the writer reuses the slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// The faulted one, which expects `OLD`.
    Old,
    /// The live one, which expects `NEW`.
    New,
}

/// What the writer writes over the slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writes {
    /// An ordinary record.
    Range,
    /// The live handle's `OutcomesLost`.
    Terminal,
}

/// How many executions delivered the record expected, found the handle
/// lapped, and found nothing yet.
#[derive(Default)]
struct Seen {
    record: Tally,
    lapped: Tally,
    pending: Tally,
}

/// Polls once and checks what the handler was given: the record expected,
/// whole, or for the faulted handle its loss. `false` when nothing was read.
fn poll(
    reader: &mut SharedOutcomeReader,
    ring: &[AtomicU64],
    cell: &AtomicU64,
    (reads, writes): (Reads, Writes),
    seen: &Seen,
) -> bool {
    let expected = match reads {
        Reads::Old => OLD,
        Reads::New => NEW,
    };
    let mut delivered = None;
    let read = reader
        .poll(&ring, cell, 1, |sequence, record| {
            assert_eq!(sequence, expected);
            delivered = Some(record);
        })
        .unwrap();
    let Some(record) = delivered else {
        assert_eq!((read, cell.load(Ordering::Relaxed)), (0, expected - 1));
        assert!(!reader.ended());
        let _ = seen.pending.fetch_add(1, TallyOrdering::Relaxed);
        return false;
    };
    assert_eq!(read, 1);
    let lost = Record {
        kind: Kind::OutcomesLost,
        incarnation: 0,
        start: 0,
        end: 0,
        epoch: 0,
        reason: 0,
        lost: LOST_UNKNOWN,
        ..range(expected)
    };
    if reads == Reads::Old && record == SharedRecord::Delivered(lost) {
        // Lapped: ended, and nothing is credited.
        assert!(reader.ended());
        assert_eq!(cell.load(Ordering::Relaxed), expected - 1);
        let _ = seen.lapped.fetch_add(1, TallyOrdering::Relaxed);
        return true;
    }
    let whole = match (reads, writes) {
        (Reads::New, Writes::Terminal) => lost,
        _ => range(expected),
    };
    assert_eq!(record, SharedRecord::Delivered(whole), "wrong record");
    assert_eq!(cell.load(Ordering::Relaxed), expected);
    let _ = seen.record.fetch_add(1, TallyOrdering::Relaxed);
    true
}

fn model(reads: Reads, writes: Writes, omitted: Option<ReuseStep>) -> std::sync::Arc<Seen> {
    let seen = std::sync::Arc::new(Seen::default());
    let tally = std::sync::Arc::clone(&seen);
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(move || {
        let words = ring_words(usize::try_from(BINDING.capacity().unwrap()).unwrap()).unwrap();
        let ring: Arc<Vec<AtomicU64>> = Arc::new((0..words).map(|_| AtomicU64::new(0)).collect());
        shared::init(&ring, &BINDING).unwrap();
        let slow = Arc::new(AtomicU64::new(0));
        let live = Arc::new(AtomicU64::new(0));
        let mut writer = SharedOutcomeWriter::new(&BINDING).unwrap();
        if let Some(step) = omitted {
            writer = writer.without_step(step);
        }
        assert_eq!((writer.attach(0), writer.attach(1)), (Ok(0), Ok(0)));

        // Before the race: records 1 and 2, then handle 0, which read
        // nothing, is faulted by record 3, and the third range is record 4.
        // Record 5 is next and takes record 1's slot.
        let cells = [&*slow, &*live];
        for sequence in [1, 2, 4] {
            assert_eq!(
                writer.produce(&ring, &cells, range(sequence)),
                Ok(SharedProduced::Written(sequence))
            );
            live.store(sequence, Ordering::Relaxed);
        }
        assert!(writer.faulted(0) && !writer.faulted(1));

        let (slot, cell, after) = match reads {
            Reads::Old => (0, &slow, OLD - 1),
            Reads::New => (1, &live, NEW - 1),
        };
        let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, slot, after).unwrap();
        if let Some(step) = omitted {
            reader = reader.without_step(step);
        }
        let polling = {
            let (ring, cell) = (Arc::clone(&ring), Arc::clone(cell));
            let tally = std::sync::Arc::clone(&tally);
            thread::spawn(move || {
                let read = poll(&mut reader, &ring, &cell, (reads, writes), &tally);
                (reader, read)
            })
        };
        match writes {
            Writes::Range => assert_eq!(
                writer.produce(&ring, &[&*slow, &*live], range(NEW)),
                Ok(SharedProduced::Written(NEW))
            ),
            Writes::Terminal => writer.abandon(&ring).unwrap(),
        }
        let (mut reader, read) = polling.join().unwrap();
        assert_eq!(writer.written(), NEW);
        // A poll that met the slot being written read nothing; the next one,
        // after the write, does.
        assert!(read || poll(&mut reader, &ring, cell, (reads, writes), &tally));
    });
    seen
}

fn count(tally: &Tally) -> usize {
    tally.load(TallyOrdering::Relaxed)
}

#[test]
fn a_lapped_reader_delivers_its_record_or_the_loss() {
    for writes in [Writes::Range, Writes::Terminal] {
        let seen = model(Reads::Old, writes, None);
        assert!(count(&seen.record) > 0 && count(&seen.lapped) > 0);
        assert!(count(&seen.pending) > 0);
    }
}

#[test]
fn a_waiting_reader_delivers_the_new_record_or_nothing_yet() {
    for writes in [Writes::Range, Writes::Terminal] {
        let seen = model(Reads::New, writes, None);
        assert!(count(&seen.record) > 0 && count(&seen.pending) > 0);
        assert_eq!(count(&seen.lapped), 0);
    }
}

#[test]
#[should_panic(expected = "wrong record")]
fn control_a_reused_slot_not_invalidated() {
    let _ = model(Reads::Old, Writes::Range, Some(ReuseStep::Invalidation));
}

#[test]
#[should_panic(expected = "wrong record")]
fn control_no_release_fence_after_the_invalidation() {
    let _ = model(Reads::Old, Writes::Range, Some(ReuseStep::ReleaseFence));
}

#[test]
#[should_panic(expected = "wrong record")]
fn control_no_acquire_fence_before_the_second_load() {
    let _ = model(Reads::Old, Writes::Range, Some(ReuseStep::AcquireFence));
}

#[test]
#[should_panic(expected = "wrong record")]
fn control_a_relaxed_publication() {
    let _ = model(Reads::New, Writes::Range, Some(ReuseStep::PublishRelease));
}

#[test]
#[should_panic(expected = "wrong record")]
fn control_a_relaxed_first_load() {
    let _ = model(Reads::New, Writes::Range, Some(ReuseStep::InitialAcquire));
}
