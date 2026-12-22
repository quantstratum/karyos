// SPDX-License-Identifier: Apache-2.0

//! Loom model of the shared outcome ring's concurrent overlap between a slow
//! `SharedOutcomeReader` and `SharedOutcomeWriter` wrapping a slot
//! (`karyos#1497`).
//!
//! Run with `make loom`.

#![cfg(loom)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a test model, as ADR-0007 allows in tests"
)]

use karyos_sys::outcome_ring::shared::{
    self, SharedBinding, SharedOutcomeReader, SharedOutcomeWriter, SharedProduced, SharedRecord,
};
use karyos_sys::outcome_ring::{HEADER_WORDS, Kind, LOST_UNKNOWN, Record, ring_words};
use karyos_sys::sync::{AtomicU64, Ordering};
use loom::sync::Arc;
use loom::thread;

const BINDING: SharedBinding = SharedBinding {
    messages: 1,
    ranges: 0,
    guard_index: 0,
    epoch: 2,
    handles: 2,
};

fn message_record(start: u64) -> Record {
    Record {
        kind: Kind::Submitted,
        lane: 0,
        receiver: 0,
        incarnation: 1,
        start,
        end: start + 64,
        epoch: 2,
        reason: 0,
        lost: 0,
    }
}

fn range_record(start: u64) -> Record {
    Record {
        kind: Kind::Range,
        ..message_record(start)
    }
}

#[test]
fn shared_reader_never_observes_torn_or_replaced_record_during_slot_reuse() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(|| {
        let capacity = BINDING.capacity().unwrap();
        let words = ring_words(usize::try_from(capacity).unwrap()).unwrap();
        let ring: Arc<Vec<AtomicU64>> = Arc::new((0..words).map(|_| AtomicU64::new(0)).collect());
        shared::init(&ring, &BINDING).unwrap();
        let consumed0 = Arc::new(AtomicU64::new(0));
        let consumed1 = Arc::new(AtomicU64::new(0));

        let mut writer = SharedOutcomeWriter::new(&BINDING).unwrap();
        assert_eq!(writer.attach(0), Ok(0));
        assert_eq!(writer.attach(1), Ok(0));

        let mut slow = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
        assert!(slow.reserve(0, 64));

        // Write sequence 1 into slot 0 before spawning so both threads race on
        // reading slot 0 vs faulting handle 0 and reusing slot 0 for sequence 4.
        let cells = [&*consumed0, &*consumed1];
        assert_eq!(
            writer.produce(&ring, &cells, message_record(64)),
            Ok(SharedProduced::Written(1))
        );
        consumed1.store(1, Ordering::Release);

        let reader_thread = {
            let ring = Arc::clone(&ring);
            let consumed0 = Arc::clone(&consumed0);
            thread::spawn(move || {
                slow.poll(&ring.as_slice(), &consumed0, 2, |sequence, record| {
                    if let SharedRecord::Delivered(rec) = record {
                        if rec.kind == Kind::OutcomesLost {
                            assert_eq!(rec.lost, LOST_UNKNOWN);
                        } else {
                            match sequence {
                                1 => assert_eq!(rec, message_record(64), "torn or replaced record"),
                                2 => assert_eq!(rec, range_record(200), "torn or replaced record"),
                                4 => assert_eq!(rec, range_record(300), "torn or replaced record"),
                                5 => assert_eq!(rec, range_record(4000), "torn or replaced record"),
                                _ => panic!("unexpected sequence {sequence}"),
                            }
                        }
                    }
                })
                .unwrap();
            })
        };

        // Fault handle 0 (at sequence 3), write sequence 4, and overwrite slot 0
        // with sequence 5.
        let cells = [&*consumed0, &*consumed1];
        let _ = writer.produce(&ring, &cells, range_record(200)).unwrap();
        consumed1.store(writer.written(), Ordering::Release);
        let _ = writer.produce(&ring, &cells, range_record(300)).unwrap();
        consumed1.store(writer.written(), Ordering::Release);
        let _ = writer.produce(&ring, &cells, range_record(4000)).unwrap();

        reader_thread.join().unwrap();
    });
}

#[test]
#[should_panic(expected = "torn or replaced record")]
fn negative_control_without_head_clear_allows_torn_read() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(|| {
        let capacity = BINDING.capacity().unwrap();
        let words = ring_words(usize::try_from(capacity).unwrap()).unwrap();
        let ring: Arc<Vec<AtomicU64>> = Arc::new((0..words).map(|_| AtomicU64::new(0)).collect());
        shared::init(&ring, &BINDING).unwrap();
        let consumed0 = Arc::new(AtomicU64::new(0));
        let consumed1 = Arc::new(AtomicU64::new(0));

        let mut writer = SharedOutcomeWriter::new(&BINDING).unwrap();
        assert_eq!(writer.attach(0), Ok(0));
        assert_eq!(writer.attach(1), Ok(0));

        let mut slow = SharedOutcomeReader::attach(&ring.as_slice(), 1, 1, 0).unwrap();
        assert!(slow.reserve(0, 64));

        let cells = [&*consumed0, &*consumed1];
        assert_eq!(
            writer.produce(&ring, &cells, message_record(64)),
            Ok(SharedProduced::Written(1))
        );

        let reader_thread = {
            let ring = Arc::clone(&ring);
            let consumed0 = Arc::clone(&consumed0);
            thread::spawn(move || {
                let _ = slow.poll(&ring.as_slice(), &consumed0, 1, |sequence, record| {
                    if let SharedRecord::Delivered(rec) = record
                        && rec.kind != Kind::OutcomesLost
                    {
                        assert_eq!(sequence, 1);
                        assert_eq!(rec, message_record(64), "torn or replaced record");
                    }
                });
            })
        };

        // Negative control: overwrite slot 0's payload directly without
        // clearing `head` to 0 first, then publish sequence 4.
        let slot0 = HEADER_WORDS;
        let replacement = [u64::from(Kind::Submitted as u8), 1, 4000, 4064, 2, 0, 0];
        for (i, val) in replacement.into_iter().enumerate() {
            ring[slot0 + 1 + i].store(val, Ordering::Relaxed);
        }
        ring[slot0].store(4, Ordering::Release);

        reader_thread.join().unwrap();
    });
}
