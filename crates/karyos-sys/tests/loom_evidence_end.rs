// SPDX-License-Identifier: Apache-2.0

//! Loom model of the end of the realtime evidence (ADR-0153;
//! `quantstratum-docs: karyos/design/trace-clocks.md`), over the production
//! ring of `karyos_sys::diag_ring` and a state word used as
//! `karyos_sys::trace_mirror` uses its own: the driver appends its last
//! record and then stores `Ended` with Release; a reader loads the state,
//! issues an Acquire fence and then scans. A reader that found `Ended` has the
//! last record or its loss, so it never says of a time that no record will
//! come while one is there. Negative controls: a driver that states the end
//! before its last record, and a reader that scans before it loads the state.
//!
//! Run with `make loom`.

#![cfg(loom)]

use karyos_sys::diag_ring::{FIELDS, RingReader, RingWriter, ring_words, scan};
use karyos_sys::sync::{AtomicU64, Ordering, fence};
use loom::sync::Arc;
use loom::thread;

const RECORD: usize = FIELDS + 2;
const ENDED: u64 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    Right,
    EndBeforeRecord,
    ScanBeforeState,
}

fn model(order: Order) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(move || {
        let words: Arc<Vec<AtomicU64>> = Arc::new(
            (0..ring_words(1, RECORD).unwrap())
                .map(|_| AtomicU64::new(0))
                .collect(),
        );
        let state = Arc::new(AtomicU64::new(1));
        // Record 0, which the last one overwrites: a ring of one record.
        let _ = RingWriter::create(&words, 1, RECORD)
            .unwrap()
            .append(&[10, 11])
            .unwrap();
        let writer = {
            let (words, state) = (Arc::clone(&words), Arc::clone(&state));
            thread::spawn(move || {
                if order == Order::EndBeforeRecord {
                    state.store(ENDED, Ordering::Release);
                }
                let mut ring = RingWriter::resume(&words, RECORD).unwrap();
                let _ = ring.append(&[20, 21]).unwrap();
                state.store(ENDED, Ordering::Release);
            })
        };
        let load_state = || {
            let found = state.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            found == ENDED
        };
        let mut ended = order != Order::ScanBeforeState && load_state();
        let reader = RingReader::new(
            |index| words.get(index).map(|word| word.load(Ordering::Relaxed)),
            RECORD,
        )
        .unwrap();
        let mut cursor = 0;
        let mut last = None;
        let result = scan(&reader, &mut cursor, &mut [0u64; 2], |seq, read| {
            assert_eq!(read[1], read[0] + 1, "a delivered record is torn");
            last = Some(seq);
        });
        if order == Order::ScanBeforeState {
            ended = load_state();
        }
        if ended {
            assert_eq!(last, Some(1), "the end hides a record: {result:?}");
            assert_eq!(result.overwritten, 1);
        }
        writer.join().unwrap();
    });
}

#[test]
fn a_reader_that_finds_the_end_has_the_last_record() {
    model(Order::Right);
}

#[test]
#[should_panic(expected = "the end hides a record")]
fn control_an_end_stated_before_the_last_record_hides_it() {
    model(Order::EndBeforeRecord);
}

#[test]
#[should_panic(expected = "the end hides a record")]
fn control_a_state_loaded_after_the_scan_hides_a_record() {
    model(Order::ScanBeforeState);
}
