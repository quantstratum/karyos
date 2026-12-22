// SPDX-License-Identifier: Apache-2.0

//! The reuse of a shared outcome slot during a reader's copy (karyos#1497,
//! ADR-0141), over the public reader and writer: the writer allocates
//! nothing when it writes over the slot, and the reader nothing when it
//! finds that out and delivers the loss.

#![cfg(feature = "test-hooks")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::cell::{Cell, RefCell};

use karyos_sys::alloc_count::{CountingAllocator, count};
use karyos_sys::load_words::LoadWords;
use karyos_sys::outcome_ring::shared::{
    SharedBinding, SharedOutcomeReader, SharedOutcomeWriter, SharedProduced, SharedRecord, init,
};
use karyos_sys::outcome_ring::{HEADER_WORDS, Kind, LOST_UNKNOWN, Record, ring_words};
use karyos_sys::sync::{AtomicU64, Ordering};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// The ring as its reader sees it: the first load of the first slot's
/// fourth field runs the writer once.
struct Racing<'a, F: FnMut()> {
    ring: &'a [AtomicU64],
    write: RefCell<F>,
    written: Cell<bool>,
}

impl<F: FnMut()> LoadWords for Racing<'_, F> {
    fn len(&self) -> usize {
        self.ring.len()
    }

    fn load(&self, index: usize) -> Option<u64> {
        if index == HEADER_WORDS + 4 && !self.written.replace(true) {
            (self.write.borrow_mut())();
        }
        LoadWords::load(&self.ring, index)
    }

    fn load_acquire(&self, index: usize) -> Option<u64> {
        LoadWords::load_acquire(&self.ring, index)
    }
}

fn range(sequence: u64) -> Record {
    Record {
        kind: Kind::Range,
        lane: 0,
        receiver: 0,
        incarnation: 1,
        start: sequence * 64,
        end: sequence * 64 + 64,
        epoch: 2,
        reason: 0,
        lost: 0,
    }
}

#[test]
fn a_slot_reused_during_its_copy_allocates_nothing_on_either_side() {
    let binding = SharedBinding {
        messages: 1,
        ranges: 0,
        guard_index: 0,
        epoch: 2,
        handles: 2,
    };
    let words = ring_words(usize::try_from(binding.capacity().unwrap()).unwrap()).unwrap();
    let ring: Vec<AtomicU64> = (0..words).map(|_| AtomicU64::new(0)).collect();
    init(&ring, &binding).unwrap();
    let (slow, live) = (AtomicU64::new(0), AtomicU64::new(0));
    let cells = [&slow, &live];
    let mut writer = SharedOutcomeWriter::new(&binding).unwrap();
    assert_eq!((writer.attach(0), writer.attach(1)), (Ok(0), Ok(0)));
    // Record 3 is the loss of handle 0, which reads nothing; record 5 takes
    // the slot of record 1.
    for sequence in [1, 2, 4] {
        assert_eq!(
            writer.produce(&ring, &cells, range(sequence)),
            Ok(SharedProduced::Written(sequence))
        );
        live.store(sequence, Ordering::Relaxed);
    }
    assert!(writer.faulted(0));
    let mut reader = SharedOutcomeReader::attach(&ring.as_slice(), 1, 0, 0).unwrap();

    let mut produced = None;
    let mut seen = None;
    let (read, operations) = {
        let racing = Racing {
            ring: &ring,
            write: RefCell::new(|| produced = Some(writer.produce(&ring, &cells, range(5)))),
            written: Cell::new(false),
        };
        count(|| {
            reader.poll(&racing, &slow, 4, |sequence, record| {
                seen = Some((sequence, record));
            })
        })
    };
    assert_eq!(read, Ok(1));
    assert_eq!(operations, 0, "the write and the poll allocate nothing");
    assert_eq!(produced, Some(Ok(SharedProduced::Written(5))));
    let Some((1, SharedRecord::Delivered(end))) = seen else {
        panic!("expected the loss of record 1: {seen:?}");
    };
    assert_eq!((end.kind, end.lost), (Kind::OutcomesLost, LOST_UNKNOWN));
    assert!(reader.ended());
    assert_eq!(slow.load(Ordering::Relaxed), 0);
}
