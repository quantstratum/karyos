// SPDX-License-Identifier: Apache-2.0

//! Loom model of the end of a guard sender (`karyos_sys::sender_end`; karyos#1758),
//! over the production type and the production cell.
//!
//! The sender publishes its cell with nothing in flight, exposes work on a queue,
//! publishes the cell for the last time with that work in flight and tells the end.
//! Then the queue closes and it sets the bit of the part. The owner of the guard reads
//! at any point. If it finds the end told, the cell that it read is the last publication
//! and the end names the part. If it finds the work settled, the queue has closed.
//!
//! Negative controls, each of which must fail: the seal stored before the last
//! publication, the seal stored Relaxed, the cell read before the seal, and the bit of
//! the part set Relaxed. With a Relaxed seal the owner finds an end without its part.
//! It still finds the last publication, but only because the cell has a release fence
//! of its own, which the end does not count on.
//!
//! Run with `make loom`.

#![cfg(loom)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test model, as ADR-0007 allows in tests"
)]

use core::num::NonZeroU32;

use karyos_sys::applied_epoch::{Applied, AppliedEpoch};
use karyos_sys::sender_end::{EndControl, SenderEnd};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, Ordering};
use loom::thread;

/// Its last but one publication: the close is applied, and nothing is in flight.
const BEFORE: Applied = Applied {
    epoch: 3,
    positions: [64, 0, 0, 0],
    in_flight: 0,
};
/// Its last one.
const LAST: Applied = Applied {
    in_flight: 1,
    ..BEFORE
};

/// Two parts, so that one without work is there as well.
const PARTS: usize = 2;
/// The part of the work, and its epoch.
const PART: usize = 1;
const EPOCH: NonZeroU32 = NonZeroU32::MIN;

fn model(control: EndControl) {
    // Reads of an end not told, of one told, and of one settled. Counted over all the
    // orders, so not with an atomic of Loom.
    let seen: std::sync::Arc<[std::sync::atomic::AtomicU64; 3]> = std::sync::Arc::default();
    let counts = std::sync::Arc::clone(&seen);
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(move || {
        let cell = Arc::new(AppliedEpoch::new());
        // Before the owner starts: each word has two values to try and not three.
        cell.publish(BEFORE);
        let end = Arc::new(SenderEnd::<PARTS>::with_control(control));
        // The queue, which the owner cannot see. Relaxed: only the end orders it.
        let closed = Arc::new(AtomicBool::new(false));
        let sender = {
            let (cell, end, closed) = (Arc::clone(&cell), Arc::clone(&end), Arc::clone(&closed));
            thread::spawn(move || {
                let mut parts = [None; PARTS];
                parts[PART] = Some(EPOCH);
                end.tell(parts, || cell.publish(LAST));
                closed.store(true, Ordering::Relaxed);
                end.part_closed(PART);
            })
        };
        let owner = || {
            // A torn read says nothing.
            let read = end.read(|| cell.try_read());
            let answer = match read {
                None => 0,
                Some((told, last)) => {
                    let named = told.settled(1, |part, epoch| (part, epoch) == (PART, EPOCH));
                    assert!(named, "a told end without its part");
                    let settled = told.settled(1, |_, _| false);
                    assert!(
                        !settled || closed.load(Ordering::Relaxed),
                        "settled before the queue closed"
                    );
                    if let Some(last) = last {
                        assert_eq!(last, LAST, "not the last publication");
                    }
                    1 + usize::from(settled)
                }
            };
            counts[answer].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            answer
        };
        for _ in 0..2 {
            let _ = owner();
            thread::yield_now();
        }
        sender.join().unwrap();
        assert_eq!(owner(), 2, "settled in the end");
    });
    let seen = seen
        .each_ref()
        .map(|count| count.load(std::sync::atomic::Ordering::Relaxed));
    assert!(!seen.contains(&0), "an answer never came up: {seen:?}");
}

#[test]
fn the_owner_settles_only_what_the_sender_ended() {
    model(EndControl::None);
}

#[test]
#[should_panic(expected = "not the last publication")]
fn control_the_seal_before_the_cell() {
    model(EndControl::SealBeforeCell);
}

#[test]
#[should_panic(expected = "a told end without its part")]
fn control_a_relaxed_seal() {
    model(EndControl::RelaxedSeal);
}

#[test]
#[should_panic(expected = "not the last publication")]
fn control_the_cell_read_before_the_seal() {
    model(EndControl::CellReadFirst);
}

#[test]
#[should_panic(expected = "settled before the queue closed")]
fn control_a_relaxed_bit_of_a_part() {
    model(EndControl::RelaxedClosed);
}
