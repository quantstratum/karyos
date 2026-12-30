// SPDX-License-Identifier: Apache-2.0

//! Loom model of a sender's applied guard epoch
//! (`karyos_sys::applied_epoch`; `quantstratum-docs:
//! karyos/design/guards-and-abort.md`, "The sender gate and applied
//! epoch"), over the production cell.
//!
//! The sender publishes two applied epochs, each with the last positions
//! it submitted under the epoch before; the guard's owner reads
//! concurrently, retrying on a torn read. Every read it accepts must be
//! one whole publication (or the initial cell): the positions it reports
//! for an applied epoch are those published with that epoch, so an owner
//! that sees a sender applied for close epoch `c` also sees every position
//! the sender submitted before applying it.
//!
//! Negative controls, each of which must fail with "torn applied epoch":
//! the even sequence stored Relaxed (nothing publishes the fields), the
//! fields stored before the odd sequence with no fence, and the in-flight
//! count stored after the even sequence, outside the lock (DN-7).
//!
//! A second model has the rows of a fan-out (ADR-0151): each accepted read has
//! the rows of the publication that its epoch is of. A row is cut to two words
//! here, so that Loom can try them all. Its negative control stores the rows
//! after the even sequence.
//!
//! Run with `make loom`.

#![cfg(loom)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a test model, as ADR-0007 allows in tests"
)]

use karyos_sys::applied_epoch::{
    Applied, AppliedEpoch, CopiedRows, MembershipId, Memberships, WriterControl,
};
use loom::sync::Arc;
use loom::thread;
use std::sync::atomic::{AtomicU64, Ordering};

const PUBLISHED: [Applied; 2] = [
    Applied {
        epoch: 3,
        positions: [64, 32, 0, 0],
        in_flight: 2,
    },
    Applied {
        epoch: 5,
        positions: [128, 96, 0, 0],
        in_flight: 0,
    },
];

fn model(control: WriterControl) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(move || {
        let cell = Arc::new(AppliedEpoch::with_control(control));
        let sender = {
            let cell = Arc::clone(&cell);
            thread::spawn(move || {
                for applied in PUBLISHED {
                    cell.publish(applied);
                }
            })
        };
        // The owner: a bounded number of attempts, each accepted read
        // checked whole.
        for _ in 0..3 {
            if let Some(read) = cell.try_read() {
                let initial = read.epoch == 0 && read.positions == [0; 4] && read.in_flight == 0;
                assert!(
                    initial || PUBLISHED.contains(&read),
                    "torn applied epoch: {read:?}"
                );
            }
            thread::yield_now();
        }
        sender.join().unwrap();
        assert_eq!(cell.try_read(), Some(PUBLISHED[1]));
    });
}

#[test]
fn the_owner_reads_whole_publications() {
    model(WriterControl::None);
}

#[test]
#[should_panic(expected = "torn applied epoch")]
fn control_a_relaxed_publishing_store() {
    model(WriterControl::RelaxedRelease);
}

#[test]
#[should_panic(expected = "torn applied epoch")]
fn control_the_fields_before_the_sequence() {
    model(WriterControl::FieldsBeforeSequence);
}

#[test]
#[should_panic(expected = "torn applied epoch")]
fn control_the_in_flight_count_outside_the_sequence() {
    model(WriterControl::InFlightOutsideSequence);
}

/// One destination: a membership joins, then it ends and another one joins. The
/// second publication changes one row and fills the other.
///
/// Within its bound Loom tries only a part of the orders, and which one depends on
/// who goes first: with the owner first it never gave the second publication. So the
/// model runs both ways, and fails if one of the three answers did not come up.
fn rows_model(control: WriterControl) {
    const OLD: MembershipId = MembershipId {
        slot: 1,
        generation: 1,
    };
    const NEW: MembershipId = MembershipId {
        slot: 1,
        generation: 2,
    };
    // Reads that gave nothing, the first publication, and the second one. Counted
    // over both orders of this model, so not with an atomic of Loom, and not shared
    // with the model of the control.
    let seen: std::sync::Arc<[AtomicU64; 3]> = std::sync::Arc::default();
    let one_order = |owner_first: bool| {
        let seen = std::sync::Arc::clone(&seen);
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(move || {
            // Shared as the driver shares it; the atomics inside are those of Loom.
            let mut table = Memberships::with_control(control, 1);
            let cell = std::sync::Arc::clone(table.cell());
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
            table.join(address, OLD).unwrap();
            // Before the owner starts: each word has two values to try and not three.
            table.publish(PUBLISHED[0]);
            let sender = thread::spawn(move || {
                table.end(address, OLD).unwrap();
                table.join(address, NEW).unwrap();
                table.publish(PUBLISHED[1]);
            });
            let mut rows = CopiedRows::with_room_for(&cell);
            let check = |applied: Applied, rows: &CopiedRows| {
                let rows: Vec<_> = rows
                    .rows()
                    .map(|row| (row.membership, row.served))
                    .collect();
                let expected: &[_] = match applied.epoch {
                    3 => &[(OLD, true)],
                    _ => &[(OLD, false), (NEW, true)],
                };
                assert_eq!(rows, expected, "torn rows at epoch {}", applied.epoch);
            };
            if !owner_first {
                thread::yield_now();
            }
            // One attempt, at any point of the second publication: each further one would
            // multiply the states and find no other kind of read.
            let read = cell.try_read_rows(&mut rows);
            let answer = read.map_or(0, |(applied, _)| if applied.epoch == 3 { 1 } else { 2 });
            seen[answer].fetch_add(1, Ordering::Relaxed);
            if let Ok((applied, forgotten)) = read {
                assert_eq!(forgotten, 0);
                check(applied, &rows);
            }
            sender.join().unwrap();
            let (applied, _) = cell.try_read_rows(&mut rows).unwrap();
            assert_eq!(applied, PUBLISHED[1]);
            check(applied, &rows);
        });
    };
    one_order(true);
    one_order(false);
    let seen = seen.each_ref().map(|count| count.load(Ordering::Relaxed));
    assert!(!seen.contains(&0), "an answer never came up: {seen:?}");
}

#[test]
fn the_owner_reads_the_rows_of_the_epoch() {
    rows_model(WriterControl::None);
}

#[test]
#[should_panic(expected = "torn rows")]
fn control_the_rows_outside_the_sequence() {
    rows_model(WriterControl::RowsOutsideSequence);
}
