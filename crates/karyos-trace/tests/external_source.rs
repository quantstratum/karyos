// SPDX-License-Identifier: Apache-2.0

//! A [`JournalSource`] implemented outside the crate names and builds every
//! type its contract carries through `karyos_trace` paths alone
//! (karyos#1305): the collection [`Stamp`] of [`Collected::Record`], the
//! [`DropRange`]s of [`SourceLosses::ranges`] and the [`JournalError`] a
//! [`TraceError::Journal`] carries. This file names no `karyos_protocol`
//! path; it compiles only while the crate re-exports them.

#![allow(clippy::panic, reason = "test helpers, as ADR-0007 allows in tests")]

use karyos_trace::{
    Collected, DropRange, JournalError, JournalSource, ObservedTime, ObserverId, Point,
    PublicationId, SourceLosses, SourceState, Stamp, TraceError, TraceIds, TraceRecord,
};

/// A stored journal replayed from memory, as a downstream reader of a
/// persisted journal would hold it.
#[derive(Debug)]
struct Stored {
    items: Vec<Collected>,
    drops: Vec<DropRange>,
}

impl JournalSource for Stored {
    fn observer(&self) -> ObserverId {
        ObserverId {
            driver: [7, 8],
            journal: 1,
        }
    }

    fn take(&mut self) -> Collected {
        if self.items.is_empty() {
            Collected::Closed
        } else {
            self.items.remove(0)
        }
    }

    fn losses(&mut self) -> SourceLosses {
        SourceLosses {
            attempted: 4,
            stored: 1,
            lost_before: None,
            ranges: self.drops.clone(),
            mirror_ranges: Vec::new(),
        }
    }

    fn state(&self) -> SourceState {
        SourceState::Closed { boundary: Some(4) }
    }
}

fn record() -> TraceRecord {
    TraceRecord {
        point: Point::Publish,
        publication: PublicationId {
            driver: [7, 8],
            registration: 2,
            stream_id: 10,
            session_id: 11,
            incarnation: 1,
        },
        lane: 0,
        position: 0,
        ids: TraceIds {
            trace_id: [1, 2],
            span_id: 3,
            parent_span_id: 0,
            message_id: 0,
        },
        observed: ObservedTime {
            time: 100,
            clock: 1,
            epoch: 0,
            uncertainty: 5,
        },
        subscriber: None,
        packet: None,
        network: None,
        root: true,
    }
}

#[test]
fn an_external_source_builds_its_stamps_and_drop_ranges_from_karyos_trace_alone() {
    let stamp = Stamp {
        time: 100,
        clock: 1,
        epoch: 0,
    };
    let drop = DropRange {
        first: 1,
        last: 2,
        first_time: 110,
        last_time: 120,
        clock: 1,
        epoch: 0,
    };
    let mut source = Stored {
        items: vec![Collected::Record {
            sequence: 0,
            gap: None,
            record: record(),
            collected: stamp,
        }],
        drops: vec![drop],
    };

    match source.take() {
        Collected::Record {
            sequence,
            collected,
            ..
        } => {
            assert_eq!(sequence, 0);
            assert_eq!(collected, stamp);
        }
        other => panic!("expected the stored record, got {other:?}"),
    }
    assert!(matches!(source.take(), Collected::Closed));
    assert_eq!(source.losses().ranges, vec![drop]);
}

#[test]
fn an_external_source_names_the_journal_cause_of_a_trace_error() {
    let error = TraceError::from(JournalError::StampRegression);
    assert!(matches!(
        error,
        TraceError::Journal(JournalError::StampRegression)
    ));
}
