// SPDX-License-Identifier: Apache-2.0

//! A crate outside `karyos-trace` registers every kind of journal with a
//! [`TraceReport`] through `karyos_trace` paths alone (karyos#1349): both
//! [`NetSide`]s of [`TraceReport::add_network_source`], and any [`Lane`] of
//! [`TraceReport::add_subscriber_source`] and [`TraceReport::out_of_scope`],
//! with the [`LayoutError`] a refused lane returns. This file names no
//! `karyos_protocol` path; it compiles only while the crate re-exports
//! them.

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use std::collections::VecDeque;

use karyos_trace::{
    AttributionConfig, ClockProvenance, Collected, HistogramConfig, HostMonotonicClock,
    JournalClock, JournalSource, Lane, LayoutError, NetSide, NetworkPath, ObservedTime, ObserverId,
    Point, PublicationId, PublicationKey, SourceLosses, SourceState, Stamp, SubscriberId,
    TraceAnswer, TraceIds, TraceRecord, TraceReport, Verdict,
};

const DRIVER: [u64; 2] = [1, 2];

const PUBLICATION: PublicationId = PublicationId {
    driver: DRIVER,
    registration: 3,
    stream_id: 10,
    session_id: 1,
    incarnation: 1,
};

const ATTRIBUTION: AttributionConfig = AttributionConfig {
    span: u64::MAX,
    max_traces: 64,
    max_intervals: 16,
};

const HISTOGRAM: HistogramConfig = HistogramConfig {
    digits: 2,
    highest: 1 << 40,
    unit: 1,
};

/// A stored journal replayed from memory, closed with `state`.
#[derive(Debug)]
struct Stored {
    journal: u64,
    items: VecDeque<Collected>,
    attempted: u64,
    state: SourceState,
}

impl JournalSource for Stored {
    fn observer(&self) -> ObserverId {
        ObserverId {
            driver: DRIVER,
            journal: self.journal,
        }
    }

    fn take(&mut self) -> Collected {
        self.items.pop_front().unwrap_or(Collected::Closed)
    }

    fn losses(&mut self) -> SourceLosses {
        SourceLosses {
            attempted: self.attempted,
            stored: 0,
            lost_before: None,
            ranges: Vec::new(),
            mirror_ranges: Vec::new(),
        }
    }

    fn state(&self) -> SourceState {
        self.state
    }
}

fn stored(journal: u64, records: &[TraceRecord], boundary: Option<u64>) -> Stored {
    let items = records
        .iter()
        .zip(0u64..)
        .map(|(record, sequence)| Collected::Record {
            sequence,
            gap: None,
            record: *record,
            collected: Stamp {
                time: record.observed.time,
                clock: record.observed.clock,
                epoch: record.observed.epoch,
            },
        })
        .collect();
    Stored {
        journal,
        items,
        attempted: records.len() as u64,
        state: SourceState::Closed { boundary },
    }
}

/// `point` of the lane 0 message at `position` in trace `[1, 1]`.
fn observation(point: Point, position: u64, time: u64) -> TraceRecord {
    TraceRecord {
        point,
        publication: PUBLICATION,
        lane: 0,
        position,
        ids: TraceIds {
            trace_id: [1, 1],
            span_id: 1,
            parent_span_id: 0,
            message_id: position,
        },
        observed: ObservedTime {
            time,
            clock: 1,
            epoch: HostMonotonicClock::EPOCH,
            uncertainty: 10,
        },
        subscriber: (point == Point::SubscriberPoll).then_some(SubscriberId {
            driver: DRIVER,
            registration: 9,
            incarnation: 1,
        }),
        packet: None,
        network: None,
        root: point == Point::Publish,
    }
}

/// The frame of message `message` at `frame`, observed at `point`.
fn fragment(point: Point, message: u64, frame: u64, time: u64, path: u32) -> TraceRecord {
    TraceRecord {
        position: frame,
        ids: TraceIds {
            message_id: message,
            ..observation(point, message, time).ids
        },
        subscriber: None,
        network: Some(NetworkPath { path, attempt: 0 }),
        root: false,
        ..observation(point, message, time)
    }
}

fn clock() -> JournalClock {
    JournalClock {
        provenance: ClockProvenance::HostMonotonic,
        driver_time_namespace: true,
    }
}

fn key() -> PublicationKey {
    PublicationKey::from(PUBLICATION)
}

/// A report over the publisher journal (the `Publish` of the lane 0
/// message at 64) and a subscriber journal of `lane` holding `polls`.
fn report(lane: Lane, polls: &[TraceRecord]) -> TraceReport {
    let mut report = TraceReport::new(ATTRIBUTION, HISTOGRAM);
    report
        .add_publisher_source(
            stored(1, &[observation(Point::Publish, 64, 10)], None),
            clock(),
            key(),
        )
        .unwrap();
    report
        .add_subscriber_source(stored(2, polls, Some(1 << 20)), clock(), key(), lane, 0)
        .unwrap();
    report
}

/// The lane `number`, as a downstream signature names it and its refusal.
fn lane(number: u8) -> Result<Lane, LayoutError> {
    Lane::try_new(number)
}

/// Network journals from `karyos_trace` paths alone: one registered with
/// each [`NetSide`]. With both holding the message's frame its trace is
/// `Complete`; an expected network journal that never committed it makes
/// the trace `Incomplete`. The report records the side and its verdicts do
/// not depend on it today, so this holds the registration, not the side.
#[test]
fn an_external_crate_registers_a_network_journal_of_each_side() {
    let poll = observation(Point::SubscriberPoll, 64, 90);
    for (committed, verdict) in [(true, Verdict::Complete), (false, Verdict::Incomplete)] {
        let mut report = report(Lane::ZERO, &[poll]);
        let sender = report
            .add_network_source(
                stored(
                    3,
                    &[fragment(Point::SenderPickup, 64, 64, 20, 0)],
                    Some(2880),
                ),
                clock(),
                key(),
                NetSide::Sender,
                0,
                Some(0),
            )
            .unwrap();
        let commits = if committed {
            vec![fragment(Point::ReceiverCommit, 64, 64, 40, 1)]
        } else {
            Vec::new()
        };
        let receiver = report
            .add_network_source(
                stored(4, &commits, Some(2880)),
                clock(),
                key(),
                NetSide::Receiver,
                0,
                Some(0),
            )
            .unwrap();
        assert_ne!(sender, receiver);
        report.drain().unwrap();
        assert_eq!(
            report.trace([1, 1]),
            TraceAnswer::Final(verdict),
            "receiver committed: {committed}"
        );
        assert_eq!(report.messages().len(), 1);
    }
}

/// Both variants are plain values of the re-exported type.
#[test]
fn an_external_crate_names_both_network_sides() {
    let sides: [NetSide; 2] = [NetSide::Sender, NetSide::Receiver];
    assert_ne!(sides[0], sides[1]);
}

/// Every lane is built through `karyos_trace` alone, and a lane out of
/// range is refused with an error the caller can name.
#[test]
fn an_external_crate_builds_every_lane_and_names_its_refusal() {
    for number in 0..Lane::COUNT {
        assert_eq!(lane(number).map(Lane::get), Ok(number));
    }
    assert_eq!(lane(0), Ok(Lane::ZERO));
    assert_eq!(
        lane(Lane::COUNT),
        Err(LayoutError::InvalidLane { lane: Lane::COUNT })
    );
}

/// A subscriber journal registered with its real lane is expected only
/// for that lane's messages (karyos#992): the lane 0 message polled by
/// nobody is `Incomplete` against a lane 0 subscriber journal and
/// `Complete` against a lane 2 one. No lane-zero fallback is needed.
#[test]
fn an_external_crate_registers_a_subscriber_journal_of_any_lane() {
    let mut zero = report(Lane::ZERO, &[]);
    zero.drain().unwrap();
    assert_eq!(zero.trace([1, 1]), TraceAnswer::Final(Verdict::Incomplete));

    let mut two = report(lane(2).unwrap(), &[]);
    two.drain().unwrap();
    assert_eq!(two.trace([1, 1]), TraceAnswer::Final(Verdict::Complete));
}

/// A scope declaration names its lane the same way: declaring lane 2 out
/// of scope leaves the lane 0 message's verdict, declaring lane 0 removes
/// it.
#[test]
fn an_external_crate_declares_a_lane_out_of_scope() {
    let poll = observation(Point::SubscriberPoll, 64, 90);
    let mut other = report(Lane::ZERO, &[poll]);
    other.out_of_scope(key(), Some(lane(2).unwrap()), None);
    other.drain().unwrap();
    assert_eq!(other.trace([1, 1]), TraceAnswer::Final(Verdict::Complete));

    let mut own = report(Lane::ZERO, &[poll]);
    own.out_of_scope(key(), Some(Lane::ZERO), None);
    own.drain().unwrap();
    assert_eq!(own.trace([1, 1]), TraceAnswer::OutOfScope);
}
