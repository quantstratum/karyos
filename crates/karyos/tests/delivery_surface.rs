// SPDX-License-Identifier: Apache-2.0

//! A crate on the `karyos` facade and `karyos-archive` alone implements
//! the live Gateway's [`Port`] and delivers outcomes into a session
//! (karyos#1553): the facade's [`OutcomeRecord`] is what a publication's
//! outcome poll hands out, and [`DeliveryOutcome::from_record`] makes of it
//! what a Port presents. This file names no path of another Karyos crate,
//! and `crates/karyos-tools/tests/supported_paths.rs` fails if a word of
//! it is one.
//!
//! The records here are written by the test, the unit level of a product's
//! tests (owner decision D81 of 2026-12-05): no driver runs.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::VecDeque;

use karyos::{Lane, OutcomeKind, OutcomeRecord};
use karyos_archive::disk::StdDisk;
use karyos_archive::group::capture::{CaptureConfig, capture};
use karyos_archive::group::gateway::live::{Gateway, Port};
use karyos_archive::group::gateway::{
    ClaimCommit, DeliveryOutcome, DeliveryOutcomeError, Dispatched, Effects, Event, GroupGateway,
    PublicationId, TimerId,
};
use karyos_archive::group::journal::{GroupJournal, JournalConfig, MIN_SEGMENT_LENGTH};
use karyos_archive::group::prefix::{Coverage, recover};
use karyos_archive::group::record::{Capture, Clock, JournalHeader, Outcome};
use karyos_archive::group::replay::gateway::{GatewayConfig, ReplayGateway};
use karyos_archive::group::replay::{CursorConfig, ReplayConfig, ReplayCursor};
use karyos_archive::segment::SyncPolicy;

/// The guarded publication's stream and session.
const OUTPUT: (i32, i32) = (7, 1);

/// Every kind with its ring code, message kinds first.
const KINDS: [(OutcomeKind, u8); 9] = [
    (OutcomeKind::Submitted, 1),
    (OutcomeKind::ConfirmedCancelled, 2),
    (OutcomeKind::Unknown, 3),
    (OutcomeKind::Rejected, 4),
    (OutcomeKind::Aborted, 5),
    (OutcomeKind::Range, 16),
    (OutcomeKind::Interrupted, 17),
    (OutcomeKind::Ended, 18),
    (OutcomeKind::OutcomesLost, 19),
];

/// A valid record of `kind` whose fields all differ, so that a swapped
/// one shows: a receiver on the range kinds only, a lost count on outcomes
/// lost only.
fn record(kind: OutcomeKind) -> OutcomeRecord {
    OutcomeRecord {
        kind,
        lane: 2,
        receiver: if kind.is_range() { 5 } else { 0 },
        incarnation: 11,
        start: 64,
        end: 128,
        epoch: 13,
        reason: 17,
        lost: if kind == OutcomeKind::OutcomesLost {
            19
        } else {
            0
        },
    }
}

/// A guarded output of the test's own: its poll hands out the records in
/// order, as a publication's does.
struct Guarded(VecDeque<OutcomeRecord>);

impl Port for Guarded {
    fn publication(&self, _: PublicationId) -> (i32, i32) {
        OUTPUT
    }
    fn offer(&mut self, _: PublicationId, _: &[u8]) -> Outcome {
        Outcome::Gated
    }
    fn claim(
        &mut self,
        _: PublicationId,
        _: usize,
        _: &mut dyn FnMut(&mut [u8]) -> bool,
    ) -> ClaimCommit {
        ClaimCommit::new(Outcome::Gated, None)
    }
    fn poll_outcomes(
        &mut self,
        _: PublicationId,
        max: u32,
        each: &mut dyn FnMut(&DeliveryOutcome),
    ) -> u32 {
        let mut presented = 0;
        while presented < max
            && let Some(record) = self.0.pop_front()
        {
            each(&DeliveryOutcome::from_record(&record).unwrap());
            presented += 1;
        }
        presented
    }
    fn schedule(&mut self, _: TimerId, _: u64) {}
    fn cancel(&mut self, _: TimerId) {}
}

struct Nothing;

impl Coverage for Nothing {
    fn positions(&self, _: u64) -> Option<(u64, u64)> {
        None
    }
    fn ended(&self, _: u64) -> Option<u64> {
        None
    }
}

fn now() -> u64 {
    10
}

/// The handler of both runs: it polls the guarded output twice, so the
/// second poll takes what the first one's maximum left.
fn poll_twice(seen: &mut Vec<DeliveryOutcome>, effects: &mut dyn Effects) {
    for (max, count) in [(4, 4), (8, 5)] {
        let presented = effects.poll_outcomes(PublicationId(0), max, &mut |outcome| {
            seen.push(*outcome);
        });
        assert_eq!(presented, count);
    }
}

/// An external Port delivers an outcome of every kind into a strict
/// session: the handler gets each with its record's fields, the session
/// records them, and a replay of the journal gives the same outcomes.
#[test]
fn an_external_port_delivers_every_kind_of_outcome_into_a_session() {
    let dir = std::env::temp_dir().join(format!("karyos-facade-delivery-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let header = JournalHeader {
        group_id: 1,
        first_group_seq: 1,
        inline_threshold: 64,
        contract_version: 1,
        clock: Clock::HostMonotonic,
        capture: Capture::Strict,
        reopen_hold: 0,
        manifest: b"m",
    };
    let config = JournalConfig::new(MIN_SEGMENT_LENGTH, SyncPolicy::PerSegment);
    let journal = GroupJournal::create(StdDisk, &dir, &header, config).unwrap();
    let (sender, mut job) =
        capture(CaptureConfig::new(1 << 16, 4096, 64), journal, &Nothing).unwrap();
    let port = Guarded(KINDS.iter().map(|(kind, _)| record(*kind)).collect());
    let clock: fn() -> u64 = now;
    let mut gateway = Gateway::new(port, clock, sender, Capture::Strict, 1, 4096, 8).unwrap();

    let mut live = Vec::new();
    let dispatched = gateway.deliver_external(
        1,
        b"poll",
        &mut |_: &Event<'_>, effects: &mut dyn Effects| {
            poll_twice(&mut live, effects);
        },
    );
    assert_eq!(
        dispatched,
        Ok(Dispatched::Event {
            group_seq: 1,
            complete: true
        })
    );
    while job.duty(0, 64, &Nothing).unwrap() {}
    let _ = job.close().unwrap();

    assert_eq!(live.len(), KINDS.len());
    for (outcome, (kind, code)) in live.iter().zip(KINDS) {
        let record = record(kind);
        assert_eq!(outcome.kind, code, "{kind:?}");
        assert_eq!(outcome.lane, Lane::try_new(record.lane).unwrap());
        assert_eq!(outcome.receiver, record.receiver, "{kind:?}");
        assert_eq!(outcome.incarnation, record.incarnation);
        assert_eq!((outcome.start, outcome.end), (record.start, record.end));
        assert_eq!(outcome.epoch, record.epoch);
        assert_eq!(outcome.reason, record.reason);
        assert_eq!(outcome.lost, record.lost, "{kind:?}");
    }

    let mut journal = GroupJournal::recover(StdDisk, &dir, 1, config)
        .unwrap()
        .journal;
    let recovery = recover(&mut journal, &Nothing, 64).unwrap();
    let cursor = ReplayCursor::open(
        journal,
        &recovery,
        &ReplayConfig::new(b"m"),
        CursorConfig::new(1 << 16, 64),
    )
    .unwrap();
    let config = GatewayConfig::new().with_publications(&[OUTPUT]);
    let mut replay = ReplayGateway::new(cursor, &config, None).unwrap();
    let mut replayed = Vec::new();
    let mut handler = |_: &Event<'_>, effects: &mut dyn Effects| {
        poll_twice(&mut replayed, effects);
    };
    assert_eq!(
        replay.dispatch(&mut handler),
        Ok(Dispatched::Event {
            group_seq: 1,
            complete: true
        })
    );
    assert_eq!(replay.dispatch(&mut handler), Ok(Dispatched::End));
    assert_eq!(replayed, live, "the replay gives what the session recorded");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A lane past the last one is refused for every kind.
#[test]
fn a_lane_no_stream_has_is_refused() {
    for (kind, _) in KINDS {
        for lane in [Lane::COUNT, u8::MAX] {
            let mut record = record(kind);
            record.lane = lane;
            assert_eq!(
                DeliveryOutcome::from_record(&record),
                Err(DeliveryOutcomeError::Lane(lane)),
                "{kind:?}"
            );
        }
    }
}

/// A receiver index is refused on each message kind.
#[test]
fn a_receiver_on_a_message_kind_is_refused() {
    for (kind, _) in KINDS.into_iter().filter(|(kind, _)| !kind.is_range()) {
        let mut record = record(kind);
        record.receiver = 1;
        assert_eq!(
            DeliveryOutcome::from_record(&record),
            Err(DeliveryOutcomeError::Receiver { kind, receiver: 1 })
        );
    }
}

/// A lost count is refused on each kind but outcomes lost.
#[test]
fn a_lost_count_on_a_kind_other_than_outcomes_lost_is_refused() {
    for (kind, _) in KINDS
        .into_iter()
        .filter(|(kind, _)| *kind != OutcomeKind::OutcomesLost)
    {
        let mut record = record(kind);
        record.lost = 1;
        assert_eq!(
            DeliveryOutcome::from_record(&record),
            Err(DeliveryOutcomeError::Lost { kind, lost: 1 })
        );
    }
}
