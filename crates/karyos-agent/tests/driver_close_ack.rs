// SPDX-License-Identifier: Apache-2.0

//! The agent's [`DriverCloseAck`] against the driver's
//! `guard_ack::DriverClose` (karyos#719, karyos#689): the conversion a
//! product makes between them, here in a test because the agent's library
//! never depends on the driver (`karyos-tools/tests/crate_graph.rs`), and
//! the proof that the agent derives the same effective state as the driver
//! for every state a driver reports, a later epoch applied included.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_agent::guard_import::{AckState, DriverCloseAck, UnreachableReceivers};
use karyos_driver::guard_ack::{DriverClose, DriverUnknown, Unreachable};

/// The close's epoch in every case.
const EPOCH: u64 = 5;

/// A product's conversion of one driver's part.
fn driver_close_ack(close: &DriverClose) -> DriverCloseAck {
    let mut ack = DriverCloseAck::new(close.driver);
    ack.applied_epoch = close.applied_epoch;
    ack.remaining_work = close.remaining_work;
    ack.unanswered = close.unknown.unanswered;
    ack.stale = close.unknown.stale;
    ack.pending_senders = u64::try_from(close.unknown.pending_senders).unwrap();
    ack.overdue_senders = u64::try_from(close.unknown.overdue_senders).unwrap();
    ack.no_senders = close.unknown.no_senders;
    ack.unreachable = match close.unknown.unreachable {
        None => UnreachableReceivers::Unanswered,
        Some(Unreachable::NotTracked) => UnreachableReceivers::NotTracked,
    };
    ack
}

/// A driver that answered for the close at `epoch`.
fn answered(epoch: Option<u64>, work: u64, pending: usize, overdue: usize) -> DriverClose {
    DriverClose {
        driver: 7,
        applied_epoch: epoch,
        remaining_work: work,
        unknown: DriverUnknown {
            unanswered: false,
            stale: false,
            pending_senders: pending,
            overdue_senders: overdue,
            no_senders: false,
            unreachable: Some(Unreachable::NotTracked),
        },
    }
}

#[test]
fn the_agent_derives_the_drivers_effective_state_for_every_driver_state() {
    let unanswered = DriverClose::new(7, EPOCH, None);
    let mut stale = answered(None, 0, 0, 0);
    stale.unknown.stale = true;
    let mut no_senders = answered(None, 0, 0, 0);
    no_senders.unknown.no_senders = true;
    let cases = [
        ("unanswered", unanswered, AckState::Unknown),
        ("stale", stale, AckState::Unknown),
        ("no senders", no_senders, AckState::Incomplete),
        ("pending", answered(None, 0, 2, 0), AckState::Incomplete),
        ("overdue", answered(None, 0, 2, 1), AckState::Incomplete),
        (
            "in flight",
            answered(Some(EPOCH), 3, 0, 0),
            AckState::Incomplete,
        ),
        (
            "effective",
            answered(Some(EPOCH), 0, 0, 0),
            AckState::Effective,
        ),
        (
            "a later epoch applied",
            answered(Some(EPOCH + 2), 0, 0, 0),
            AckState::Effective,
        ),
        (
            "a later epoch, work in flight",
            answered(Some(EPOCH + 2), 1, 0, 0),
            AckState::Incomplete,
        ),
    ];
    for (name, close, state) in cases {
        let ack = driver_close_ack(&close);
        assert_eq!(ack.state(EPOCH), state, "{name}");
        assert_eq!(
            ack.state(EPOCH) == AckState::Effective,
            close.effective(EPOCH),
            "{name}: the agent and the driver agree"
        );
        assert_eq!(ack.driver, close.driver, "{name}");
    }
    assert_eq!(
        driver_close_ack(&DriverClose::new(7, EPOCH, None)).unreachable,
        UnreachableReceivers::Unanswered
    );
    assert_eq!(
        driver_close_ack(&answered(Some(EPOCH), 0, 0, 0)).unreachable,
        UnreachableReceivers::NotTracked
    );
}
