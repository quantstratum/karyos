// SPDX-License-Identifier: Apache-2.0

//! The effective-close acknowledgement (G-e4), with the gates' cells
//! written directly: the gate's own publication is tested with the gate.

#![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

use std::sync::atomic::{AtomicU64 as StdAtomicU64, Ordering};

use karyos_sys::applied_epoch::Memberships;
use karyos_sys::guard::Closed;

use super::*;
use crate::clock::MonotonicClock;
use crate::embedded::DriverConfig;

const SECOND: u64 = 1_000_000_000;

#[derive(Debug, Clone, Default)]
struct ManualClock {
    now: Arc<StdAtomicU64>,
}

impl MonotonicClock for ManualClock {
    fn now(&mut self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }
}

/// A driver on a manual clock, with a guard open at epoch 2.
fn driver(config: DriverConfig) -> (EmbeddedDriver, GuardHandle, Arc<StdAtomicU64>) {
    let clock = ManualClock::default();
    let now = Arc::clone(&clock.now);
    let mut driver = EmbeddedDriver::with_clock(config, Box::new(clock)).unwrap();
    let guard = driver.add_guard("orders").unwrap();
    assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
    (driver, guard, now)
}

fn applied(epoch: u64, in_flight: u64) -> Applied {
    Applied {
        epoch,
        positions: [64, 0, 0, 0],
        in_flight,
    }
}

#[test]
fn no_sender_says_nothing_about_effectiveness() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert!(ack.senders.is_empty());
    assert_eq!(ack.effective(), None, "no sender is not an applied close");
    assert_eq!(ack.unreachable, Unreachable::NotTracked);
}

/// Applied with work in flight is not effective; drained, it is.
#[test]
fn applied_and_effective_are_told_apart() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (id, cell) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    cell.publish(applied(3, 2));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders,
        vec![(
            id,
            SenderAck::Applied {
                positions: [64, 0, 0, 0],
                in_flight: 2
            }
        )]
    );
    assert_eq!(ack.effective(), Some(false));
    cell.publish(applied(3, 0));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert!(ack.senders[0].1.effective());
    assert_eq!(ack.effective(), Some(true));
}

/// A sender that has not applied the close is pending, and overdue past
/// the timeout, by the driver clock from the close; never closed.
#[test]
fn a_pending_sender_becomes_overdue_never_closed() {
    let config = DriverConfig {
        guard_ack_timeout: SECOND,
        ..DriverConfig::default()
    };
    let (mut driver, guard, now) = driver(config);
    let (id, cell) = driver.register_guard_sender(guard).unwrap();
    now.store(10 * SECOND, Ordering::Relaxed);
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    // The sender only applied the earlier open epoch.
    cell.publish(applied(2, 0));
    now.store(11 * SECOND - 1, Ordering::Relaxed);
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders,
        vec![(id, SenderAck::Pending { overdue: false })]
    );
    now.store(11 * SECOND, Ordering::Relaxed);
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders,
        vec![(id, SenderAck::Pending { overdue: true })]
    );
    assert_eq!(ack.effective(), Some(false));
}

/// A writer stopped in the middle of a publication is read at most
/// `ACK_READ_ATTEMPTS` times, then reported pending.
#[test]
fn a_stalled_writer_is_reported_pending() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (id, cell) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    cell.publish(applied(3, 0));
    cell.stall_writer();
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders,
        vec![(id, SenderAck::Pending { overdue: false })]
    );
    assert_eq!(ACK_READ_ATTEMPTS, 8);
}

/// A sender with destinations gives its rows with the close it applied, and only
/// then; one without has none, and the order of the senders does not mix them.
#[test]
fn the_rows_come_with_the_applied_close() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (plain, plain_cell) = driver.register_guard_sender(guard).unwrap();
    let mut table = Memberships::new(2);
    let cell = Arc::clone(table.cell());
    let fanned = driver
        .register_guard_cell(guard, Arc::clone(&cell))
        .unwrap();
    let id = |slot| MembershipId {
        slot,
        generation: 1,
    };
    let address = |port: u16| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    table.join(address(1), id(1)).unwrap();
    table.join(address(2), id(2)).unwrap();
    table
        .prove(address(1), id(1), Lane::ZERO, ProvenRun::new(0, 64))
        .unwrap();
    table.end(address(2), id(2)).unwrap();
    table.publish(applied(2, 0));
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    plain_cell.publish(applied(3, 0));

    // Its rows are of an epoch before the close.
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders[1],
        (fanned, SenderAck::Pending { overdue: false })
    );
    assert_eq!(ack.destinations, []);

    table.publish(applied(3, 2));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(ack.senders.len(), 2);
    assert_eq!(ack.senders[0].0, plain);
    assert_eq!(ack.effective(), Some(false), "work to a destination counts");
    let rows: Vec<MembershipRow> = table.rows().copied().collect();
    assert_eq!(rows.len(), 2);
    let expected = |rows, forgotten| SenderRows {
        sender: fanned,
        rows,
        forgotten,
    };
    assert_eq!(ack.destinations, [expected(rows, 0)]);

    // Two more end: there is room for two of the three, and the rest is counted.
    for slot in [3, 4] {
        table.join(address(2), id(slot)).unwrap();
        table.end(address(2), id(slot)).unwrap();
    }
    table.publish(applied(3, 0));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(ack.effective(), Some(true));
    assert_eq!(ack.destinations[0].forgotten, 1);
    assert_eq!(ack.destinations[0].rows.len(), 3);

    // A cell that cannot be read whole gives no row.
    cell.stall_writer();
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders[1],
        (fanned, SenderAck::Pending { overdue: false })
    );
    assert_eq!(ack.destinations, []);
}

/// A sender with a list and nobody joined is told apart from one without a list.
#[test]
fn a_list_without_members_is_not_no_list() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let mut table = Memberships::new(1);
    let sender = driver
        .register_guard_cell(guard, Arc::clone(table.cell()))
        .unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    table.publish(applied(3, 0));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.destinations,
        [SenderRows {
            sender,
            rows: Vec::new(),
            forgotten: 0,
        }]
    );
    assert_eq!(ack.effective(), Some(true));
}

/// A later reopen, or a later close the sender applied, does not undo an
/// acknowledgement of the earlier close.
#[test]
fn a_later_epoch_keeps_an_earlier_close_applied() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (_, cell) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    cell.publish(applied(3, 0));
    assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
    assert_eq!(
        driver.close_guard_ack(guard, 3).unwrap().effective(),
        Some(true)
    );
    assert_eq!(driver.close_guard(guard, 4), Ok(Closed::Now { epoch: 5 }));
    cell.publish(applied(5, 0));
    assert_eq!(
        driver.close_guard_ack(guard, 3).unwrap().effective(),
        Some(true)
    );
    assert_eq!(
        driver.close_guard_ack(guard, 5).unwrap().effective(),
        Some(true)
    );
}

/// Only closes are acknowledged: an epoch the guard never closed at, or an
/// open epoch, is refused.
#[test]
fn only_a_close_is_acknowledged() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    assert!(matches!(
        driver.close_guard_ack(guard, 3),
        Err(DriverError::Guard(GuardError::NotClosedAt {
            expected: 3,
            ..
        }))
    ));
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    assert!(matches!(
        driver.close_guard_ack(guard, 2),
        Err(DriverError::Guard(GuardError::NotClosedAt {
            expected: 2,
            ..
        }))
    ));
    assert!(matches!(
        driver.close_guard_ack(guard, 5),
        Err(DriverError::Guard(GuardError::NotClosedAt {
            expected: 5,
            ..
        }))
    ));
}

/// The registry is bounded, a retired sender leaves later acks, and a
/// sender serves one guard only.
#[test]
fn the_registry_is_bounded_and_senders_retire() {
    let config = DriverConfig {
        max_guard_senders: 2,
        ..DriverConfig::default()
    };
    let (mut driver, guard, _) = driver(config);
    let other = driver.add_guard("quotes").unwrap();
    let (first, _) = driver.register_guard_sender(guard).unwrap();
    let (second, _) = driver.register_guard_sender(other).unwrap();
    assert_eq!(
        driver.register_guard_sender(guard).err(),
        Some(DriverError::TooManyGuardSenders)
    );
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![first],
        "the other guard's sender is not listed"
    );
    driver.deregister_guard_sender(first).unwrap();
    assert!(driver.close_guard_ack(guard, 3).unwrap().senders.is_empty());
    assert_eq!(
        driver.deregister_guard_sender(first),
        Err(DriverError::UnknownGuardSender {
            sender: first.get()
        })
    );
    let (third, _) = driver.register_guard_sender(guard).unwrap();
    assert!(third.get() > second.get(), "ids are never reused");
}

/// A sender that retires takes its acknowledgement with it, also when work of it
/// was still in flight: alone it leaves `None`, and beside a sender that is
/// effective it leaves `Some(true)`. That is about the senders registered now,
/// not about all those that the close concerned: a reader who needs these keeps
/// their ids and acknowledgements before any of them retires.
#[test]
fn a_retired_sender_takes_its_unresolved_work_out_of_the_acknowledgement() {
    for beside in [false, true] {
        let (mut driver, guard, _) = driver(DriverConfig::default());
        let table = Memberships::new(2);
        let cell = Arc::clone(table.cell());
        let unresolved = driver
            .register_guard_cell(guard, Arc::clone(&cell))
            .unwrap();
        let other = beside.then(|| driver.register_guard_sender(guard).unwrap());
        assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
        cell.publish(applied(3, 1));
        if let Some((_, cell)) = &other {
            cell.publish(applied(3, 0));
        }
        let before = driver.close_guard_ack(guard, 3).unwrap();
        assert_eq!(before.effective(), Some(false));
        assert_eq!(before.destinations[0].sender, unresolved);

        driver.deregister_guard_sender(unresolved).unwrap();
        // The sender of the next incarnation is not concerned by that close.
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        let (next, _) = driver.register_guard_sender(guard).unwrap();
        assert_ne!(next, unresolved);
        let after = driver.close_guard_ack(guard, 3).unwrap();
        assert_eq!(after.effective(), beside.then_some(true));
        let left: Vec<_> = after.senders.iter().map(|(id, _)| *id).collect();
        let expected: Vec<_> = other.iter().map(|(id, _)| *id).collect();
        assert_eq!(left, expected);
        assert_eq!(after.destinations, []);
    }
}

/// A managed guard does not lose it: the sender that retires with work in flight
/// stays pending on its outstanding close, marked, while one that was effective
/// does not.
#[test]
fn a_managed_close_keeps_a_sender_that_retires_unresolved() {
    use karyos_protocol::cnc::{ManagedCommand, ManagedId, ManagedOutcome, ManagedRequest};

    let mut driver = EmbeddedDriver::new().unwrap();
    let guard = driver.add_managed_guard("managed").unwrap();
    let id = |sequence| ManagedId {
        session: 1,
        sequence,
    };
    let (_, view) = driver
        .managed_guard(guard, id(1), ManagedRequest::Read)
        .unwrap();
    let token = 1 << 63;
    let commands = [
        ManagedCommand::RecoveryCutoff {
            generation: view.generation,
            token,
            until: u64::MAX,
            grant: 1,
        },
        ManagedCommand::RecoveryReopen {
            word: view.word,
            generation: view.generation,
            token,
        },
    ];
    for (sequence, command) in (2..).zip(commands) {
        let request = ManagedRequest::Command(command);
        let (outcome, _) = driver.managed_guard(guard, id(sequence), request).unwrap();
        assert_eq!(outcome, ManagedOutcome::Applied);
    }
    let (unresolved, cell) = driver.register_guard_sender(guard).unwrap();
    let (settled, other) = driver.register_guard_sender(guard).unwrap();
    let open = driver.guard_state(guard).unwrap().epoch;
    let request = ManagedRequest::Command(ManagedCommand::Close { word: open });
    let (outcome, _) = driver.managed_guard(guard, id(4), request).unwrap();
    assert_eq!(outcome, ManagedOutcome::Applied);
    let epoch = open + 1;
    cell.publish(applied(epoch, 1));
    other.publish(applied(epoch, 0));
    driver.deregister_guard_sender(unresolved).unwrap();
    driver.deregister_guard_sender(settled).unwrap();
    let report = driver.managed_loss_report(guard).unwrap();
    let pending: Vec<_> = report
        .pending
        .iter()
        .map(|pending| (pending.pending.sender, pending.pending.deregistered))
        .collect();
    assert_eq!(pending, [(unresolved.get(), true)]);
}

#[test]
fn a_zero_ack_timeout_is_refused() {
    let config = DriverConfig {
        guard_ack_timeout: 0,
        ..DriverConfig::default()
    };
    assert_eq!(
        EmbeddedDriver::with_config(config).err(),
        Some(DriverError::InvalidConfig)
    );
}

/// Review of #227 (P2-1): a sender registered after a close is not
/// concerned by it; it is by later closes.
#[test]
fn a_sender_registered_after_a_close_is_not_listed_for_it() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (old, cell) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    cell.publish(applied(3, 0));
    assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
    let (new, _) = driver.register_guard_sender(guard).unwrap();
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(
        ack.senders.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![old]
    );
    assert_eq!(ack.effective(), Some(true));
    assert_eq!(driver.close_guard(guard, 4), Ok(Closed::Now { epoch: 5 }));
    let ack = driver.close_guard_ack(guard, 5).unwrap();
    assert_eq!(
        ack.senders.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        vec![old, new]
    );
}

/// Overdue for an older close is measured from that close's own time,
/// while it is in the kept history.
#[test]
fn overdue_is_measured_from_the_close_acknowledged() {
    let config = DriverConfig {
        guard_ack_timeout: SECOND,
        ..DriverConfig::default()
    };
    let (mut driver, guard, now) = driver(config);
    let _ = driver.register_guard_sender(guard).unwrap();
    now.store(10 * SECOND, Ordering::Relaxed);
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
    now.store(20 * SECOND, Ordering::Relaxed);
    assert_eq!(driver.close_guard(guard, 4), Ok(Closed::Now { epoch: 5 }));
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(ack.senders[0].1, SenderAck::Pending { overdue: true });
    let ack = driver.close_guard_ack(guard, 5).unwrap();
    assert_eq!(ack.senders[0].1, SenderAck::Pending { overdue: false });
    // A clock read behind the close is never overdue.
    now.store(5 * SECOND, Ordering::Relaxed);
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(ack.senders[0].1, SenderAck::Pending { overdue: false });
}

/// Epoch 1 is the guard's creation, not a close.
#[test]
fn the_initial_epoch_is_not_a_close() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    assert!(matches!(
        driver.close_guard_ack(guard, 1),
        Err(DriverError::Guard(GuardError::NotClosedAt {
            expected: 1,
            ..
        }))
    ));
}

/// A sender id names its driver: another driver does not know it.
#[test]
fn a_sender_id_belongs_to_its_driver() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (mut other, other_guard, _) = self::driver(DriverConfig::default());
    let (id, _) = other.register_guard_sender(other_guard).unwrap();
    let (mine, _) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(id.get(), mine.get(), "the same number, two drivers");
    assert_eq!(
        driver.deregister_guard_sender(id),
        Err(DriverError::UnknownGuardSender { sender: id.get() })
    );
    driver.deregister_guard_sender(mine).unwrap();
    other.deregister_guard_sender(id).unwrap();
}

/// The guard's acknowledgement gauges (M4b), as a tool reads them: label
/// to value, and the pass cell's value.
fn ack_gauges(driver: &EmbeddedDriver, guard: GuardHandle) -> (Vec<(String, u64)>, u64) {
    use karyos_sys::counters::{CellRead, KIND_GUARD};
    let reader = driver.counters();
    let mut gauges = Vec::new();
    let mut pass = None;
    for index in 0..reader.capacity() {
        if let CellRead::Allocated {
            metadata, value, ..
        } = reader.read(index)
            && metadata.keys.kind == KIND_GUARD
            && metadata.keys.participant == guard.id()
        {
            let label = String::from_utf8(metadata.label().to_vec()).unwrap();
            if label == ACK_PASS_LABEL {
                pass = Some(value);
            } else if ACK_LABELS.contains(&label.as_str()) {
                gauges.push((label, value));
            }
        }
    }
    (gauges, pass.unwrap())
}

fn values(gauges: &[(String, u64)]) -> [u64; 5] {
    let mut out = [0; 5];
    for (slot, label) in out.iter_mut().zip(ACK_LABELS) {
        *slot = gauges
            .iter()
            .find(|(name, _)| name == label)
            .map(|(_, value)| *value)
            .unwrap();
    }
    out
}

/// M4b: a close's senders reach the CnC by state, recomputed at each duty
/// cycle: pending, then overdue as the clock passes the timeout, then
/// applied with work in flight and applied; a reopen clears the gauges.
/// Each change is one pass; an unchanged cycle writes nothing.
#[test]
fn a_close_acknowledgement_reaches_the_cnc() {
    let (mut driver, guard, now) = driver(DriverConfig::default());
    let (_first, cell) = driver.register_guard_sender(guard).unwrap();
    let (_second, _never) = driver.register_guard_sender(guard).unwrap();
    let _ = driver.do_work().unwrap();
    // Open: no close in effect, written once so a reader trusts it.
    let (gauges, pass) = ack_gauges(&driver, guard);
    assert_eq!((values(&gauges), pass), ([0; 5], 2));
    now.store(10, Ordering::Relaxed);
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    let _ = driver.do_work().unwrap();
    let (gauges, pass) = ack_gauges(&driver, guard);
    assert_eq!((values(&gauges), pass), ([3, 0, 0, 2, 0], 4));
    // Nothing changed: no pass.
    let _ = driver.do_work().unwrap();
    assert_eq!(ack_gauges(&driver, guard).1, 4);
    // Past the timeout, both are overdue; one then applies with work in
    // flight, then drains.
    now.store(10 + SECOND, Ordering::Relaxed);
    let _ = driver.do_work().unwrap();
    assert_eq!(values(&ack_gauges(&driver, guard).0), [3, 0, 0, 0, 2]);
    cell.publish(applied(3, 4));
    let _ = driver.do_work().unwrap();
    assert_eq!(values(&ack_gauges(&driver, guard).0), [3, 0, 1, 0, 1]);
    cell.publish(applied(3, 0));
    let _ = driver.do_work().unwrap();
    let (gauges, pass) = ack_gauges(&driver, guard);
    assert_eq!((values(&gauges), pass), ([3, 1, 0, 0, 1], 10));
    // The counts agree with close_guard_ack's report.
    let ack = driver.close_guard_ack(guard, 3).unwrap();
    assert_eq!(ack.senders.len(), 2);
    // A reopen ends the close: the gauges clear.
    assert_eq!(driver.reopen_guard(guard, 3, 2), Ok(4));
    let _ = driver.do_work().unwrap();
    assert_eq!(values(&ack_gauges(&driver, guard).0), [0; 5]);
}

/// DESIGN's P2 on #479: a guard's word gauge carries its name beside its
/// acknowledgement group, so a name equal to a group label is refused,
/// whatever readers would make of it; other names are not.
#[test]
fn a_guard_may_not_take_an_acknowledgement_label_as_its_name() {
    let (mut driver, _, _) = driver(DriverConfig::default());
    for name in ACK_LABELS.iter().chain([&ACK_PASS_LABEL]) {
        assert_eq!(
            driver.add_guard(name),
            Err(DriverError::InvalidConfig),
            "{name}"
        );
    }
    assert!(driver.add_guard("guard ack").is_ok());
}

fn close_sender(driver: u64, id: u64) -> GuardSenderId {
    GuardSenderId { driver, id }
}

fn sender_applied(in_flight: u64) -> SenderAck {
    SenderAck::Applied {
        positions: [0; Lane::COUNT as usize],
        in_flight,
    }
}

fn close_ack(epoch: u64, driver: u64, senders: &[SenderAck]) -> CloseAck {
    CloseAck {
        epoch,
        senders: senders
            .iter()
            .enumerate()
            .map(|(i, s)| (close_sender(driver, i as u64 + 1), *s))
            .collect(),
        destinations: Vec::new(),
        unreachable: Unreachable::NotTracked,
    }
}

/// SPEC.md:561: per driver, the applied epoch, the remaining backend
/// work and what is unknown; complete only when every driver answers
/// effective (karyos#689).
#[test]
fn a_multi_driver_close_names_each_drivers_epoch_work_and_unknowns() {
    let done = close_ack(5, 1, &[sender_applied(0), sender_applied(0)]);
    let busy = close_ack(5, 2, &[sender_applied(3), sender_applied(4)]);
    let pending = close_ack(
        5,
        3,
        &[
            sender_applied(0),
            SenderAck::Pending { overdue: true },
            SenderAck::Pending { overdue: false },
        ],
    );
    let stale = close_ack(3, 4, &[sender_applied(0)]);
    let empty = close_ack(5, 5, &[]);
    let cluster = ClusterCloseAck::new(
        5,
        [
            (1, Some(&done)),
            (2, Some(&busy)),
            (3, Some(&pending)),
            (4, Some(&stale)),
            (5, Some(&empty)),
            (6, None),
        ],
    );
    let d = &cluster.drivers;
    assert_eq!((d[0].applied_epoch, d[0].remaining_work), (Some(5), 0));
    assert!(d[0].effective(5));
    assert_eq!((d[1].applied_epoch, d[1].remaining_work), (Some(5), 7));
    assert!(!d[1].effective(5));
    assert_eq!(d[2].applied_epoch, None);
    assert_eq!(
        (d[2].unknown.pending_senders, d[2].unknown.overdue_senders),
        (2, 1)
    );
    assert_eq!(d[3].applied_epoch, Some(3));
    assert!(d[3].unknown.stale && !d[3].effective(5));
    assert!(d[4].unknown.no_senders && d[4].applied_epoch.is_none());
    assert!(d[5].unknown.unanswered && d[5].unknown.unreachable.is_none());
    assert_eq!(d[0].unknown.unreachable, Some(Unreachable::NotTracked));
    assert_eq!(cluster.effective(), Some(false));
    let incomplete: Vec<u64> = cluster.incomplete().map(|d| d.driver).collect();
    assert_eq!(incomplete, [2, 3, 4, 5, 6]);

    let complete = ClusterCloseAck::new(
        5,
        [
            (1, Some(&done)),
            (7, Some(&close_ack(6, 7, &[sender_applied(0)]))),
        ],
    );
    assert_eq!(complete.effective(), Some(true));
    assert_eq!(ClusterCloseAck::new(5, []).effective(), None);
}
