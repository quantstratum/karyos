// SPDX-License-Identifier: Apache-2.0

//! What an acknowledgement says of a sender that ended (karyos#1758). The gates
//! here are the host's: each ends with `deregister_guard_sender`, and its cell,
//! which the host still holds, says when its work is settled.

use super::*;

/// The ids and answers of the close of `guard` at `epoch`.
fn senders(
    driver: &mut EmbeddedDriver,
    guard: GuardHandle,
    epoch: u64,
) -> Vec<(GuardSenderId, SenderAck)> {
    driver.close_guard_ack(guard, epoch).unwrap().senders
}

/// What the acknowledgement, a driver's part of a Cluster's and the gauges say
/// of the close of `guard` at `epoch`, which is its last: they must agree.
fn effective(driver: &mut EmbeddedDriver, guard: GuardHandle, epoch: u64) -> Option<bool> {
    let ack = driver.close_guard_ack(guard, epoch).unwrap();
    let said = ack.effective();
    let part = DriverClose::new(1, epoch, Some(&ack));
    assert_eq!(part.effective(epoch), said == Some(true), "{part:?}");
    let _ = driver.do_work().unwrap();
    let [closed, applied, in_flight, pending, overdue] = values(&ack_gauges(driver, guard).0);
    assert_eq!(closed, epoch);
    let listed = u64::try_from(ack.senders.len()).unwrap();
    assert_eq!(applied + in_flight + pending + overdue, listed);
    assert_eq!(
        said,
        (listed > 0).then_some(applied == listed),
        "the gauges disagree: {ack:?}"
    );
    said
}

/// A sender that ends with a copy in flight keeps the close from being
/// effective, alone and beside one that is effective. Once settled the close is
/// effective, and its id, positions and rows are still there, also for a reader
/// that comes after a reopen.
#[test]
fn a_sender_that_ended_holds_the_close_until_it_is_settled() {
    for beside in [false, true] {
        let (mut driver, guard, _) = driver(DriverConfig::default());
        let mut table = Memberships::new(2);
        let sender = driver
            .register_guard_cell(guard, Arc::clone(table.cell()))
            .unwrap();
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let member = MembershipId {
            slot: 1,
            generation: 1,
        };
        table.join(address, member).unwrap();
        table
            .prove(address, member, Lane::ZERO, ProvenRun::new(0, 64))
            .unwrap();
        let other = beside.then(|| driver.register_guard_sender(guard).unwrap());
        assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
        if let Some((_, cell)) = &other {
            cell.publish(applied(3, 0));
        }
        table.publish(applied(3, 1));
        driver.deregister_guard_sender(sender).unwrap();
        for _ in 0..3 {
            assert_eq!(effective(&mut driver, guard, 3), Some(false));
        }

        table.publish(applied(3, 0));
        assert_eq!(effective(&mut driver, guard, 3), Some(true));
        assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
        let _ = driver.do_work().unwrap();
        let ack = driver.close_guard_ack(guard, 3).unwrap();
        assert_eq!(ack.senders.len(), 1 + usize::from(beside));
        let positions = [64, 0, 0, 0];
        let done = SenderAck::Applied {
            positions,
            in_flight: 0,
        };
        assert_eq!(ack.senders[0], (sender, done));
        assert_eq!(ack.destinations.len(), 1);
        assert_eq!(ack.destinations[0].sender, sender);
        let rows: Vec<_> = table.rows().copied().collect();
        assert_eq!(ack.destinations[0].rows, rows);
    }
}

/// One that ends before the close with a copy in flight is in that close too: the
/// copy can leave after it.
#[test]
fn a_close_after_the_end_counts_what_is_not_settled() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (ended, cell) = driver.register_guard_sender(guard).unwrap();
    let (_, other) = driver.register_guard_sender(guard).unwrap();
    cell.publish(applied(2, 1));
    driver.deregister_guard_sender(ended).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    other.publish(applied(3, 0));
    assert_eq!(effective(&mut driver, guard, 3), Some(false));
    assert_eq!(senders(&mut driver, guard, 3)[0].0, ended);
    cell.publish(applied(3, 0));
    assert_eq!(effective(&mut driver, guard, 3), Some(true));
}

/// One that ends settled, and that no close concerns, is in none.
#[test]
fn a_sender_that_ended_settled_before_a_close_is_not_in_it() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (ended, cell) = driver.register_guard_sender(guard).unwrap();
    cell.publish(applied(2, 0));
    driver.deregister_guard_sender(ended).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    assert_eq!(effective(&mut driver, guard, 3), None);
}

/// One that registers under a close and ends settled is in no answer and in no gauge
/// of that close.
#[test]
fn a_sender_that_came_and_ended_under_a_close_is_not_in_it() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (_, cell) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    cell.publish(applied(3, 0));
    let (late, cell) = driver.register_guard_sender(guard).unwrap();
    cell.publish(applied(3, 0));
    driver.deregister_guard_sender(late).unwrap();
    assert_eq!(effective(&mut driver, guard, 3), Some(true));
    assert_eq!(senders(&mut driver, guard, 3).len(), 1);
}

/// Only a new close of the same guard replaces the answer of the one before: not
/// a repeated one, a reopen, a read or the close of another guard. What is not
/// settled goes on to the new close.
#[test]
fn only_a_new_close_of_the_guard_replaces_the_answer() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let other = driver.add_guard("quotes").unwrap();
    assert_eq!(driver.reopen_guard(other, 1, 1), Ok(2));
    let (settled, cell) = driver.register_guard_sender(guard).unwrap();
    let (held, holding) = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    cell.publish(applied(3, 0));
    holding.publish(applied(3, 1));
    driver.deregister_guard_sender(settled).unwrap();
    driver.deregister_guard_sender(held).unwrap();
    let ids = |driver: &mut EmbeddedDriver, epoch| -> Vec<_> {
        let _ = driver.do_work().unwrap();
        let senders = senders(driver, guard, epoch).into_iter();
        senders.map(|(id, _)| id).collect()
    };
    assert_eq!(ids(&mut driver, 3), [settled, held]);
    assert!(matches!(
        driver.close_guard(guard, 2),
        Ok(Closed::Already { .. })
    ));
    assert_eq!(ids(&mut driver, 3), [settled, held]);
    assert_eq!(driver.close_guard(other, 1), Ok(Closed::Now { epoch: 3 }));
    assert_eq!(ids(&mut driver, 3), [settled, held]);
    assert_eq!(driver.reopen_guard(guard, 3, 3), Ok(4));
    assert_eq!(ids(&mut driver, 3), [settled, held]);

    assert_eq!(driver.close_guard(guard, 4), Ok(Closed::Now { epoch: 5 }));
    assert_eq!(ids(&mut driver, 5), [held]);
    assert_eq!(effective(&mut driver, guard, 5), Some(false));
    holding.publish(applied(5, 0));
    assert_eq!(effective(&mut driver, guard, 5), Some(true));
    assert_eq!(ids(&mut driver, 5), [held]);
}

/// The record of a managed guard agrees: a sender that ended stays pending,
/// marked, until its work is settled, whether it ended after the close or before.
#[test]
fn a_managed_close_resolves_a_sender_that_ended_once_it_is_settled() {
    for before in [false, true] {
        let (mut driver, guard) = managed();
        let (held, holding) = driver.register_guard_sender(guard).unwrap();
        let (settled, cell) = driver.register_guard_sender(guard).unwrap();
        let open = driver.guard_state(guard).unwrap().epoch;
        if before {
            holding.publish(applied(open, 1));
            driver.deregister_guard_sender(held).unwrap();
        }
        let epoch = close_managed(&mut driver, guard);
        holding.publish(applied(epoch, 1));
        cell.publish(applied(epoch, 0));
        if !before {
            driver.deregister_guard_sender(held).unwrap();
        }
        driver.deregister_guard_sender(settled).unwrap();
        for _ in 0..3 {
            assert_eq!(effective(&mut driver, guard, epoch), Some(false));
            assert_eq!(outstanding(&mut driver, guard), [(held.get(), true)]);
        }
        holding.publish(applied(epoch, 0));
        assert_eq!(effective(&mut driver, guard, epoch), Some(true));
        assert_eq!(outstanding(&mut driver, guard), []);
    }
}

/// Closes `guard`, open at `open`, with `cells` registered; then each of them ends
/// and settles.
fn close_and_settle(
    driver: &mut EmbeddedDriver,
    guard: GuardHandle,
    open: u64,
    cells: &[(GuardSenderId, Arc<AppliedEpoch>)],
) {
    let epoch = open + 1;
    assert_eq!(driver.close_guard(guard, open), Ok(Closed::Now { epoch }));
    for (sender, cell) in cells {
        cell.publish(applied(epoch, 0));
        // Those that ended before the close did so already.
        let _ = driver.deregister_guard_sender(*sender);
    }
    let _ = driver.do_work().unwrap();
}

/// The history of guards that never close again takes no room from new senders,
/// also when one close concerned twice as many as can live, because those that
/// had ended before it were not settled.
#[test]
fn settled_history_never_refuses_a_sender() {
    let config = DriverConfig {
        max_guard_senders: 2,
        max_guards: 3,
        ..DriverConfig::default()
    };
    let (mut driver, first, _) = driver(config);
    let mut cells = Vec::new();
    for ends in [true, true, false, false] {
        let (sender, cell) = driver.register_guard_sender(first).unwrap();
        cell.publish(applied(2, 1));
        if ends {
            driver.deregister_guard_sender(sender).unwrap();
        }
        cells.push((sender, cell));
    }
    close_and_settle(&mut driver, first, 2, &cells);
    let mut guards = vec![(first, 4)];
    for name in ["quotes", "trades"] {
        let guard = driver.add_guard(name).unwrap();
        assert_eq!(driver.reopen_guard(guard, 1, 1), Ok(2));
        let cells: Vec<_> = (0..2)
            .map(|_| driver.register_guard_sender(guard).unwrap())
            .collect();
        close_and_settle(&mut driver, guard, 2, &cells);
        guards.push((guard, 2));
    }
    for _ in 0..2 {
        let _ = driver.register_guard_sender(first).unwrap();
    }
    for (guard, count) in guards {
        assert_eq!(effective(&mut driver, guard, 3), Some(true));
        assert_eq!(senders(&mut driver, guard, 3).len(), count);
    }
}

/// Senders that ended with work not settled do take room: twice as many as can
/// live, with the live ones. The room of one is free as soon as it is settled.
#[test]
fn only_what_is_not_settled_refuses_a_sender() {
    let config = DriverConfig {
        max_guard_senders: 2,
        ..DriverConfig::default()
    };
    let (mut driver, guard, _) = driver(config);
    let mut held = Vec::new();
    for _ in 0..4 {
        let (sender, cell) = driver.register_guard_sender(guard).unwrap();
        cell.publish(applied(2, 1));
        driver.deregister_guard_sender(sender).unwrap();
        held.push(cell);
    }
    let refused = Some(DriverError::TooManyGuardSenders);
    assert_eq!(driver.register_guard_sender(guard).err(), refused);
    held[1].publish(applied(2, 0));
    let _ = driver.register_guard_sender(guard).unwrap();
    assert_eq!(driver.register_guard_sender(guard).err(), refused);
}

/// A sender whose gate never ran is settled at its end, and that settles no other one.
#[test]
fn a_sender_that_never_ran_settles_alone() {
    let (mut driver, guard, _) = driver(DriverConfig::default());
    let (refused, _) = driver.register_guard_sender(guard).unwrap();
    let (other, _) = driver.register_guard_sender(guard).unwrap();
    driver.end_guard_sender(refused, false, false).unwrap();
    assert_eq!(driver.close_guard(guard, 1), Ok(Closed::Now { epoch: 3 }));
    assert_eq!(effective(&mut driver, guard, 3), Some(false));
    let listed = senders(&mut driver, guard, 3);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, other);
}
