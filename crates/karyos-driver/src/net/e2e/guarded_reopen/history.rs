// SPDX-License-Identifier: Apache-2.0

//! What the host reads of the destinations over a reopen (karyos#1753).

use super::*;
use crate::agents::data::DestinationRemoval;

impl Fan {
    fn removals(&self) -> Vec<DestinationRemoval> {
        self.a.network_removed_destinations(&self.publication)
    }

    fn overwritten(&self) -> u64 {
        self.a.network_removals_overwritten(&self.publication)
    }

    /// Runs until the entry of the old incarnation is gone.
    fn gone(&mut self, receivers: &mut [Receiver]) {
        let registration = self.publication.registration();
        run(&mut self.a, receivers, |a| {
            a.net.as_ref().unwrap().key_of(registration).is_none()
        });
    }
}

/// A driver whose lists hold two destinations, and so two answers.
fn of_two() -> EmbeddedDriver {
    driver_with(
        ThreadingMode::Shared,
        AgentConfig {
            sessions: SessionConfig {
                alias_quarantine: 20 * MS,
                ..SessionConfig::default()
            },
            max_destinations: 2,
            ..fast_agents()
        },
    )
}

/// An answer and a removal that nobody read before the close are there while the
/// next incarnation waits, and once in it.
#[test]
fn what_was_not_read_is_there_after_a_reopen() {
    let mut receivers = [receiver()];
    let a = receivers[0].address;
    let (_socket, b) = quiet();
    let mut fan = Fan::new(&[a, b], &[]);
    let publication = fan.publication;
    fan.a.remove_network_destination(&publication, b).unwrap();
    let (epoch, ack) = fan.close(&mut receivers);
    let (sender, _) = rows(&ack);
    let read = fan.removals();
    assert_eq!(read.len(), 1);
    assert_eq!(
        (read[0].destination, read[0].reason, read[0].sender),
        (b, RemovalReason::Command, Some(sender))
    );
    fan.leave(&mut receivers, epoch);
    assert_eq!(fan.removals(), read);
    fan.gone(&mut receivers);
    assert_eq!(fan.removals(), read);
    let mut lane = fan.next(&mut receivers);
    assert_eq!(fan.removals(), read);
    let mut answers = || fan.a.take_network_destination_changes(&publication);
    assert_eq!(answers(), [(b, DestinationChange::Removed)]);
    assert_eq!(answers(), []);
    fan.deliver(&mut receivers, &mut lane, 8);
}

/// The answers can be taken while the next incarnation waits, and do not come
/// back in it. The history goes with the publication.
#[test]
fn an_answer_taken_between_two_incarnations_does_not_come_back() {
    let mut receivers = [receiver()];
    let a = receivers[0].address;
    let (_socket, b) = quiet();
    let mut fan = Fan::new(&[a, b], &[]);
    let publication = fan.publication;
    fan.a.remove_network_destination(&publication, b).unwrap();
    let (epoch, _) = fan.close(&mut receivers);
    fan.leave(&mut receivers, epoch);
    fan.gone(&mut receivers);
    assert_eq!(
        fan.a.take_network_destination_changes(&publication),
        [(b, DestinationChange::Removed)]
    );
    drop(fan.next(&mut receivers));
    assert_eq!(fan.a.take_network_destination_changes(&publication), []);
    assert_eq!(fan.removals().len(), 1);
    fan.a.remove_aggregate(&publication).unwrap();
    fan.gone(&mut receivers);
    assert_eq!(fan.removals(), []);
}

/// One removal in each of two incarnations, of the same slot and generation: the
/// sender tells them apart, as it names the rows of the acknowledgements.
#[test]
fn removals_of_two_incarnations_are_told_apart() {
    let mut receivers = [receiver(), receiver()];
    let [b, c] = [receivers[0].address, receivers[1].address];
    let mut fan = Fan::new(&[b], &[]);
    let mut lane = fan.a.publication(fan.lane()).unwrap();
    fan.deliver(&mut receivers[..1], &mut lane, 4);
    drop(lane);
    assert_eq!(
        fan.change(&mut receivers, b, false),
        DestinationChange::Removed
    );
    let (epoch, ack) = fan.close(&mut receivers);
    let (first, _) = rows(&ack);
    let mut lane = fan.reopen(&mut receivers, epoch);
    assert_eq!(
        fan.change(&mut receivers, c, true),
        DestinationChange::Added
    );
    fan.deliver(&mut receivers[1..], &mut lane, 4);
    drop(lane);
    assert_eq!(
        fan.change(&mut receivers, c, false),
        DestinationChange::Removed
    );
    let (_, ack) = fan.close(&mut receivers);
    let (second, _) = rows(&ack);
    let removals = fan.removals();
    let [old, new] = &removals[..] else {
        panic!("{removals:?}");
    };
    assert_eq!((old.destination, old.sender), (b, Some(first)));
    assert_eq!((new.destination, new.sender), (c, Some(second)));
    assert!(old.membership.is_some());
    assert_eq!(old.membership, new.membership);
    assert_ne!(first, second);
}

/// The ring of the sender is full when it could report a removal, and its own end
/// is the next command: it never reports it, and the host reads it all the same.
#[test]
fn a_removal_that_was_not_reported_is_there_after_a_reopen() {
    let mut receivers = [receiver(), receiver()];
    let [a, b] = [receivers[0].address, receivers[1].address];
    // The answer and the end of the drain leave no room for the report.
    let driver = driver_with(
        ThreadingMode::Shared,
        AgentConfig {
            event_capacity: 3,
            sessions: SessionConfig {
                alias_quarantine: 20 * MS,
                ..SessionConfig::default()
            },
            ..fast_agents()
        },
    );
    let mut fan = Fan::on(driver, 1, &[a, b], &[], None);
    let mut lane = fan.a.publication(fan.lane()).unwrap();
    fan.deliver(&mut receivers, &mut lane, 4);
    drop(lane);
    let (epoch, ack) = fan.close(&mut receivers);
    let (sender, _) = rows(&ack);
    let publication = fan.publication;
    fan.a.remove_network_destination(&publication, b).unwrap();
    // No agent runs between the two.
    let _ = fan.a.reopen_guard(fan.guard, epoch, epoch).unwrap();
    assert!(matches!(
        fan.a.publication(fan.lane()),
        Err(DriverError::QuarantinedAlias { .. })
    ));
    assert_eq!(fan.removals(), []);
    let mut lane = fan.next(&mut receivers);
    let removals = fan.removals();
    assert_eq!(removals.len(), 1, "{removals:?}");
    assert_eq!(
        (removals[0].destination, removals[0].sender),
        (b, Some(sender))
    );
    assert!(removals[0].membership.is_some());
    assert!(removals[0].runs[0].is_some());
    assert_eq!(
        fan.a.take_network_destination_changes(&publication),
        [(b, DestinationChange::Removed)]
    );
    assert_eq!(fan.served(), [a]);
    fan.deliver(&mut receivers[..1], &mut lane, 4);
}

/// The limit and the count of overwritten removals go on over a reopen.
#[test]
fn the_count_of_overwritten_removals_goes_on_over_a_reopen() {
    let mut receivers = [];
    let quiet: Vec<_> = (0..5).map(|_| quiet()).collect();
    let at = |index: usize| quiet[index].1;
    let mut fan = Fan::on(of_two(), 1, &[at(0)], &[], None);
    for index in 0..3 {
        assert_eq!(
            fan.change(&mut receivers, at(index), false),
            DestinationChange::Removed
        );
        assert_eq!(
            fan.change(&mut receivers, at(index + 1), true),
            DestinationChange::Added
        );
    }
    let kept = |fan: &Fan| -> Vec<_> {
        let removals = fan.removals().into_iter();
        removals.map(|removal| removal.destination).collect()
    };
    assert_eq!((kept(&fan), fan.overwritten()), (vec![at(1), at(2)], 1));
    let (epoch, _) = fan.close(&mut receivers);
    fan.leave(&mut receivers, epoch);
    fan.gone(&mut receivers);
    assert_eq!((kept(&fan), fan.overwritten()), (vec![at(1), at(2)], 1));
    drop(fan.next(&mut receivers));
    assert_eq!((kept(&fan), fan.overwritten()), (vec![at(1), at(2)], 1));
    assert_eq!(
        fan.change(&mut receivers, at(3), false),
        DestinationChange::Removed
    );
    run(&mut fan.a, &mut receivers, |a| {
        a.network_removals_overwritten(&fan.publication) == 2
    });
    assert_eq!(kept(&fan), [at(2), at(3)]);
}

/// Nothing is read over two reopens, with more answers than are kept: the oldest
/// one is counted, the others are there, and the removal too.
#[test]
fn two_reopens_with_nothing_read_count_the_answer_that_was_overwritten() {
    let mut receivers = [];
    let quiet: Vec<_> = (0..3).map(|_| quiet()).collect();
    let at = |index: usize| quiet[index].1;
    let mut fan = Fan::on(of_two(), 1, &[at(0)], &[], None);
    let publication = fan.publication;
    let registration = publication.registration();
    // Asks, and waits for the answer without taking it.
    let ask = |fan: &mut Fan, index: usize, add: bool| {
        let answers = |a: &EmbeddedDriver| {
            let net = a.net.as_ref().unwrap();
            let history = net.destination_history(registration).unwrap();
            history.changes.len() + usize::try_from(history.changes_overwritten).unwrap()
        };
        let before = answers(&fan.a);
        if add {
            fan.a.add_network_destination(&publication, at(index))
        } else {
            fan.a.remove_network_destination(&publication, at(index))
        }
        .unwrap();
        run(&mut fan.a, &mut [], |a| answers(a) > before);
    };
    let room = |fan: &Fan| {
        let net = fan.a.net.as_ref().unwrap();
        let history = net.destination_history(registration).unwrap();
        history.changes.capacity()
    };
    let overwritten = |fan: &Fan| fan.a.network_destination_changes_overwritten(&publication);
    let reserved = room(&fan);
    assert!(reserved >= 2, "nothing is allocated for an answer");
    ask(&mut fan, 0, false);
    ask(&mut fan, 1, true);
    let removals = fan.removals();
    assert_eq!(removals.len(), 1);
    assert_eq!(overwritten(&fan), 0);
    let (epoch, _) = fan.close(&mut receivers);
    drop(fan.reopen(&mut receivers, epoch));
    assert_eq!(overwritten(&fan), 0);
    ask(&mut fan, 2, true);
    assert_eq!(overwritten(&fan), 1);

    let (epoch, _) = fan.close(&mut receivers);
    fan.leave(&mut receivers, epoch);
    fan.gone(&mut receivers);
    assert_eq!(overwritten(&fan), 1);
    drop(fan.next(&mut receivers));
    assert_eq!(room(&fan), reserved);
    assert_eq!(fan.removals(), removals);
    assert_eq!(
        fan.a.take_network_destination_changes(&publication),
        [
            (at(1), DestinationChange::Added),
            (at(2), DestinationChange::Added)
        ]
    );
    assert_eq!(overwritten(&fan), 1, "taking them does not reset it");
}

/// The guard closes again while the next incarnation waits, and then the add of
/// that one is refused twice: the history is there all the time, once.
#[test]
fn a_close_in_the_wait_and_a_failed_reopen_keep_the_history() {
    let mut receivers = [receiver()];
    let a = receivers[0].address;
    let (_socket, b) = quiet();
    let mut fan = Fan::new(&[a, b], &[]);
    let publication = fan.publication;
    fan.a.remove_network_destination(&publication, b).unwrap();
    let (epoch, _) = fan.close(&mut receivers);
    let read = fan.removals();
    assert_eq!(read.len(), 1);
    fan.leave(&mut receivers, epoch);
    fan.gone(&mut receivers);

    let open = fan.a.guard_state(fan.guard).unwrap().epoch;
    let Closed::Now { epoch } = fan.a.close_guard(fan.guard, open).unwrap() else {
        panic!("not closed");
    };
    wait(&mut fan, &mut receivers, Duration::from_millis(50));
    let handle = fan.lane();
    assert!(matches!(
        fan.a.publication(handle),
        Err(DriverError::GuardNotOpen { .. })
    ));
    assert_eq!(fan.removals(), read);

    let _ = fan.a.reopen_guard(fan.guard, epoch, epoch).unwrap();
    let capacity = std::mem::take(&mut fan.a.net.as_mut().unwrap().capacity);
    for _ in 0..2 {
        run(&mut fan.a, &mut receivers, |a| {
            match a.publication(handle) {
                Err(DriverError::QuarantinedAlias { .. }) => false,
                Err(DriverError::NetworkPublicationsFull) => true,
                other => panic!("{other:?}"),
            }
        });
        assert_eq!(fan.removals(), read);
    }
    fan.a.net.as_mut().unwrap().capacity = capacity;
    let mut lane = fan.next(&mut receivers);
    assert_eq!(fan.removals(), read);
    assert_eq!(
        fan.a.take_network_destination_changes(&publication),
        [(b, DestinationChange::Removed)]
    );
    assert_eq!(fan.a.take_network_destination_changes(&publication), []);
    assert_eq!(fan.served(), [a]);
    fan.deliver(&mut receivers, &mut lane, 8);
}

/// The publication is removed after the close, and the host reads the
/// acknowledgement for the first time once it is gone: the sender and the rows of
/// its destinations are still there (karyos#1758).
#[test]
fn a_late_reader_finds_the_rows_of_a_publication_that_is_gone() {
    let mut receivers = [receiver(), receiver()];
    let [a, b] = [receivers[0].address, receivers[1].address];
    let mut fan = Fan::new(&[a, b], &[]);
    let mut lane = fan.a.publication(fan.lane()).unwrap();
    fan.deliver(&mut receivers, &mut lane, 4);
    drop(lane);
    let handle = fan.lane();
    let Closed::Now { epoch } = fan.a.close_guard(fan.guard, 2).unwrap() else {
        panic!("not closed");
    };
    run(&mut fan.a, &mut receivers, |a| {
        a.seal_reason(handle) == Ok(Some(SealReason::GuardClosed))
    });
    let publication = fan.publication;
    fan.a.remove_aggregate(&publication).unwrap();
    fan.gone(&mut receivers);
    wait(&mut fan, &mut receivers, Duration::from_millis(50));
    let ack = fan.a.close_guard_ack(fan.guard, epoch).unwrap();
    assert_eq!(ack.effective(), Some(true), "{ack:?}");
    let (_, rows) = rows(&ack);
    let addresses: Vec<_> = rows.into_iter().map(|(address, _)| address).collect();
    let mut expected = vec![a, b];
    expected.sort_unstable();
    assert_eq!(addresses, expected);
}
