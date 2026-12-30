// SPDX-License-Identifier: Apache-2.0

//! One outcome for each message, by what was proven for one membership (ADR-0151,
//! sections 2, 3 and 4.2), over the sender role with its sessions and repairs.

use karyos_sys::applied_epoch::MembershipId;

use super::super::super::super::data::DestinationRemoval;
use super::*;

/// A message of three frames, and where each of them ends.
const LARGE: usize = 4_000;
const ENDS: [u64; 3] = [1_408, 2_816, 4_096];
/// A window that takes one such frame and not the next.
const NARROW: u64 = 2 * FRAME;
const WIDE: u64 = 32_768;

impl Fan {
    /// A alone, whose window takes only the first frame of the large message at 0,
    /// and gets it. Then B joins inside the message and gets the rest.
    fn split(reliable: bool) -> Self {
        let mut fan = Fan::of(Shape {
            reliable,
            destinations: &[a(), b()],
            strategy: Strategy::Max,
            ..Shape::default()
        });
        fan.accept(64);
        fan.join_with(a(), u32::try_from(NARROW).unwrap());
        fan.duty();
        fan.append_of(LARGE);
        fan.duty();
        assert_eq!(fan.data(), [a()]);
        fan.join_with(b(), u32::try_from(WIDE).unwrap());
        fan.duty();
        assert_eq!(fan.data(), [b(), b()]);
        assert_eq!(fan.large(), Record::Undecided);
        fan
    }

    /// Where the DATA since the last call went.
    fn data(&self) -> Vec<SocketAddr> {
        let sent = self.sent().into_iter();
        sent.filter(|(_, kind)| *kind == Kind::Data)
            .map(|(to, _)| to)
            .collect()
    }

    /// The record of the large message at 0.
    fn large(&self) -> Record {
        self.record_of(0, ENDS[2])
    }

    /// Removes `destination` and returns the event of it.
    fn removal(&mut self, destination: SocketAddr) -> DestinationRemoval {
        assert_eq!(self.change(destination, false), DestinationChange::Removed);
        let mut removals = Vec::new();
        self.sender.report_removals(|event: AgentEvent<Os>| {
            if let AgentEvent::DestinationRemoved { removal, .. } = event {
                removals.push(removal);
            }
            true
        });
        assert_eq!(removals.len(), 1);
        removals[0]
    }

    /// The receiver at `address` is silent until its membership expires. Each of the
    /// `others` says what it consumed: no more than the slowest one got.
    fn expire(&mut self, address: SocketAddr, others: &[(SocketAddr, u64, u64)]) {
        for _ in 0..6 {
            self.now += 2 * SECOND;
            for (other, consumption, window) in others {
                assert_ne!(*other, address);
                self.status(*other, *consumption, *window);
            }
            self.accept(8);
            self.duty();
        }
        let _ = self.sent();
    }
}

/// Frames at different destinations never add up to a message. It is `Submitted`
/// once A gets the rest too, and `Unknown` when nobody can have it whole any more.
#[test]
fn a_message_split_over_two_destinations_waits_for_one_that_has_it_whole() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Then {
        Rest,
        Remove,
        Expire,
        Close,
    }
    for then in [Then::Rest, Then::Remove, Then::Expire, Then::Close] {
        let mut fan = Fan::split(false);
        fan.append(1);
        fan.duty();
        assert_eq!(fan.data(), [b()]);
        let next = |fan: &Fan| fan.record(ENDS[2]);
        assert_eq!(next(&fan), Record::Undecided, "{then:?}: the order");
        match then {
            Then::Rest => {
                fan.status(a(), ENDS[0], NARROW);
                fan.duty();
                assert_eq!(fan.data(), [a()]);
                assert_eq!(fan.large(), Record::Undecided);
                fan.status(a(), ENDS[1], NARROW);
            }
            Then::Remove => {
                let removal = fan.removal(a());
                assert_eq!(removal.runs[0], ProvenRun::new(0, ENDS[0]));
            }
            Then::Expire => fan.expire(a(), &[(b(), ENDS[0], WIDE)]),
            Then::Close => fan.close(),
        }
        fan.duty();
        let expected = if then == Then::Rest {
            Record::Submitted
        } else {
            Record::Unknown
        };
        assert_eq!(fan.large(), expected, "{then:?}");
        assert_eq!(next(&fan), Record::Submitted, "{then:?}: B has it");
    }
}

/// A repair proves as a first send does: B gets the frame from before its join,
/// and then has the message whole.
#[test]
fn a_repair_completes_a_message() {
    let mut fan = Fan::split(true);
    fan.nak(b(), 0, ENDS[0]);
    fan.duty();
    assert_eq!(fan.data(), [b()]);
    assert_eq!(fan.large(), Record::Submitted);
    let _ = fan.removal(a());
    fan.close();
    fan.duty();
    assert_eq!(fan.large(), Record::Submitted);
    assert_eq!(fan.row(b()).runs[0], ProvenRun::new(0, ENDS[2]));
}

/// A repair in the cycle in which a receiver came back as another membership is of
/// that one: it does not complete what the one before had.
#[test]
fn a_repair_for_a_new_membership_completes_nothing_of_the_old_one() {
    let third = SocketAddr::from(([10, 0, 0, 11], 5_000));
    let mut fan = Fan::of(Shape {
        reliable: true,
        destinations: &[a(), b(), third],
        strategy: Strategy::Max,
        ..Shape::default()
    });
    fan.accept(64);
    // A stays behind in the first message, so that nothing after it is released.
    fan.join_with(a(), u32::try_from(NARROW).unwrap());
    fan.duty();
    fan.append_of(LARGE);
    fan.append_of(LARGE);
    fan.duty();
    // The third one gets up to the first frame of the second message, and B the
    // rest of that.
    let (second, first_end) = (ENDS[2], ENDS[2] + ENDS[0]);
    fan.join_with(third, u32::try_from(first_end + 100).unwrap());
    fan.duty();
    fan.join_with(b(), u32::try_from(WIDE).unwrap());
    fan.duty();
    let sent = fan.data();
    assert_eq!(sent, [a(), third, third, third, b(), b()]);

    // All the sessions expired. B joins again, at the end of what was sent to all,
    // and asks for the frame it lacks.
    fan.now += 20 * SECOND;
    fan.bind(b());
    fan.status(b(), ENDS[0], WIDE);
    fan.nak(b(), second, ENDS[0]);
    fan.duty();
    assert_eq!(fan.data(), [b()]);
    fan.close();
    fan.duty();
    assert_eq!(fan.record_of(second, 2 * second), Record::Unknown);
    let (rows, _) = fan.rows();
    let run = |served| {
        let mut own = rows.iter().filter(|row| row.address == b());
        own.find(|row| row.served == served).unwrap().runs[0]
    };
    assert_eq!(run(false), ProvenRun::new(first_end, 2 * second));
    assert_eq!(run(true), ProvenRun::new(second, first_end));
}

/// A receiver that goes away inside a message and comes back. The same membership
/// gets the rest in its catch-up and has the message whole. A new one at the same
/// address begins with nothing, and its row differs in the generation.
#[test]
fn a_message_is_completed_by_the_same_membership_only() {
    // The endpoint moves, and the receiver answers at the new address.
    let mut fan = Fan::live(true, None);
    fan.accept(1);
    fan.append_of(LARGE);
    fan.duty();
    let first = fan.data()[0];
    assert_eq!(fan.large(), Record::Undecided);
    fan.reset_elsewhere();
    fan.duty();
    assert_eq!(fan.large(), Record::Undecided, "its catch-up is to come");
    let _ = fan.sent();
    fan.accept(32);
    fan.join(first);
    for _ in 0..3 {
        fan.duty();
    }
    assert_eq!(fan.data(), [first; 2], "only what it lacks");
    assert_eq!(fan.large(), Record::Submitted);

    // The receiver expires, and another session begins at the address.
    let mut fan = Fan::split(false);
    fan.expire(a(), &[(b(), ENDS[0], WIDE)]);
    assert_eq!(fan.large(), Record::Unknown);
    // Its tombstone goes after as long a silence.
    fan.expire(a(), &[(b(), ENDS[2], WIDE)]);
    fan.accept(32);
    fan.join_with(a(), u32::try_from(NARROW).unwrap());
    fan.duty();
    fan.status(a(), ENDS[2], NARROW);
    fan.append(1);
    fan.accept(8);
    fan.duty();
    assert_eq!(fan.record(ENDS[2]), Record::Submitted);
    fan.close();
    fan.duty();
    let (rows, gone) = fan.rows();
    let own: Vec<_> = rows.iter().filter(|row| row.address == a()).collect();
    assert_eq!((own.len(), gone), (2, 0), "{rows:?}");
    let (old, new) = if own[0].served {
        (own[1], own[0])
    } else {
        (own[0], own[1])
    };
    assert!(new.served && !old.served);
    assert_ne!(old.membership, new.membership);
    assert_eq!(old.runs[0], ProvenRun::new(0, ENDS[0]));
    assert_eq!(new.runs[0], ProvenRun::new(ENDS[2], ENDS[2] + FRAME));
}

/// A had the message whole and is removed before anybody reads the record: the
/// record stands, and the row of the ended membership and the event of the removal
/// say who had it.
#[test]
fn a_proof_outlives_its_membership() {
    let mut fan = Fan::live(false, None);
    fan.accept(1);
    fan.append(1);
    fan.duty();
    let had = fan.data()[0];
    let other = if had == a() { b() } else { a() };
    let removal = fan.removal(had);
    assert_eq!(
        (removal.destination, removal.runs[0]),
        (had, ProvenRun::new(0, FRAME))
    );
    fan.close();
    fan.duty();
    assert_eq!(fan.record(0), Record::Submitted);
    let row = fan.row(had);
    assert!(!row.served);
    assert_eq!(Some(row.membership), removal.membership);
    assert_eq!(row.runs, removal.runs);
    assert_eq!(fan.row(other).runs[0], None);
}

/// The last frame left to nobody and its only destination is removed, while the
/// lane goes on: nobody sends it any more, and later records follow.
#[test]
fn a_message_that_nobody_will_get_holds_nothing_back() {
    let mut fan = Fan::of(Shape {
        destinations: &[a(), b()],
        ..Shape::default()
    });
    fan.join(a());
    fan.accept(2);
    fan.duty();
    let _ = fan.sent();
    fan.accept(1);
    fan.append_of(LARGE);
    fan.duty();
    assert_eq!(fan.large(), Record::Undecided);
    let _ = fan.removal(a());
    fan.duty();
    assert_eq!(fan.large(), Record::Unknown);
    let _ = fan.sent();
    fan.join(b());
    fan.append(1);
    fan.accept(8);
    fan.duty();
    assert_eq!(fan.data(), [b()]);
    assert_eq!(fan.record(ENDS[2]), Record::Submitted);
}

/// A reset of the endpoint inside a message. The catch-up completes it, or a close
/// cuts it short before its last frame left.
#[test]
fn a_reset_inside_a_message_is_caught_up_or_aborted() {
    for end in [None, Some(End::Close)] {
        let mut fan = Fan::live(true, None);
        fan.accept(1);
        fan.append_of(LARGE);
        fan.duty();
        let first = fan.data()[0];
        fan.reset();
        fan.accept(16);
        fan.end_after(end, Kind::Data, 1);
        for _ in 0..3 {
            fan.duty();
        }
        let sent = fan.data();
        if end.is_none() {
            let to_first = sent.iter().filter(|to| **to == first).count();
            assert_eq!((to_first, sent.len()), (2, 5), "{sent:?}");
            assert_eq!(fan.large(), Record::Submitted);
        } else {
            assert_eq!(sent.len(), 1);
            assert_eq!(fan.large(), Record::Aborted);
        }
    }
}

/// ADR-0151, 3.7: what one destination lacks is no hole. B stalls and is removed as
/// slow while A completes thousands of messages. Nobody reads a record meanwhile,
/// and each of them is `Submitted`.
#[test]
fn a_slow_destination_makes_no_hole() {
    for reset in [false, true] {
        let mut fan = Fan::of(Shape {
            reliable: true,
            destinations: &[a(), b()],
            strategy: Strategy::Max,
            ..Shape::default()
        });
        fan.accept(8);
        fan.join_with(a(), u32::try_from(WIDE).unwrap());
        fan.join_with(b(), u32::try_from(NARROW).unwrap());
        fan.duty();
        const MESSAGES: u64 = 3_000;
        for at in 0..MESSAGES {
            let _ = fan.log.conductors[0].duty_cycle().unwrap();
            fan.append(1);
            fan.accept(3);
            fan.duty();
            // A has all that was sent.
            let sent = fan.frontier.read(Lane::ZERO).1.sent_hi;
            fan.status(a(), sent, WIDE);
            if reset && at == 5 {
                fan.reset();
            }
        }
        for _ in 0..4 {
            fan.accept(4);
            fan.duty();
        }
        assert_eq!(fan.sender.publications[0].counters().removed_slow, 1);
        let (_, at) = fan.frontier.read(Lane::ZERO);
        assert!(at.resolved > 2_000 * FRAME, "{reset}: {at:?}");
        assert_eq!(at.resolved, at.staged_hi, "{reset}: {at:?}");
        assert_eq!(at.unknown_hi, 0, "{reset}: {at:?}");
    }
}

/// One receiver at two destinations. Its membership has a proof and a row at each
/// address, and either one of them alone makes a message `Submitted`.
#[test]
fn one_receiver_at_two_destinations_proves_at_each() {
    let other = SocketAddr::from(([10, 0, 0, 11], 6_000));
    assert_eq!(receiver(c()), receiver(other));
    let mut had = Vec::new();
    for lost_first in [false, true] {
        let mut fan = Fan::of(Shape {
            destinations: &[c(), other],
            ..Shape::default()
        });
        fan.join(c());
        fan.join(other);
        fan.accept(2);
        fan.duty();
        let _ = fan.sent();
        fan.append(1);
        if lost_first {
            fan.unknown();
            fan.accept(1);
        } else {
            fan.accept(1);
            fan.unknown();
        }
        fan.duty();
        let sent = fan.data();
        assert_eq!(sent.len(), 2);
        let (has, lacks) = if lost_first {
            (sent[1], sent[0])
        } else {
            (sent[0], sent[1])
        };
        assert_eq!(fan.record(0), Record::Submitted, "{has}");
        fan.close();
        fan.duty();
        let (with, without) = (fan.row(has), fan.row(lacks));
        assert_eq!(with.membership, without.membership);
        assert!(with.served && without.served);
        assert_eq!(with.runs[0], ProvenRun::new(0, FRAME));
        assert_eq!(without.runs[0], None);
        assert_eq!(fan.gate().counts().faults, 0);
        had.push(has);
    }
    had.sort_unstable();
    assert_eq!(had, [c(), other], "each of them alone");
}

/// The receivers expired and the guard closed, with nothing in flight, in a cycle
/// that does not serve the publication: its session is not established, or its
/// endpoint is being reset. The publication of the close says already that nobody is
/// served, since nothing after it would be published.
#[test]
fn the_close_of_a_publication_not_served_knows_who_expired() {
    for away in [false, true] {
        let mut fan = Fan::live(false, None);
        fan.accept(16);
        fan.append(1);
        fan.duty();
        if away {
            // Its session outlives the memberships, so it is still established.
            fan.sender.confirmed_timeout = 60 * SECOND;
            fan.halves.clear();
        } else {
            fan.reset_elsewhere();
        }
        // The timers did not reach them yet.
        fan.now += 20 * SECOND;
        fan.close();
        assert_eq!(fan.gate().in_flight(), Some(0));
        fan.duty();
        let (rows, _) = fan.rows();
        assert_eq!(rows.len(), 2, "{away}");
        assert!(rows.iter().all(|row| !row.served), "{away}: {rows:?}");
        assert_eq!(fan.applied(), (3, 0), "{away}");
    }
}

/// A destination is added whose receiver is a member already: nothing of the members
/// changes then, and what it gets is proven for that one all the same.
#[test]
fn a_destination_added_for_a_member_has_its_proof() {
    let mut fan = Fan::live(false, None);
    fan.accept(16);
    let key = crate::membership::SmKey {
        endpoint: ENDPOINT,
        alias: alias(),
        source: c(),
        identity: identity(),
        receiver: receiver(c()),
    };
    let status = StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: receiver(c()),
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption: 0,
            window: 32_768,
        }])
        .unwrap(),
    };
    let membership = fan.sender.publications[0].membership_mut().unwrap();
    let _ = membership.status(&key, &status, fan.now);
    fan.duty();
    assert_eq!(fan.change(c(), true), DestinationChange::Added);
    fan.append(1);
    fan.duty();
    assert_eq!(fan.data().len(), 3);
    fan.close();
    fan.duty();
    assert_eq!(fan.row(c()).runs[0], ProvenRun::new(0, FRAME));
}

/// More memberships end than there are rows for: the oldest is gone and counted.
#[test]
fn the_rows_keep_the_newest_memberships_that_ended() {
    let mut fan = Fan::of(Shape {
        destinations: &[a()],
        ..Shape::default()
    });
    fan.accept(64);
    let mut ended: Vec<Option<MembershipId>> = Vec::new();
    fan.join(a());
    fan.duty();
    for port in 6_000..6_005 {
        let address = SocketAddr::from(([10, 0, 0, 11], port));
        assert_eq!(fan.change(address, true), DestinationChange::Added);
        fan.join(address);
        fan.duty();
        ended.push(fan.removal(address).membership);
        fan.now += SECOND;
        fan.accept(16);
        fan.duty();
        fan.status(a(), 0, WIDE);
    }
    fan.close();
    fan.duty();
    let (rows, gone) = fan.rows();
    assert_eq!(gone, 2, "room for three");
    let kept: Vec<_> = rows.iter().filter(|row| !row.served).collect();
    assert_eq!(kept.len(), 3, "{rows:?}");
    for row in kept {
        assert!(ended[2..].contains(&Some(row.membership)), "{row:?}");
    }
    assert!(fan.row(a()).served);
}
