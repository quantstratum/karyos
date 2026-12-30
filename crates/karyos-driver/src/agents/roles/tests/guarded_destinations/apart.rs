// SPDX-License-Identifier: Apache-2.0

//! The controls of a guarded publication that may have left (karyos#1734): the
//! close waits for the queue that they went through, which they share with whoever
//! sends to that address, or for the reset of the endpoint.

use std::net::IpAddr;

use karyos_io::backend::driver::TxHalf;
use karyos_io::backend::{Authority, TxQueueConfig};
use karyos_protocol::network::{Alias, Registration, RegistrationReason, RspRegister};

use super::*;
use crate::agents::control::CONTROL_CLOSE_TIMEOUT;
use crate::agents::roles::{ControlItem, Sent};
use crate::sessions::register::{AddressRange, RegistrationAllowlist, RegistrationPolicy};

const PORT: u16 = 6_000;

pub(super) fn anybody() -> RegistrationPolicy {
    let range = AddressRange::new(IpAddr::from([10, 0, 0, 0]), 8).unwrap();
    RegistrationPolicy::new(RegistrationAllowlist::new(&[range]).unwrap(), true)
}

impl Fan {
    /// Over one path or over a list, with an ANNOUNCE in doubt whose queue does not
    /// close if `held`. The guard closed after it.
    fn in_doubt(list: bool, held: bool) -> Self {
        let both = [a(), b()];
        let destinations: &[SocketAddr] = if list { &both } else { &[] };
        let mut fan = Fan::of(Shape {
            destinations,
            ..Shape::default()
        });
        fan.accept(destinations.len().max(1));
        fan.duty();
        assert_eq!(fan.socket.remaining_sends(), 0);
        fan.unknown();
        fan.hold_routes(held);
        let announce = fan.announce();
        assert_eq!(fan.send_announce(PORT, &announce), Sent::Uncertain);
        assert_eq!(fan.gate().in_flight(), Some(u64::from(held)));
        fan.accept(64);
        fan.close();
        fan.duty();
        assert_eq!(fan.applied(), (3, u64::from(held)));
        fan
    }

    /// How often it asks for the reset of its endpoint in a few duties.
    fn resets_asked(&mut self) -> usize {
        let mut asked = 0;
        for _ in 0..3 {
            self.duty();
            self.sender.request_resets(|endpoint, _| {
                asked += usize::from(endpoint == ENDPOINT);
                true
            });
        }
        asked
    }
}

/// The queue closes at once, or at a later duty: then the close is effective, without
/// a reset.
#[test]
fn a_control_in_doubt_holds_the_close_until_its_queue_is_closed() {
    for list in [false, true] {
        for held in [false, true] {
            let mut fan = Fan::in_doubt(list, held);
            for _ in 0..3 {
                fan.duty();
                assert_eq!(fan.applied(), (3, u64::from(held)), "{list} {held}");
            }
            fan.hold_routes(false);
            assert_eq!(fan.resets_asked(), 0, "{list} {held}");
            assert_eq!(fan.applied(), (3, 0), "{list} {held}");
        }
    }
}

/// The queue does not close in time. That alone proves nothing, so the close still
/// waits, and the reset that ends it is asked for at once and only once. What comes
/// after the bound does not settle it.
#[test]
fn a_control_in_doubt_whose_queue_does_not_close_waits_for_the_reset() {
    for list in [false, true] {
        let mut fan = Fan::in_doubt(list, true);
        assert_eq!(fan.resets_asked(), 0, "{list}: in time");
        fan.now += CONTROL_CLOSE_TIMEOUT;
        assert_eq!(fan.resets_asked(), 1, "{list}");
        fan.hold_routes(false);
        assert_eq!(fan.resets_asked(), 0, "{list}: once");
        assert_eq!(fan.applied(), (3, 1), "{list}");
        // Without its half, and with a new one that sent no control yet.
        let half = fan.halves.pop().unwrap();
        fan.duty();
        assert_eq!(fan.applied(), (3, 1), "{list}: in the reset");
        fan.halves.push(half);
        fan.reset();
        fan.duty();
        assert_eq!(fan.applied(), (3, 0), "{list}");
    }
}

/// karyos#1735: the sender is held between the check of an ANNOUNCE and its send,
/// which takes a nanosecond. It is a breach, with the lease far from its end, and then nothing of the publication
/// leaves: no control, no message, no heartbeat.
#[test]
fn a_late_control_stops_its_publication() {
    for list in [false, true] {
        for late in [false, true] {
            let what = format!("{list} {late}");
            let both = [a(), b()];
            let destinations: &[SocketAddr] = if list { &both } else { &[] };
            let mut fan = Fan::of(Shape {
                destinations,
                ..Shape::default()
            });
            fan.join(a());
            fan.join(b());
            fan.accept(destinations.len().max(1));
            fan.duty();
            let _ = fan.sent();
            fan.accept(16);
            // The bound of the handoff is a second here.
            let t1 = SECOND + u64::from(late);
            fan.socket.push_monotonic_ns(&[t1 - 1, t1]);
            let announce = fan.announce();
            assert!(fan.send_announce(PORT, &announce).submitted(), "{what}");
            assert_eq!(fan.gate().breached(), late, "{what}");
            let _ = fan.sent();
            fan.append(1);
            let announce = fan.send_announce(PORT, &announce).submitted();
            assert_eq!(announce, !late, "{what}");
            fan.duty();
            fan.now += 100_000_000;
            fan.duty();
            assert_eq!(fan.sent().is_empty(), late, "{what}");
        }
    }
}

/// A reset while the queue is still to close ends it too.
#[test]
fn a_reset_ends_a_control_in_doubt() {
    for list in [false, true] {
        let mut fan = Fan::in_doubt(list, true);
        fan.reset();
        fan.duty();
        fan.duty();
        assert_eq!(fan.applied(), (3, 0), "{list}");
    }
}

/// The queue closed and its route did not go. Nothing is in flight then: the close is
/// effective, and the failure is counted and asks for no reset.
#[test]
fn a_route_that_stays_holds_no_close_back() {
    let mut fan = Fan::of(Shape::default());
    fan.accept(1);
    let announce = fan.announce();
    assert!(fan.send_announce(PORT, &announce).submitted());
    let to = SocketAddr::from(([10, 0, 0, 20], PORT));
    let route = fan.sender.routes[0].routes.route_to(to).unwrap();
    let Half::Tx(tx) = &mut fan.halves[0].1 else {
        panic!("a TX half");
    };
    let config = TxQueueConfig::new(Authority::FIRST, route, NonZeroU16::MIN);
    let _keeper = tx.open_queue(config).unwrap();
    assert_eq!(fan.socket.remaining_sends(), 0);
    fan.unknown();
    assert_eq!(fan.send_announce(PORT, &announce), Sent::Uncertain);
    assert_eq!(fan.gate().in_flight(), Some(0));
    fan.accept(64);
    fan.close();
    assert_eq!(fan.resets_asked(), 0);
    assert_eq!(fan.applied(), (3, 0));
    assert_eq!(fan.sender.counters().removed_close_failed, 1);
}

/// B is optional, and its own window is shut. It is slow while A takes DATA, and not
/// while A cannot because of a heartbeat in doubt: then nobody waits for B.
#[test]
fn a_destination_is_not_slow_because_of_one_in_doubt() {
    for doubt in [false, true] {
        let mut fan = Fan::of(Shape {
            destinations: &[a(), b()],
            strategy: Strategy::Max,
            ..Shape::default()
        });
        fan.join(a());
        fan.join_with(b(), u32::try_from(2 * FRAME).unwrap());
        fan.accept(1);
        fan.append(2);
        fan.duty();
        let announce = fan.announce();
        fan.accept(8);
        fan.duty();
        while fan.socket.remaining_sends() > 0 {
            assert!(fan.send_announce(PORT, &announce).submitted());
        }
        let _ = fan.sent();
        fan.now += 100_000_000;
        if doubt {
            fan.unknown();
        } else {
            fan.accept(1);
        }
        fan.duty();
        assert_eq!(fan.sent()[0], (a(), Kind::Heartbeat));
        assert_eq!(fan.gate().header_in_doubt(0, 0), doubt);
        fan.accept(64);
        fan.append(20);
        for _ in 0..6 {
            fan.duty();
        }
        let to_a = |(to, kind): &(SocketAddr, Kind)| (*to, *kind) == (a(), Kind::Data);
        assert_eq!(fan.sent().iter().any(to_a), !doubt);
        let slow = fan.sender.publications[0].counters().removed_slow;
        assert_eq!(slow, u64::from(!doubt), "{doubt}");
    }
}

/// Another guarded publication of the endpoint, to A as well, with its word open.
struct Another {
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<AppliedEpoch>,
    _log: TestLog,
}

impl Another {
    fn add(fan: &mut Fan, alias: Alias) -> Self {
        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let cell = Arc::new(AppliedEpoch::new());
        let publication = own(alias);
        let (outbound, log) = crate::agents::data::testing::outbound(
            ENDPOINT,
            alias,
            a(),
            publication.term,
            1,
            false,
        );
        let (replies, _keep) =
            crate::agents::ring::ring::<AgentEvent<Os>>(NonZeroUsize::new(8).unwrap());
        let added = fan.sender.command(AgentCommand::<Os>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication,
            outbound,
            guard: Some(GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Arc::default(),
            }),
            roles: None,
        });
        assert!(matches!(
            added,
            Some((_, AgentEvent::PublicationAdded { .. }))
        ));
        Self {
            word,
            cell,
            _log: log,
        }
    }

    fn close(&self) {
        let _ = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
    }

    fn applied(&self) -> (u64, u64) {
        let applied = self.cell.try_read().unwrap();
        (applied.epoch, applied.in_flight)
    }
}

/// The publication with this alias, registered after the first one.
fn own(alias: Alias) -> crate::sessions::send::Publication {
    let mut publication = publication(ENDPOINT);
    publication.alias = alias;
    publication.identity.registration_id += 1;
    publication
}

/// Two guarded publications announce to one address. The close of the one whose control
/// is in doubt waits, and the other one's does not, which only loses the queue: its next
/// ANNOUNCE leaves on a new one.
#[test]
fn two_guarded_publications_share_a_queue_and_not_the_wait() {
    let mut second = alias();
    second.stream_id += 1;
    for doubted in [alias(), second] {
        let mut fan = Fan::of(Shape::default());
        let another = Another::add(&mut fan, second);
        let Control::SetupAnnounce(mut announce) = fan.announce() else {
            panic!("an ANNOUNCE");
        };
        fan.accept(2);
        fan.duty();
        assert_eq!(fan.socket.remaining_sends(), 0);
        fan.unknown();
        fan.hold_routes(true);
        announce.alias = doubted;
        let sent = fan.send_announce(PORT, &Control::SetupAnnounce(announce));
        assert_eq!(sent, Sent::Uncertain);
        fan.accept(64);
        announce.alias = if doubted == second { alias() } else { second };
        let sent = fan.send_announce(PORT, &Control::SetupAnnounce(announce));
        assert!(sent.submitted(), "{doubted:?}");
        fan.close();
        another.close();
        fan.duty();
        let first = u64::from(doubted == alias());
        assert_eq!(fan.applied(), (3, first), "{doubted:?}");
        assert_eq!(another.applied(), (3, 1 - first), "{doubted:?}");
        fan.hold_routes(false);
        fan.duty();
        assert_eq!((fan.applied(), another.applied()), ((3, 0), (3, 0)));
    }
}

/// Two publications send to one address. Only the one whose control is in doubt
/// waits, also for a prepared one.
#[test]
fn a_shared_control_queue_holds_only_the_close_of_its_sender() {
    let mut other = alias();
    other.stream_id += 1;
    for raw in [false, true] {
        for (sender, expected) in [(alias(), 1), (other, 0)] {
            let mut fan = Fan::of(Shape::default());
            fan.accept(1);
            fan.duty();
            assert_eq!(fan.socket.remaining_sends(), 0);
            fan.unknown();
            fan.hold_routes(true);
            let to = SocketAddr::from(([10, 0, 0, 20], PORT));
            let sent = if raw {
                let bytes = [7; 64];
                fan.sender
                    .send_raw(&mut fan.halves, ENDPOINT, to, &bytes, Some(sender))
            } else {
                let Control::SetupAnnounce(mut announce) = fan.announce() else {
                    panic!("an ANNOUNCE");
                };
                announce.alias = sender;
                fan.send_announce(PORT, &Control::SetupAnnounce(announce))
            };
            assert_eq!(sent, Sent::Uncertain, "{raw} {sender:?}");
            assert_eq!(fan.gate().in_flight(), Some(expected), "{raw} {sender:?}");
            // An alias without a guard waits for nothing.
            let held = fan.sender.routes[0].routes.in_doubt(sender);
            assert_eq!(held, expected, "{raw} {sender:?}");
        }
    }
}

/// The publication is removed and its alias is used again: what the first one has in
/// doubt is not of the second. Its queue still closes, or waits for the reset.
#[test]
fn an_alias_that_is_used_again_has_nothing_in_doubt() {
    for late in [false, true] {
        let mut fan = Fan::in_doubt(false, true);
        if late {
            fan.now += CONTROL_CLOSE_TIMEOUT;
            fan.duty();
            fan.duty();
        }
        let routes = &fan.sender.routes[0].routes;
        assert_eq!((routes.in_doubt(alias()), routes.lingering()), (1, 1));
        let registration = identity().registration_id;
        let _: AgentEvent<Os> = fan.sender.remove(ENDPOINT, alias(), registration);
        let routes = &fan.sender.routes[0].routes;
        let left = (routes.in_doubt(alias()), routes.lingering());
        assert_eq!(left, (0, usize::from(!late)), "{late}");
        fan.hold_routes(false);
        fan.duty();
        assert_eq!(fan.sender.routes[0].routes.lingering(), 0, "{late}");
        assert_eq!(fan.applied(), (3, 1), "{late}: nobody proved it");
    }
}

/// The same with the second publication there: its close is effective while the queue
/// that the first one left is still in flight. One of its own in doubt counts.
#[test]
fn a_publication_with_the_alias_of_a_removed_one_waits_only_for_its_own() {
    for late in [false, true] {
        for own in [false, true] {
            let mut fan = Fan::in_doubt(false, true);
            if late {
                fan.now += CONTROL_CLOSE_TIMEOUT;
                fan.duty();
            }
            let registration = identity().registration_id;
            let _: AgentEvent<Os> = fan.sender.remove(ENDPOINT, alias(), registration);
            let another = Another::add(&mut fan, alias());
            fan.duty();
            assert_eq!(fan.gate().in_flight(), Some(0), "{late} {own}");
            if own {
                let announce = fan.announce();
                while fan.socket.remaining_sends() > 0 {
                    assert!(fan.send_announce(PORT, &announce).submitted());
                }
                fan.unknown();
                assert_eq!(fan.send_announce(PORT, &announce), Sent::Uncertain);
                fan.accept(64);
            }
            another.close();
            fan.duty();
            let what = format!("{late} {own}");
            assert_eq!(another.applied(), (3, u64::from(own)), "{what}");
        }
    }
}

/// Every kind of control that a publication sends counts for it, whatever sends it: the
/// frame of that kind in what `act` sends is in doubt, and its queue does not close.
/// None leaves once the lease ended, with the word open. One that is handed over late
/// is a breach, and nothing follows it (karyos#1735).
#[test]
fn every_control_of_a_publication_counts() {
    type Act = fn(&mut Fan);
    type Case = (&'static str, fn() -> Fan, Act, Kind);
    fn incoming(fan: &Fan, source: SocketAddr, control: Control) {
        let item = ControlItem::Incoming {
            endpoint: ENDPOINT,
            source,
            control,
            seen: 0,
        };
        fan.role.to_sender.try_post(item).unwrap();
    }
    fn register(fan: &mut Fan, source: SocketAddr) {
        let control = Control::Register(RspRegister {
            stream_id: alias().stream_id,
            receiver: receiver(source),
        });
        incoming(fan, source, control);
        fan.duty();
    }
    let dynamic = || {
        Fan::of(Shape {
            registers: true,
            ..Shape::default()
        })
    };
    let cases: [Case; 8] = [
        (
            "ANNOUNCE",
            || Fan::new(false, None),
            Fan::duty,
            Kind::Announce,
        ),
        (
            "ANSWER",
            || Fan::live(false, None),
            |fan| {
                let control = Control::Challenge(karyos_protocol::network::RspChallenge {
                    alias: alias(),
                    identity: identity(),
                    challenge: ChallengeBlock {
                        receiver_boot_id: [1, 2],
                        nonce: [3, 4],
                    },
                });
                incoming(fan, b(), control);
                fan.duty();
            },
            Kind::Answer,
        ),
        (
            "ERR",
            || {
                let mut fan = Fan::live(true, None);
                fan.append(2);
                fan.accept(16);
                fan.duty();
                fan
            },
            |fan| {
                fan.nak(a(), 32, 1024);
                fan.duty();
            },
            Kind::Err,
        ),
        (
            "PATH_HB",
            || {
                let mut fan = Fan::live(false, None);
                fan.accept(32);
                fan.duty();
                fan.sender.path_heartbeat_interval = 1_000_000;
                fan
            },
            |fan| {
                fan.now += 1_000_000;
                fan.duty();
            },
            Kind::PathHeartbeat,
        ),
        (
            "RTTM REPLY",
            || Fan::live(false, None),
            |fan| {
                let request = karyos_protocol::network::Rttm {
                    alias: alias(),
                    identity: identity(),
                    receiver: receiver(a()),
                    probe_id: 1,
                    kind: karyos_protocol::network::RttmKind::Request,
                };
                incoming(fan, a(), Control::Rttm(request));
                fan.duty();
            },
            Kind::Other,
        ),
        (
            "REGISTER",
            dynamic,
            |fan| register(fan, b()),
            Kind::Announce,
        ),
        (
            "ERR REGISTRATION",
            || {
                let mut fan = Fan::of(Shape {
                    registers: true,
                    ..Shape::default()
                });
                assert_eq!(fan.change(a(), true), DestinationChange::Added);
                fan.duty();
                fan
            },
            |fan| register(fan, b()),
            Kind::Other,
        ),
        (
            "a first SM",
            || {
                let mut fan = Fan::of(Shape {
                    registers: true,
                    ..Shape::default()
                });
                fan.accept(4);
                register(&mut fan, b());
                let challenge = Control::Challenge(karyos_protocol::network::RspChallenge {
                    alias: alias(),
                    identity: identity(),
                    challenge: ChallengeBlock {
                        receiver_boot_id: receiver(b()).receiver_boot_id,
                        nonce: [3, 4],
                    },
                });
                incoming(&fan, b(), challenge);
                fan.duty();
                assert_eq!(fan.change(a(), true), DestinationChange::Added);
                fan
            },
            |fan| {
                let status = StatusMessage {
                    alias: alias(),
                    identity: identity(),
                    receiver: receiver(b()),
                    group_tag: 0,
                    lanes: Lanes::new(&[LaneStatus {
                        consumption: 0,
                        window: 32_768,
                    }])
                    .unwrap(),
                };
                incoming(fan, b(), Control::Status(status));
                fan.duty();
            },
            Kind::Other,
        ),
    ];
    for (what, build, act, kind) in cases {
        let ready = || {
            let mut fan = build();
            // Until its script is empty.
            fan.accept(1);
            let announce = fan.announce();
            while fan.socket.remaining_sends() > 0 {
                assert!(fan.send_announce(PORT, &announce).submitted(), "{what}");
            }
            let _ = fan.sent();
            fan
        };
        let mut fan = ready();
        fan.accept(64);
        act(&mut fan);
        let sent = fan.sent();
        let at = sent.iter().position(|(_, sent)| *sent == kind);
        let at = at.unwrap_or_else(|| panic!("{what}: {sent:?}"));
        let mut fan = ready();
        fan.accept(at);
        fan.unknown();
        fan.hold_routes(true);
        act(&mut fan);
        assert_eq!(fan.sent()[at], sent[at], "{what}");
        assert_eq!(fan.gate().in_flight(), Some(1), "{what}");
        fan.accept(64);
        fan.close();
        fan.duty();
        assert_eq!(fan.applied(), (3, 1), "{what}");
        fan.hold_routes(false);
        fan.duty();
        assert_eq!(fan.applied(), (3, 0), "{what}");

        let mut fan = ready();
        fan.accept(64);
        CLOCK.with(|clock| clock.set(CUTOFF));
        act(&mut fan);
        assert_eq!(fan.count(kind), 0, "{what}: after the lease");
        assert_eq!(fan.gate().in_flight(), Some(0), "{what}");
        assert!(!fan.gate().breached(), "{what}: not handed over");

        for late in [false, true] {
            let mut fan = ready();
            fan.accept(64);
            for _ in 0..at {
                fan.socket.push_monotonic_ns(&[0, 0]);
            }
            // The bound of the handoff is a second here.
            let t1 = SECOND + u64::from(late);
            fan.socket.push_monotonic_ns(&[t1 - 1, t1]);
            act(&mut fan);
            assert_eq!(fan.gate().breached(), late, "{what}");
            let left = if late { &sent[..=at] } else { &sent[..] };
            assert_eq!(fan.sent(), left, "{what} {late}");
        }
    }
}

/// An ERR REGISTRATION names no publication, but the one that is full sends it: it
/// counts, and none leaves once the guard closed.
#[test]
fn an_err_registration_counts_for_the_publication_that_is_full() {
    let mut fan = Fan::of(Shape {
        registers: true,
        ..Shape::default()
    });
    assert_eq!(fan.change(a(), true), DestinationChange::Added);
    fan.duty();
    let register = Control::Register(RspRegister {
        stream_id: alias().stream_id,
        receiver: receiver(b()),
    });
    fan.role
        .to_sender
        .try_post(ControlItem::Incoming {
            endpoint: ENDPOINT,
            source: b(),
            control: register,
            seen: 0,
        })
        .unwrap();
    assert_eq!(fan.socket.remaining_sends(), 0);
    fan.unknown();
    fan.hold_routes(true);
    let _ = fan.sent();
    fan.duty();
    assert_eq!(fan.sent()[0], (b(), Kind::Other));
    assert_eq!(fan.gate().in_flight(), Some(1));
    fan.accept(64);
    fan.close();
    fan.duty();
    assert_eq!(fan.applied(), (3, 1));
    let full = Control::Registration(Registration {
        stream_id: alias().stream_id,
        reason: RegistrationReason::DestinationsFull,
    });
    let _ = fan.sent();
    let sent = fan
        .sender
        .send_reply(&mut fan.halves, ENDPOINT, c(), (&full, alias()));
    assert_eq!(sent, Sent::NotSubmitted);
    assert_eq!(fan.sent(), []);
}
