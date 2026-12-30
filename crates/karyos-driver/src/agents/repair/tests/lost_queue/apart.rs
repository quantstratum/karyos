// SPDX-License-Identifier: Apache-2.0

//! What a guarded publication sends past its lanes counts too (karyos#1734): a
//! repair, a header-only frame or a control that may have left is in flight until
//! something settles it, over one path, redundant ones or several destinations.

use karyos_io::backend::{
    PendingCause, Release, ReturnReason, TxEntry, TxItemOutcome, TxReport, TxTicket,
};
use karyos_protocol::network::Control;
use karyos_sys::outcome_ring::Kind;

use super::rated::Rated;
use super::*;
use crate::agents::alone::{Fate, fate, said};
use crate::agents::control::{Asked, ControlRoutes, ControlSendError, Guards};
use crate::agents::ended::EndedBefore;
use crate::agents::tests::any_backend::{unsent, unsent_of};
use crate::guard_gate::GuardGate;
use karyos_protocol::network::Alias;

type Reports<'a> = &'a [(TxTicket, TxItemOutcome)];

/// No report of these flushes says what became of the datagram.
const DOUBTS: [RepairFault; 4] = [
    RepairFault::Unknown,
    RepairFault::Missing,
    RepairFault::Stray,
    RepairFault::Twice,
];

/// The guard of one publication, and whether to say that there is one.
pub(super) struct Own<'a>(pub(super) &'a mut GuardGate, pub(super) bool);

impl Guards for Own<'_> {
    fn of(&mut self, of: Alias) -> Option<&mut GuardGate> {
        (self.1 && of == alias()).then_some(&mut *self.0)
    }
}

/// A guarded publication without a rate, open at epoch 2, that sent one message.
struct Open {
    rig: LostRig,
    word: Arc<karyos_client::HeapWords>,
    cell: Arc<karyos_sys::applied_epoch::AppliedEpoch>,
    frontier: Arc<karyos_sys::submission_frontier::SubmissionFrontier>,
}

impl Open {
    fn new(shape: Shape) -> Self {
        Self::with(shape, &[])
    }

    /// Of the destinations of a [`Shape::Destinations`], `required` are.
    fn with(shape: Shape, required: &[SocketAddr]) -> Self {
        let word = open_guard();
        let (spec, cell) = guard_spec(&word, None);
        let frontier = Arc::clone(&spec.frontier);
        let to = [destination(0), destination(1)];
        let mut rig = LostRig::build(shape, &to, required, Some(spec));
        let cell = rig.cell.take().unwrap_or(cell);
        Self {
            rig,
            word,
            cell,
            frontier,
        }
    }

    /// The next frame alone of a lane at the first endpoint meets `fault`.
    fn header_fault(&self, fault: Option<RepairFault>) {
        let mut device = self.rig.paths[0].backend.device.lock().unwrap();
        // The queues of more than one frame are those of the lanes.
        device.repairs = device.rooms.iter().map(|(queue, _)| *queue).collect();
        device.repair_fault = fault;
    }

    /// Commits `messages` and serves them. Returns how many datagrams each path, or
    /// each destination, got.
    fn send(&mut self, messages: usize) -> [usize; 2] {
        for path in &self.rig.paths {
            path.data.lock().unwrap().clear();
        }
        for _ in 0..messages {
            let _ = self.rig.log.publications[0]
                .append(&[3; 1000], AppendOptions::default())
                .unwrap();
        }
        self.rig.now += 1;
        self.rig.serve();
        let paths = self.rig.paths.iter();
        let got: Vec<_> = paths.flat_map(|p| p.data.lock().unwrap().clone()).collect();
        [0, 1].map(|index| got.iter().filter(|to| **to == destination(index)).count())
    }

    /// The frames alone that the first endpoint sent.
    fn headers(&self) -> usize {
        self.rig.paths[0].headers.lock().unwrap().len()
    }

    /// Something that lane 0 sent on the first path, or to the first destination,
    /// is in doubt, and nothing on the other.
    fn first_in_doubt(&self) -> bool {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.in_doubt(0, 0) && !gate.in_doubt(0, 1)
    }

    fn in_flight(&self) -> u64 {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.in_flight().unwrap()
    }

    fn close(&mut self) {
        let _ = karyos_sys::guard::close(&self.word.words()[0]).unwrap();
        self.rig.cycle();
    }

    fn applied(&self) -> (u64, u64) {
        let applied = self.cell.try_read().unwrap();
        (applied.epoch, applied.in_flight)
    }
}

/// An idle heartbeat. The close is applied and not effective until the endpoint is
/// reset, which is asked for, and no other one follows on that queue. It carries
/// nothing, so the message before it stays `Submitted`.
#[test]
fn a_heartbeat_without_a_conclusive_report_is_in_flight_until_the_reset() {
    for shape in SHAPES {
        for fault in DOUBTS {
            let what = format!("{shape:?} {fault:?}");
            let mut open = Open::new(shape);
            open.header_fault(Some(fault));
            open.rig.heartbeats();
            assert_eq!(open.in_flight(), 1, "{what}");
            assert!(open.first_in_doubt(), "{what}");
            assert_eq!(open.rig.asked(0), [EndpointId(1)], "{what}");
            assert_eq!(open.rig.outbound.counters().send_faults, 1, "{what}");
            let sent = open.headers();
            open.rig.heartbeats();
            // Over destinations the other one still gets its own.
            let others = if shape == Shape::Destinations { 2 } else { 0 };
            assert_eq!(open.headers(), sent + others, "{what}");
            assert_eq!(open.in_flight(), 1, "{what}");
            open.close();
            assert_eq!(open.applied(), (3, 1), "{what}");
            let range = (0, FRAME);
            let kind = crate::guard_streams::decide_message(&open.frontier, Lane::ZERO, range);
            assert_eq!(kind, Some((Kind::Submitted, 0)), "{what}");
            open.rig.serve();
            assert_eq!(open.applied(), (3, 1), "{what}");
            open.rig.reset();
            open.rig.serve();
            assert_eq!(open.applied(), (3, 0), "{what}");
        }
    }
}

/// The sender gave the half back and the backend is not done with the endpoint. An
/// idle heartbeat or a repair in doubt there is in flight until the endpoint ends the
/// epoch, though no half comes back: with a healthy path, without any, and over
/// several destinations. The guard closes before the half goes or after it.
#[test]
fn a_datagram_in_doubt_outlives_the_half_that_sent_it() {
    for (shape, away) in [
        (Shape::OnePath, 1),
        (Shape::TwoPaths, 1),
        (Shape::TwoPaths, 2),
        (Shape::Destinations, 1),
    ] {
        for repair in [false, true] {
            for first in [true, false] {
                let what = format!("{shape:?} {away} {repair} {first}");
                let mut open = Open::new(shape);
                let ended = [EndedBefore::default(), EndedBefore::default()];
                open.rig.outbound.set_ended(|endpoint| {
                    let path = usize::try_from(endpoint.0).unwrap() - 1;
                    Some(ended[path].clone())
                });
                let Half::Tx(tx) = &open.rig.halves[0].1 else {
                    panic!("a TX half");
                };
                let epoch = tx.capabilities().epoch;
                if repair {
                    open.rig.fault(RepairFault::Missing);
                    let _ = open.rig.repair(0);
                } else {
                    open.header_fault(Some(RepairFault::Missing));
                    open.rig.heartbeats();
                }
                assert!(open.first_in_doubt(), "{what}");
                if first {
                    open.close();
                }
                drop(open.rig.halves.drain(..away));
                for _ in 0..3 {
                    open.rig.cycle_without_a_half();
                }
                assert_eq!(open.in_flight(), 1, "{what}");
                if !first {
                    let _ = karyos_sys::guard::close(&open.word.words()[0]).unwrap();
                    open.rig.cycle_without_a_half();
                }
                assert_eq!(open.applied(), (3, 1), "{what}");
                if away < open.rig.paths.len() {
                    ended[1].reset(epoch);
                    open.rig.cycle_without_a_half();
                    assert_eq!(open.applied(), (3, 1), "{what}: of the other path");
                }
                ended[0].reset(epoch);
                open.rig.cycle_without_a_half();
                assert_eq!(open.applied(), (3, 0), "{what}");
            }
        }
    }
}

/// The endpoint was reset, and it has no route left for the queues of the new epoch.
/// The reset that a heartbeat or a repair in doubt asked for is done, so no other one is
/// asked for, however often they fail to open. If they open, a doubt of the new epoch
/// asks for its own. The guard is closed or open.
#[test]
fn a_need_of_a_reset_ends_with_its_epoch() {
    use karyos_io::backend::driver::TxHalf;

    for shape in SHAPES {
        for repair in [false, true] {
            for close in [true, false] {
                for opens in [false, true] {
                    let what = format!("{shape:?} {repair} {close} {opens}");
                    let mut open = Open::new(shape);
                    if repair {
                        open.rig.fault(RepairFault::Missing);
                        let _ = open.rig.repair(0);
                    } else {
                        open.header_fault(Some(RepairFault::Missing));
                        open.rig.heartbeats();
                    }
                    assert!(open.first_in_doubt(), "{what}");
                    assert_eq!(open.rig.asked(0), [EndpointId(1)], "{what}");
                    if close {
                        open.close();
                        assert_eq!(open.applied(), (3, 1), "{what}");
                    }
                    open.rig.reset();
                    if !opens {
                        let Half::Tx(tx) = &mut open.rig.halves[0].1 else {
                            panic!("a TX half");
                        };
                        let mut port = 5_000;
                        while tx
                            .add_route(SocketAddr::from(([10, 0, 1, 1], port)))
                            .is_ok()
                        {
                            port += 1;
                        }
                    }
                    for period in 1..=4 {
                        open.rig.now += LATER;
                        open.rig.serve();
                        open.rig.heartbeats();
                        let cycle = period * crate::agents::data::RESET_REQUEST_CYCLES;
                        assert_eq!(open.rig.asked(cycle), [], "{what} {period}");
                        if close {
                            assert_eq!(open.applied(), (3, 0), "{what} {period}");
                        }
                    }
                    let failures = open.rig.outbound.counters().route_failures;
                    assert_eq!(failures == 0, opens, "{what}");
                    if opens && !close {
                        open.header_fault(Some(RepairFault::Missing));
                        open.rig.heartbeats();
                        assert_eq!(open.rig.asked(1_000), [EndpointId(1)], "{what}");
                    }
                }
            }
        }
    }
}

/// The guard stays open and there is DATA to send. Nothing more goes into the queue of
/// the frame in doubt, which may still be there, until the reset. A path or a
/// destination that is healthy goes on, unless a required one holds the publisher.
#[test]
fn no_data_follows_a_heartbeat_in_doubt_before_the_reset() {
    let (first, second) = (destination(0), destination(1));
    // (the shape, those required, what each one gets of two messages)
    let cases: [(Shape, &[SocketAddr], [usize; 2]); 5] = [
        (Shape::OnePath, &[], [0, 0]),
        (Shape::TwoPaths, &[], [0, 2]),
        (Shape::Destinations, &[], [0, 2]),
        (Shape::Destinations, &[second], [0, 2]),
        (Shape::Destinations, &[first], [0, 1]),
    ];
    for (shape, required, got) in cases {
        for fault in DOUBTS {
            let what = format!("{shape:?} {required:?} {fault:?}");
            let mut open = Open::with(shape, required);
            assert_eq!(open.send(1)[0], 1, "{what}");
            open.header_fault(Some(fault));
            open.rig.heartbeats();
            assert!(open.first_in_doubt(), "{what}");
            assert_eq!(open.send(2), got, "{what}");
            assert_eq!(open.send(0), [0, 0], "{what}");
            assert_eq!(open.in_flight(), 1, "{what}");
            assert_eq!(open.rig.asked(0), [EndpointId(1)], "{what}");
            open.rig.reset();
            open.rig.now += LATER;
            open.rig.serve();
            assert!(open.send(1)[0] >= 1, "{what}: again");
            assert_eq!(open.in_flight(), 0, "{what}");
        }
    }
}

/// With every destination in doubt the publisher waits, also if none is required:
/// nothing is read that nobody would get.
#[test]
fn no_message_is_passed_over_with_every_destination_in_doubt() {
    let mut open = Open::new(Shape::Destinations);
    open.rig.paths[0].backend.device.lock().unwrap().again = true;
    open.header_fault(Some(RepairFault::Missing));
    open.rig.heartbeats();
    open.header_fault(None);
    assert_eq!(open.in_flight(), 2);
    assert_eq!(open.send(3), [0, 0]);
    // The one that is read, and no other.
    let read = open.rig.outbound.readers()[0].position();
    assert_eq!(read, 2 * FRAME);
}

/// One with a conclusive report is not counted: neither one that left nor one that
/// found no room.
#[test]
fn a_heartbeat_with_a_conclusive_report_is_not_in_flight() {
    for shape in SHAPES {
        for fault in [None, Some(RepairFault::Blocked)] {
            let what = format!("{shape:?} {fault:?}");
            let mut open = Open::new(shape);
            open.header_fault(fault);
            open.rig.heartbeats();
            assert_eq!(open.in_flight(), 0, "{what}");
            assert_eq!(open.rig.asked(0), [], "{what}");
            open.close();
            assert_eq!(open.applied(), (3, 0), "{what}");
        }
    }
}

/// The last frame of a removal. The guard closes before the reset, or the reset comes
/// first and the frame leaves after it.
#[test]
fn a_last_frame_without_a_conclusive_report_is_in_flight_until_the_reset() {
    for shape in SHAPES {
        for fault in DOUBTS {
            for close in [true, false] {
                let what = format!("{shape:?} {fault:?} {close}");
                let mut open = Open::new(shape);
                open.rig.log.publications.clear();
                open.rig.log.conductors[0].seal().unwrap();
                let _ = open.rig.log.conductors[0].duty_cycle().unwrap();
                open.rig.outbound.begin_removal(1, 1_000 * LATER, LATER);
                open.header_fault(Some(fault));
                open.rig.removal();
                assert_eq!(open.in_flight(), 1, "{what}");
                assert!(open.first_in_doubt(), "{what}");
                assert_eq!(open.rig.asked(0), [EndpointId(1)], "{what}");
                let sent = open.headers();
                if shape != Shape::Destinations {
                    open.rig.now += LATER;
                    open.rig.removal();
                    assert_eq!(open.headers(), sent, "{what}: no other");
                }
                if close {
                    open.close();
                    assert_eq!(open.applied(), (3, 1), "{what}");
                }
                open.rig.reset();
                open.rig.serve();
                assert_eq!(open.in_flight(), 0, "{what}");
                for _ in 0..4 {
                    open.rig.now += LATER;
                    open.rig.serve();
                    open.rig.removal();
                }
                assert_eq!(open.headers() > sent, !close, "{what}");
                if close {
                    assert_eq!(open.applied(), (3, 0), "{what}");
                }
            }
        }
    }
}

/// The repair of a message that had left before, on one path or on either of two. It
/// takes no tokens and changes no outcome. Its queue takes no other one.
#[test]
fn a_repeated_repair_without_a_conclusive_report_is_in_flight() {
    for (shape, path) in [
        (Shape::OnePath, 0),
        (Shape::TwoPaths, 0),
        (Shape::TwoPaths, 1),
    ] {
        for fault in DOUBTS {
            let what = format!("{shape:?} {path} {fault:?}");
            let mut rated = Rated::new(shape);
            let outcomes = rated.outcomes(rated.count);
            let own = [EndpointId(u32::try_from(path).unwrap() + 1)];
            rated.rig.paths[path]
                .backend
                .device
                .lock()
                .unwrap()
                .repair_fault = Some(fault);
            rated.repair(FRAME);
            assert_eq!(rated.in_flight(), 1, "{what}");
            assert_eq!(rated.tokens(), 0, "{what}");
            assert_eq!(rated.rig.asked(0), own, "{what}");
            let sent = rated.rig.sent()[path];
            rated.rig.now += LATER;
            rated.repair(FRAME);
            assert_eq!(rated.rig.sent()[path], sent, "{what}: not trusted");
            assert_eq!(rated.in_flight(), 1, "{what}");
            rated.close();
            assert_eq!(rated.applied(), (3, 1), "{what}");
            assert_eq!(rated.outcomes(rated.count), outcomes, "{what}");
            rated.rig.reset_path(path);
            rated.rig.serve();
            assert_eq!(rated.applied(), (3, 0), "{what}");
        }
    }
}

/// One that can be a first exposure, on one of two paths. The other one proves that
/// it left, and this copy is in flight all the same.
#[test]
fn a_first_exposure_in_doubt_on_one_path_is_in_flight() {
    for fault in DOUBTS {
        let mut rated = Rated::new(Shape::TwoPaths);
        rated.refill();
        rated.rig.fault(fault);
        rated.repair(0);
        assert_eq!(rated.tokens(), 1, "{fault:?}");
        assert_eq!(rated.in_flight(), 1, "{fault:?}");
        rated.close();
        assert_eq!(rated.applied(), (3, 1), "{fault:?}");
        rated.rig.reset();
        rated.rig.serve();
        assert_eq!(rated.applied(), (3, 0), "{fault:?}");
    }
}

/// A control of a publication, on a route of its own or on one that a reply shares.
/// Its queue is closed at once, also when it looks healthy, and until then the
/// control is of that publication and of no other. One of a receiver has no guard,
/// and a flush without a report means what it did.
#[test]
fn a_control_without_a_conclusive_report_waits_for_the_close_of_its_queue() {
    let mut other = alias();
    other.stream_id += 1;
    for fault in DOUBTS {
        for reply in [false, true] {
            for held in [false, true] {
                let what = format!("{fault:?} {reply} {held}");
                let mut rig = Open::new(Shape::OnePath).rig;
                let known = rig.paths[0].backend.device.lock().unwrap().rooms.len();
                let mut routes = ControlRoutes::new(4);
                let to = destination(5);
                let control = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
                    alias: alias(),
                    identity: identity(),
                });
                let gate = rig.outbound.guard_gate_mut().unwrap();
                let own = &mut Own(gate, true);
                let Half::Tx(tx) = &mut rig.halves[0].1 else {
                    panic!("a TX half");
                };
                routes
                    .send_asked(
                        tx,
                        to,
                        &control,
                        false,
                        Asked {
                            guards: own,
                            sender: Some(alias()),
                        },
                    )
                    .unwrap();
                assert_eq!(routes.take_doubt(), None, "{what}: it left");
                {
                    let mut device = rig.paths[0].backend.device.lock().unwrap();
                    device.repairs = vec![device.rooms[known].0];
                    device.repair_fault = Some(fault);
                }
                routes.hold_closes = held;
                let sent = routes.send_asked(
                    tx,
                    to,
                    &control,
                    reply,
                    Asked {
                        guards: own,
                        sender: Some(alias()),
                    },
                );
                assert_eq!(sent, Err(ControlSendError::Uncertain), "{what}");
                assert!(routes.cached().is_empty(), "{what}: given up");
                assert_eq!(routes.take_doubt(), Some(tx.capabilities().epoch), "{what}");
                assert_eq!(routes.take_doubt(), None, "{what}: told");
                assert_eq!(routes.in_doubt(alias()), u64::from(held), "{what}");
                assert_eq!(routes.in_doubt(other), 0, "{what}");
                // Another control to that address has a queue of its own.
                routes
                    .send_asked(
                        tx,
                        to,
                        &control,
                        false,
                        Asked {
                            guards: own,
                            sender: Some(alias()),
                        },
                    )
                    .unwrap();
                assert_eq!(routes.in_doubt(alias()), u64::from(held), "{what}");
                routes.hold_closes = false;
                routes.close_lingering(tx, 0);
                assert_eq!(routes.in_doubt(alias()), 0, "{what}");
                assert_eq!(routes.take_doubt().is_some(), held, "{what}");
                assert_eq!(routes.take_refusal(), None, "{what}");
            }
        }
    }
}

/// Queues that did not close with a control in doubt keep their places until the
/// reset, however full the cache is: a later close is not tried.
#[test]
fn controls_in_doubt_keep_their_places_until_the_reset() {
    let mut rig = Open::new(Shape::OnePath).rig;
    let mut routes = ControlRoutes::new(1);
    let control = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
        alias: alias(),
        identity: identity(),
    });
    let gate = rig.outbound.guard_gate_mut().unwrap();
    let own = &mut Own(gate, true);
    let Half::Tx(tx) = &mut rig.halves[0].1 else {
        panic!("a TX half");
    };
    routes.hold_closes = true;
    for port in [5, 6] {
        let known = rig.paths[0].backend.device.lock().unwrap().rooms.len();
        let to = destination(port);
        routes
            .send_asked(
                tx,
                to,
                &control,
                false,
                Asked {
                    guards: own,
                    sender: Some(alias()),
                },
            )
            .unwrap();
        {
            let mut device = rig.paths[0].backend.device.lock().unwrap();
            device.repairs = vec![device.rooms[known].0];
            device.repair_fault = Some(RepairFault::Missing);
        }
        let sent = routes.send_asked(
            tx,
            to,
            &control,
            false,
            Asked {
                guards: own,
                sender: Some(alias()),
            },
        );
        assert_eq!(sent, Err(ControlSendError::Uncertain));
    }
    routes.close_lingering(tx, 0);
    routes.close_lingering(tx, crate::agents::control::CONTROL_CLOSE_TIMEOUT);
    let (_, refusal) = routes.take_refusal().unwrap();
    assert_eq!((refusal.close_failed, refusal.in_doubt), (2, true));
    routes.hold_closes = false;
    let sent = routes.send_asked(
        tx,
        destination(7),
        &control,
        false,
        Asked {
            guards: own,
            sender: Some(alias()),
        },
    );
    assert_eq!(sent, Err(ControlSendError::Blocked));
    assert_eq!(routes.in_doubt(alias()), 2);
}

/// The same report for a control of a receiver, or of a publication without a guard:
/// it means what it did, and a reply keeps the route that it shares.
#[test]
fn a_control_without_a_guard_is_in_doubt_for_nobody() {
    for fault in DOUBTS {
        for sender in [None, Some(alias())] {
            for reply in [false, true] {
                let what = format!("{fault:?} {sender:?} {reply}");
                let mut rig = Open::new(Shape::OnePath).rig;
                let known = rig.paths[0].backend.device.lock().unwrap().rooms.len();
                let mut routes = ControlRoutes::new(4);
                let to = destination(5);
                let control = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
                    alias: alias(),
                    identity: identity(),
                });
                let gate = rig.outbound.guard_gate_mut().unwrap();
                let own = &mut Own(gate, false);
                let Half::Tx(tx) = &mut rig.halves[0].1 else {
                    panic!("a TX half");
                };
                routes
                    .send_asked(
                        tx,
                        to,
                        &control,
                        false,
                        Asked {
                            guards: own,
                            sender,
                        },
                    )
                    .unwrap();
                {
                    let mut device = rig.paths[0].backend.device.lock().unwrap();
                    device.repairs = vec![device.rooms[known].0];
                    device.repair_fault = Some(fault);
                }
                let expected = match fault {
                    RepairFault::Unknown => Err(ControlSendError::Uncertain),
                    RepairFault::Twice => Ok(()),
                    _ => Err(ControlSendError::Unsent),
                };
                let sent = routes.send_asked(
                    tx,
                    to,
                    &control,
                    reply,
                    Asked {
                        guards: own,
                        sender,
                    },
                );
                assert_eq!(sent, expected, "{what}");
                assert_eq!(routes.take_doubt(), None, "{what}");
                let kept = reply || expected.is_ok();
                assert_eq!(routes.cached().len(), usize::from(kept), "{what}");
            }
        }
    }
}

/// The cache is full of closing entries. One whose queue closes there, and whose route
/// stays, settles its control at once and gives its place, with a guard or without.
#[test]
fn a_full_cache_takes_a_closed_queue_whose_route_stays() {
    for guarded in [true, false] {
        let mut rig = Open::new(Shape::OnePath).rig;
        let known = rig.paths[0].backend.device.lock().unwrap().rooms.len();
        let mut routes = ControlRoutes::new(1);
        let control = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
            alias: alias(),
            identity: identity(),
        });
        let gate = rig.outbound.guard_gate_mut().unwrap();
        let own = &mut Own(gate, guarded);
        let Half::Tx(tx) = &mut rig.halves[0].1 else {
            panic!("a TX half");
        };
        let to = destination(5);
        routes
            .send_asked(
                tx,
                to,
                &control,
                false,
                Asked {
                    guards: own,
                    sender: Some(alias()),
                },
            )
            .unwrap();
        let route = routes.route_to(to).unwrap();
        let config = TxQueueConfig::new(Authority::FIRST, route, NonZeroU16::MIN);
        let _keeper = tx.open_queue(config).unwrap();
        {
            let mut device = rig.paths[0].backend.device.lock().unwrap();
            device.repairs = vec![device.rooms[known].0];
            device.repair_fault = Some(RepairFault::Missing);
        }
        routes.close_in_flight = 1;
        let sent = routes.send_asked(
            tx,
            to,
            &control,
            false,
            Asked {
                guards: own,
                sender: Some(alias()),
            },
        );
        let expected = if guarded {
            ControlSendError::Uncertain
        } else {
            ControlSendError::Unsent
        };
        assert_eq!(sent, Err(expected));
        assert_eq!(routes.take_doubt().is_some(), guarded);
        let next = destination(6);
        routes
            .send_asked(
                tx,
                next,
                &control,
                false,
                Asked {
                    guards: own,
                    sender: Some(alias()),
                },
            )
            .unwrap();
        assert_eq!(
            (routes.in_doubt(alias()), routes.entries().0),
            (u64::from(guarded), 2)
        );
        // The entry before it stays in flight, so both places are taken.
        routes.close_in_flight = 1;
        let last = destination(7);
        routes
            .send_asked(
                tx,
                last,
                &control,
                false,
                Asked {
                    guards: own,
                    sender: Some(alias()),
                },
            )
            .unwrap();
        assert_eq!(routes.in_doubt(alias()), 0);
        assert_eq!(routes.take_doubt().is_some(), guarded);
        let (_, refusal) = routes.take_refusal().unwrap();
        assert_eq!((refusal.close_failed, refusal.in_doubt), (1, false));
    }
}

/// Without a guard, reports that contradict each other mean what they did: the last
/// one for a repair, and one that says that it left for the others.
#[test]
fn contradicting_reports_without_a_guard_mean_what_they_did() {
    for shape in [Shape::OnePath, Shape::TwoPaths] {
        let mut rig = LostRig::new(shape);
        rig.fault(RepairFault::Twice);
        assert_eq!(rig.repair(0)[0], 1, "{shape:?}: it left");
        let counts = rig.outbound.repair().unwrap().counts();
        // Over two paths the other one submitted it.
        let submitted = u64::from(shape == Shape::TwoPaths);
        assert_eq!((counts.submitted, counts.queues_lost), (submitted, 0));

        let mut device = rig.paths[0].backend.device.lock().unwrap();
        device.repairs = device.rooms.iter().map(|(queue, _)| *queue).collect();
        device.repair_fault = Some(RepairFault::Twice);
        drop(device);
        rig.now += LATER;
        let now = rig.now;
        let sent = if shape == Shape::TwoPaths {
            let halves = &mut rig.halves;
            rig.outbound.serve_routed_heartbeats(halves, now, 1)
        } else {
            let Half::Tx(tx) = &mut rig.halves[0].1 else {
                panic!("a TX half");
            };
            rig.outbound.serve_heartbeats(tx, now, 1)
        };
        // One on each path.
        assert_eq!(sent, Some(1 + u32::from(shape == Shape::TwoPaths)));
        assert!(!rig.outbound.needs_reset(), "{shape:?}");
    }
}

/// Over redundant paths a control in doubt is of the path that it took: the reset of
/// the other one does not settle it, nor does a cycle without a reset.
#[test]
fn a_control_in_doubt_ends_with_the_reset_of_its_own_path() {
    let mut open = Open::new(Shape::TwoPaths);
    let Half::Tx(tx) = &open.rig.halves[1].1 else {
        panic!("a TX half");
    };
    let epoch = tx.capabilities().epoch;
    open.rig
        .outbound
        .controls_uncertain(EndpointId(2), 1, epoch);
    open.close();
    assert_eq!(open.applied(), (3, 1));
    for (path, left) in [(None, 1), (Some(0), 1), (Some(1), 0)] {
        if let Some(path) = path {
            open.rig.reset_path(path);
        }
        open.rig.outbound.epochs_seen(&open.rig.halves);
        open.rig.serve();
        assert_eq!(open.applied(), (3, left), "{path:?}");
    }
}

/// Every report that a flush of one datagram can give, let through or not.
#[test]
fn one_report_of_its_own_settles_a_datagram() {
    let own = unsent(0).ticket;
    let other = unsent_of(std::num::NonZeroU64::MAX, 0).ticket;
    let left = TxItemOutcome::Submitted {
        release: Release::AtSubmission,
    };
    let back = TxItemOutcome::Returned {
        reason: ReturnReason::Reset,
    };
    let kept = TxItemOutcome::Pending {
        cause: PendingCause::GateDenied,
    };
    let of = |entries: Reports<'_>| {
        let mut report = TxReport::new();
        let mut writer = report.writer().unwrap();
        for (ticket, outcome) in entries {
            let entry = TxEntry {
                ticket: *ticket,
                outcome: *outcome,
                ..unsent(0)
            };
            writer.push(entry).unwrap();
        }
        report
    };
    for permitted in [true, false] {
        let maybe = Fate::Uncertain { defied: false };
        let doubt = Fate::Uncertain { defied: !permitted };
        let unless = |settled| if permitted { settled } else { doubt };
        // (the reports, what they say of a guarded one, and the last of another)
        let table: [(Reports<'_>, Fate, Fate); 9] = [
            (&[(own, left)], unless(Fate::Submitted), Fate::Submitted),
            (&[(own, back)], Fate::Returned, Fate::Returned),
            (
                &[(own, kept)],
                Fate::Pending(PendingCause::GateDenied),
                Fate::Pending(PendingCause::GateDenied),
            ),
            (&[(own, TxItemOutcome::Unknown)], doubt, maybe),
            (
                &[],
                if permitted { doubt } else { Fate::Unreported },
                Fate::Unreported,
            ),
            (&[(other, back)], doubt, Fate::Returned),
            (&[(own, left), (own, back)], doubt, Fate::Returned),
            (&[(own, back), (own, left)], doubt, Fate::Submitted),
            (&[(own, back), (own, back)], doubt, Fate::Returned),
        ];
        for (at, (entries, strict, last)) in table.into_iter().enumerate() {
            let mut report = of(entries);
            assert_eq!(
                fate(&mut report, own, permitted),
                strict,
                "{permitted} {at}"
            );
            assert!(report.pop_front().is_none(), "all of it was read");
            let mut report = of(entries);
            assert_eq!(said(&mut report).last, last, "{permitted} {at}");
            assert!(report.pop_front().is_none(), "all of it was read");
        }
    }
    // Without a guard a control goes by all of them together.
    let pending = |cause| (own, TxItemOutcome::Pending { cause });
    let fault = pending(PendingCause::Faulted(
        karyos_io::backend::SendError::MessageTooLarge,
    ));
    let (full, none) = (
        pending(PendingCause::WouldBlock),
        pending(PendingCause::NoBuffers),
    );
    let unknown = (own, TxItemOutcome::Unknown);
    let table: [(Reports<'_>, [bool; 3], Option<PendingCause>); 6] = [
        (&[], [false; 3], None),
        (&[(own, left), unknown], [true, true, false], None),
        (&[unknown, (own, back)], [false, true, false], None),
        (&[fault, (own, back)], [false, false, true], None),
        (
            &[full, none, (own, back)],
            [false; 3],
            Some(PendingCause::NoBuffers),
        ),
        (&[none, full], [false; 3], Some(PendingCause::WouldBlock)),
    ];
    for (at, (entries, flags, waits)) in table.into_iter().enumerate() {
        let said = said(&mut of(entries));
        let found = [said.submitted, said.unknown, said.faulted];
        assert_eq!((found, said.waits), (flags, waits), "{at}");
    }
}
