// SPDX-License-Identifier: Apache-2.0

//! A lane whose slots are all held by faults that came after their flush
//! (karyos#1669): nothing is left to flush, so only a refused claim can tell
//! that its queue needs a reset.

use karyos_protocol::network::Control;

use super::*;
use crate::agents::control::{CONTROL_QUEUE_DEPTH, ControlRoutes, ControlSendError};
use crate::agents::tests::any_backend::SlotFault;

/// The slots of a lane.
const ROOM: u16 = 8;
const SLOTS: usize = ROOM as usize;

/// The time that a lane is idle before its heartbeat.
const INTERVAL: u64 = 1;

/// A publication whose destinations are all required.
fn rig(shape: Shape) -> LostRig {
    LostRig::with(shape, &[destination(0), destination(1)])
}

impl LostRig {
    /// Commits as many messages as a lane has slots, each a datagram.
    fn fill(&mut self) {
        for _ in 0..SLOTS {
            let _ = self.log.publications[0]
                .append(&[2; 1000], AppendOptions::default())
                .unwrap();
        }
    }

    /// The first lane that sends on the first endpoint loses all its slots to
    /// `fault`, in the cycle that this ends with.
    fn take_slots(&mut self, fault: SlotFault) {
        self.paths[0].backend.device.lock().unwrap().slot_fault = Some((fault, ROOM));
        self.fill();
        self.cycle();
    }

    /// The idle heartbeats of a cycle in which every lane is due.
    pub(super) fn heartbeats(&mut self) {
        // The first call starts the wait of a lane that was never idle.
        for _ in 0..2 {
            self.now += INTERVAL;
            let sent = if self.outbound.is_routed() {
                self.outbound
                    .serve_routed_heartbeats(&mut self.halves, self.now, INTERVAL)
            } else {
                let Half::Tx(tx) = &mut self.halves[0].1 else {
                    panic!("a TX half");
                };
                self.outbound.serve_heartbeats(tx, self.now, INTERVAL)
            };
            assert!(sent.is_some());
        }
    }

    /// A cycle of the removal.
    pub(super) fn removal(&mut self) {
        let _ = if self.outbound.is_routed() {
            self.outbound
                .serve_removal_routes(&mut self.halves, self.now)
        } else {
            let Half::Tx(tx) = &mut self.halves[0].1 else {
                panic!("a TX half");
            };
            self.outbound.serve_removal(Some(tx), self.now)
        };
    }

    /// The destinations of the first endpoint that got the last frame, after
    /// the messages of the rig and of one [`Self::fill`].
    fn ended(&self) -> usize {
        let end = u32::try_from(u64::try_from(1 + SLOTS).unwrap() * FRAME).unwrap();
        let headers = self.paths[0].headers.lock().unwrap();
        let got = |index| headers.contains(&(destination(index), end));
        (0..2).filter(|index| got(*index)).count()
    }

    /// Commits more messages, `messages` in all, and checks that they leave on
    /// the first endpoint, the last one included.
    fn sends_again(&mut self, messages: usize, what: &str) {
        self.fill();
        for _ in 0..4 {
            self.now += LATER;
            self.serve();
        }
        let end = u64::try_from(messages).unwrap() * FRAME;
        assert_eq!(self.outbound.sent_high(0), Some(end), "{what}");
        let last = u32::try_from(end - FRAME).unwrap();
        let sent = self.paths[0].sent.lock().unwrap().clone();
        assert!(sent.contains(&last), "{what}: {sent:?}");
        assert!(!self.outbound.needs_reset(), "{what}");
    }

    fn reset_and_open(&mut self) {
        self.reset();
        self.now += LATER;
        self.serve();
    }
}

/// Whatever the shape of the publication: the next claim on the lane asks for
/// the reset of exactly its endpoint, with nothing new to send, and the lane
/// sends again after it.
#[test]
fn a_lane_with_all_slots_held_asks_for_the_reset_of_its_endpoint() {
    for shape in SHAPES {
        let mut rig = rig(shape);
        let what = format!("{shape:?}");
        rig.take_slots(SlotFault::Held);
        assert!(!rig.outbound.needs_reset(), "{what}: not known yet");
        rig.fill();
        rig.serve();
        assert!(rig.outbound.needs_reset(), "{what}");
        assert_eq!(rig.asked(0), [EndpointId(1)], "{what}");
        // The request keeps its spacing, and the lane counts once.
        for _ in 0..4 {
            rig.serve();
            rig.heartbeats();
        }
        assert_eq!(rig.asked(1), [], "{what}");
        assert_eq!(rig.outbound.counters().send_faults, 1, "{what}");

        rig.reset_and_open();
        rig.sends_again(1 + 3 * SLOTS, &what);
    }
}

/// The heartbeat of an idle lane finds it too, before any new message.
#[test]
fn an_idle_lane_with_all_slots_held_asks_at_its_heartbeat() {
    for shape in SHAPES {
        let mut rig = rig(shape);
        let what = format!("{shape:?}");
        rig.take_slots(SlotFault::Held);
        rig.heartbeats();
        if shape == Shape::Destinations {
            // The fault is the destination's, and its next serve counts it.
            rig.cycle();
        }
        assert_eq!(rig.asked(0), [EndpointId(1)], "{what}");
        assert_eq!(rig.outbound.counters().send_faults, 1, "{what}");
        rig.reset_and_open();
        rig.sends_again(1 + 2 * SLOTS, &what);
    }
}

/// The last frame of a removal finds it too, and leaves after the reset. While
/// the slots are only in flight it waits for them, and asks for nothing.
#[test]
fn the_last_frame_of_a_removal_waits_for_a_lane_with_all_slots_taken() {
    for shape in SHAPES {
        for fault in [SlotFault::Held, SlotFault::Busy] {
            let mut rig = rig(shape);
            let what = format!("{shape:?} {fault:?}");
            rig.take_slots(fault);
            rig.log.publications.clear();
            rig.log.conductors[0].seal().unwrap();
            let _ = rig.log.conductors[0].duty_cycle().unwrap();
            rig.outbound.begin_removal(1, 1_000 * LATER, LATER);
            let destinations = if shape == Shape::Destinations { 2 } else { 1 };
            rig.removal();
            // No claim but that of the last frame was made on the lane.
            assert_eq!(rig.ended(), destinations - 1, "{what}");
            if shape == Shape::Destinations {
                // The fault is the destination's, and its next serve counts it.
                rig.cycle();
            }
            if fault == SlotFault::Held {
                assert_eq!(rig.asked(0), [EndpointId(1)], "{what}");
                rig.reset_and_open();
            } else {
                assert_eq!(rig.asked(0), [], "{what}");
                rig.paths[0].backend.device.lock().unwrap().kept.clear();
            }
            for _ in 0..4 {
                rig.now += LATER;
                rig.serve();
                rig.removal();
            }
            assert_eq!(rig.ended(), destinations, "{what}");
            assert!(!rig.outbound.needs_reset(), "{what}");
        }
    }
}

/// An idle lane asks at its heartbeat also when its queue faulted late and
/// slots are free: the claim is granted, and the flush tells it (karyos#1677).
#[test]
fn an_idle_lane_with_a_late_fault_asks_at_its_heartbeat() {
    for shape in SHAPES {
        let mut rig = rig(shape);
        let what = format!("{shape:?}");
        {
            let mut device = rig.paths[0].backend.device.lock().unwrap();
            let lane = device.rooms.iter().find(|(_, room)| *room == ROOM);
            let (instance, queue) = lane.unwrap().0;
            device.faulted.push((instance, queue, RepairFault::Later));
        }
        rig.heartbeats();
        if shape == Shape::Destinations {
            rig.cycle();
        }
        assert_eq!(rig.asked(0), [EndpointId(1)], "{what}");
        assert_eq!(rig.outbound.counters().send_faults, 1, "{what}");
        rig.reset_and_open();
        rig.sends_again(1 + SLOTS, &what);
    }
}

/// Slots of frames that are only in flight ask for no reset, and the lane goes
/// on once they are free.
#[test]
fn a_lane_with_all_frames_in_flight_asks_for_no_reset() {
    for shape in SHAPES {
        let mut rig = rig(shape);
        let what = format!("{shape:?}");
        rig.take_slots(SlotFault::Busy);
        rig.fill();
        for _ in 0..4 {
            rig.serve();
            rig.heartbeats();
        }
        assert!(!rig.outbound.needs_reset(), "{what}");
        assert_eq!(rig.outbound.counters().send_faults, 0, "{what}");

        rig.paths[0].backend.device.lock().unwrap().kept.clear();
        rig.sends_again(1 + 3 * SLOTS, &what);
    }
}

/// An optional destination asks for no reset of the endpoint it shares: after
/// the limit of faults it is removed, as after faults of a flush (MD-12), and
/// the other one gets everything.
#[test]
fn an_optional_destination_with_all_slots_held_is_removed() {
    let mut rig = LostRig::new(Shape::Destinations);
    rig.take_slots(SlotFault::Held);
    rig.fill();
    for _ in 0..4 {
        rig.serve();
    }
    assert!(!rig.outbound.needs_reset());
    assert_eq!(rig.outbound.counters().removed_fault, 1);
    let end = u64::try_from(1 + 2 * SLOTS).unwrap() * FRAME;
    assert_eq!(rig.outbound.sent_high(0), Some(end));
}

/// An optional destination goes on counting toward its limit while a required
/// one waits for the reset, whichever loses its lane first.
#[test]
fn an_optional_destination_is_removed_while_another_waits_for_the_reset() {
    for required in [destination(0), destination(1)] {
        let mut rig = LostRig::with(Shape::Destinations, &[required]);
        rig.take_slots(SlotFault::Held);
        // Heartbeats take the slots of the other lane, one by one.
        rig.paths[0].backend.device.lock().unwrap().slot_fault = Some((SlotFault::Held, ROOM));
        for _ in 0..2 * SLOTS {
            rig.heartbeats();
            rig.cycle();
        }
        let lost = rig.paths[0].backend.device.lock().unwrap().kept.len();
        assert_eq!(lost, 2, "{required}");
        assert!(rig.outbound.needs_reset(), "{required}");
        assert_eq!(rig.outbound.counters().removed_fault, 1, "{required}");
    }
}

/// A heartbeat that finds the lane lost after the last serve before the reset
/// asks for no other one.
#[test]
fn a_heartbeat_just_before_the_reset_asks_for_no_other() {
    for shape in SHAPES {
        let mut rig = rig(shape);
        rig.take_slots(SlotFault::Held);
        rig.heartbeats();
        rig.cycle();
        assert_eq!(rig.asked(0), [EndpointId(1)], "{shape:?}");
        rig.heartbeats();
        rig.reset_and_open();
        assert!(!rig.outbound.needs_reset(), "{shape:?}");
        assert_eq!(rig.outbound.counters().send_faults, 1, "{shape:?}");
    }
}

/// A lane that a flush finds lost, with heads staged, counts once too.
#[test]
fn a_lane_that_a_flush_finds_lost_counts_once() {
    for shape in SHAPES {
        let mut rig = rig(shape);
        {
            let mut device = rig.paths[0].backend.device.lock().unwrap();
            let lane = device.rooms.iter().find(|(_, room)| *room == ROOM);
            let (instance, queue) = lane.unwrap().0;
            device.faulted.push((instance, queue, RepairFault::Later));
        }
        rig.fill();
        for _ in 0..10 {
            // A path asks once it is back from its backoff.
            rig.now += LATER;
            rig.serve();
        }
        assert_eq!(rig.asked(0), [EndpointId(1)], "{shape:?}");
        let counters = rig.outbound.counters();
        assert_eq!(counters.send_faults, 1, "{shape:?}");
        let refused = u64::from(shape == Shape::Destinations);
        assert_eq!(counters.retries_refused, refused, "{shape:?}");
    }
}

/// While one required destination waits for the reset, a send fault of another
/// is still counted and retried.
#[test]
fn a_send_fault_is_retried_while_another_destination_waits_for_the_reset() {
    let mut rig = rig(Shape::Destinations);
    rig.take_slots(SlotFault::Held);
    rig.heartbeats();
    rig.cycle();
    assert!(rig.outbound.needs_reset());
    let next = u32::try_from(u64::try_from(1 + SLOTS).unwrap() * FRAME).unwrap();
    let left = |rig: &LostRig| {
        let sent = rig.paths[0].sent.lock().unwrap();
        sent.iter().filter(|offset| **offset == next).count()
    };
    let _ = rig.paths[0].socket.set_send_limit(0);
    rig.fill();
    rig.cycle();
    assert_eq!(rig.outbound.counters().send_faults, 2);
    let tried = left(&rig);
    let _ = rig.paths[0].socket.set_send_limit(usize::MAX);
    rig.cycle();
    assert_eq!(left(&rig), tried + 1);
}

/// The route of a destination, whose queue a reply shares, is given up when all
/// its slots are held, and kept while its frames are only in flight.
#[test]
fn a_reply_gives_up_a_control_route_only_when_its_queue_is_lost() {
    for fault in [SlotFault::Held, SlotFault::Busy] {
        let mut rig = LostRig::new(Shape::OnePath);
        let fault_there = Some((fault, CONTROL_QUEUE_DEPTH));
        rig.paths[0].backend.device.lock().unwrap().slot_fault = fault_there;
        let mut routes = ControlRoutes::new(4);
        let to = destination(5);
        let control = Control::Nak(Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: 1,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length: 1056,
                start: 0,
            },
        });
        let Half::Tx(tx) = &mut rig.halves[0].1 else {
            panic!("a TX half");
        };
        for _ in 0..CONTROL_QUEUE_DEPTH {
            routes.send(tx, to, &control).unwrap();
        }
        let refused = Err(ControlSendError::Claim);
        assert_eq!(routes.send_reply(tx, to, &control), refused, "{fault:?}");
        let lost = fault == SlotFault::Held;
        assert_eq!(routes.cached().is_empty(), lost, "{fault:?}");
        let next = routes.send_reply(tx, to, &control);
        assert_eq!(next, if lost { Ok(()) } else { refused }, "{fault:?}");
    }
}
