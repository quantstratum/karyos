// SPDX-License-Identifier: Apache-2.0

//! What a publication of a managed guard sends past its lanes needs its lease as
//! DATA does (karyos#1735): each is asked for right before it leaves, on one reading
//! of the clock, and its handoff is judged.

use std::cell::Cell;

use karyos_protocol::network::Control;
use karyos_protocol::protection::hmac_sha256::Domain;
use karyos_sys::guard_lease::{LeaseCell, LeaseState};

use super::apart::Own;
use super::*;
use crate::agents::control::{Asked, ControlRoutes, ControlSeal, ControlSendError};

const CUTOFF: u64 = 1_000_000_000_000;
/// The longest handoff that is not late.
const BOUND: u64 = 1_000;

std::thread_local! {
    /// How often the clock of the lease was read, and from which reading on it is
    /// at the cutoff.
    static CLOCK: Cell<(u64, u64)> = const { Cell::new((0, u64::MAX)) };
}

pub(super) fn clock() -> u64 {
    CLOCK.with(|clock| {
        let (reads, end) = clock.get();
        clock.set((reads + 1, end));
        if reads + 1 < end { 0 } else { CUTOFF }
    })
}

/// It is at the cutoff from its reading `end` on, counted from now.
fn ends_at(end: u64) {
    CLOCK.with(|clock| clock.set((0, end)));
}

fn reads() -> u64 {
    CLOCK.with(Cell::get).0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Frame {
    Repair,
    Heartbeat,
    Eos,
    Control,
}

const FRAMES: [Frame; 4] = [Frame::Repair, Frame::Heartbeat, Frame::Eos, Frame::Control];

fn heartbeat() -> Control {
    Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
        alias: alias(),
        identity: identity(),
    })
}

struct Leased {
    rig: LostRig,
    word: Arc<karyos_client::HeapWords>,
    lease: Arc<LeaseCell>,
    routes: ControlRoutes,
}

impl Leased {
    /// It sent one message under an open guard, with a lease or without.
    fn new(shape: Shape, leased: bool) -> Self {
        ends_at(u64::MAX);
        let word = open_guard();
        let lease = Arc::new(LeaseCell::new());
        lease.write(&word.words()[0], |_, state| {
            let state = LeaseState {
                cutoff: Some(CUTOFF),
                latched: false,
                ..state
            };
            (state, ())
        });
        let (mut spec, _) = guard_spec(&word, None);
        spec.lease = leased.then(|| Arc::clone(&lease));
        spec.handoff_bound = BOUND;
        let to = [destination(0), destination(1)];
        let mut rig = LostRig::build(shape, &to, &[], Some(spec));
        assert!(rig.sent().iter().all(|sent| *sent > 0), "{shape:?}");
        // What a duty leaves for the frames alone: the time of its cycle.
        rig.now += 1;
        Self {
            rig,
            word,
            lease,
            routes: ControlRoutes::new(4),
        }
    }

    /// What is to come before `frame` can be due.
    fn prepare(&mut self, frame: Frame) {
        if frame == Frame::Heartbeat {
            // The first cycle starts the wait of a lane that was never idle.
            self.heartbeats();
        }
        if frame == Frame::Eos {
            self.rig.log.publications.clear();
            self.rig.log.conductors[0].seal().unwrap();
            let _ = self.rig.log.conductors[0].duty_cycle().unwrap();
            self.rig.outbound.begin_removal(1, 1_000 * LATER, LATER);
        }
    }

    /// How many `frame` sends in one cycle. A NAK is answered to its receiver, and
    /// over redundant paths on each.
    fn copies(shape: Shape, frame: Frame) -> usize {
        match (shape, frame) {
            (Shape::OnePath, _) | (_, Frame::Control) => 1,
            (Shape::Destinations, Frame::Repair) => 1,
            _ => 2,
        }
    }

    /// The cycle of `frame`. Returns how many of it left, on every path.
    fn send(&mut self, frame: Frame) -> usize {
        let before: usize = self.rig.sent().iter().sum();
        match frame {
            Frame::Repair => {
                let _ = self.rig.repair(0);
            }
            Frame::Heartbeat => self.heartbeats(),
            Frame::Eos => self.rig.removal(),
            Frame::Control => {
                let _ = self.control();
            }
        }
        self.rig.sent().iter().sum::<usize>() - before
    }

    /// The idle heartbeats of one cycle.
    fn heartbeats(&mut self) {
        let rig = &mut self.rig;
        rig.now += LATER;
        let sent = if rig.outbound.is_routed() {
            rig.outbound
                .serve_routed_heartbeats(&mut rig.halves, rig.now, LATER)
        } else {
            let Half::Tx(tx) = &mut rig.halves[0].1 else {
                panic!("a TX half");
            };
            rig.outbound.serve_heartbeats(tx, rig.now, LATER)
        };
        assert!(sent.is_some());
    }

    fn control(&mut self) -> Result<(), ControlSendError> {
        let control = heartbeat();
        let gate = self.rig.outbound.guard_gate_mut().unwrap();
        let asked = Asked {
            guards: &mut Own(gate, true),
            sender: Some(alias()),
        };
        // The last endpoint: over redundant paths not the first one.
        let Some((_, Half::Tx(tx))) = self.rig.halves.last_mut() else {
            panic!("a TX half");
        };
        self.routes
            .send_asked(tx, destination(5), &control, false, asked)
    }

    fn in_flight(&self) -> u64 {
        let gate = self.rig.outbound.guard_gate().unwrap();
        gate.in_flight().unwrap()
    }
}

/// The lease ends between two frames of a cycle, or before the first: from there on
/// none leaves. The word stays open, so only the lease says so. What is kept back is
/// not in flight and is no breach, since it was not handed over.
#[test]
fn a_lease_that_ends_among_the_frames_alone_keeps_back_the_rest() {
    for shape in SHAPES {
        for frame in FRAMES {
            let copies = Leased::copies(shape, frame);
            // A control goes first, so that a frame of every kind has one before it.
            for left in 0..=copies + 1 {
                let what = format!("{shape:?} {frame:?} {left}");
                let mut leased = Leased::new(shape, true);
                leased.prepare(frame);
                ends_at(u64::try_from(left).unwrap() + 1);
                let first = leased.send(Frame::Control);
                assert_eq!(first, usize::from(left > 0), "{what}");
                let sent = leased.send(frame);
                assert_eq!(sent, left.saturating_sub(1), "{what}");
                let open = karyos_sys::guard::load_in(&*leased.word, 0).unwrap();
                assert_eq!((open.epoch, open.open), (2, true), "{what}");
                assert_eq!(leased.in_flight(), 0, "{what}");
                assert_eq!(leased.lease.breaches().0, 0, "{what}");
                assert_eq!(leased.rig.asked(0), [], "{what}");
            }
        }
    }
}

/// One reading of the clock for each datagram handed over, and none without a lease.
#[test]
fn each_frame_alone_reads_the_clock_once() {
    for leased in [true, false] {
        for shape in SHAPES {
            for frame in FRAMES {
                let what = format!("{leased} {shape:?} {frame:?}");
                let mut rig = Leased::new(shape, leased);
                rig.prepare(frame);
                ends_at(u64::MAX);
                let sent = rig.send(frame);
                assert_eq!(sent, Leased::copies(shape, frame), "{what}");
                let expected = if leased { sent } else { 0 };
                assert_eq!(reads(), u64::try_from(expected).unwrap(), "{what}");
            }
        }
    }
}

/// The sender is held between the check and the send, which itself takes a nanosecond.
/// The frame leaves and is a breach, though the lease has long to go: the gate sends
/// nothing more, and what left is not in flight. At the bound it is none.
#[test]
fn a_late_handoff_of_a_frame_alone_is_a_breach() {
    for shape in SHAPES {
        for frame in FRAMES {
            for late in [false, true] {
                let what = format!("{shape:?} {frame:?} {late}");
                let mut leased = Leased::new(shape, true);
                leased.prepare(frame);
                let t1 = BOUND + u64::from(late);
                for path in &leased.rig.paths {
                    path.socket.push_monotonic_ns(&[t1 - 1, t1]);
                }
                let copies = Leased::copies(shape, frame);
                let sent = leased.send(frame);
                assert_eq!(sent, if late { 1 } else { copies }, "{what}");
                let gate = leased.rig.outbound.guard_gate().unwrap();
                assert_eq!(gate.breached(), late, "{what}");
                let (count, breach) = leased.lease.breaches();
                assert_eq!(count, u64::from(late), "{what}");
                if late {
                    let expected = karyos_sys::guard_lease::Breach {
                        t0: 0,
                        t1,
                        cutoff: CUTOFF,
                    };
                    assert_eq!(breach, expected, "{what}");
                }
                assert_eq!(leased.in_flight(), 0, "{what}");
                assert_eq!(leased.send(Frame::Control), usize::from(!late), "{what}");
            }
        }
    }
}

/// A control that the guard keeps back is taken out of its queue, which stays: the
/// next one would leave through it.
#[test]
fn a_control_that_is_kept_back_leaves_its_route() {
    let mut leased = Leased::new(Shape::OnePath, true);
    ends_at(2);
    assert_eq!(leased.control(), Ok(()));
    assert_eq!(leased.control(), Err(ControlSendError::Withheld));
    assert_eq!(leased.routes.cached(), [destination(5)]);
    assert_eq!(leased.routes.take_doubt(), None);
    ends_at(u64::MAX);
    assert_eq!(leased.control(), Ok(()));
    let left = leased.rig.paths[0].sent.lock().unwrap().len();
    assert_eq!(left, 3, "the message and two controls");
}

/// Stands for the key of a session: each control gets the next number as its last byte.
struct Numbered(u8);

impl ControlSeal for Numbered {
    fn domain(&self) -> Domain {
        Domain::Data
    }
    fn seal_control(&mut self, buffer: &mut [u8], frames: usize) -> Option<usize> {
        self.0 += 1;
        *buffer.get_mut(frames)? = self.0;
        Some(frames + 1)
    }
    fn withdraw(&mut self) {}
    fn apply_keys(&mut self, _: &dyn crate::wire_auth::KeySet) {}
}

/// A sealed control that the guard keeps back has used its number. The next one leaves
/// through the same queue with the number after it.
#[test]
fn a_sealed_control_that_is_kept_back_leaves_a_gap() {
    let mut leased = Leased::new(Shape::OnePath, true);
    let numbers = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&numbers);
    leased.rig.paths[0]
        .socket
        .set_send_hook(Box::new(move |_, datagrams| {
            let last = datagrams.iter().map(|sent| sent[sent.len() - 1]);
            record.lock().unwrap().extend(last);
        }));
    let mut seal = Numbered(0);
    let control = heartbeat();
    for (end, expected) in [
        (2, Ok(())),
        (1, Err(ControlSendError::Withheld)),
        (u64::MAX, Ok(())),
    ] {
        ends_at(end);
        let gate = leased.rig.outbound.guard_gate_mut().unwrap();
        let asked = Asked {
            guards: &mut Own(gate, true),
            sender: Some(alias()),
        };
        let Half::Tx(tx) = &mut leased.rig.halves[0].1 else {
            panic!("a TX half");
        };
        let sent = leased
            .routes
            .send_sealed_asked(tx, destination(5), &control, &mut seal, asked);
        assert_eq!(sent, expected);
        assert_eq!(leased.routes.cached(), [destination(5)]);
        assert_eq!(leased.routes.entries().0, 1);
    }
    assert_eq!(*numbers.lock().unwrap(), [1, 3]);
    assert_eq!((leased.in_flight(), leased.lease.breaches().0), (0, 0));
}

/// The guard closes before the gate is asked, which denies. A report that says that
/// the frame left contradicts it, and is a fault: that copy is in flight. With the
/// denial alone the close is effective.
#[test]
fn a_denied_frame_alone_that_is_reported_as_sent_is_a_fault() {
    for shape in SHAPES {
        for frame in FRAMES {
            for fault in [RepairFault::Denied, RepairFault::DeniedSent] {
                let what = format!("{shape:?} {frame:?} {fault:?}");
                let mut leased = Leased::new(shape, true);
                leased.prepare(frame);
                let last = leased.rig.paths.len() - 1;
                let path = if frame == Frame::Control { last } else { 0 };
                let known = leased.rig.paths[path]
                    .backend
                    .device
                    .lock()
                    .unwrap()
                    .rooms
                    .len();
                if frame == Frame::Control {
                    assert_eq!(leased.control(), Ok(()), "{what}");
                }
                {
                    let mut device = leased.rig.paths[path].backend.device.lock().unwrap();
                    device.closes = Some(Arc::clone(&leased.word));
                    if frame != Frame::Repair {
                        let lanes = device.rooms[..known].iter().map(|(queue, _)| *queue);
                        let lanes = lanes.collect();
                        device.repairs = match frame {
                            Frame::Control => vec![device.rooms[known].0],
                            _ => lanes,
                        };
                    }
                    device.repair_fault = Some(fault);
                }
                assert_eq!(leased.send(frame), 0, "{what}");
                let sent = fault == RepairFault::DeniedSent;
                let gate = leased.rig.outbound.guard_gate().unwrap();
                assert_eq!(gate.counts().faults, u64::from(sent), "{what}");
                assert_eq!(leased.lease.breaches().0, 0, "{what}");
                if frame == Frame::Control {
                    assert_eq!(leased.routes.take_doubt().is_some(), sent, "{what}");
                } else {
                    assert_eq!(leased.in_flight(), u64::from(sent), "{what}");
                }
            }
        }
    }
}
