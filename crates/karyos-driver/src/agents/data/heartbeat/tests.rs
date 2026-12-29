// SPDX-License-Identifier: Apache-2.0

//! Header-only frames that meet a send error (karyos#1677), over scripted
//! sockets.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::{NonZeroU16, NonZeroU32};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use karyos_io::backend::InstanceId;
use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint, SocketsRx};
use karyos_io::sockets::ops::{Errno, SendResult};
use karyos_io::sockets::scripted::ScriptedSocket;
use karyos_protocol::lanes::drr::Budget;
use karyos_protocol::network::{
    Alias, Identity, LaneStatus, Lanes, Receiver, StatusMessage, TermParams,
};
use karyos_sys::log_buffer::AppendOptions;

use super::super::removal::RemovalStep;
use super::super::testing::{TestLog, outbound, outbound_routed};
use super::Outbound;
use crate::agents::test_backend::Scripted;
use crate::agents::{EndpointId, Half};
use crate::membership::{Membership, MembershipConfig, Roles, SmKey};

const ALIAS: Alias = Alias {
    session_id: 5,
    stream_id: 6,
};

const IDENTITY: Identity = Identity {
    driver_id: [1, 2],
    registration_id: 1,
    incarnation: 1,
};

const TERM: TermParams = TermParams {
    term_length: 65_536,
    initial_term_id: 9,
    mtu: 1408,
};

const BUDGET: Budget = Budget {
    work: 64,
    bytes: 1 << 20,
};

/// The time between two heartbeats, or two last frames, of a lane.
const INTERVAL: u64 = 800;

/// The shape of the publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    OnePath,
    TwoPaths,
    /// Two destinations of one endpoint.
    Destinations,
}

const SHAPES: [Shape; 3] = [Shape::OnePath, Shape::TwoPaths, Shape::Destinations];

impl Shape {
    /// The frames that one lane sends in an interval, over all sockets.
    fn frames(self) -> usize {
        if self == Self::OnePath { 1 } else { 2 }
    }
}

/// An idle publication whose lanes sent one message each.
struct Rig {
    outbound: Box<Outbound>,
    log: TestLog,
    halves: Vec<(EndpointId, Half<Scripted>)>,
    sockets: Vec<ScriptedSocket>,
    /// The sends tried on all sockets.
    tried: Arc<AtomicUsize>,
    now: u64,
    _rx: Vec<SocketsRx<ScriptedSocket>>,
}

fn destination(index: u8) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, index + 1], 41_000))
}

/// A live member at each destination.
fn members(lanes: u8) -> Box<Membership> {
    let config = MembershipConfig::new(lanes, 1408, 32_768);
    let mut members = Membership::new(config, IDENTITY, ALIAS, &Roles::default(), 0).unwrap();
    for index in 0..2 {
        let receiver = Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: u64::from(index) + 1,
        };
        let key = SmKey {
            endpoint: EndpointId(1),
            alias: ALIAS,
            source: destination(index),
            identity: IDENTITY,
            receiver,
        };
        let lane = LaneStatus {
            consumption: 0,
            window: 32_768,
        };
        let status = StatusMessage {
            alias: ALIAS,
            identity: IDENTITY,
            receiver,
            group_tag: 0,
            lanes: Lanes::new(&vec![lane; usize::from(lanes)]).unwrap(),
        };
        let _ = members.status(&key, &status, 0);
    }
    Box::new(members)
}

impl Rig {
    /// Of the destinations of a [`Shape::Destinations`], `required` are.
    fn new(shape: Shape, lanes: u8, required: &[SocketAddr]) -> Self {
        let paths: u8 = if shape == Shape::TwoPaths { 2 } else { 1 };
        let (mut outbound, log) = if shape == Shape::TwoPaths {
            let routes = [
                (EndpointId(1), destination(0)),
                (EndpointId(2), destination(1)),
            ];
            outbound_routed(&routes, ALIAS, TERM, lanes, true)
        } else {
            outbound(EndpointId(1), ALIAS, destination(0), TERM, lanes, true)
        };
        if shape == Shape::Destinations {
            let destinations = [destination(0), destination(1)];
            outbound
                .set_destinations(2, &destinations, required, Some(true))
                .unwrap();
            outbound.attach_membership(members(lanes));
        }
        let tried = Arc::new(AtomicUsize::new(0));
        let (mut halves, mut sockets, mut kept) = (Vec::new(), Vec::new(), Vec::new());
        for index in 1..=u32::from(paths) {
            let socket = ScriptedSocket::new();
            let observer = socket.observer();
            let count = Arc::clone(&tried);
            observer.set_send_hook(Box::new(move |_, datagrams| {
                let _ = count.fetch_add(datagrams.len(), Ordering::Relaxed);
            }));
            let mut local = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
            local.max_queues = NonZeroU16::new(8).unwrap();
            let instance = InstanceId::new(NonZeroU32::new(index).unwrap());
            let endpoint = SocketsEndpoint::open(&local, instance, socket).unwrap();
            let (tx, rx) = endpoint.split().unwrap();
            halves.push((EndpointId(index), Half::tx(tx)));
            sockets.push(observer);
            kept.push(rx);
        }
        let mut rig = Self {
            outbound,
            log,
            halves,
            sockets,
            tried,
            now: 1,
            _rx: kept,
        };
        rig.append();
        let first = shape.frames() * usize::from(lanes);
        rig.works(first / rig.sockets.len());
        rig.serve();
        rig.serve();
        assert_eq!(rig.tries(), first, "{shape:?}: the first messages");
        rig
    }

    /// One message on each lane.
    fn append(&mut self) {
        for publication in &mut self.log.publications {
            let _ = publication
                .append(&[1; 1000], AppendOptions::default())
                .unwrap();
        }
    }

    /// Every socket takes its next `count` sends.
    fn works(&self, count: usize) {
        for socket in &self.sockets {
            for _ in 0..count {
                socket.push_send(SendResult::Sent {
                    sent: 1,
                    error: None,
                });
            }
        }
    }

    /// The next `count` sends of the first socket fail.
    fn fails(&self, count: usize) {
        for _ in 0..count {
            self.sockets[0].push_send(SendResult::Error(Errno::NETUNREACH));
        }
    }

    /// The sends tried since the last call.
    fn tries(&self) -> usize {
        self.tried.swap(0, Ordering::Relaxed)
    }

    fn serve(&mut self) {
        let _ = if self.outbound.is_routed() {
            self.outbound
                .serve_routes(&mut self.halves, BUDGET, None, self.now)
                .unwrap()
        } else {
            let Half::Tx(tx) = &mut self.halves[0].1 else {
                panic!("a TX half");
            };
            self.outbound.serve(tx, BUDGET, None, self.now).unwrap()
        };
    }

    /// A cycle with its heartbeats. Returns those that left.
    fn beat(&mut self) -> u32 {
        self.serve();
        if self.outbound.is_routed() {
            self.outbound
                .serve_routed_heartbeats(&mut self.halves, self.now, INTERVAL)
                .unwrap()
        } else {
            let Half::Tx(tx) = &mut self.halves[0].1 else {
                panic!("a TX half");
            };
            self.outbound
                .serve_heartbeats(tx, self.now, INTERVAL)
                .unwrap()
        }
    }

    /// The cycles of an interval, up to the one in which the next heartbeats
    /// are due. Returns what these did; those before it try nothing.
    fn interval(&mut self) -> u32 {
        for _ in 0..4 {
            self.now += INTERVAL / 5;
            assert_eq!((self.beat(), self.tries()), (0, 0), "not due");
        }
        self.now += INTERVAL / 5;
        self.beat()
    }

    /// Seals the lanes and starts the removal.
    fn remove(&mut self, linger: u64) {
        self.log.publications.clear();
        for conductor in &mut self.log.conductors {
            conductor.seal().unwrap();
            let _ = conductor.duty_cycle().unwrap();
        }
        self.serve();
        self.outbound.begin_removal(1, linger, INTERVAL);
    }

    fn removal(&mut self) -> RemovalStep {
        self.serve();
        if self.outbound.is_routed() {
            return self
                .outbound
                .serve_removal_routes(&mut self.halves, self.now);
        }
        let Half::Tx(tx) = &mut self.halves[0].1 else {
            panic!("a TX half");
        };
        self.outbound.serve_removal(Some(tx), self.now)
    }

    fn faults(&self) -> u64 {
        self.outbound.counters().send_faults
    }
}

/// Whatever the shape of the publication: after a send error that passes, the
/// lane sends its heartbeat again an interval later, without new data. The
/// error counts once, and nothing asks for a reset.
#[test]
fn a_heartbeat_goes_on_after_a_send_error_that_passes() {
    for shape in SHAPES {
        let mut rig = Rig::new(shape, 1, &[]);
        let what = format!("{shape:?}");
        let frames = shape.frames();
        assert_eq!(rig.beat(), 0, "{what}: idle from here");
        rig.fails(1);
        rig.works(8);
        let left = u32::try_from(frames).unwrap();
        assert_eq!(rig.interval(), left - 1, "{what}: the first one fails");
        assert_eq!(rig.tries(), frames, "{what}");
        for _ in 0..3 {
            assert_eq!(rig.interval(), left, "{what}");
            assert_eq!(rig.tries(), frames, "{what}");
        }
        assert_eq!(rig.faults(), 1, "{what}");
        assert!(!rig.outbound.needs_reset(), "{what}");
    }
}

/// A send error that lasts is tried once in an interval and counted each time.
#[test]
fn a_heartbeat_tries_a_lasting_send_error_once_in_an_interval() {
    for shape in SHAPES {
        let mut rig = Rig::new(shape, 1, &[destination(0), destination(1)]);
        let what = format!("{shape:?}");
        assert_eq!(rig.beat(), 0, "{what}");
        rig.fails(32);
        rig.works(32);
        // Both destinations share the socket that fails.
        let failing = if shape == Shape::Destinations { 2 } else { 1 };
        for count in 1..=6 {
            let _ = rig.interval();
            assert_eq!(rig.tries(), shape.frames(), "{what}");
            assert_eq!(rig.faults(), count * failing, "{what}");
        }
        assert_eq!(rig.outbound.counters().removed_fault, 0, "{what}");
        assert!(!rig.outbound.needs_reset(), "{what}");
    }
}

/// An outage while the publication is idle costs an optional destination
/// nothing, however many heartbeats meet it: the next data reaches all.
#[test]
fn an_optional_destination_outlives_an_outage_while_idle() {
    for (lanes, intervals) in [(1, 3), (1, 5), (3, 3), (3, 5)] {
        let mut rig = Rig::new(Shape::Destinations, lanes, &[destination(1)]);
        let what = format!("{lanes} lanes, {intervals} intervals");
        let frames = 2 * usize::from(lanes);
        assert_eq!(rig.beat(), 0, "{what}");
        for _ in 0..intervals {
            rig.fails(frames);
            assert_eq!(rig.interval(), 0, "{what}");
            assert_eq!(rig.tries(), frames, "{what}");
        }
        rig.works(8 * frames);
        rig.append();
        rig.serve();
        rig.serve();
        assert_eq!(rig.tries(), frames, "{what}: to both");
        assert_eq!(rig.interval(), 2 * u32::from(lanes), "{what}: both live");
        assert_eq!(rig.outbound.counters().removed_fault, 0, "{what}");
        let faults = u64::try_from(intervals * frames).unwrap();
        assert_eq!(rig.faults(), faults, "{what}");
    }
}

/// An error that lasts is met by the next data, which removes the optional
/// destination at the limit. The faults of heartbeats before it do not count.
#[test]
fn the_next_data_removes_an_optional_destination_when_the_error_lasts() {
    let mut rig = Rig::new(Shape::Destinations, 1, &[destination(1)]);
    assert_eq!(rig.beat(), 0);
    rig.fails(16);
    for _ in 0..5 {
        assert_eq!((rig.interval(), rig.tries()), (0, 2));
    }
    rig.append();
    for _ in 0..3 {
        assert_eq!(rig.outbound.counters().removed_fault, 0);
        rig.serve();
        assert_eq!(rig.tries(), 2);
    }
    // The required one stays.
    assert_eq!(rig.outbound.counters().removed_fault, 1);
}

/// The last frame of a removal leaves after a send error that passes, also
/// without a linger, which leaves one cadence for it. It is tried again after
/// a pause, and only where it failed.
#[test]
fn the_last_frame_leaves_after_a_send_error_that_passes() {
    for shape in SHAPES {
        for linger in [0, 10 * INTERVAL] {
            let mut rig = Rig::new(shape, 1, &[]);
            let what = format!("{shape:?}, linger {linger}");
            rig.remove(linger);
            rig.fails(1);
            rig.works(8);
            let step = rig.removal();
            assert_eq!(rig.tries(), shape.frames(), "{what}");
            assert!(!step.drained && !step.unsent, "{what}: {step:?}");
            rig.now += INTERVAL / 16;
            assert_eq!(rig.removal().sent, 0, "{what}");
            assert_eq!(rig.tries(), 0, "{what}: it waits");
            rig.now += INTERVAL / 16;
            assert_eq!(rig.removal().sent, 1, "{what}");
            assert_eq!(rig.tries(), 1, "{what}: only where it failed");
            assert_eq!(rig.faults(), 1, "{what}");

            rig.now += INTERVAL;
            let step = rig.removal();
            assert!(!step.unsent, "{what}: {step:?}");
            assert_eq!(step.drained, linger == 0, "{what}");
        }
    }
}

/// A send error that lasts: the last frame is tried a few times until the
/// drain bound, and then its lane is given up and the removal says so. Where
/// another path or destination got it, that one is not repeated meanwhile.
#[test]
fn the_last_frame_stops_at_the_bound_when_a_send_error_lasts() {
    for shape in SHAPES {
        let mut rig = Rig::new(shape, 1, &[destination(0), destination(1)]);
        let what = format!("{shape:?}");
        rig.remove(0);
        rig.fails(64);
        rig.works(64);
        let mut step = rig.removal();
        while !step.drained {
            assert!(rig.now <= 2 * INTERVAL, "{what}: {step:?}");
            rig.now += INTERVAL / 100;
            step = rig.removal();
        }
        assert!(step.unsent, "{what}");
        let failing = if shape == Shape::Destinations { 2 } else { 1 };
        let tries = rig.faults();
        assert!(
            (failing * 7..=failing * 9).contains(&tries),
            "{what}: {tries}"
        );
        let others = usize::from(shape == Shape::TwoPaths);
        assert_eq!(
            rig.tries(),
            usize::try_from(tries).unwrap() + others,
            "{what}"
        );
        assert!(!rig.outbound.needs_reset(), "{what}");
    }
}

/// Nor does an optional destination lose its last frame, or its place, to
/// several send errors in a row: the frame leaves at the next try.
#[test]
fn an_optional_destination_gets_the_last_frame_after_several_send_errors() {
    let mut rig = Rig::new(Shape::Destinations, 2, &[destination(1)]);
    rig.remove(10 * INTERVAL);
    // Each lane's frame goes to the first destination, then to the second.
    for _ in 0..2 {
        rig.fails(1);
        rig.works(1);
    }
    rig.fails(8);
    rig.works(8);
    let mut sent = Vec::new();
    for _ in 0..7 {
        sent.push((rig.removal().sent, rig.tries()));
        rig.now += INTERVAL / 8;
    }
    let waits = (0, 2);
    assert_eq!(sent, [(2, 4), waits, waits, waits, waits, (2, 2), (0, 0)]);
    assert_eq!(rig.outbound.counters().removed_fault, 0);
    assert_eq!(rig.faults(), 10);
}

/// While one destination waits after a send error, the last frame goes on to
/// the other, whatever happens there, and none is tried before its pause ends.
#[test]
fn a_send_error_holds_the_last_frame_back_only_where_it_happened() {
    let full = |rig: &Rig| {
        rig.sockets[0].push_send(SendResult::Error(Errno::NOBUFS));
    };
    let rig = || {
        let mut rig = Rig::new(Shape::Destinations, 1, &[destination(0), destination(1)]);
        rig.remove(10 * INTERVAL);
        rig
    };
    let pause = INTERVAL / 8;
    let step = |rig: &mut Rig, after: u64| {
        rig.now += after;
        (rig.removal().sent, rig.tries())
    };

    // The second one has no room, takes the frame next, and is not sent it
    // again with the first one.
    let mut one = rig();
    one.fails(1);
    full(&one);
    one.works(8);
    assert_eq!(step(&mut one, 0), (0, 2));
    assert_eq!(step(&mut one, 1), (1, 1));
    assert_eq!(step(&mut one, 1), (0, 0));
    assert_eq!(step(&mut one, pause), (1, 1));
    assert_eq!(step(&mut one, 1), (0, 0));

    // The second one meets a send error later: both wait from there.
    let mut two = rig();
    two.fails(1);
    full(&two);
    two.fails(1);
    two.works(8);
    assert_eq!(step(&mut two, 0), (0, 2));
    assert_eq!(step(&mut two, pause / 2), (0, 1));
    assert_eq!(step(&mut two, pause - 1), (0, 0));
    assert_eq!(step(&mut two, 1), (1, 2));

    // The first one has no room for long, and the repeat for the second meets
    // a send error.
    let mut three = rig();
    full(&three);
    three.works(1);
    assert_eq!(step(&mut three, 0), (1, 2));
    full(&three);
    three.fails(1);
    assert_eq!(step(&mut three, INTERVAL), (0, 2));
    full(&three);
    assert_eq!(step(&mut three, 1), (0, 1));
    full(&three);
    three.works(8);
    assert_eq!(step(&mut three, pause), (1, 2));
    // The first one gets it at last, and the second one not again.
    assert_eq!(step(&mut three, 1), (1, 1));
    assert_eq!(step(&mut three, 1), (0, 0));

    // The same when the second one has no room for its repeat either.
    let mut four = rig();
    full(&four);
    four.works(1);
    assert_eq!(step(&mut four, 0), (1, 2));
    full(&four);
    full(&four);
    assert_eq!(step(&mut four, INTERVAL), (0, 2));
    full(&four);
    four.works(8);
    assert_eq!(step(&mut four, 1), (1, 2));
    assert_eq!(step(&mut four, 1), (1, 1));
    assert_eq!(step(&mut four, 1), (0, 0));
}

/// A path that met a send error and then goes away did not get its last frame,
/// and the removal says so.
#[test]
fn a_path_that_goes_away_after_a_send_error_lacks_the_last_frame() {
    let mut rig = Rig::new(Shape::TwoPaths, 1, &[]);
    rig.remove(0);
    rig.fails(1);
    rig.works(8);
    assert_eq!(rig.removal().sent, 1);
    let _away = rig.halves.remove(0);
    let mut step = rig.removal();
    while !step.drained {
        assert!(rig.now <= 2 * INTERVAL, "{step:?}");
        rig.now += INTERVAL / 4;
        step = rig.removal();
    }
    assert!(step.unsent, "{step:?}");
}

/// A guard that closes while the last frame waits after a send error ends the
/// removal as guard closed, and not as a frame that was not sent too.
#[test]
fn a_guard_that_closes_after_a_send_error_is_counted_alone() {
    for shape in SHAPES {
        let mut rig = Rig::new(shape, 1, &[destination(0), destination(1)]);
        let what = format!("{shape:?}");
        let word = Arc::new(karyos_client::HeapWords::zeroed(1));
        word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
        assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
        let mut guard = super::super::tests::rated_guard(8);
        guard.word = Arc::clone(&word) as _;
        guard.cell = rig.outbound.destinations_cell().unwrap_or(guard.cell);
        rig.outbound.guard(guard, 0).unwrap();
        rig.remove(0);
        let start = rig.now;
        for socket in &rig.sockets {
            for _ in 0..64 {
                socket.push_send(SendResult::Error(Errno::NETUNREACH));
            }
        }
        // Up to the pause that ends after the drain bound.
        let mut tried = rig.now;
        while rig.now < start + INTERVAL * 95 / 100 {
            let faults = rig.faults();
            let step = rig.removal();
            assert!(!step.unsent && !step.guard_closed, "{what}: {step:?}");
            if rig.faults() != faults {
                tried = rig.now;
            }
            rig.now += INTERVAL / 100;
        }
        assert!(tried + INTERVAL / 8 > start + INTERVAL, "{what}");
        assert!(rig.faults() > 0, "{what}");
        let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
        let (mut unsent, mut closed, mut drained) = (false, false, false);
        for _ in 0..30 {
            let step = rig.removal();
            unsent |= step.unsent;
            closed |= step.guard_closed;
            drained |= step.drained;
            rig.now += INTERVAL / 100;
        }
        assert_eq!((unsent, closed, drained), (false, true, true), "{what}");
    }
}
