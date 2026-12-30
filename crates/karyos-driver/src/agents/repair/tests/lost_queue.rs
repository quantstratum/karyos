// SPDX-License-Identifier: Apache-2.0

//! A repair queue that only a reset of its endpoint brings back (karyos#1667):
//! the publication asks for that reset, on that endpoint alone, and repairs go
//! on after it.

use karyos_io::backend::driver::TxHalf;
use karyos_io::backend::{Authority, TxQueueConfig};
use karyos_protocol::network::{LaneStatus, Lanes, StatusMessage};

use super::*;
use crate::agents::Half;
use crate::agents::data::testing::outbound_routed;
use crate::agents::tests::any_backend::{Local, RepairFault};
use crate::membership::{Membership, MembershipConfig, Roles, SmKey};

mod apart;
mod guarded;
mod lanes;
mod leased;
mod rated;

const TERM: TermParams = TermParams {
    term_length: 65_536,
    initial_term_id: 9,
    mtu: 1408,
};

/// The faults that only a reset clears.
const FAULTS: [RepairFault; 3] = [
    RepairFault::Unknown,
    RepairFault::Later,
    RepairFault::LaterHeld,
];

/// Long enough for a done job's linger, and for a path to come back.
const LATER: u64 = 100_000_000;

/// The shape of the publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    OnePath,
    TwoPaths,
    /// Two destinations of one endpoint.
    Destinations,
}

const SHAPES: [Shape; 3] = [Shape::OnePath, Shape::TwoPaths, Shape::Destinations];

/// One endpoint of the publication.
struct Path {
    backend: Local,
    socket: ScriptedSocket,
    rx: Option<SocketsRx<ScriptedSocket>>,
    /// The term offset of each datagram that its socket sent.
    sent: Arc<Mutex<Vec<u32>>>,
    /// Where each one with a header alone went, and its term offset.
    headers: Arc<Mutex<Vec<(SocketAddr, u32)>>>,
    /// Where each of the others went.
    data: Arc<Mutex<Vec<SocketAddr>>>,
}

/// A reliable publication of one lane that sent one message.
struct LostRig {
    outbound: Box<Outbound>,
    log: TestLog,
    halves: Vec<(EndpointId, Half<Local>)>,
    paths: Vec<Path>,
    /// The cell that its guard writes, over destinations.
    cell: Option<Arc<karyos_sys::applied_epoch::AppliedEpoch>>,
    now: u64,
}

fn destination(index: u8) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, index + 1], 41_000))
}

/// Room for two destinations, each with a lane queue and a repair queue, and for the
/// queues of two addresses that get controls.
fn config() -> SocketsConfig {
    let mut config = SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)));
    config.max_queues = NonZeroU16::new(6).unwrap();
    config
}

/// A live member at each destination, which joined in this order. `boot` tells their
/// receivers from others.
fn members(boot: u64, order: [u8; 2]) -> Box<Membership> {
    let config = MembershipConfig::new(1, 1408, 32_768);
    let mut members = Membership::new(config, identity(), alias(), &Roles::default(), 0).unwrap();
    for index in order {
        let receiver = Receiver {
            receiver_boot_id: [boot, 8],
            receiver_id: u64::from(index) + 1,
        };
        let key = SmKey {
            endpoint: EndpointId(1),
            alias: alias(),
            source: destination(index),
            identity: identity(),
            receiver,
        };
        let status = StatusMessage {
            alias: alias(),
            identity: identity(),
            receiver,
            group_tag: 0,
            lanes: Lanes::new(&[LaneStatus {
                consumption: 0,
                window: 32_768,
            }])
            .unwrap(),
        };
        let _ = members.status(&key, &status, 0);
    }
    Box::new(members)
}

impl LostRig {
    fn new(shape: Shape) -> Self {
        Self::with(shape, &[])
    }

    /// Of the destinations of a [`Shape::Destinations`], `required` are.
    fn with(shape: Shape, required: &[SocketAddr]) -> Self {
        Self::build(shape, &[destination(0), destination(1)], required, None)
    }

    /// Over `destinations` if it is a [`Shape::Destinations`], guarded or not.
    fn build(
        shape: Shape,
        destinations: &[SocketAddr],
        required: &[SocketAddr],
        guard: Option<crate::agents::data::GuardSpec>,
    ) -> Self {
        let count: u8 = if shape == Shape::TwoPaths { 2 } else { 1 };
        let (mut outbound, log) = if shape == Shape::TwoPaths {
            let routes = [
                (EndpointId(1), destination(0)),
                (EndpointId(2), destination(1)),
            ];
            outbound_routed(&routes, alias(), TERM, 1, true)
        } else {
            outbound(EndpointId(1), alias(), destination(0), TERM, 1, true)
        };
        if shape == Shape::Destinations {
            outbound
                .set_destinations(2, destinations, required, Some(true))
                .unwrap();
            outbound.attach_membership(members(7, [0, 1]));
        }
        outbound
            .enable_repair(&RepairConfig::default(), TERM.term_length, identity())
            .unwrap();
        let cell = guard.as_ref().and_then(|_| outbound.destinations_cell());
        if let Some(mut guard) = guard {
            guard.cell = cell.clone().unwrap_or(guard.cell);
            let leased = guard.lease.is_some();
            outbound.guard(guard, 0).unwrap();
            if leased {
                outbound.set_guard_lease_clock(leased::clock);
            }
        }
        let (mut halves, mut paths) = (Vec::new(), Vec::new());
        let mut instance = InstanceId::FIRST;
        for index in 0..count {
            let socket = ScriptedSocket::new();
            let observer = socket.observer();
            let sent = Arc::new(Mutex::new(Vec::new()));
            let headers = Arc::new(Mutex::new(Vec::new()));
            let data = Arc::new(Mutex::new(Vec::new()));
            let others = Arc::clone(&data);
            let record = (Arc::clone(&sent), Arc::clone(&headers));
            observer.set_send_hook(Box::new(move |route, datagrams| {
                let offset = |sent: &&[u8]| u32::from_le_bytes(sent[8..12].try_into().unwrap());
                record
                    .0
                    .lock()
                    .unwrap()
                    .extend(datagrams.iter().map(offset));
                let full = datagrams.iter().filter(|sent| sent.len() != 32);
                let full = full.map(|_| route.address());
                others.lock().unwrap().extend(full);
                let headers = datagrams.iter().filter(|sent| sent.len() == 32);
                let headers = headers.map(|sent| (route.address(), offset(sent)));
                record.1.lock().unwrap().extend(headers);
            }));
            for _ in 0..64 {
                observer.push_send(SendResult::Sent {
                    sent: 1,
                    error: None,
                });
            }
            let endpoint = SocketsEndpoint::open(&config(), instance, socket).unwrap();
            let (tx, rx) = endpoint.split().unwrap();
            let backend = Local::new();
            halves.push((EndpointId(u32::from(index) + 1), backend.tx_half(tx)));
            paths.push(Path {
                backend,
                socket: observer,
                rx: Some(rx),
                sent,
                headers,
                data,
            });
            instance = instance.next().unwrap();
        }
        let mut rig = Self {
            outbound,
            log,
            halves,
            paths,
            cell,
            now: 1,
        };
        let _ = rig.log.publications[0]
            .append(&[1; 1000], AppendOptions::default())
            .unwrap();
        rig.serve();
        rig
    }

    /// The first sends of two cycles, which also open what is not open.
    fn serve(&mut self) {
        self.cycle();
        self.cycle();
    }

    fn cycle(&mut self) {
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

    /// A cycle of the sender while it has not the half of the first path.
    fn cycle_without_a_half(&mut self) {
        self.now += 1;
        if self.outbound.is_routed() {
            self.cycle();
        } else {
            self.outbound.tick_without_half(self.now);
        }
    }

    /// A NAK for the message from the receiver at `destination(from)`, once
    /// an earlier job of it has ended, and a round of repairs. Returns the
    /// datagrams that each endpoint sent for it.
    fn repair(&mut self, from: u8) -> Vec<usize> {
        self.now += LATER;
        let before: Vec<usize> = self.sent();
        let nak = Nak {
            alias: alias(),
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: u64::from(from) + 1,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length: 1056,
                start: 0,
            },
        };
        let queued = self
            .outbound
            .nak_at(destination(from), &nak, MEMBER, (0, true), self.now);
        assert_eq!(queued, NakOutcome::Queued);
        self.round();
        let after = self.sent().into_iter().zip(before);
        after.map(|(after, before)| after - before).collect()
    }

    /// A round of repairs.
    fn round(&mut self) {
        let mut budget = RepairBudget::default();
        let _ = if self.outbound.is_routed() {
            self.outbound
                .serve_repair_routes(&mut self.halves, &mut budget, self.now)
        } else {
            let Half::Tx(tx) = &mut self.halves[0].1 else {
                panic!("a TX half");
            };
            self.outbound.serve_repair(tx, &mut budget, self.now)
        };
    }

    fn sent(&self) -> Vec<usize> {
        let sent = self
            .paths
            .iter()
            .map(|path| path.sent.lock().unwrap().len());
        sent.collect()
    }

    /// What the next repair on the first endpoint meets.
    fn fault(&self, fault: RepairFault) {
        self.paths[0].backend.device.lock().unwrap().repair_fault = Some(fault);
    }

    /// The endpoints that it asks to reset in `cycle`.
    fn asked(&mut self, cycle: u64) -> Vec<EndpointId> {
        let mut asked = Vec::new();
        let _ = self.outbound.post_reset_requests(cycle, |endpoint| {
            asked.push(endpoint);
            true
        });
        asked
    }

    /// Resets the first endpoint.
    fn reset(&mut self) {
        self.reset_path(0);
    }

    fn reset_path(&mut self, index: usize) {
        let (id, tx) = self.halves.remove(index);
        let path = &mut self.paths[index];
        let rx = path.rx.take().unwrap();
        let (tx, rx) = path.backend.reset_halves(tx, rx, &config());
        path.rx = Some(rx);
        self.halves.insert(index, (id, tx));
    }
}

/// Whatever the shape of the publication: once a repair queue needs a reset, at
/// once for an item of unknown exposure and at the next repair for a fault that
/// came after the flush, exactly its endpoint is asked to reset, counted once.
/// The next NAK after the reset is served there.
#[test]
fn a_lost_repair_queue_asks_for_the_reset_of_its_endpoint() {
    for shape in SHAPES {
        for fault in FAULTS {
            let mut rig = LostRig::new(shape);
            let what = format!("{shape:?} {fault:?}");
            assert_eq!(rig.repair(0)[0], 1, "{what}");
            assert!(!rig.outbound.needs_reset(), "{what}");

            rig.fault(fault);
            let later = usize::from(fault != RepairFault::Unknown);
            assert_eq!(rig.repair(0)[0], later, "{what}");
            if later == 1 {
                assert!(!rig.outbound.needs_reset(), "{what}: not known yet");
                assert_eq!(rig.repair(0)[0], 0, "{what}");
            }
            assert!(rig.outbound.needs_reset(), "{what}");
            assert_eq!(rig.asked(0), [EndpointId(1)], "{what}");
            // The request keeps its spacing, and the queue counts once.
            for _ in 0..3 {
                rig.round();
            }
            assert_eq!(rig.asked(1), [], "{what}");
            assert_eq!(rig.outbound.repair_queues_lost(), 1, "{what}");

            rig.reset();
            rig.now += LATER;
            rig.serve();
            assert!(!rig.outbound.needs_reset(), "{what}");
            assert_eq!(rig.repair(0)[0], 1, "{what}: served again");
            assert!(!rig.outbound.needs_reset(), "{what}");
            assert_eq!(rig.outbound.repair_queues_lost(), 1, "{what}");
        }
    }
}

/// Over redundant paths, when the path of a lost repair queue is the only live
/// one, first sends wait for the reset as well, as with a lost lane. After it
/// all of them leave, in order: nothing is lost.
#[test]
fn first_sends_on_the_only_live_path_wait_for_the_reset() {
    const MESSAGES: usize = 4;
    for fault in FAULTS {
        let mut rig = LostRig::new(Shape::TwoPaths);
        // The other path goes away.
        rig.halves.truncate(1);
        rig.serve();
        rig.fault(fault);
        let _ = rig.repair(0);
        let _ = rig.repair(0);
        assert_eq!(rig.asked(0), [EndpointId(1)], "{fault:?}");

        let before = rig.sent()[0];
        for _ in 0..MESSAGES {
            let _ = rig.log.publications[0]
                .append(&[2; 1000], AppendOptions::default())
                .unwrap();
            rig.now += LATER;
            rig.serve();
        }
        assert_eq!(rig.sent()[0], before, "{fault:?}: held");
        assert_eq!(rig.outbound.sent_high(0), Some(FRAME), "{fault:?}");

        rig.reset();
        rig.now += LATER;
        for _ in 0..MESSAGES {
            rig.serve();
        }
        let sent = rig.paths[0].sent.lock().unwrap()[before..].to_vec();
        // The reset goes back to the registered position, here the start, so
        // the first message leaves again: receivers drop the copy.
        assert_eq!(sent, [0, 1056, 2112, 3168, 4224], "{fault:?}");
        assert_eq!(rig.outbound.sent_high(0), Some(5 * FRAME), "{fault:?}");
        assert!(!rig.outbound.needs_reset(), "{fault:?}");
    }
}

/// A repair queue whose only frame is still in flight is full, not lost: no
/// reset is asked for.
#[test]
fn a_full_repair_queue_asks_for_no_reset() {
    for shape in SHAPES {
        let mut rig = LostRig::new(shape);
        rig.fault(RepairFault::Busy);
        assert_eq!(rig.repair(0)[0], 1, "{shape:?}");
        assert_eq!(rig.repair(0)[0], 0, "{shape:?}: full");
        assert!(!rig.outbound.needs_reset(), "{shape:?}");
        assert_eq!(rig.outbound.repair_queues_lost(), 0, "{shape:?}");
    }
}

/// A repair queue that the limit of its endpoint refuses asks for no reset, also
/// when the one before it was lost: the reset it asked for is done.
#[test]
fn a_repair_queue_refused_for_a_limit_asks_for_no_reset() {
    for shape in SHAPES {
        let mut rig = LostRig::new(shape);
        rig.fault(RepairFault::Unknown);
        // The last to open, so the limit meets it.
        let from = u8::from(shape == Shape::Destinations);
        let _ = rig.repair(from);
        assert_eq!(rig.asked(0), [EndpointId(1)], "{shape:?}");
        rig.reset();
        // Others hold all but one of the queues that it had.
        let Half::Tx(tx) = &mut rig.halves[0].1 else {
            panic!("a TX half");
        };
        let route = tx.add_route(destination(9)).unwrap();
        let held = if shape == Shape::Destinations { 3 } else { 5 };
        for _ in 0..held {
            let _ = tx
                .open_queue(TxQueueConfig::new(
                    Authority::FIRST,
                    route,
                    NonZeroU16::new(2).unwrap(),
                ))
                .unwrap();
        }
        rig.now += LATER;
        rig.serve();
        assert!(rig.outbound.counters().queue_failures > 0, "{shape:?}");
        for _ in 0..3 {
            assert_eq!(rig.repair(from)[0], 0, "{shape:?}");
        }
        assert!(!rig.outbound.needs_reset(), "{shape:?}");
        assert_eq!(rig.outbound.repair_queues_lost(), 1, "{shape:?}");
    }
}
