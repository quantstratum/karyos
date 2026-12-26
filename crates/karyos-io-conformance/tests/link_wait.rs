// SPDX-License-Identifier: Apache-2.0

//! The driver over a cable whose link goes down and comes back while its
//! endpoints stay open (karyos#1631).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use karyos_client::aggregate::AggregateSubscription;
use karyos_client::{ClientPublication, HeapTerms, OfferOutcome};
use karyos_driver::agents::{AgentKind, ThreadingMode};
use karyos_driver::net::NetworkConfig;
use karyos_driver::{
    AggregateConfig, DriverConfig, EmbeddedDriver, LossPolicy, StreamConfig, SystemClock,
};
use karyos_io_conformance::Fault;
use karyos_io_conformance::cable::{Cable, Carried, Handle};
use karyos_protocol::channel::{ControlMode, Destination, Interface, Security, UdpConfig};
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode, Role};
use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
use karyos_sys::term::TermId;

type Driver = EmbeddedDriver<HeapTerms, Cable>;

const STREAM: i32 = 10;
const SESSION: i32 = 3;
const LIMIT: Duration = Duration::from_secs(20);
/// One message fills a datagram.
const MESSAGE: usize = 1_000;
const HEADER: usize = 32;
const HERE: IpAddr = Cable::address();

fn driver(cable: Cable) -> Driver {
    let config = DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    };
    EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), cable).unwrap()
}

fn channel(destination: Destination, paths: &[IpAddr]) -> UdpConfig {
    UdpConfig {
        retransmit_window: None,
        nak_control: Vec::new(),
        linger: None,
        path_skew: None,
        destination,
        interface: paths.is_empty().then_some(Interface::Address(HERE)),
        paths: paths.iter().copied().map(Interface::Address).collect(),
        reliable: true,
        flow_control: None,
        security: Security::Trusted,
        etf: None,
    }
}

fn message(number: u32) -> [u8; MESSAGE] {
    let mut bytes = [number.to_le_bytes()[0]; MESSAGE];
    bytes[..4].copy_from_slice(&number.to_le_bytes());
    bytes
}

/// The message in a datagram with one, sent for the first time or again.
fn number(carried: &Carried) -> Option<u32> {
    let payload = carried.bytes.get(HEADER..HEADER + MESSAGE)?;
    let number = u32::from_le_bytes(payload[..4].try_into().unwrap());
    (payload == message(number)).then_some(number)
}

/// A publication on one driver, and a reader on each of the others.
struct Net {
    from: Driver,
    handle: Handle,
    to: Vec<(Driver, Handle, AggregateSubscription<HeapTerms>, u32)>,
    lane: ClientPublication<HeapTerms>,
    sent: u32,
}

impl Net {
    /// To `count` destinations, or over `paths` to one receiver.
    fn new(count: usize, paths: &[IpAddr]) -> Self {
        let (cable, _) = Cable::pair(Duration::from_millis(500));
        let mut to: Vec<_> = (0..count)
            .map(|_| {
                let end = cable.another();
                let handle = end.handle();
                (driver(end), handle)
            })
            .collect();
        let handle = cable.handle();
        let mut from = driver(cable);
        let destination = if paths.is_empty() {
            let receiving = channel(Destination::Unicast(SocketAddr::new(HERE, 0)), &[]);
            let addresses: Vec<_> = to
                .iter_mut()
                .map(|(driver, _)| {
                    let _ = driver.add_network_subscription(STREAM, &receiving).unwrap();
                    driver.network_subscription_address(STREAM).unwrap()
                })
                .collect();
            match addresses[..] {
                [one] => Destination::Unicast(one),
                _ => Destination::MultiDestination {
                    destinations: addresses,
                    control: None,
                    mode: ControlMode::Manual,
                },
            }
        } else {
            let endpoints = paths.iter().map(|path| SocketAddr::new(*path, 30_000));
            let paired = Destination::PairedPaths {
                endpoints: endpoints.collect(),
            };
            let receiving = channel(paired.clone(), paths);
            let _ = to[0]
                .0
                .add_network_subscription(STREAM, &receiving)
                .unwrap();
            paired
        };
        let publication = from
            .add_network_publication(config(), &channel(destination, paths))
            .unwrap();
        let mut images = Vec::new();
        let began = Instant::now();
        while images.len() < count {
            let _ = from.do_work().unwrap();
            for (driver, _) in &mut to {
                let _ = driver.do_work().unwrap();
            }
            images = to
                .iter()
                .filter_map(|(driver, _)| driver.network_image(STREAM, SESSION))
                .collect();
            pause(began, "an image at each receiver");
        }
        let lane = from.publication(publication.lane(Lane::ZERO).unwrap());
        let to = to
            .into_iter()
            .zip(images)
            .map(|((mut driver, handle), image)| {
                let reader = driver.subscribe_aggregate(&image, Role::Required).unwrap();
                (driver, handle, reader, 0)
            })
            .collect();
        Self {
            from,
            handle,
            to,
            lane: lane.unwrap(),
            sent: 0,
        }
    }

    /// One duty cycle of every driver; each message arrives once, in order.
    fn cycle(&mut self) {
        let _ = self.from.do_work().unwrap();
        for (driver, _, reader, seen) in &mut self.to {
            let _ = driver.do_work().unwrap();
            let _ = reader.poll(
                |bytes, _, _| {
                    assert_eq!(bytes, message(*seen));
                    *seen += 1;
                },
                Budget {
                    work: 256,
                    bytes: 1 << 22,
                },
            );
        }
    }

    fn until(&mut self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        let began = Instant::now();
        while !done(self) {
            self.cycle();
            pause(began, what);
        }
    }

    fn cycles(&mut self, count: u32) {
        for _ in 0..count {
            self.cycle();
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    fn offer(&mut self, count: u32) {
        let last = self.sent + count;
        let began = Instant::now();
        while self.sent < last {
            match self.lane.offer(&message(self.sent)).unwrap() {
                OfferOutcome::Accepted { .. } => self.sent += 1,
                _ => self.cycle(),
            }
            assert!(began.elapsed() < LIMIT, "message {} is refused", self.sent);
        }
    }

    fn arrives(&mut self) {
        self.until("all messages arrive", |net| {
            net.to.iter().all(|(_, _, _, seen)| *seen == net.sent)
        });
    }

    fn carry(&mut self, count: u32) {
        self.offer(count);
        self.arrives();
    }
}

/// The address of an interface of this host that is not the loopback.
fn second() -> Option<IpAddr> {
    let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let address = probe.local_addr().ok()?.ip();
    (!address.is_loopback()).then_some(address)
}

fn pause(began: Instant, what: &str) {
    assert!(began.elapsed() < LIMIT, "it did not come to this: {what}");
    std::thread::sleep(Duration::from_micros(100));
}

fn config() -> AggregateConfig {
    AggregateConfig {
        stream: StreamConfig {
            buffer: LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 4,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: SESSION,
                stream_id: STREAM,
                claim_deadline: 100,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            },
            allow_unconnected: true,
            on_required_loss: LossPolicy::Hold,
            conflation: None,
        },
        quanta: vec![u64::from(DEFAULT_MTU) * 4],
    }
}

/// A lane with several destinations sends nothing again after a later reset
/// that each of them had before.
#[test]
fn a_reset_long_after_a_wait_sends_nothing_from_before_it() {
    let mut net = Net::new(2, &[]);
    net.carry(8);
    net.handle.down_after(6);
    net.offer(4);
    net.cycles(50);
    net.handle.cause(Fault::LinkUp).unwrap();
    net.carry(8);
    // The status messages.
    net.cycles(500);
    let _ = net.handle.carried();
    let before = net.sent;
    let queues = net.handle.queues();
    net.handle
        .cause(Fault::HalfFails(AgentKind::Sender))
        .unwrap();
    net.cycles(500);
    net.carry(8);
    let again: Vec<_> = net
        .handle
        .carried()
        .iter()
        .filter_map(number)
        .filter(|number| *number < before)
        .collect();
    assert!(net.handle.queues() > queues, "no reset");
    assert_eq!(again, []);
}

/// A control that finds no link, at its claim or at its flush, leaves its queue
/// and its route open.
#[test]
fn a_control_tried_in_a_wait_keeps_its_queue() {
    for at_the_flush in [false, true] {
        let mut net = Net::new(1, &[]);
        net.carry(8);
        let receiver = net.to[0].1.clone();
        let queues = receiver.queues();
        assert!(queues > 0);
        for _ in 0..4 {
            if at_the_flush {
                receiver.down_after(1);
                net.until("a control finds no link", |_| receiver.is_down());
            } else {
                receiver.cause(Fault::LinkDown).unwrap();
            }
            // Longer than a few intervals of the status messages.
            net.cycles(2_000);
            receiver.cause(Fault::LinkUp).unwrap();
            let _ = receiver.carried();
            net.carry(8);
            net.until("a control leaves", |_| !receiver.carried().is_empty());
        }
        assert_eq!(receiver.queues(), queues, "{at_the_flush}");
    }
}

/// Over two paths the messages go on while one waits for its link, and both
/// carry again afterwards. When both wait, they go on after it.
#[test]
fn redundant_paths_go_on_over_a_wait() {
    let Some(second) = second() else {
        eprintln!("not run: this host has no second interface");
        return;
    };
    let paths = [HERE, second];
    for (down, staged) in [
        (&paths[..1], false),
        (&paths[1..], false),
        (&paths, false),
        (&paths, true),
    ] {
        let mut net = Net::new(1, &paths);
        net.carry(8);
        if staged {
            net.handle.down_after(5);
        } else {
            for path in down {
                net.handle.cut(*path, true);
            }
        }
        net.offer(8);
        net.cycles(50);
        if down.len() == 1 {
            net.arrives();
            // More than a term.
            net.carry(100);
        }
        for path in down {
            net.handle.cut(*path, false);
        }
        net.handle.cause(Fault::LinkUp).unwrap();
        net.carry(8);
        net.cycles(500);
        let _ = net.handle.carried();
        net.carry(40);
        net.cycles(50);
        let carried = net.handle.carried();
        for path in paths {
            let there = carried.iter().filter(|one| one.from.ip() == path);
            assert!(there.filter_map(number).count() >= 40, "{path} of {down:?}");
        }
    }
}
