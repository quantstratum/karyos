// SPDX-License-Identifier: Apache-2.0

//! The driver over a cable whose link goes down and comes back while its
//! endpoints stay open (karyos#1631).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "tests, as ADR-0007 allows"
)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use karyos_client::aggregate::{AggregateSubscription, Terminal};
use karyos_client::schedule::ScheduleOptions;
use karyos_client::{ClientPublication, HeapTerms, OfferOutcome};
use karyos_driver::agents::{AgentKind, ThreadingMode};
use karyos_driver::net::{NetworkConfig, NetworkGuard};
use karyos_driver::{
    AggregateConfig, AggregateHandle, DriverConfig, EmbeddedDriver, GuardHandle, GuardRate,
    LossPolicy, StreamConfig, SystemClock,
};
use karyos_io_conformance::Fault;
use karyos_io_conformance::cable::{Cable, Carried, Handle};
use karyos_protocol::channel::{ControlMode, Destination, Interface, Security, UdpConfig};
use karyos_protocol::lanes::drr::Budget;
use karyos_sys::frame::Lane;
use karyos_sys::host_clock::host_monotonic_ns;
use karyos_sys::log_buffer::{LogBufferConfig, PublicationMode, Role, SealReason};
use karyos_sys::rate_limit::{Rate, RatePolicy};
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
    publication: AggregateHandle,
    lane: Option<ClientPublication<HeapTerms>>,
    sent: u32,
    guard: Option<GuardHandle>,
    /// How each image ended.
    ends: Vec<Option<Terminal>>,
    /// The receiver that stands still, if one does.
    still: Option<usize>,
}

/// What decides when a head of the publication may leave.
#[derive(Clone, Copy)]
enum How {
    Plain,
    /// A guard, and its rate: messages per second and their burst.
    Guard(Option<(u64, u64)>),
    /// Requested times, with or without cancel-on-deadline.
    Timed(bool),
}

fn publish(
    driver: &mut Driver,
    channel: &UdpConfig,
    how: How,
) -> (AggregateHandle, Option<GuardHandle>) {
    let mut config = config();
    match how {
        How::Plain => {
            let publication = driver.add_network_publication(config, channel);
            (publication.unwrap(), None)
        }
        How::Guard(rate) => {
            config.stream.buffer.spare_slots = 5;
            config.stream.buffer.max_reserved = 2_048;
            let guard = driver.add_guard("wait").unwrap();
            let _ = driver.reopen_guard(guard, 1, 1).unwrap();
            let rate = rate.map(|(per_second, burst)| {
                GuardRate::publication(RatePolicy {
                    messages: Rate { per_second, burst },
                    bytes: None,
                })
            });
            let guarded = NetworkGuard {
                guard,
                messages: 16,
                rate,
            };
            let publication = driver.add_guarded_network_publication(config, channel, guarded);
            (publication.unwrap(), Some(guard))
        }
        How::Timed(cancel) => {
            config.stream.buffer.schedule_capacity = 64;
            // Far longer than a test waits: only a lost message is missed.
            let options = ScheduleOptions::default()
                .with_cancel_on_deadline(cancel)
                .with_lateness_tolerance(10_000_000_000);
            let publication = driver.add_timed_network_publication(config, channel, None, options);
            (publication.unwrap(), None)
        }
    }
}

impl Net {
    /// To `count` destinations, or over `paths` to one receiver.
    fn new(count: usize, paths: &[IpAddr]) -> Self {
        Self::with(count, paths, How::Plain)
    }

    fn with(count: usize, paths: &[IpAddr], how: How) -> Self {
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
        let (publication, guard) = publish(&mut from, &channel(destination, paths), how);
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
            publication,
            lane: Some(lane.unwrap()),
            sent: 0,
            guard,
            ends: vec![None; count],
            still: None,
        }
    }

    /// One duty cycle of every driver; each message arrives once, in order.
    fn cycle(&mut self) {
        let _ = self.from.do_work().unwrap();
        let ends = self.ends.iter_mut().enumerate();
        for ((driver, _, reader, seen), (at, end)) in self.to.iter_mut().zip(ends) {
            if self.still == Some(at) {
                continue;
            }
            let _ = driver.do_work().unwrap();
            let poll = reader.poll(
                |bytes, _, _| {
                    assert_eq!(bytes, message(*seen));
                    *seen += 1;
                },
                Budget {
                    work: 256,
                    bytes: 1 << 22,
                },
            );
            *end = end.or(poll.terminal);
        }
    }

    fn cycles_for(&mut self, time: Duration) {
        let began = Instant::now();
        while began.elapsed() < time {
            self.cycles(1);
        }
    }

    /// The messages that the sender put on the link since the last call.
    fn messages(&self) -> Vec<u32> {
        self.handle.carried().iter().filter_map(number).collect()
    }

    /// Removes the publication, its handle gone first.
    fn remove(&mut self) {
        self.lane = None;
        self.from.remove_aggregate(&self.publication).unwrap();
    }

    /// Offers `count` messages until the link goes down among them, and cycles
    /// for a while without it.
    fn offer_into_a_wait(&mut self, count: u32) {
        self.offer(count);
        self.until("the link goes down", |net| net.handle.is_down());
        self.cycles(200);
    }

    fn link_up(&self) {
        self.handle.cause(Fault::LinkUp).unwrap();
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
            match self
                .lane
                .as_mut()
                .unwrap()
                .offer(&message(self.sent))
                .unwrap()
            {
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

/// The last messages before the link went down, and nothing after them, arrive
/// once it is back. A destination that got one before does not get it again.
#[test]
fn a_tail_lost_in_a_wait_arrives() {
    let sent_to = |net: &Net| -> BTreeSet<_> {
        let carried = net.handle.carried();
        let sent = carried.iter().map(|one| (one.to, number(one)));
        sent.filter(|(_, number)| number.is_some()).collect()
    };
    for (count, staged) in [(1, 4), (2, 8), (2, 5), (2, 3)] {
        let mut net = Net::new(count, &[]);
        net.carry(8);
        let _ = net.handle.carried();
        net.handle.down_after(staged);
        net.offer_into_a_wait(4);
        let before = sent_to(&net);
        assert!(before.len() < 4 * count, "nothing was lost");
        net.link_up();
        net.arrives();
        net.cycles(500);
        let after = sent_to(&net);
        assert!(before.is_disjoint(&after), "{before:?} {after:?}");
        assert_eq!(before.len() + after.len(), 4 * count, "{staged}");
        net.carry(1);
        assert_eq!(net.ends, vec![None; count]);
    }
}

/// karyos#1634: a reset soon after a wait, with the receivers at different
/// positions, ends no image: each one gets what it lacks.
#[test]
fn a_reset_soon_after_a_wait_ends_no_image() {
    // The datagrams that leave before the link goes down, the messages, and
    // the cycles up to the reset.
    let waits = [(9, 3, 140), (4, 2, 170), (10, 4, 110), (6, 2, 200)];
    for still in 0..4 {
        for (after, messages, cycles) in waits {
            let mut net = Net::new(3, &[]);
            net.carry(4);
            for cycles in [cycles / 2, cycles] {
                net.still = Some(still);
                net.handle.down_after(after);
                net.offer(messages);
                net.cycles(20);
                net.handle.down_after(u32::MAX);
                net.link_up();
                net.cycles(cycles);
            }
            net.still = None;
            net.handle
                .cause(Fault::HalfFails(AgentKind::Sender))
                .unwrap();
            net.arrives();
            assert_eq!(net.ends, [None; 3]);
        }
    }
}

/// As above over two paths, after a wait of both.
#[test]
fn a_tail_lost_on_every_path_arrives() {
    let Some(second) = second() else {
        eprintln!("not run: this host has no second interface");
        return;
    };
    for staged in [8, 5] {
        let mut net = Net::new(1, &[HERE, second]);
        net.carry(8);
        net.handle.down_after(staged);
        net.offer_into_a_wait(4);
        net.link_up();
        net.arrives();
    }
}

/// A publication removed while its link is down ends as drained once the link
/// is back: its receivers get the tail and then its end.
#[test]
fn a_publication_removed_in_a_wait_ends_as_drained() {
    for count in [1, 2] {
        let mut net = Net::new(count, &[]);
        net.carry(8);
        net.handle.down_after(4 * u32::try_from(count).unwrap());
        net.offer_into_a_wait(4);
        net.remove();
        net.cycles(200);
        net.link_up();
        net.until("each image ends", |net| {
            net.ends.iter().all(Option::is_some)
        });
        assert!(net.ends.iter().flatten().all(|end| end.clean));
        assert!(net.to.iter().all(|(_, _, _, seen)| *seen == net.sent));
    }
}

/// While each datagram, or each second one, is lost at its flush, the sender
/// does not send without end; what was lost arrives afterwards.
#[test]
fn a_next_hop_that_takes_nothing_causes_no_storm() {
    for every in [1, 2] {
        let mut net = Net::new(1, &[]);
        net.carry(8);
        net.offer(4);
        let mut lost = 0;
        let began = Instant::now();
        while began.elapsed() < Duration::from_secs(1) {
            if net.handle.is_down() {
                lost += 1;
                net.link_up();
            }
            net.handle.down_after(every);
            net.cycles(1);
        }
        // One a cycle would be thousands. With `every` 1 no receiver asks, and
        // the heartbeats alone are tried again.
        assert!(every == 1 || lost < 500, "{lost}");
        net.link_up();
        net.handle.down_after(u32::MAX);
        net.carry(4);
    }
}

/// What a wait took back leaves under the guard's rate like any first send,
/// over one path and over two.
#[test]
fn a_tail_lost_in_a_wait_pays_the_rate() {
    let paths = second().map(|second| vec![HERE, second]);
    for paths in [Some(Vec::new()), paths].into_iter().flatten() {
        let mut net = Net::with(1, &paths, How::Guard(Some((4, 6))));
        net.carry(2);
        // The bucket fills.
        net.cycles_for(Duration::from_millis(700));
        net.handle
            .down_after(4 * u32::try_from(paths.len().max(1)).unwrap());
        net.offer_into_a_wait(4);
        net.cycles_for(Duration::from_millis(700));
        let _ = net.handle.carried();
        net.link_up();
        let began = Instant::now();
        net.offer(6);
        net.cycles_for(Duration::from_millis(400));
        let mut first = net.messages();
        first.sort_unstable();
        first.dedup();
        let most = 6 + 4 * began.elapsed().as_millis() / 1_000 + 1;
        let sent = u128::try_from(first.len()).unwrap();
        assert!((4..=most).contains(&sent), "{sent} of at most {most}");
        net.arrives();
    }
}

/// Nothing that a wait took back leaves after the guard closed.
#[test]
fn a_tail_lost_in_a_wait_stays_behind_a_closed_guard() {
    for closed_in_the_wait in [true, false] {
        let mut net = Net::with(1, &[], How::Guard(None));
        net.carry(2);
        net.handle.down_after(4);
        net.offer_into_a_wait(4);
        if !closed_in_the_wait {
            net.link_up();
        }
        let _ = net.from.close_guard(net.guard.unwrap(), 2).unwrap();
        net.link_up();
        let _ = net.handle.carried();
        net.cycles_for(Duration::from_millis(500));
        assert_eq!(net.messages(), [], "{closed_in_the_wait}");
    }
}

/// A timed message that is lost when it is due goes late, never early. Under
/// cancel-on-deadline nothing goes late: the lane ends for its deadline.
#[test]
fn a_timed_message_lost_in_a_wait_is_late_or_ends_its_lane() {
    for cancel in [false, true] {
        let mut net = Net::with(1, &[], How::Timed(cancel));
        let _ = net.handle.carried();
        net.handle.down_after(4);
        let due = host_monotonic_ns() + 50_000_000;
        for _ in 0..4 {
            let offered = net
                .lane
                .as_mut()
                .unwrap()
                .offer_at(&message(net.sent), due)
                .unwrap();
            assert!(matches!(offered, OfferOutcome::Accepted { .. }));
            net.sent += 1;
        }
        net.until("the link goes down", |net| net.handle.is_down());
        while host_monotonic_ns() < due + 20_000_000 {
            net.cycles(1);
        }
        assert_eq!(net.messages(), []);
        net.link_up();
        let stream = net.publication.lane(Lane::ZERO).unwrap();
        if cancel {
            net.cycles_for(Duration::from_millis(300));
            assert_eq!(net.messages(), []);
            let reason = net.from.seal_reason(stream).unwrap();
            assert_eq!(reason, Some(SealReason::DeadlineMissed));
        } else {
            net.arrives();
            assert_eq!(net.from.seal_reason(stream).unwrap(), None);
        }
    }
}
