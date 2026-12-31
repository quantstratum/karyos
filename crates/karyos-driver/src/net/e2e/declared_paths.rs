// SPDX-License-Identifier: Apache-2.0

//! Drivers whose channel declares two links as its paths, and their publisher on another
//! host (ADR-0158, karyos#1790). The hosts are network namespaces of the test, as in
//! `own_namespace.rs`, with a link for each path. The links have a network each, or both
//! are on one network, behind one switch.
//!
//! The drivers of both hosts run without any capability: a driver needs none for this.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Sender, TryRecvError, channel as jobs};
use std::thread::JoinHandle;
use std::time::Instant;

use karyos_client::aggregate::AggregateSubscription;
use rustix::fd::AsFd as _;
use rustix::thread::{
    CapabilitySet, CapabilitySets, LinkNameSpaceType, capabilities, move_into_link_name_space,
    set_capabilities,
};

use super::own_namespace::{LINKS, inside, ip, runs, say};
use super::*;
use crate::net::{NetworkPathState, NetworkSubscription, PathControls};

const STREAM: i32 = 10;
/// A datagram of the publisher in the log: the message and its header.
const EXTENT: u32 = 1056;
const LIVENESS: u64 = 2_000_000_000;
/// Two liveness times and a half: a binding without SMs has expired.
const WATCHED: Duration = Duration::from_secs(5);
const PATIENCE: Duration = Duration::from_secs(30);

/// The networks of the two links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Net {
    /// Each link has its own.
    Apart,
    /// Both links are on one, behind one switch with the two links of the publisher.
    Shared,
}

impl Net {
    fn receiver(self) -> [Ipv4Addr; 2] {
        match self {
            Self::Apart => LINKS.map(|(_, address)| address),
            Self::Shared => [1, 2].map(|last| Ipv4Addr::new(10, 93, 0, last)),
        }
    }

    fn publisher(self) -> [Ipv4Addr; 2] {
        match self {
            Self::Apart => [Ipv4Addr::new(10, 91, 0, 9), Ipv4Addr::new(10, 92, 0, 9)],
            Self::Shared => [9, 10].map(|last| Ipv4Addr::new(10, 93, 0, last)),
        }
    }
}

/// The host of the publisher: a network namespace that a process of its own keeps.
struct Host {
    keeper: Child,
}

impl Host {
    fn new() -> Self {
        let keeper = Command::new("unshare")
            .args(["--net", "sleep", "3600"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let host = Self { keeper };
        let ours = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        let begin = Instant::now();
        while std::fs::read_link(host.net()).unwrap() == ours {
            assert!(begin.elapsed() < PATIENCE, "no namespace");
            std::thread::sleep(Duration::from_millis(5));
        }
        host.runs("ip link set lo up");
        host
    }

    fn net(&self) -> String {
        format!("/proc/{}/ns/net", self.keeper.id())
    }

    /// Runs `command` on this host.
    fn runs(&self, command: &str) {
        runs("nsenter", &format!("--net={} {command}", self.net()));
    }

    /// A link for each path, and a way over each to the publisher. No host filters by the
    /// reverse path.
    fn links_up(&self, net: Net) {
        let keeper = self.keeper.id();
        for ((name, _), address) in LINKS.into_iter().zip(net.receiver()) {
            ip(&format!("link add {name} type veth peer name {name}p"));
            ip(&format!("link set {name}p netns {keeper}"));
            ip(&format!("addr add {address}/24 dev {name}"));
            ip(&format!("link set {name} up"));
            self.runs(&format!("ip link set {name}p up"));
        }
        if net == Net::Shared {
            let kind = "type bridge stp_state 0 forward_delay 0 mcast_snooping 0";
            self.runs(&format!("ip link add switch {kind}"));
            self.runs("ip link set switch up");
        }
        for ((name, _), address) in LINKS.into_iter().zip(net.publisher()) {
            let own = match net {
                Net::Apart => format!("{name}p"),
                Net::Shared => {
                    let own = format!("{name}q");
                    self.runs(&format!("ip link add {own} type veth peer name {own}p"));
                    for port in [format!("{name}p"), format!("{own}p")] {
                        self.runs(&format!("ip link set {port} master switch"));
                        self.runs(&format!("ip link set {port} up"));
                    }
                    self.runs(&format!("ip link set {own} up"));
                    own
                }
            };
            self.runs(&format!("ip addr add {address}/24 dev {own}"));
            self.runs(&format!("sysctl -qw net.ipv4.conf.{own}.rp_filter=0"));
        }
        self.runs("sysctl -qw net.ipv4.conf.all.rp_filter=0");
        filters(0);
        ip(&format!("route add 239.0.0.0/8 dev {}", LINKS[0].0));
    }

    fn links_gone(&self, net: Net) {
        for (name, _) in LINKS {
            ip(&format!("link del {name}"));
            if net == Net::Shared {
                self.runs(&format!("ip link del {name}q"));
            }
        }
        if net == Net::Shared {
            self.runs("ip link del switch");
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.keeper.kill();
        let _ = self.keeper.wait();
    }
}

/// The reverse path filter of both links of the receivers: 0 off, 1 strict, 2 loose.
fn filters(mode: u8) {
    for (name, _) in LINKS {
        runs(
            "sysctl",
            &format!("-qw net.ipv4.conf.{name}.rp_filter={mode}"),
        );
    }
    runs("sysctl", &format!("-qw net.ipv4.conf.all.rp_filter={mode}"));
}

/// This thread has no capability from now on, as the thread of an ordinary user. The
/// programs that it starts have those of the root of the namespace.
fn gives_up_its_rights() {
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    set_capabilities(None, none).unwrap();
    let left = capabilities(None).unwrap();
    assert!(left.effective.is_empty() && left.permitted.is_empty());
}

/// Runs `work` in a thread that gave up its rights.
fn without_rights<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    let done = std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            gives_up_its_rights();
            work()
        });
        thread.join()
    });
    done.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn agents() -> AgentConfig {
    AgentConfig {
        image_liveness_timeout: LIVENESS,
        ..AgentConfig::default()
    }
}

/// A channel to the group `last` with a path on each of `addresses`.
fn over(addresses: [Ipv4Addr; 2], (last, port): (u8, u16)) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from(([239, 255, 45, last], port)),
            ttl: None,
        },
        interface: None,
        paths: addresses
            .map(|address| Interface::Address(IpAddr::V4(address)))
            .to_vec(),
        ..channel(ANY_PORT, true)
    }
}

type Job = Box<dyn FnOnce(&mut EmbeddedDriver) + Send>;

/// A publisher on the other host, in a thread of its own that has no rights. It has a
/// session for each of its groups, with the number of the group, and offers the same
/// numbered messages to all of them.
struct Publisher {
    jobs: Option<Sender<Job>>,
    /// How many messages of each session it may offer.
    limit: Arc<AtomicU32>,
    sent: Arc<AtomicU32>,
    thread: Option<JoinHandle<()>>,
}

impl Publisher {
    fn new(host: &Host, channels: Vec<(u8, UdpConfig)>) -> Self {
        let there = std::fs::File::open(host.net()).unwrap();
        let (jobs, asked) = jobs::<Job>();
        let (limit, sent) = (Arc::<AtomicU32>::default(), Arc::<AtomicU32>::default());
        let (may, done) = (Arc::clone(&limit), Arc::clone(&sent));
        let work = move || {
            let mut a = driver_with(ThreadingMode::Shared, agents());
            let mut lanes: Vec<_> = channels
                .iter()
                .map(|(last, to)| {
                    let made = aggregate(STREAM, i32::from(*last), 1);
                    let made = a.add_network_publication(made, to).unwrap();
                    a.publication(made.lane(Lane::ZERO).unwrap()).unwrap()
                })
                .collect();
            let mut each = vec![0_u32; lanes.len()];
            let mut next = Instant::now();
            loop {
                match asked.try_recv() {
                    Ok(job) => job(&mut a),
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => return,
                }
                if Instant::now() >= next {
                    next += Duration::from_millis(5);
                    for (lane, sent) in lanes.iter_mut().zip(&mut each) {
                        let mut message = [0u8; 1000];
                        message[..4].copy_from_slice(&sent.to_le_bytes());
                        if *sent < may.load(Ordering::Relaxed)
                            && matches!(lane.offer(&message), Ok(OfferOutcome::Accepted { .. }))
                        {
                            *sent += 1;
                        }
                    }
                    done.store(each.iter().copied().min().unwrap(), Ordering::Relaxed);
                }
                let _ = a.do_work().unwrap();
                std::thread::sleep(Duration::from_micros(100));
            }
        };
        let thread = std::thread::Builder::new().name("publisher".into());
        // Only a thread with rights can go to another namespace.
        let thread = thread.spawn(move || {
            move_into_link_name_space(there.as_fd(), Some(LinkNameSpaceType::Network)).unwrap();
            gives_up_its_rights();
            work();
        });
        Self {
            jobs: Some(jobs),
            limit,
            sent,
            thread: Some(thread.unwrap()),
        }
    }

    /// It offers no more than `limit` messages of each session, counted from the start.
    fn offers(&self, limit: u32) {
        self.limit.store(limit, Ordering::Relaxed);
    }

    fn sent(&self) -> u32 {
        self.sent.load(Ordering::Relaxed)
    }

    /// Runs `job` on its driver, and waits for what it gives.
    fn asks<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut EmbeddedDriver) -> T + Send + 'static,
    ) -> T {
        let (answers, answer) = jobs();
        let job: Job = Box::new(move |driver| {
            let _ = answers.send(job(driver));
        });
        self.jobs.as_ref().unwrap().send(job).unwrap();
        answer.recv_timeout(PATIENCE).unwrap()
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        drop(self.jobs.take());
        let ended = self.thread.take().map(JoinHandle::join);
        if !std::thread::panicking() {
            ended.unwrap().unwrap();
        }
    }
}

/// An image, and what was read of it: messages with a number each, in order.
struct Image {
    session: i32,
    registration: u64,
    reader: AggregateSubscription,
    read: u32,
}

/// A driver with subscriptions, and the images that it reads.
struct Receiver {
    driver: EmbeddedDriver,
    handles: Vec<NetworkSubscription>,
    images: Vec<Image>,
}

impl Receiver {
    fn new(channels: &[UdpConfig]) -> Self {
        let mut driver = driver_with(ThreadingMode::Shared, agents());
        let handles = channels
            .iter()
            .map(|to| driver.add_network_subscription(STREAM, to).unwrap())
            .collect();
        Self {
            driver,
            handles,
            images: Vec::new(),
        }
    }

    /// The states of the paths of its subscription at `at`.
    fn states(&self, at: usize) -> Vec<NetworkPathState> {
        self.driver.network_path_states(&self.handles[at])
    }

    /// When the last reply came to each path of its first subscription.
    fn replies(&self) -> Vec<Option<u64>> {
        let states = self.states(0);
        states.iter().map(|path| path.last_reply_ns).collect()
    }

    fn cycle(&mut self) {
        let _ = self.driver.do_work().unwrap();
        for image in &mut self.images {
            let read = &mut image.read;
            let _ = image.reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, *read, "in order, exactly once");
                    *read += 1;
                },
                BUDGET,
            );
        }
    }

    /// Whether each of its images is the one that it reads.
    fn keeps_its_images(&self) -> bool {
        self.images.iter().all(|held| {
            let now = self.driver.network_image(STREAM, held.session);
            now.is_some_and(|now| now.registration() == held.registration)
        })
    }
}

/// Runs `receivers` until `done` and says how long it took; `None` after `limit`.
fn run_until(
    receivers: &mut [Receiver],
    limit: Duration,
    mut done: impl FnMut(&mut [Receiver]) -> bool,
) -> Option<Duration> {
    let begin = Instant::now();
    while begin.elapsed() < limit {
        receivers.iter_mut().for_each(Receiver::cycle);
        if done(receivers) {
            return Some(begin.elapsed());
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    None
}

fn run_for(receivers: &mut [Receiver], time: Duration) {
    let _ = run_until(receivers, time, |_| false);
}

/// Runs `receivers` until each has an image of its `sessions` and each path of its first
/// subscription has a reply, and then reads the images.
fn establish(receivers: &mut [Receiver], sessions: &[&[u8]]) {
    let established = run_until(receivers, PATIENCE, |receivers| {
        receivers.iter().zip(sessions).all(|(of, sessions)| {
            let image = |session: &u8| of.driver.network_image(STREAM, i32::from(*session));
            let replies = of.replies();
            sessions.iter().all(|session| image(session).is_some())
                && replies.len() == 2
                && replies.iter().all(Option::is_some)
        })
    });
    let seen: Vec<_> = receivers.iter().map(|of| of.states(0)).collect();
    assert!(established.is_some(), "{seen:#?}");
    for (of, sessions) in receivers.iter_mut().zip(sessions) {
        for session in sessions.iter().map(|session| i32::from(*session)) {
            let image = of.driver.network_image(STREAM, session).unwrap();
            of.images.push(Image {
                session,
                registration: image.registration(),
                reader: of
                    .driver
                    .subscribe_aggregate(&image, Role::Required)
                    .unwrap(),
                read: 0,
            });
        }
        for path in of.states(0) {
            let bound = matches!(path.controls, PathControls::Interface(index) if index != 0);
            assert!(bound, "a driver without rights binds its sockets: {path:?}");
        }
    }
}

/// The publisher offers no more, and each image of `receivers` gets every message.
fn reads_all(publisher: &Publisher, receivers: &mut [Receiver]) -> u32 {
    publisher.offers(0);
    run_for(receivers, Duration::from_millis(100));
    let sent = publisher.sent();
    let all = run_until(receivers, PATIENCE, |receivers| {
        let mut images = receivers.iter().flat_map(|of| &of.images);
        images.all(|image| image.read == sent)
    });
    let read: Vec<_> = receivers
        .iter()
        .flat_map(|of| of.images.iter().map(|image| image.read))
        .collect();
    assert!(all.is_some(), "sent {sent}, read {read:?}");
    sent
}

/// Two drivers on a host, on one group or on two at the same port, with both links up and
/// with either one down. Each path of each driver has replies, and after a loss that the
/// publisher cannot repair any more the image of each driver is closed by the answer.
#[test]
fn two_drivers_with_two_paths_get_their_replies() {
    if !inside() {
        return;
    }
    let host = Host::new();
    let net = Net::Apart;
    for groups in [[1, 1], [1, 2]] {
        for lost in [None, Some(LINKS[0].0), Some(LINKS[1].0)] {
            host.links_up(net);
            let port = free_port();
            let mut published = groups.to_vec();
            published.dedup();
            let small = |last| UdpConfig {
                retransmit_window: Some(4096),
                ..over(net.publisher(), (last, port))
            };
            let channels = published.iter().map(|last| (*last, small(*last)));
            let publisher = Publisher::new(&host, channels.collect());
            without_rights(|| {
                let mut drivers =
                    groups.map(|last| Receiver::new(&[over(net.receiver(), (last, port))]));
                establish(&mut drivers, &[&groups[..1], &groups[1..]]);
                if let Some(lost) = lost {
                    ip(&format!("link set {lost} down"));
                }
                run_for(&mut drivers, WATCHED);
                assert!(drivers.iter().all(Receiver::keeps_its_images));

                publisher.asks(|a| shared(a).sender.ignore_naks());
                for of in &mut drivers {
                    shared(&mut of.driver).receiver.drop_data_at(&[4 * EXTENT]);
                }
                publisher.offers(32);
                let sent = run_until(&mut drivers, PATIENCE, |_| publisher.sent() == 32);
                assert!(sent.is_some(), "{} sent", publisher.sent());
                std::thread::sleep(Duration::from_millis(10));
                publisher.asks(|a| shared(a).sender.heed_naks());
                let closed = run_until(&mut drivers, PATIENCE, |drivers| {
                    drivers.iter().all(|of| {
                        let net = of.driver.net.as_ref().unwrap();
                        net.receiver_counters().unwrap().images_closed_unrecoverable > 0
                    })
                });
                say(&format!(
                    "case replies of groups {groups:?}, {} lost: closed after {closed:?}",
                    lost.unwrap_or("nothing")
                ));
                let states = drivers.each_ref().map(|of| of.states(0));
                assert!(closed.is_some(), "{states:#?}");
            });
            drop(publisher);
            host.links_gone(net);
        }
    }
}

/// Two drivers declare both links as their paths, on two networks and on one. A link goes
/// down: its path alone stops in each driver, and the other one goes on with every message.
/// The path comes back with its link, and nobody resets anything.
#[test]
fn a_path_comes_back_with_its_link() {
    if !inside() {
        return;
    }
    let host = Host::new();
    for net in [Net::Apart, Net::Shared] {
        for (lost, (name, _)) in LINKS.into_iter().enumerate() {
            host.links_up(net);
            let port = free_port();
            let to = (1, over(net.publisher(), (1, port)));
            let publisher = Publisher::new(&host, vec![to]);
            without_rights(|| {
                let mut drivers = [0, 1].map(|_| Receiver::new(&[over(net.receiver(), (1, port))]));
                establish(&mut drivers, &[&[1], &[1]]);
                let controls = |drivers: &[Receiver]| -> Vec<Vec<PathControls>> {
                    let of = |of: &Receiver| of.states(0).iter().map(|it| it.controls).collect();
                    drivers.iter().map(of).collect()
                };
                let before = controls(&drivers);
                publisher.offers(u32::MAX);
                run_for(&mut drivers, Duration::from_millis(500));
                ip(&format!("link set {name} down"));
                let at_loss = publisher.sent();
                run_for(&mut drivers, WATCHED / 2);
                let halfway = drivers.each_ref().map(Receiver::replies);
                run_for(&mut drivers, WATCHED / 2);
                let ended = drivers.each_ref().map(Receiver::replies);
                let after_loss = publisher.sent() - at_loss;
                for (halfway, ended) in halfway.iter().zip(&ended) {
                    assert_eq!(
                        halfway[lost], ended[lost],
                        "the path without a link replied"
                    );
                    let took = ended[1 - lost].unwrap() - halfway[1 - lost].unwrap();
                    assert!(took > LIVENESS / 2, "{took}: the other path stopped");
                }

                ip(&format!("link set {name} up"));
                let back = run_until(&mut drivers, PATIENCE, |drivers| {
                    let mut each = drivers.iter().zip(&ended);
                    each.all(|(of, ended)| of.replies()[lost] > ended[lost])
                });
                let states = drivers.each_ref().map(|of| of.states(0));
                assert!(back.is_some(), "{states:#?}");
                run_for(&mut drivers, Duration::from_millis(500));
                let sent = reads_all(&publisher, &mut drivers);
                say(&format!(
                    "case {net:?} networks, {name} down and up: sent {sent}, {after_loss} of \
                     them without the link, back after {back:?}"
                ));
                assert!(after_loss > 500, "{after_loss}");
                assert!(drivers.iter().all(Receiver::keeps_its_images));
                assert_eq!(controls(&drivers), before);
            });
            drop(publisher);
            host.links_gone(net);
        }
    }
}

/// What the routes and the reverse path filter of a host do on one network of both links.
#[test]
fn a_host_that_drops_the_replies_shows_it() {
    use crate::capabilities::PATHS_WITHOUT_REPLIES_LABEL;

    if !inside() {
        return;
    }
    let host = Host::new();
    let net = Net::Shared;
    for tables in [false, true] {
        for (filter, mode) in [("strict", 1), ("loose", 2)] {
            for carrier in [true, false] {
                host.links_up(net);
                let port = free_port();
                let to = (1, over(net.publisher(), (1, port)));
                let publisher = Publisher::new(&host, vec![to]);
                without_rights(|| {
                    let mut drivers =
                        [0, 1].map(|_| Receiver::new(&[over(net.receiver(), (1, port))]));
                    establish(&mut drivers, &[&[1], &[1]]);
                    publisher.offers(u32::MAX);
                    if tables {
                        tables_of_the_addresses(net);
                    }
                    filters(mode);
                    if !carrier {
                        host.runs(&format!("ip link set {}p down", LINKS[0].0));
                    }
                    ip("neigh flush all");
                    host.runs("ip neigh flush all");
                    run_for(&mut drivers, WATCHED);
                    let before = drivers.each_ref().map(Receiver::replies);
                    run_for(&mut drivers, WATCHED);
                    let now = drivers.each_ref().map(|of| of.states(0));
                    let gauges = drivers
                        .each_ref()
                        .map(|of| cells(&of.driver, PATHS_WITHOUT_REPLIES_LABEL)[0].0);
                    let replies: Vec<Vec<bool>> = now
                        .iter()
                        .zip(&before)
                        .map(|(now, before)| {
                            let each = now.iter().zip(before);
                            each.map(|(now, before)| now.last_reply_ns > *before)
                                .collect()
                        })
                        .collect();
                    let shown = now.each_ref().map(|paths| {
                        let each = paths
                            .iter()
                            .map(|path| (path.without_replies, path.unanswered));
                        each.collect::<Vec<_>>()
                    });
                    let kept = drivers.each_ref().map(Receiver::keeps_its_images);
                    let read = drivers.each_ref().map(|of| of.images[0].read);
                    say(&format!(
                        "case tables {tables}, {filter} filter, carrier {carrier}: replies \
                         {replies:?}, shown {shown:?}, gauges {gauges:?}, images kept {kept:?}, \
                         sent {} read {read:?}",
                        publisher.sent()
                    ));
                });
                drop(publisher);
                if tables {
                    for table in [101, 102] {
                        ip(&format!("rule del pref {table}"));
                    }
                }
                host.links_gone(net);
            }
        }
    }
}

/// A routing table for each address of the receivers: its network over its own link.
fn tables_of_the_addresses(net: Net) {
    for (table, ((name, _), address)) in (101..).zip(LINKS.into_iter().zip(net.receiver())) {
        let mut network = address.octets();
        network[3] = 0;
        let network = Ipv4Addr::from(network);
        let over = format!("{network}/24 dev {name} src {address}");
        ip(&format!("route replace {over} table {table}"));
        ip(&format!(
            "rule add pref {table} from {address} lookup {table}"
        ));
    }
}

/// Two subscriptions of one driver share both interfaces: of two groups, whose paths share
/// their sockets, or of one group and one image, where one of them names no path. Either
/// one is removed. The other goes on with its image, its messages and its replies, and the
/// publisher adopts and refuses nothing.
#[test]
fn a_subscription_outlives_another_on_its_interfaces() {
    if !inside() {
        return;
    }
    let host = Host::new();
    let net = Net::Apart;
    for mixed in [false, true] {
        for removed in [0, 1] {
            host.links_up(net);
            let port = free_port();
            let sessions: &[u8] = if mixed { &[1] } else { &[1, 2] };
            let to = |last: &u8| (*last, over(net.publisher(), (*last, port)));
            let publisher = Publisher::new(&host, sessions.iter().map(to).collect());
            without_rights(|| {
                let declared = over(net.receiver(), (1, port));
                let other = if mixed {
                    UdpConfig {
                        paths: Vec::new(),
                        ..declared.clone()
                    }
                } else {
                    over(net.receiver(), (2, port))
                };
                let mut drivers = [Receiver::new(&[declared, other])];
                establish(&mut drivers, &[sessions]);
                publisher.offers(u32::MAX);
                run_for(&mut drivers, Duration::from_secs(1));
                let of = &mut drivers[0];
                let ended = of.handles.remove(removed);
                if !mixed {
                    // The other image is over: nobody reads it.
                    drop(of.images.remove(removed));
                }
                assert_eq!(of.driver.remove_network_subscription(ended), Ok(true));
                run_for(&mut drivers, WATCHED / 2);
                let samples = |of: &Receiver| {
                    let net = of.driver.net.as_ref().unwrap();
                    net.receiver_counters().unwrap().rttm_samples
                };
                let (before, taken) = (drivers[0].replies(), samples(&drivers[0]));
                run_for(&mut drivers, WATCHED / 2);
                let (now, last) = (drivers[0].replies(), samples(&drivers[0]));
                let publishers = publisher.asks(|a| shared(a).sender.counters());
                let sent = reads_all(&publisher, &mut drivers);
                say(&format!(
                    "case shared interfaces, mixed {mixed}, removed {removed}: sent {sent}, \
                     replies {before:?} then {now:?}, samples {taken} then {last}, adopted {}, \
                     sm_unbound {}",
                    publishers.bindings_adopted, publishers.sm_unbound
                ));
                assert!(drivers[0].keeps_its_images());
                // The one that names no path has no states.
                let declares = !(mixed && removed == 0);
                assert_eq!(now.len(), if declares { 2 } else { 0 });
                assert!(now.iter().zip(&before).all(|(now, before)| now > before));
                assert!(last > taken);
                let counted = (publishers.bindings_adopted, publishers.sm_unbound);
                assert_eq!(counted, (0, 0));
            });
            drop(publisher);
            host.links_gone(net);
        }
    }
}

/// The address of a path goes from its interface, and no other has it. The path says so,
/// also when a route leads to that address over the same interface, and nothing is reset.
/// It has replies again when the address is back.
#[test]
fn a_path_whose_address_is_gone_says_so() {
    if !inside() {
        return;
    }
    let host = Host::new();
    let net = Net::Apart;
    for (gone, (name, _)) in LINKS.into_iter().enumerate() {
        host.links_up(net);
        // Two more addresses keep a route to the network, and one to everywhere.
        ip(&format!("addr add 10.94.0.1/24 dev {name}"));
        ip(&format!("route add default via 10.94.0.9 dev {name}"));
        let port = free_port();
        let to = (1, over(net.publisher(), (1, port)));
        let publisher = Publisher::new(&host, vec![to]);
        without_rights(|| {
            let mut drivers = [Receiver::new(&[over(net.receiver(), (1, port))])];
            establish(&mut drivers, &[&[1]]);
            let controls = |of: &Receiver| [0, 1].map(|path| of.states(0)[path].controls);
            let before = controls(&drivers[0]);
            let failed = |of: &Receiver| of.driver.net.as_ref().unwrap().endpoints_failed();
            publisher.offers(u32::MAX);
            run_for(&mut drivers, Duration::from_millis(500));
            let address = net.receiver()[gone];
            ip(&format!("addr del {address}/24 dev {name}"));
            let mut without = before;
            without[gone] = PathControls::NoAddress;
            let shown = run_until(&mut drivers, PATIENCE, |drivers| {
                controls(&drivers[0]) == without
            });
            assert!(shown.is_some(), "{:#?}", drivers[0].states(0));
            run_for(&mut drivers, WATCHED / 2);
            assert_eq!(controls(&drivers[0]), without);
            let last = drivers[0].replies()[gone];

            ip(&format!("addr add {address}/24 dev {name}"));
            let back = run_until(&mut drivers, PATIENCE, |drivers| {
                controls(&drivers[0]) == before && drivers[0].replies()[gone] > last
            });
            assert!(back.is_some(), "{:#?}", drivers[0].states(0));
            let sent = reads_all(&publisher, &mut drivers);
            say(&format!(
                "case {name} without the address: sent {sent}, shown after {shown:?}, back \
                 after {back:?}"
            ));
            assert!(drivers[0].keeps_its_images());
            assert_eq!(failed(&drivers[0]), 0);
        });
        drop(publisher);
        host.links_gone(net);
    }
}

/// The interface of a path is deleted and made again many times, while the driver opens its
/// sockets there: some of these times it goes while one is being opened. At the end both
/// sockets of the path are on the last one, and the other path has lost nothing.
#[test]
fn a_path_ends_on_the_last_of_many_interfaces() {
    use karyos_io::sockets::path_interface::interface_index;
    const TIMES: u32 = 40;

    if !inside() {
        return;
    }
    let host = Host::new();
    let net = Net::Apart;
    host.links_up(net);
    let port = free_port();
    let to = (1, over(net.publisher(), (1, port)));
    let publisher = Publisher::new(&host, vec![to]);
    let (name, address) = LINKS[0];
    let made_again = AtomicU32::new(0);
    std::thread::scope(|scope| {
        without_rights(|| {
            let mut drivers = [Receiver::new(&[over(net.receiver(), (1, port))])];
            establish(&mut drivers, &[&[1]]);
            let before = drivers[0].states(0)[1].controls;
            publisher.offers(u32::MAX);
            let _ = scope.spawn(|| {
                for time in 0..TIMES {
                    ip(&format!("link del {name}"));
                    ip(&format!("link add {name} type veth peer name {name}p"));
                    ip(&format!("addr add {address}/24 dev {name}"));
                    ip(&format!("link set {name} up"));
                    // The driver looks once a second, and tries again after 10 ms and more.
                    std::thread::sleep(Duration::from_millis(u64::from(time * 37 % 150)));
                    let _ = made_again.fetch_add(1, Ordering::Relaxed);
                }
            });
            let all = run_until(&mut drivers, PATIENCE * 4, |_| {
                made_again.load(Ordering::Relaxed) == TIMES
            });
            assert!(all.is_some());
            let last = interface_index(address.into()).unwrap();
            let back = run_until(&mut drivers, PATIENCE, |drivers| {
                let net = drivers[0].driver.net.as_ref().unwrap();
                let receive = net.subscriptions[0].endpoint;
                net.endpoints.is_active(receive)
                    && net.endpoints.interface(receive) == Some(last)
                    && drivers[0].states(0)[0].controls == PathControls::Interface(last)
            });
            assert!(back.is_some(), "{last}: {:#?}", drivers[0].states(0));
            let sent = reads_all(&publisher, &mut drivers);
            say(&format!(
                "case an interface made again {TIMES} times: sent {sent}, back after {back:?}"
            ));
            assert!(drivers[0].keeps_its_images());
            assert_eq!(drivers[0].states(0)[1].controls, before);
        });
    });
    drop(publisher);
}
