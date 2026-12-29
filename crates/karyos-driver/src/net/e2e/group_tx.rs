// SPDX-License-Identifier: Apache-2.0

//! What a driver sends to multicast groups, seen on the wire (ADR-0150;
//! karyos#1708, karyos#1709): the interface, the source address and the TTL or
//! the hop limit. The privileged gate (`scripts/privileged-test.sh`) builds two
//! links here, `g0` (10.81.0.1, fd81::1) and `g1` (10.82.0.1, fd82::1), and sets
//! `KARYOS_PRIVILEGED_NET=1`. A packet socket sees every frame, and the Ethernet
//! source address in it names the link.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::{Duration, Instant};

use karyos_client::OfferOutcome;
use karyos_protocol::channel::{ChannelConfig, Media, UdpConfig};
use karyos_protocol::network::{Control, Datagram, classify};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::Role;
use rustix::fd::OwnedFd;
use rustix::io::Errno;
use rustix::net::{AddressFamily, Protocol, RecvFlags, SocketFlags, SocketType};

use super::{BUDGET, aggregate, driver, free_port, pump, shared};
use crate::agents::ThreadingMode;
use crate::embedded::{DriverConfig, EmbeddedDriver};
use crate::error::DriverError;
use crate::net::NetworkConfig;

const LINKS: [&str; 2] = ["g0", "g1"];
/// How long the wire is read on after the last expected datagram.
const SETTLE: Duration = Duration::from_millis(500);

/// Fails a run outside the privileged gate. `g0` has an MTU below the datagrams of
/// a publication, for other tests: these need a larger one.
fn require_net() {
    assert_eq!(
        std::env::var("KARYOS_PRIVILEGED_NET").as_deref(),
        Ok("1"),
        "run through scripts/privileged-test.sh (the namespace links)"
    );
    for end in ["g0", "g0p"] {
        ip(&format!("link set {end} mtu 1520"));
    }
}

/// Runs `ip` with `args`, separated by spaces, which must succeed.
fn ip(args: &str) {
    let status = Command::new("ip").args(args.split(' ')).status().unwrap();
    assert!(status.success(), "ip {args}: {status}");
}

fn of_link(name: &str, what: &str) -> String {
    let path = format!("/sys/class/net/{name}/{what}");
    std::fs::read_to_string(path).unwrap().trim().to_owned()
}

fn udp(uri: &str) -> UdpConfig {
    match ChannelConfig::parse(uri).unwrap().media {
        Media::Udp(channel) => channel,
        other => panic!("{uri}: {other:?}"),
    }
}

/// A datagram to a group: the link that it left over, its source, and its TTL or
/// hop limit.
type Seen = (&'static str, IpAddr, u8);

fn seen(link: usize, source: &str, ttl: u8) -> Seen {
    (LINKS[link], source.parse().unwrap(), ttl)
}

/// What a publication sends to its group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Setup,
    Answer,
    Data,
    /// Data that left over the same link before.
    Repair,
    Heartbeat,
    PathHeartbeat,
    Other,
}

/// The kind of `payload`, sent over `link`. `sent` has the link, the term and the
/// offset of the data seen so far.
fn kind_of(
    payload: &[u8],
    link: &'static str,
    sent: &mut BTreeSet<(&'static str, [u8; 4], [u8; 4])>,
) -> Kind {
    match classify(payload).unwrap() {
        Datagram::DataBatch(data) => {
            let field = |at: usize| data.bytes()[at..at + 4].try_into().unwrap();
            if sent.insert((link, field(20), field(8))) {
                Kind::Data
            } else {
                Kind::Repair
            }
        }
        Datagram::Heartbeat(_) => Kind::Heartbeat,
        Datagram::Control(Control::SetupAnnounce(_)) => Kind::Setup,
        Datagram::Control(Control::SetupAnswer(_)) => Kind::Answer,
        Datagram::Control(Control::PathHeartbeat(_)) => Kind::PathHeartbeat,
        _ => Kind::Other,
    }
}

/// Every frame of this namespace.
struct Wire {
    socket: OwnedFd,
    /// The Ethernet address of each link.
    links: [[u8; 6]; 2],
}

impl Wire {
    fn open() -> Self {
        let every = std::num::NonZeroU32::new(u32::from(3_u16.to_be())).unwrap();
        let socket = rustix::net::socket_with(
            AddressFamily::PACKET,
            SocketType::RAW,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            Some(Protocol::from_raw(every)),
        )
        .unwrap();
        let links = LINKS.map(|name| {
            let mut address = [0; 6];
            for (byte, hex) in address.iter_mut().zip(of_link(name, "address").split(':')) {
                *byte = u8::from_str_radix(hex, 16).unwrap();
            }
            address
        });
        Self { socket, links }
    }

    /// Adds what was sent to a group at `port` since the last call.
    fn read(&self, port: u16, into: &mut BTreeSet<Seen>) {
        self.each(port, |seen, _| {
            let _ = into.insert(seen);
        });
    }

    /// Gives what was sent to a group at `port` since the last call, with its
    /// payload, to `each`.
    fn each(&self, port: u16, mut each: impl FnMut(Seen, &[u8])) {
        let mut frame = [0_u8; 2048];
        loop {
            let len = match rustix::net::recv(&self.socket, &mut frame, RecvFlags::empty()) {
                Ok((len, _)) => len,
                Err(Errno::AGAIN) => return,
                Err(Errno::INTR) => continue,
                Err(error) => panic!("the packet socket: {error}"),
            };
            if let Some((mac, source, ttl, payload)) = to_a_group(&frame[..len], port) {
                let link = self.links.iter().position(|link| *link == mac);
                let link = link.map_or("another link", |at| LINKS[at]);
                each((link, source, ttl), payload);
            }
        }
    }
}

/// The Ethernet source, the source, the TTL and the payload of `frame`, if it is
/// UDP to a group at `port`. Neither IP header has options here.
fn to_a_group(frame: &[u8], port: u16) -> Option<([u8; 6], IpAddr, u8, &[u8])> {
    let mac = frame.get(6..12)?.try_into().ok()?;
    let packet = frame.get(14..)?;
    let (source, group, ttl, protocol, udp) = match frame.get(12..14)? {
        [0x08, 0x00] => {
            let at = |from: usize| -> Option<IpAddr> {
                let bytes: [u8; 4] = packet.get(from..from + 4)?.try_into().ok()?;
                Some(Ipv4Addr::from(bytes).into())
            };
            (at(12)?, at(16)?, packet[8], packet[9], packet.get(20..)?)
        }
        [0x86, 0xdd] => {
            let at = |from: usize| -> Option<IpAddr> {
                let bytes: [u8; 16] = packet.get(from..from + 16)?.try_into().ok()?;
                Some(Ipv6Addr::from(bytes).into())
            };
            (at(8)?, at(24)?, packet[7], packet[6], packet.get(40..)?)
        }
        _ => return None,
    };
    let to: [u8; 2] = udp.get(2..4)?.try_into().ok()?;
    // A short frame has padding after the datagram.
    let length: [u8; 2] = udp.get(4..6)?.try_into().ok()?;
    let payload = udp.get(8..usize::from(u16::from_be_bytes(length)))?;
    (protocol == 17 && group.is_multicast() && u16::from_be_bytes(to) == port)
        .then_some((mac, source, ttl, payload))
}

/// What the publications of `uris`, streams 10 and up of one driver, send to groups
/// at `port` until all of `expected` was seen, and a while longer.
fn assert_sent(uris: &[String], port: u16, expected: &[Seen]) {
    let wire = Wire::open();
    let mut a = driver(ThreadingMode::Shared);
    for (stream, uri) in (10..).zip(uris) {
        let _ = a
            .add_network_publication(aggregate(stream, 3, 1), &udp(uri))
            .unwrap();
    }
    let expected: BTreeSet<Seen> = expected.iter().copied().collect();
    let (mut found, mut since) = (BTreeSet::new(), None);
    let began = Instant::now();
    while since.is_none_or(|since: Instant| since.elapsed() < SETTLE) {
        let _ = a.do_work().unwrap();
        wire.read(port, &mut found);
        if since.is_none() && found.is_superset(&expected) {
            since = Some(Instant::now());
        }
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "{uris:?}: {found:?}, not {expected:?}"
        );
        std::thread::sleep(Duration::from_micros(200));
    }
    assert_eq!(found, expected, "{uris:?}");
}

/// Two publications of one driver to one group, each over its own interface, leave
/// there with its address and its TTL, whichever interface the routing table
/// prefers.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_a_group_is_sent_over_the_named_interface() {
    require_net();
    for table in LINKS {
        ip(&format!("route replace 239.255.82.1/32 dev {table}"));
        let v6 = format!("multicast ff15::8:2/128 dev {table} table local");
        ip(&format!("-6 route add {v6}"));
        for (group, [first, second]) in [
            ("239.255.82.1", ["10.81.0.1", "10.82.0.1"]),
            ("[ff15::8:2]", ["fd81::1", "fd82::1"]),
        ] {
            let port = free_port();
            let uri = |rest: String| format!("karyos:udp?group={group}:{port}|interface={rest}");
            assert_sent(
                &[uri(first.to_owned()), uri(format!("{second}|ttl=5"))],
                port,
                &[seen(0, first, 1), seen(1, second, 5)],
            );
        }
        ip(&format!("-6 route del {v6}"));
    }
    ip("route del 239.255.82.1/32");
}

/// Two interfaces in one subnet: the one that has the address is used, not the first
/// one of the subnet.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_a_group_is_sent_by_the_owner_of_the_address() {
    require_net();
    for (link, address) in LINKS.iter().zip(["10.83.0.1", "10.83.0.2"]) {
        ip(&format!("addr add {address}/24 dev {link}"));
    }
    let port = free_port();
    let uri = |address| format!("karyos:udp?group=239.255.82.2:{port}|interface={address}");
    assert_sent(
        &[uri("10.83.0.1"), uri("10.83.0.2")],
        port,
        &[seen(0, "10.83.0.1", 1), seen(1, "10.83.0.2", 1)],
    );
    // So they can be the paths of one channel.
    let port = free_port();
    assert_sent(
        &[format!(
            "karyos:udp?group=239.255.82.2:{port}|paths=10.83.0.1;10.83.0.2"
        )],
        port,
        &[seen(0, "10.83.0.1", 1), seen(1, "10.83.0.2", 1)],
    );
    for (link, address) in LINKS.iter().zip(["10.83.0.1", "10.83.0.2"]) {
        ip(&format!("addr del {address}/24 dev {link}"));
    }
}

/// The scope ID of a group names the interface: it makes a link-local `interface`
/// work, chooses alone where there is no `interface`, and is refused at the add if
/// it names another one.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_a_scope_names_the_interface() {
    require_net();
    let scopes = LINKS.map(|name| of_link(name, "ifindex"));
    let table = std::fs::read_to_string("/proc/net/if_inet6").unwrap();
    let hex = table
        .lines()
        .find(|line| line.starts_with("fe80") && line.trim_end().ends_with(LINKS[1]))
        .unwrap();
    let local = Ipv6Addr::from(u128::from_str_radix(&hex[..32], 16).unwrap()).to_string();
    let port = free_port();
    let group = |group: &str, scope: &str| format!("karyos:udp?group=[{group}%{scope}]:{port}");
    assert_sent(
        &[format!(
            "{}|interface={local}",
            group("ff12::8:2", &scopes[1])
        )],
        port,
        &[seen(1, &local, 1)],
    );
    assert_sent(
        &[format!(
            "{}|interface=fd82::1",
            group("ff15::8:2", &scopes[1])
        )],
        port,
        &[seen(1, "fd82::1", 1)],
    );
    for (at, scope) in scopes.iter().enumerate() {
        let wire = Wire::open();
        let mut a = driver(ThreadingMode::Shared);
        let _ = a
            .add_network_publication(aggregate(10, 3, 1), &udp(&group("ff15::8:2", scope)))
            .unwrap();
        let mut found = BTreeSet::new();
        pump(&mut [&mut a], |_| {
            wire.read(port, &mut found);
            !found.is_empty()
        });
        // The kernel chooses the source address.
        assert!(
            found.iter().all(|(link, ..)| *link == LINKS[at]),
            "{found:?}"
        );
    }
    let mut a = driver(ThreadingMode::Shared);
    let other = format!("{}|interface=fd81::1", group("ff15::8:2", &scopes[1]));
    let refused = a.add_network_publication(aggregate(10, 3, 1), &udp(&other));
    assert_eq!(
        refused.err(),
        Some(DriverError::GroupTxUnsupported {
            field: "group_tx.interface"
        })
    );
}

/// All that a publication sends to its group in a session leaves in the same way:
/// SETUPs, their answers, data, heartbeats and repairs, over each of its paths. Each
/// kind has to be seen there, so none can hide behind another.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_a_whole_session_is_sent_as_asked() {
    require_net();
    for (named, expected) in [
        ("interface=10.82.0.1", vec![seen(1, "10.82.0.1", 3)]),
        (
            "paths=10.81.0.1;10.82.0.1",
            vec![seen(0, "10.81.0.1", 3), seen(1, "10.82.0.1", 3)],
        ),
    ] {
        let port = free_port();
        let channel = udp(&format!(
            "karyos:udp?group=239.255.82.3:{port}|{named}|ttl=3"
        ));
        let wire = Wire::open();
        let (mut found, mut before) = (BTreeSet::new(), BTreeSet::new());
        let mut read_wire = |found: &mut BTreeSet<(Seen, Kind)>| {
            wire.each(port, |seen, payload| {
                let _ = found.insert((seen, kind_of(payload, seen.0, &mut before)));
            });
        };
        let kinds = [
            Kind::Setup,
            Kind::Answer,
            Kind::Data,
            Kind::Repair,
            Kind::Heartbeat,
            Kind::PathHeartbeat,
        ];
        let expected: BTreeSet<(Seen, Kind)> = expected
            .into_iter()
            .flat_map(|seen| kinds.map(|kind| (seen, kind)))
            .collect();
        let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
        let _ = b.add_network_subscription(10, &channel).unwrap();
        let publication = a
            .add_network_publication(aggregate(10, 3, 1), &channel)
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            read_wire(&mut found);
            image = drivers[1].network_image(10, 3);
            image.is_some()
        });
        let mut reader = b
            .subscribe_aggregate(&image.unwrap(), Role::Required)
            .unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        // Lost on every path, so each has to be repaired.
        shared(&mut b).receiver.drop_data(&[1, 2, 3, 4]);
        let (mut sent, mut read) = (0, 0);
        pump(&mut [&mut a, &mut b], |_| {
            read_wire(&mut found);
            while sent < 32
                && matches!(
                    lane.offer(&[7u8; 1000]).unwrap(),
                    OfferOutcome::Accepted { .. }
                )
            {
                sent += 1;
            }
            let _ = reader.poll(|_, _, _| read += 1, BUDGET);
            read == 32
        });
        // Every kind, and then a while longer.
        let mut since = None;
        let began = Instant::now();
        pump(&mut [&mut a, &mut b], |_| {
            read_wire(&mut found);
            if since.is_none() && found.is_superset(&expected) {
                since = Some(Instant::now());
            }
            since.is_some_and(|since: Instant| since.elapsed() >= SETTLE)
                || began.elapsed() >= Duration::from_secs(5)
        });
        assert_eq!(found, expected, "{named}");
    }
}

/// `NetworkConfig::multicast_loopback` off: a publication leaves the host, and no
/// receiver on it gets anything, in another driver or in the same one.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_without_loopback_nothing_arrives_on_the_host() {
    require_net();
    for loopback in [true, false] {
        let port = free_port();
        let channel = udp(&format!(
            "karyos:udp?group=239.255.82.4:{port}|interface=10.81.0.1"
        ));
        let wire = Wire::open();
        let mut a = EmbeddedDriver::with_config(DriverConfig {
            network: Some(NetworkConfig {
                threading: ThreadingMode::Shared,
                multicast_loopback: loopback,
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        })
        .unwrap();
        let mut b = driver(ThreadingMode::Shared);
        for driver in [&mut a, &mut b] {
            let _ = driver.add_network_subscription(10, &channel).unwrap();
        }
        let _ = a
            .add_network_publication(aggregate(10, 3, 1), &channel)
            .unwrap();
        let mut found = BTreeSet::new();
        let began = Instant::now();
        pump(&mut [&mut a, &mut b], |drivers| {
            wire.read(port, &mut found);
            let images = drivers
                .iter()
                .filter(|driver| driver.network_image(10, 3).is_some())
                .count();
            assert!(loopback || images == 0, "an image without loopback");
            if loopback {
                images == 2
            } else {
                began.elapsed() >= Duration::from_secs(3)
            }
        });
        assert_eq!(found, BTreeSet::from([seen(0, "10.81.0.1", 1)]), "it left");
    }
}

/// The NAKs of two subscriptions leave to one control group with the TTL of each.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_naks_to_a_control_group_have_the_ttl_of_the_subscription() {
    require_net();
    let (port, control) = (free_port(), free_port());
    let channel = |ttl: u8| {
        udp(&format!(
            "karyos:udp?group=239.255.82.5:{port}|interface=10.82.0.1\
             |nak-control=239.255.82.6:{control}|ttl={ttl}"
        ))
    };
    let wire = Wire::open();
    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let mut publications = Vec::new();
    for (stream, ttl) in [(10, 2), (11, 5)] {
        let _ = b.add_network_subscription(stream, &channel(ttl)).unwrap();
        let added = a.add_network_publication(aggregate(stream, 3, 1), &channel(1));
        publications.push(added.unwrap());
    }
    assert_eq!(b.network_control_join_failures(), 0);
    pump(&mut [&mut a, &mut b], |drivers| {
        [10, 11]
            .iter()
            .all(|&stream| drivers[1].network_image(stream, 3).is_some())
    });
    // Nothing is repaired, so each stream asks again and again.
    shared(&mut b)
        .receiver
        .drop_data(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    shared(&mut a).sender.ignore_naks();
    let mut lanes: Vec<_> = publications
        .iter()
        .map(|publication| {
            a.publication(publication.lane(Lane::ZERO).unwrap())
                .unwrap()
        })
        .collect();
    let mut sent = [0; 2];
    let mut found = BTreeSet::new();
    pump(&mut [&mut a, &mut b], |_| {
        for (lane, sent) in lanes.iter_mut().zip(&mut sent) {
            while *sent < 8
                && matches!(
                    lane.offer(&[7u8; 1000]).unwrap(),
                    OfferOutcome::Accepted { .. }
                )
            {
                *sent += 1;
            }
        }
        wire.read(control, &mut found);
        found.len() >= 2
    });
    let expected = BTreeSet::from([seen(1, "10.82.0.1", 2), seen(1, "10.82.0.1", 5)]);
    assert_eq!(found, expected);
}

/// `NetworkConfig::multicast_loopback` off at a subscriber: its NAKs leave to the
/// control group, and another receiver on the host does not see them.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_without_loopback_a_nak_is_not_seen_on_the_host() {
    require_net();
    for loopback in [true, false] {
        let (port, control) = (free_port(), free_port());
        let channel = udp(&format!(
            "karyos:udp?group=239.255.82.7:{port}|interface=10.82.0.1\
             |nak-control=239.255.82.8:{control}"
        ));
        let wire = Wire::open();
        let (mut a, mut c) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
        let mut b = EmbeddedDriver::with_config(DriverConfig {
            network: Some(NetworkConfig {
                threading: ThreadingMode::Shared,
                multicast_loopback: loopback,
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        })
        .unwrap();
        for subscriber in [&mut b, &mut c] {
            let _ = subscriber.add_network_subscription(10, &channel).unwrap();
            assert_eq!(subscriber.network_control_join_failures(), 0);
        }
        let publication = a
            .add_network_publication(aggregate(10, 3, 1), &channel)
            .unwrap();
        pump(&mut [&mut a, &mut b, &mut c], |drivers| {
            drivers[1].network_image(10, 3).is_some() && drivers[2].network_image(10, 3).is_some()
        });
        // Only `b` loses data, and nothing is repaired, so it asks again and again.
        shared(&mut b).receiver.drop_data(&[1, 2, 3, 4]);
        shared(&mut a).sender.ignore_naks();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        let seen_by = |driver: &EmbeddedDriver| {
            let net = driver.net.as_ref().unwrap();
            net.receiver_counters().unwrap().group_naks
        };
        let (mut sent, mut found, mut since) = (0, BTreeSet::new(), None);
        pump(&mut [&mut a, &mut b, &mut c], |drivers| {
            while sent < 8
                && matches!(
                    lane.offer(&[7u8; 1000]).unwrap(),
                    OfferOutcome::Accepted { .. }
                )
            {
                sent += 1;
            }
            wire.read(control, &mut found);
            if since.is_none() && !found.is_empty() {
                since = Some(Instant::now());
            }
            let seen = seen_by(&*drivers[2]);
            assert!(loopback || seen == 0, "a NAK without loopback");
            if loopback {
                seen >= 1 && since.is_some()
            } else {
                since.is_some_and(|since: Instant| since.elapsed() >= SETTLE)
            }
        });
        assert_eq!(found, BTreeSet::from([seen(1, "10.82.0.1", 1)]), "it left");
    }
}

/// Adds `address` to `g0`, whose own is another one, or takes it away.
fn on_g0(what: &str, address: &str) {
    ip(&format!("addr {what} {address}/32 dev g0"));
}

const PATHS: &str = "paths=10.81.0.1;10.82.0.1";

/// Both interfaces have the address of the second path, and the sockets take the one
/// of the first path for it: one physical path would count twice. The channel is
/// refused, for a publication and for a subscription, also where the routes name
/// two interfaces. So is one whose second path would share an endpoint that was
/// opened there and stays when the address has gone.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_paths_on_one_interface_are_refused() {
    require_net();
    let group = "karyos:udp?group=239.255.82.5";
    let port = free_port();
    let channel = udp(&format!("{group}:{port}|{PATHS}"));
    let mut a = driver(ThreadingMode::Shared);
    on_g0("add", "10.82.0.1");
    let refused = |added: Option<DriverError>, a: &EmbeddedDriver, count: u64| {
        assert_eq!(added, Some(DriverError::UnsupportedChannel), "{count}");
        assert_eq!(a.network_path_counters(), (count, 0));
    };
    let added = a.add_network_publication(aggregate(10, 3, 1), &channel);
    refused(added.err(), &a, 1);
    let added = a.add_network_subscription(10, &channel);
    refused(added.err(), &a, 2);

    let one = udp(&format!("{group}:{port}|interface=10.82.0.1"));
    let single = a
        .add_network_publication(aggregate(11, 3, 1), &one)
        .unwrap();
    on_g0("del", "10.82.0.1");
    let added = a.add_network_publication(aggregate(10, 3, 1), &channel);
    refused(added.err(), &a, 3);
    a.remove_aggregate(&single).unwrap();
    pump(&mut [&mut a], |drivers| {
        drivers[0].net.as_ref().unwrap().send_endpoints() == 0
    });
    let _ = a
        .add_network_publication(aggregate(10, 3, 1), &channel)
        .unwrap();
    let _ = a.add_network_subscription(10, &channel).unwrap();
    assert_eq!(a.network_path_counters(), (3, 0));
}

/// The interface of an address is the one that has it and not the one that the
/// routes name (karyos#1710), for paths to a group and for the priority that etf
/// publications on one interface cannot share. `m0` and `m1` are in one subnet. The
/// second address of `g0` is in the subnet of `g1`, then under another route to `g1`.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_an_address_is_on_its_interface_and_not_on_that_of_its_route() {
    use crate::error::TimedNetworkUnsupported::EtfPriorityShared;
    use karyos_client::schedule::{ScheduleOptions, TimedRoute};
    use karyos_protocol::channel::{EtfDeclaration, Interface};

    require_net();
    ip("route add 192.0.2.0/24 dev g1");
    let two = |first: &str, second: &str| {
        let port = free_port();
        let mut a = driver(ThreadingMode::Shared);
        let paths = udp(&format!(
            "karyos:udp?group=239.255.82.7:{port}|paths={first};{second}"
        ));
        let to_group = a.add_network_publication(aggregate(10, 3, 1), &paths);
        let [one, other] = [first, second].map(|address: &str| {
            let channel = UdpConfig {
                interface: Some(Interface::Address(address.parse().unwrap())),
                etf: Some(EtfDeclaration {
                    priority: 3,
                    delta: Duration::from_micros(100),
                }),
                ..udp(&format!("karyos:udp?endpoint=10.82.0.9:{port}"))
            };
            let mut config = aggregate(if address == first { 11 } else { 12 }, 3, 1);
            config.stream.buffer.schedule_capacity = 4;
            let options =
                ScheduleOptions::default().with_route(TimedRoute::Etf { advance: 500_000 });
            a.add_timed_network_publication(config, &channel, None, options)
        });
        let _ = one.unwrap();
        (to_group.err(), other.err())
    };
    assert_eq!(two("10.78.0.1", "10.78.0.2"), (None, None));
    let together = (
        Some(DriverError::UnsupportedChannel),
        Some(DriverError::TimedNetworkUnsupported {
            reason: EtfPriorityShared,
        }),
    );
    for address in ["10.82.0.5", "192.0.2.5"] {
        on_g0("add", address);
        assert_eq!(two("10.81.0.1", address), together, "{address}");
        on_g0("del", address);
    }
    ip("route del 192.0.2.0/24 dev g1");
}

/// The interface of the first path gets the address of the second too, and the
/// sockets of the second path take it there once they are reset (karyos#1711).
/// The paths stay and both send over that interface; the error log and the gauge show
/// it, for a publication and a subscription, and not for a publication with that path
/// alone. Once the address is only where it was, another reset ends it.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_paths_that_meet_after_a_reset_stay_and_are_reported() {
    use super::{cells, paths_after_reset::records};
    use crate::capabilities::NOT_APART_LABEL;

    require_net();
    let group = "karyos:udp?group=239.255.82.9";
    let port = free_port();
    let channel = udp(&format!("{group}:{port}|{PATHS}"));
    let mut a = driver(ThreadingMode::Shared);
    let _ = a.add_network_subscription(10, &channel).unwrap();
    let _ = a
        .add_network_publication(aggregate(10, 3, 1), &channel)
        .unwrap();
    // At a port of its own, so that the wire tells the two publications apart.
    let other = free_port();
    let one = udp(&format!("{group}:{other}|interface=10.82.0.1"));
    let _ = a
        .add_network_publication(aggregate(11, 3, 1), &one)
        .unwrap();
    let net = a.net.as_ref().unwrap();
    let second = [
        net.publications[0].later[0].unwrap(),
        net.subscriptions[0].later[0].unwrap(),
    ];
    assert_eq!(net.publications[1].endpoint, second[0], "shared");
    let active = |a: &EmbeddedDriver| {
        let net = a.net.as_ref().unwrap();
        second.iter().all(|path| net.endpoints.is_active(*path))
    };
    pump(&mut [&mut a], |drivers| active(drivers[0]));
    let not_apart = |a: &EmbeddedDriver| cells(a, NOT_APART_LABEL)[0].0;
    assert_eq!((not_apart(&a), records(&a).len()), (0, 0));

    let wire = Wire::open();
    for (link, expected) in [(0, 2), (1, 0)] {
        on_g0(if link == 0 { "add" } else { "del" }, "10.82.0.1");
        let reopened = a.net.as_ref().unwrap().reopened();
        let (endpoints, links) = a.net.as_mut().unwrap().endpoints_mut();
        for path in second {
            endpoints.reset(links, path).unwrap();
        }
        pump(&mut [&mut a], |drivers| {
            active(drivers[0]) && drivers[0].net.as_ref().unwrap().reopened() == reopened + 2
        });
        // What was sent before the reset.
        wire.read(port, &mut BTreeSet::new());
        let both = BTreeSet::from([seen(0, "10.81.0.1", 1), seen(link, "10.82.0.1", 1)]);
        let mut found = BTreeSet::new();
        pump(&mut [&mut a], |_| {
            wire.read(port, &mut found);
            found.is_superset(&both)
        });
        assert_eq!(found, both);
        assert_eq!(not_apart(&a), expected);
        let messages: Vec<_> = records(&a).into_iter().map(|(.., text)| text).collect();
        assert_eq!(messages.len(), 2, "{messages:?}");
        let index = of_link("g0", "ifindex");
        for (message, kind) in messages.iter().zip(["publication", "subscription"]) {
            let paths = format!("paths 10.81.0.1 and 10.82.0.1 share interface {index}:");
            assert!(
                message.starts_with(kind) && message.contains(&paths),
                "{message}"
            );
        }
    }
}
