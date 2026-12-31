// SPDX-License-Identifier: Apache-2.0

//! The section 12 rows the standard Linux container cannot run (karyos#179,
//! decision O-7): multicast between interfaces, the `sendmmsg` probes under
//! seccomp, the path MTU of a 1280 byte link and an MTU shrink, and a real
//! `EAGAIN` from a small `SO_SNDBUF`. Each test is `#[ignore]`d, so the
//! standard gate lists it as ignored rather than passing it, and fails when
//! run outside `scripts/privileged-test.sh`, which builds the links below
//! in a container with `NET_ADMIN` and `SYS_ADMIN` and sets the variable
//! each test checks once its environment is in place.
//!
//! The links, all built by the script:
//! - `m0` 10.78.0.1/24 and `m1` 10.78.0.2/24: a veth pair, both ends in the
//!   test's namespace (`accept_local` on, `rp_filter` off), for multicast
//!   between interfaces.
//! - `v0` 10.77.0.1/24 to `v1` 10.77.0.2/24 in the namespace `peer`: the
//!   IPv4 link whose MTU the shrink test lowers.
//! - `p0` fd78::1/64 to `p1` fd78::2/64 in `peer`, MTU 1280.
//! - `s0` 10.79.0.1/24 to `s1` 10.79.0.2/24 in `peer`, behind a `tbf`
//!   qdisc of 100 kbit/s, so a burst outruns the link.
//! - `g0` 10.81.0.1/24, fd81::1/64, MTU 1400, and `g1` 10.82.0.1/24,
//!   fd82::1/64, MTU 1520: two interfaces for the route MTU of a group.

use std::num::NonZeroU32;

use super::*;
use crate::backend::SendError;
use crate::backend::driver::GroupTx;

/// The variable `scripts/privileged-test.sh` sets once the links exist.
const NET_GATE: &str = "KARYOS_PRIVILEGED_NET";
/// The variable naming the seccomp profile the script ran the test under.
const SECCOMP_GATE: &str = "KARYOS_PRIVILEGED_SECCOMP";

/// `ENOSYS` and `EPERM` as the seccomp profiles return them.
const ENOSYS: i32 = 38;
const EPERM: i32 = 1;

/// Fails a run outside the privileged gate's network setup.
fn require_net() {
    assert_eq!(
        std::env::var(NET_GATE).as_deref(),
        Ok("1"),
        "run through scripts/privileged-test.sh (the namespace links)"
    );
}

/// Fails a run outside the privileged gate's seccomp profile `profile`.
fn require_seccomp(profile: &str) {
    assert_eq!(
        std::env::var(SECCOMP_GATE).as_deref(),
        Ok(profile),
        "run through scripts/privileged-test.sh (the {profile} seccomp profile)"
    );
}

/// The index of the interface `name`.
fn ifindex(name: &str) -> u32 {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Runs `ip` with `args`, which must succeed.
fn ip(args: &[&str]) {
    let status = std::process::Command::new("ip")
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "ip {args:?}: {status}");
}

/// [`os_config`] for datagrams of 1,408 bytes and batches of 64.
fn large_config(local: SocketAddr) -> SocketsConfig {
    let mut config = os_config(local);
    config.max_datagram = nz(1408);
    config.tx_slots = nz(64);
    config.max_batch = nz(64);
    config
}

/// Flushes `queue` without committing anything; returns the report.
fn flush_only(node: &mut Node, queue: TxQueueId) -> (FlushOutcome, Vec<TxEntry>) {
    let mut report = TxReport::new();
    let outcome = node.tx.flush(
        FlushRequest {
            queue,
            max_datagrams: nz(64),
            max_bytes: u32::MAX,
        },
        &mut Gate::default(),
        &mut report,
    );
    (outcome, drain(&mut report))
}

/// Commits `bytes` on `queue` unless the queue or the pool is full;
/// returns whether it did.
fn commit_if_room(node: &mut Node, queue: TxQueueId, bytes: &[u8], token: u64) -> bool {
    let Ok(mut frame) = node.tx.claim_tx(queue, bytes.len()) else {
        return false;
    };
    frame.bytes_mut().copy_from_slice(bytes);
    frame
        .commit(Commit {
            len: bytes.len(),
            token: SenderToken::new(token),
            options: TxOptions::none(),
        })
        .unwrap();
    true
}

/// A multicast endpoint on `local`, joined to `group` on the interface
/// `index`, which also carries what it sends (`IP_MULTICAST_IF`).
fn joined(local: SocketAddr, group: Ipv4Addr, index: u32, loopback: bool) -> Node {
    let mut config = os_config(local);
    let mut multicast = MulticastConfig::new(IpAddr::V4(group), InterfaceSel::Index(index));
    multicast.loopback = loopback;
    config.multicast = Some(multicast);
    Node::open(&config)
}

/// Section 12, multicast between interfaces: a datagram to group A sent out
/// of `m0` arrives through the wire at `m1`. It reaches the receiver joined
/// to A on `m1`, not the receiver joined to A on `m0` (the sender's loop is
/// off and the kernel delivers to a membership on the arriving interface
/// only), and not the receiver bound to group B on `m1`.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_multicast_between_interfaces() {
    require_net();
    let group_a = Ipv4Addr::new(239, 255, 78, 1);
    let group_b = Ipv4Addr::new(239, 255, 78, 2);
    let (m0, m1) = (ifindex("m0"), ifindex("m1"));
    let mut on_m1 = joined(SocketAddr::from((group_a, 0)), group_a, m1, false);
    let port = on_m1.local.port();
    let mut on_m0 = joined(SocketAddr::from((group_a, port)), group_a, m0, false);
    let mut other_group = joined(SocketAddr::from((group_b, port)), group_b, m1, false);
    let mut sender = joined(
        SocketAddr::from((Ipv4Addr::new(10, 78, 0, 1), 0)),
        group_a,
        m0,
        false,
    );
    let queue = sender.queue_to(SocketAddr::from((group_a, port)));
    let (outcome, entries) = sender.send(queue, &[b"across", b"marker"]);
    assert_eq!(outcome.submitted, 2);
    assert!(all_submitted(&entries));

    let mut at_m1 = Recorder::default();
    receive(&mut on_m1.rx, &mut at_m1, 2);
    let received: Vec<&[u8]> = at_m1
        .datagrams
        .iter()
        .map(|(bytes, _)| bytes.as_slice())
        .collect();
    assert_eq!(received, [b"across".as_slice(), b"marker".as_slice()]);
    assert!(at_m1.drops.is_empty());
    assert_eq!(
        at_m1.datagrams[0].1,
        SocketAddr::from((Ipv4Addr::new(10, 78, 0, 1), sender.local.port()))
    );
    // Both datagrams were delivered at m1 before these polls, so nothing
    // still in flight could reach the other two receivers.
    for node in [&mut on_m0, &mut other_group] {
        let outcome = node
            .rx
            .poll_rx(config().rx_budget().unwrap(), &mut Recorder::default());
        assert_eq!((outcome.delivered, outcome.stop), (0, RxStop::WouldBlock));
    }
    finish([on_m1, on_m0, other_group, sender], None);
}

/// Section 12, path MTU: over the 1280 byte link `p0`, a route for
/// datagrams of 1,408 bytes is `PathTooSmall` (1,408 + 48 > 1,280), and a
/// route for 1,232 byte datagrams, which fit exactly, is `Active` with the
/// link's MTU.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_path_mtu_of_a_1280_byte_link() {
    require_net();
    let local = SocketAddr::from((std::net::Ipv6Addr::new(0xfd78, 0, 0, 0, 0, 0, 0, 1), 0));
    let peer = SocketAddr::from((std::net::Ipv6Addr::new(0xfd78, 0, 0, 0, 0, 0, 0, 2), 9));
    let mut node = Node::open(&large_config(local));
    assert_eq!(
        node.tx.add_route(peer),
        Err(RouteError::PathTooSmall {
            datagram: 1408,
            overhead: 48,
            route_mtu: 1280,
        })
    );
    node.shutdown();
    let mut fitting = large_config(local);
    fitting.max_datagram = nz(1232);
    let mut node = Node::open(&fitting);
    let route = node.tx.add_route(peer).unwrap();
    assert_eq!(
        node.tx.route_info(route).unwrap(),
        RouteInfo {
            route_mtu: Some(1280),
            path_mtu: CapabilityState::Active,
        }
    );
    node.shutdown();
}

/// One of the two links for the route MTU of a group.
struct GroupLink {
    name: &'static str,
    mtu: u16,
    v4: Ipv4Addr,
    v6: std::net::Ipv6Addr,
}

const GROUP_LINKS: [GroupLink; 2] = [
    GroupLink {
        name: "g0",
        mtu: 1400,
        v4: Ipv4Addr::new(10, 81, 0, 1),
        v6: std::net::Ipv6Addr::new(0xfd81, 0, 0, 0, 0, 0, 0, 1),
    },
    GroupLink {
        name: "g1",
        mtu: 1520,
        v4: Ipv4Addr::new(10, 82, 0, 1),
        v6: std::net::Ipv6Addr::new(0xfd82, 0, 0, 0, 0, 0, 0, 1),
    },
];

/// The bytes that the other end of `link` received.
fn received(link: &GroupLink) -> u64 {
    let path = format!("/sys/class/net/{}p/statistics/rx_bytes", link.name);
    std::fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The route of an endpoint on `local` to `to` has the MTU of `by`: a datagram
/// that fills it is accepted and leaves, and one of a byte more is
/// `PathTooSmall`. The send is the control: the kernel refuses a datagram that
/// is too large for the interface it really uses, and for a group the other end of
/// `by` counts it. A unicast one waits there for a neighbour that nobody answers
/// for.
fn assert_route_mtu(
    local: IpAddr,
    interface: Option<InterfaceSel>,
    to: SocketAddr,
    by: &GroupLink,
    case: &str,
) {
    let mtu = by.mtu;
    let overhead: u16 = if to.is_ipv4() { 28 } else { 48 };
    let open = |max_datagram: u16| {
        let mut config = os_config(SocketAddr::new(local, 0));
        config.max_datagram = nz(max_datagram);
        config.multicast = interface.map(|interface| {
            let group: IpAddr = if to.is_ipv4() {
                IpAddr::V4(GROUP_V4)
            } else {
                IpAddr::V6(GROUP_V6)
            };
            MulticastConfig::new(group, interface)
        });
        if interface.is_none() {
            config.group_tx = Some(GroupTx::new());
        }
        Node::open(&config)
    };
    let mut fitting = open(mtu - overhead);
    let route = fitting.tx.add_route(to);
    let route = route.unwrap_or_else(|error| panic!("{case}: {error:?}"));
    assert_eq!(
        fitting.tx.route_info(route).unwrap(),
        RouteInfo {
            route_mtu: Some(u32::from(mtu)),
            path_mtu: CapabilityState::Active,
        },
        "{case}"
    );
    let queue = fitting.queue_to(to);
    let before = GROUP_LINKS.each_ref().map(received);
    let (outcome, entries) = fitting.send(queue, &[&vec![5_u8; usize::from(mtu - overhead)]]);
    assert_eq!(outcome.submitted, 1, "{case}: {outcome:?}");
    assert!(all_submitted(&entries), "{case}");
    if to.ip().is_multicast() {
        // By bytes, so the few small datagrams that the kernel sends by itself
        // are not taken for this one.
        let deadline = Instant::now() + PATIENCE;
        let carried = |at: usize| received(&GROUP_LINKS[at]) - before[at] >= u64::from(mtu);
        while !carried(0) && !carried(1) {
            assert!(Instant::now() < deadline, "{case}: no link carried it");
            std::thread::yield_now();
        }
        for (at, link) in GROUP_LINKS.iter().enumerate() {
            assert_eq!(carried(at), link.name == by.name, "{case}: {}", link.name);
        }
    }
    fitting.shutdown();

    let mut large = open(mtu - overhead + 1);
    assert_eq!(
        large.tx.add_route(to),
        Err(RouteError::PathTooSmall {
            datagram: mtu - overhead + 1,
            overhead,
            route_mtu: u32::from(mtu),
        }),
        "{case}"
    );
    large.shutdown();
}

const GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 81, 1);
const GROUP_V6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, 8, 1);

/// karyos#1706: the route MTU of an IPv4 group is that of the interface which
/// carries the endpoint's datagrams, whichever one the routing table prefers.
/// The endpoint names it by index or by address when it joins, and without a
/// join by the address it is bound to, as a publication of the driver does. A
/// unicast route of the same endpoint is measured by its own destination.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_route_mtu_of_an_ipv4_group() {
    require_net();
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let to = SocketAddr::from((GROUP_V4, 9));
    for table in &GROUP_LINKS {
        ip(&["route", "replace", "239.255.81.1/32", "dev", table.name]);
        for link in &GROUP_LINKS {
            let case = |how| format!("table {}, group on {}, {how}", table.name, link.name);
            let index = Some(InterfaceSel::Index(ifindex(link.name)));
            let address = Some(InterfaceSel::Address(link.v4));
            assert_route_mtu(any, index, to, link, &case("index"));
            assert_route_mtu(any, address, to, link, &case("address"));
            assert_route_mtu(link.v4.into(), None, to, link, &case("bound"));
            // Nothing names an interface: the table decides, as for the send.
            assert_route_mtu(any, None, to, table, &case("none"));
            for peer in &GROUP_LINKS {
                let [a, b, c, _] = peer.v4.octets();
                let to = SocketAddr::from((Ipv4Addr::new(a, b, c, 9), 9));
                assert_route_mtu(any, index, to, peer, &case("unicast"));
            }
        }
    }
    ip(&["route", "del", "239.255.81.1/32"]);
}

/// karyos#1706 for IPv6. Here the kernel does not choose by the bound address, so
/// the endpoint sets `IPV6_MULTICAST_IF` itself (karyos#1708), for the send and so
/// for the measured MTU. With the unspecified address the table decides.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_route_mtu_of_an_ipv6_group() {
    require_net();
    let any = IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
    let to = SocketAddr::from((GROUP_V6, 9));
    for table in &GROUP_LINKS {
        let route = [
            "multicast",
            "ff15::8:1/128",
            "dev",
            table.name,
            "table",
            "local",
        ];
        ip(&[["-6", "route", "add"].as_slice(), &route].concat());
        for link in &GROUP_LINKS {
            let case = |how| format!("table {}, group on {}, {how}", table.name, link.name);
            let index = Some(InterfaceSel::Index(ifindex(link.name)));
            assert_route_mtu(any, index, to, link, &case("index"));
            assert_route_mtu(link.v6.into(), index, to, link, &case("bound, index"));
            assert_route_mtu(link.v6.into(), None, to, link, &case("bound"));
            assert_route_mtu(any, None, to, table, &case("none"));
            for peer in &GROUP_LINKS {
                let mut octets = peer.v6.octets();
                octets[15] = 9;
                let to = SocketAddr::from((octets, 9));
                assert_route_mtu(any, index, to, peer, &case("unicast"));
            }
        }
        ip(&[["-6", "route", "del"].as_slice(), &route].concat());
    }
}

/// ADR-0150: the interface of a sender to groups stays for its epoch, also when its
/// address moves to another interface, and a reopen finds the address there.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_group_tx_keeps_its_interface_for_the_epoch() {
    require_net();
    let [first, second] = &GROUP_LINKS;
    let v6 = std::net::Ipv6Addr::new(0xfd84, 0, 0, 0, 0, 0, 0, 1);
    for (local, address, group) in [
        (
            IpAddr::from([10, 84, 0, 1]),
            "10.84.0.1/24",
            IpAddr::V4(GROUP_V4),
        ),
        (IpAddr::V6(v6), "fd84::1/64", IpAddr::V6(GROUP_V6)),
    ] {
        let nodad: &[&str] = if local.is_ipv6() { &["nodad"] } else { &[] };
        let to = SocketAddr::new(group, 9);
        ip(&[&["addr", "add", address, "dev", first.name], nodad].concat());
        let mut config = os_config(SocketAddr::new(local, 0));
        config.max_datagram = nz(1200);
        config.group_tx = Some(GroupTx::new());
        let mut node = Node::open(&config);
        let queue = node.queue_to(to);
        let datagram = [7_u8; 1200];
        let before = received(first);
        let (outcome, _) = node.send(queue, &[&datagram]);
        assert_eq!(outcome.submitted, 1, "{local}: {outcome:?}");
        wait_for(first, before);

        ip(&["addr", "del", address, "dev", first.name]);
        let idle = received(second);
        // Whether the kernel still sends without the address is its business.
        let (outcome, _) = node.send(queue, &[&datagram]);
        std::thread::sleep(Duration::from_millis(200));
        assert!(received(second) - idle < 1200, "{local}: {outcome:?}");
        ip(&[&["addr", "add", address, "dev", second.name], nodad].concat());
        let idle = received(second);
        let _ = node.tx.retry_queue(queue);
        let (outcome, _) = node.send(queue, &[&datagram]);
        std::thread::sleep(Duration::from_millis(200));
        assert!(received(second) - idle < 1200, "{local}: {outcome:?}");

        config.local = node.local;
        let mut endpoint = SocketsEndpoint::join(node.tx, node.rx).unwrap();
        let _ = reset_all(&mut endpoint);
        let local = endpoint.reopen(&config).unwrap().local;
        let (tx, rx) = endpoint.split().unwrap();
        let mut node = Node { tx, rx, local };
        let queue = node.queue_to(to);
        let before = received(second);
        let (outcome, _) = node.send(queue, &[&datagram]);
        assert_eq!(outcome.submitted, 1, "{local}: {outcome:?}");
        wait_for(second, before);
        node.shutdown();
        ip(&["addr", "del", address, "dev", second.name]);
    }
}

/// A sender to groups on `local` with datagrams of up to 1,200 bytes.
fn group_sender(local: Ipv4Addr) -> SocketsConfig {
    let mut config = os_config(SocketAddr::from((local, 0)));
    config.max_datagram = nz(1200);
    config.group_tx = Some(GroupTx::new());
    config
}

/// The measured MTU of a new route of `node` to the group is that of the one link
/// of `links` which then carries a datagram; returns its place.
fn sends_as_measured(node: &mut Node, links: &[GroupLink], case: &str) -> usize {
    let to = SocketAddr::from((GROUP_V4, 9));
    let route = node.tx.add_route(to).unwrap();
    let mtu = node.tx.route_info(route).unwrap().route_mtu;
    let queue = node.queue_to(to);
    let before: Vec<u64> = links.iter().map(received).collect();
    let (outcome, _) = node.send(queue, &[&[7_u8; 1200]]);
    assert_eq!(outcome.submitted, 1, "{case}: {outcome:?}");
    std::thread::sleep(Duration::from_millis(200));
    let carried: Vec<usize> = (0..links.len())
        .filter(|&at| received(&links[at]) - before[at] >= 1200)
        .collect();
    assert_eq!(carried.len(), 1, "{case}: {carried:?}");
    assert_eq!(mtu, Some(u32::from(links[carried[0]].mtu)), "{case}");
    carried[0]
}

/// ADR-0150: an address that a local route covers and that no interface has can be
/// bound, and `IP_MULTICAST_IF` by address takes it. The open refuses it by name,
/// until an interface has it.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_group_tx_needs_an_interface_with_the_address() {
    require_net();
    let config = group_sender(Ipv4Addr::new(10, 86, 0, 1));
    ip(&["route", "add", "local", "10.86.0.1", "dev", "lo"]);
    let mut plain = config;
    plain.group_tx = None;
    Node::open(&plain).shutdown();
    assert_eq!(
        crate::sockets::linux::LinuxSocket::new().open(&config),
        Err(OpenError::InvalidConfig {
            field: "group_tx.interface",
            value: 0,
        })
    );
    ip(&["addr", "add", "10.86.0.1/24", "dev", "g1"]);
    let mut node = Node::open(&config);
    assert_eq!(sends_as_measured(&mut node, &GROUP_LINKS, "assigned"), 1);
    node.shutdown();
    ip(&["addr", "del", "10.86.0.1/24", "dev", "g1"]);
    ip(&["route", "del", "local", "10.86.0.1", "dev", "lo"]);
}

/// The MTU of a group is measured on the interface that sends, also when a second
/// interface gets the same address in the epoch, and again after a reset.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_group_tx_measures_the_interface_it_sends_over() {
    require_net();
    let [g0, g1] = GROUP_LINKS.each_ref().map(|link| link.name);
    let address = "10.85.0.1/24";
    for (at, first, second) in [(0, g0, g1), (1, g1, g0)] {
        ip(&["addr", "add", address, "dev", first]);
        let mut config = group_sender(Ipv4Addr::new(10, 85, 0, 1));
        let mut node = Node::open(&config);
        ip(&["addr", "add", address, "dev", second]);
        assert_eq!(sends_as_measured(&mut node, &GROUP_LINKS, first), at);

        config.local = node.local;
        let mut endpoint = SocketsEndpoint::join(node.tx, node.rx).unwrap();
        let _ = reset_all(&mut endpoint);
        let local = endpoint.reopen(&config).unwrap().local;
        let (tx, rx) = endpoint.split().unwrap();
        let mut node = Node { tx, rx, local };
        // Either one: the contract does not say which.
        let _ = sends_as_measured(&mut node, &GROUP_LINKS, "after a reset");
        node.shutdown();
        ip(&["addr", "del", address, "dev", first]);
        ip(&["addr", "del", address, "dev", second]);
    }
}

/// Of two interfaces with the address, the first of which is down, the sender takes
/// the one that is up.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_group_tx_takes_an_interface_that_is_up() {
    require_net();
    let address = Ipv4Addr::new(10, 87, 0, 1);
    for name in ["h0", "h1"] {
        let peer = format!("{name}p");
        ip(&["link", "add", name, "type", "veth", "peer", "name", &peer]);
        ip(&["addr", "add", "10.87.0.1/24", "dev", name]);
    }
    ip(&["link", "set", "h1", "up"]);
    ip(&["link", "set", "h1p", "up"]);
    let owners = crate::netlink::inet_owners(address).unwrap();
    assert_eq!(owners, [ifindex("h0"), ifindex("h1")], "the first is down");
    let links = [GroupLink {
        name: "h1",
        mtu: 1500,
        v4: address,
        v6: std::net::Ipv6Addr::UNSPECIFIED,
    }];
    let mut node = Node::open(&group_sender(address));
    assert_eq!(sends_as_measured(&mut node, &links, "one is down"), 0);
    node.shutdown();
    for name in ["h0", "h1"] {
        ip(&["link", "del", name]);
    }
}

/// A wildcard endpoint that joins `group` and names no interface.
fn without_interface(group: IpAddr) -> SocketsConfig {
    let any = match group {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let mut config = os_config(SocketAddr::new(any, 0));
    config.max_datagram = nz(1200);
    config.multicast = Some(MulticastConfig::new(group, InterfaceSel::Index(0)));
    config
}

/// Sends a datagram of 1,200 bytes on `queue`, to a group, which leaves over `link`.
fn leaves_over(node: &mut Node, queue: TxQueueId, link: &GroupLink) {
    let before = received(link);
    let (outcome, _) = node.send(queue, &[&[7_u8; 1200]]);
    assert_eq!(outcome.submitted, 1, "{outcome:?}");
    wait_for(link, before);
}

/// ADR-0158: without an interface the group is joined on the one of the route for a UDP
/// datagram of this process, policy rules included, also those by the protocol and by
/// the user, and the endpoint names it. The epoch keeps it when the rule goes, for what
/// it sends too, and a reopen asks again. Without a route the open is refused, and so is
/// a join of the kernel without an interface.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_a_group_without_an_interface_follows_the_policy_rules() {
    require_net();
    let [first, second] = &GROUP_LINKS;
    let group = Ipv4Addr::new(239, 255, 62, 48);
    let mut config = without_interface(group.into());
    assert_eq!(crate::netlink::route_interface(group.into()), Ok(None));
    let open =
        |config: &SocketsConfig| SocketsEndpoint::open(config, InstanceId::FIRST, OsSocket::new());
    let nodev = Some(rustix::io::Errno::NODEV.raw_os_error());
    match open(&config).err() {
        Some(crate::backend::OpenError::Os { errno, .. }) => assert_eq!(Some(errno), nodev),
        other => panic!("without a route: {other:?}"),
    }
    let plain = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let joined = plain.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED);
    assert_eq!(joined.unwrap_err().raw_os_error(), nodev);

    let (to, table) = ("239.255.62.48/32", "158");
    ip(&["route", "add", to, "dev", first.name]);
    ip(&["route", "add", to, "dev", second.name, "table", table]);
    for by in [&[][..], &["ipproto", "udp"], &["uidrange", "0-0"]] {
        let rule = |change: &str| {
            let to: &[&str] = &["to", to];
            ip(&[&["rule", change], to, by, &["lookup", table]].concat());
        };
        rule("add");
        config.local = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let endpoint = open(&config).unwrap();
        let snapshot = endpoint.capabilities();
        assert_eq!(snapshot.interface, Some(ifindex(second.name)), "{by:?}");
        config.local = snapshot.local;
        let (tx, rx) = endpoint.split().unwrap();
        let local = config.local;
        let mut node = Node { tx, rx, local };
        let queue = node.queue_to(SocketAddr::from((group, 9)));
        leaves_over(&mut node, queue, second);
        rule("del");
        leaves_over(&mut node, queue, second);

        let mut endpoint = SocketsEndpoint::join(node.tx, node.rx).unwrap();
        let _ = reset_all(&mut endpoint);
        let snapshot = endpoint.reopen(&config).unwrap();
        assert_eq!(snapshot.interface, Some(ifindex(first.name)), "{by:?}");
        let local = snapshot.local;
        let (tx, rx) = endpoint.split().unwrap();
        Node { tx, rx, local }.shutdown();
    }
    ip(&["route", "del", to, "dev", first.name]);
    ip(&["route", "del", to, "dev", second.name, "table", table]);
}

/// ADR-0158: an IPv6 group without an interface is joined on that of its route too, and
/// what the endpoint sends to it leaves there, also when the route changes. A policy rule
/// by the protocol counts. The table `local`, which has the routes of the groups, is
/// looked up after that rule for this test.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_an_ipv6_group_without_an_interface_keeps_that_of_its_route() {
    require_net();
    let group: std::net::Ipv6Addr = "ff15::62:48".parse().unwrap();
    let (to, by_protocol) = ("ff15::62:48/128", "158");
    let route = |change: &str, link: &GroupLink, table: &str| {
        let (dev, multicast) = (["dev", link.name, "table", table], ["multicast", to]);
        ip(&[&["-6", "route", change], &multicast[..], &dev[..]].concat());
    };
    let rule = |change: &str, pref: &str, what: &[&str]| {
        ip(&[&["-6", "rule", change, "pref", pref], what].concat());
    };
    let local_table = ["lookup", "local"];
    let udp = ["ipproto", "udp", "lookup", by_protocol];
    rule("add", "200", &local_table);
    rule("del", "0", &local_table);
    for (at, link) in GROUP_LINKS.iter().enumerate() {
        let other = &GROUP_LINKS[1 - at];
        for ruled in [false, true] {
            // With the rule the table of the others has the other link all the time.
            if ruled {
                route("add", other, "local");
                route("add", link, by_protocol);
                rule("add", "100", &udp);
            } else {
                route("add", link, "local");
            }
            let config = without_interface(group.into());
            let endpoint =
                SocketsEndpoint::open(&config, InstanceId::FIRST, OsSocket::new()).unwrap();
            let snapshot = endpoint.capabilities();
            assert_eq!(snapshot.interface, Some(ifindex(link.name)), "{ruled}");
            let local = snapshot.local;
            let (tx, rx) = endpoint.split().unwrap();
            let mut node = Node { tx, rx, local };
            if ruled {
                rule("del", "100", &udp);
                route("del", link, by_protocol);
            } else {
                route("del", link, "local");
                route("add", other, "local");
            }
            let queue = node.queue_to(SocketAddr::from((group, 9)));
            leaves_over(&mut node, queue, link);
            node.shutdown();
            route("del", other, "local");
        }
    }
    rule("add", "0", &local_table);
    rule("del", "200", &local_table);
}

/// ADR-0158: an endpoint on an interface that names no address takes a primary one of
/// global scope, also when the kernel lists narrower ones and a secondary one too.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_an_endpoint_on_a_device_takes_a_global_address() {
    require_net();
    ip(&["link", "add", "d0", "type", "veth", "peer", "name", "d0p"]);
    ip(&["link", "set", "d0", "up"]);
    let mut config = os_config(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    config.device = NonZeroU32::new(ifindex("d0"));
    let taken = || {
        let endpoint = SocketsEndpoint::open(&config, InstanceId::FIRST, OsSocket::new())?;
        Ok::<_, crate::backend::OpenError>(endpoint.capabilities().local.ip())
    };
    assert!(taken().is_err(), "it has no address");
    for (address, scope, wanted) in [
        ("10.88.1.1/24", "host", [10, 88, 1, 1]),
        ("10.88.2.1/24", "link", [10, 88, 2, 1]),
        ("10.88.3.1/24", "global", [10, 88, 3, 1]),
        ("10.88.3.2/24", "global", [10, 88, 3, 1]),
        ("10.88.4.1/24", "global", [10, 88, 3, 1]),
    ] {
        ip(&["addr", "add", address, "dev", "d0", "scope", scope]);
        assert_eq!(taken(), Ok(IpAddr::from(wanted)), "after {address}");
    }
    ip(&["link", "del", "d0"]);
}

/// Waits until the other end of `link` received a datagram of 1,200 bytes since it
/// had received `before` bytes.
fn wait_for(link: &GroupLink, before: u64) {
    let deadline = Instant::now() + PATIENCE;
    while received(link) - before < 1200 {
        assert!(Instant::now() < deadline, "nothing left over {}", link.name);
        std::thread::yield_now();
    }
}

/// ADR-0150: with TTL 0 nothing leaves the host, and a receiver on it still gets
/// the datagram. Without loopback it does not.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_group_tx_stays_on_the_host_or_leaves_it() {
    require_net();
    let link = &GROUP_LINKS[0];
    let here = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).unwrap();
    here.join_multicast_v4(&GROUP_V4, &link.v4).unwrap();
    here.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let to = SocketAddr::from((GROUP_V4, here.local_addr().unwrap().port()));
    for (ttl, loopback) in [(0, true), (1, true), (1, false)] {
        let mut config = os_config(SocketAddr::from((link.v4, 0)));
        config.max_datagram = nz(1200);
        let mut group_tx = GroupTx::new();
        group_tx.ttl = ttl;
        group_tx.loopback = loopback;
        config.group_tx = Some(group_tx);
        let mut node = Node::open(&config);
        let queue = node.queue_to(to);
        let before = received(link);
        let (outcome, _) = node.send(queue, &[&[7_u8; 1200]]);
        assert_eq!(outcome.submitted, 1, "ttl {ttl}: {outcome:?}");
        let mut buffer = [0_u8; 1500];
        let got = here.recv_from(&mut buffer).ok();
        assert_eq!(
            got,
            loopback.then_some((1200, node.local)),
            "ttl {ttl}, loopback {loopback}"
        );
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(received(link) - before >= 1200, ttl > 0, "ttl {ttl}");
        node.shutdown();
    }
}

/// Section 12, MTU shrink: a route measured at `v0`'s 1,500 bytes sends a
/// 1,400 byte datagram; once the link shrinks to 1,280 the same send
/// faults the queue with `MessageTooLarge` (don't fragment is set), and
/// nothing later is exposed until the queue is retried.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_an_mtu_shrink_faults_the_queue() {
    require_net();
    ip(&["link", "set", "v0", "mtu", "1500"]);
    let mut node = Node::open(&large_config(SocketAddr::from((
        Ipv4Addr::new(10, 77, 0, 1),
        0,
    ))));
    let peer = SocketAddr::from((Ipv4Addr::new(10, 77, 0, 2), 9));
    let route = node.tx.add_route(peer).unwrap();
    assert_eq!(node.tx.route_info(route).unwrap().route_mtu, Some(1500));
    let queue = node
        .tx
        .open_queue(TxQueueConfig {
            authority: Authority::FIRST,
            route,
            max_pending: nz(8),
            etf: None,
        })
        .unwrap();
    let datagram = [7_u8; 1400];
    let (outcome, entries) = node.send(queue, &[&datagram]);
    assert_eq!(outcome.submitted, 1);
    assert!(all_submitted(&entries));

    ip(&["link", "set", "v0", "mtu", "1280"]);
    let (outcome, entries) = node.send(queue, &[&datagram]);
    ip(&["link", "set", "v0", "mtu", "1500"]);
    let faulted = SendError::MessageTooLarge;
    assert_eq!(outcome.stop, FlushStop::Faulted(faulted));
    assert_eq!(outcome.submitted, 0);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.outcome)
            .collect::<Vec<_>>(),
        [TxItemOutcome::Pending {
            cause: PendingCause::Faulted(faulted)
        }]
    );
    // The fault is stored: with the MTU back, the queue still exposes
    // nothing until it is retried, and the retried head then goes out.
    let (outcome, entries) = flush_only(&mut node, queue);
    assert_eq!(outcome.stop, FlushStop::Faulted(faulted));
    assert_eq!((outcome.submitted, outcome.spent.ops), (0, 0));
    assert!(entries.is_empty());
    node.tx.retry_queue(queue).unwrap();
    let (outcome, entries) = flush_only(&mut node, queue);
    assert_eq!(outcome.submitted, 1);
    assert!(all_submitted(&entries));
    node.shutdown();
}

/// Section 12 (section 9 environment), a small `SO_SNDBUF`: behind `s0`'s
/// 100 kbit/s qdisc each queued datagram keeps its send buffer charge, so
/// at the minimum buffer the kernel soon refuses with a real `EAGAIN`. A
/// `sendmmsg` that accepted some datagrams first loses that errno
/// (`ErrorLost`, 4.3); the next flush starts at the refused item, so its
/// `EAGAIN` is reported: the flush stops with `WouldBlock`, the item stays
/// pending as `WouldBlock`, and the queue is not faulted.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_a_small_send_buffer_gives_eagain() {
    require_net();
    let mut config = large_config(SocketAddr::from((Ipv4Addr::new(10, 79, 0, 1), 0)));
    config.send_buffer = NonZeroU32::new(4096);
    let mut node = Node::open(&config);
    let queue = node.queue_to(SocketAddr::from((Ipv4Addr::new(10, 79, 0, 2), 9)));
    let datagram = [3_u8; 1400];
    // At 100 kbit/s one datagram leaves every 112 ms. The queue is kept
    // full and flushed until a flush reports the refusal, within a bounded
    // time, so a scheduling pause that lets the buffer drain only delays it.
    let deadline = Instant::now() + PATIENCE;
    let mut token = 0_u64;
    let (outcome, entries) = loop {
        while commit_if_room(&mut node, queue, &datagram, token) {
            token += 1;
        }
        let (outcome, entries) = flush_only(&mut node, queue);
        if outcome.stop == FlushStop::WouldBlock {
            break (outcome, entries);
        }
        assert!(
            matches!(outcome.stop, FlushStop::Exposed | FlushStop::ErrorLost),
            "{outcome:?}"
        );
        assert!(
            Instant::now() < deadline,
            "no EAGAIN behind a 100 kbit/s link"
        );
    };
    assert_eq!(outcome.stop, FlushStop::WouldBlock, "{outcome:?}");
    assert_eq!(outcome.submitted, 0);
    assert_eq!(
        entries.first().map(|entry| entry.outcome),
        Some(TxItemOutcome::Pending {
            cause: PendingCause::WouldBlock
        })
    );
    assert!(!entries.iter().any(|entry| matches!(
        entry.outcome,
        TxItemOutcome::Pending {
            cause: PendingCause::Faulted(_)
        }
    )));
    assert!(!node.retire().is_empty(), "the refused items are returned");
}

/// The probe rows under a seccomp profile that answers `sendmmsg` with
/// `errno`: TX batching is `Fallback(reason)`, sends still go out one
/// `sendmsg` each, and an endpoint that requires TX batching does not open.
fn probes_under_seccomp(errno: i32, reason: Reason) {
    let fallback = CapabilityState::Fallback(reason);
    let config = os_config(loopback_any_port());
    let endpoint = SocketsEndpoint::open(&config, InstanceId::FIRST, OsSocket::new()).unwrap();
    assert_eq!(endpoint.capabilities().tx_batch, fallback, "errno {errno}");
    let local = endpoint.capabilities().local;
    let (tx, rx) = endpoint.split().unwrap();
    let mut node = Node { tx, rx, local };
    let queue = node.queue_to(node.local);
    let (outcome, entries) = node.send(queue, &[b"one", b"two", b"three"]);
    assert_eq!(outcome.submitted, 3);
    assert_eq!(outcome.spent.ops, 3, "one sendmsg per datagram");
    assert!(all_submitted(&entries));
    let mut received = Recorder::default();
    receive(&mut node.rx, &mut received, 3);
    assert_eq!(received.datagrams.len(), 3);
    node.shutdown();

    let mut required = config;
    required.require = CapabilitySet::EMPTY.with(Capability::TxBatch);
    assert_eq!(
        SocketsEndpoint::open(&required, InstanceId::FIRST, OsSocket::new()).err(),
        Some(OpenError::RequiredCapability {
            capability: Capability::TxBatch,
            state: fallback,
        })
    );
}

/// Section 12, probes: `sendmmsg` answered `ENOSYS` is `Unsupported`.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_probes_sendmmsg_enosys() {
    require_seccomp("enosys");
    probes_under_seccomp(ENOSYS, Reason::Unsupported { errno: ENOSYS });
}

/// Section 12, probes: `sendmmsg` answered `EPERM` is `Denied`.
#[test]
#[ignore = "privileged Linux gate: scripts/privileged-test.sh"]
fn privileged_probes_sendmmsg_eperm() {
    require_seccomp("eperm");
    probes_under_seccomp(EPERM, Reason::Denied { errno: EPERM });
}
