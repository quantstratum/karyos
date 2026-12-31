// SPDX-License-Identifier: Apache-2.0

//! Images whose controls leave from the control endpoint, on hosts that lose an
//! interface, filter ports or route by the source port, beside the same images
//! with the controls of the receive endpoints (ADR-0154, karyos#1745). Each test
//! makes links and rules in a user and a network namespace of its own, so it
//! changes nothing that others use. It needs a host that lets this user make them.
//! Elsewhere it says so on a `KARYOS-SKIP` line and returns, unless
//! `KARYOS_NETNS_REQUIRED` is set, when it fails: a job of
//! `.github/workflows/ci.yml` sets it, on a machine that permits it.

use std::process::Command;
use std::time::Instant;

use super::*;

const STREAM: i32 = 10;
const LIVENESS: u64 = 2_000_000_000;
/// Two liveness times and a half: a binding without SMs has expired.
const WATCHED: Duration = Duration::from_secs(5);
/// Set for the run inside the namespaces.
const INSIDE: &str = "KARYOS_NAMESPACE_INSIDE";
/// Makes a host without these namespaces a failure.
const REQUIRED: &str = "KARYOS_NETNS_REQUIRED";
pub(super) const LINKS: [(&str, Ipv4Addr); 2] = [
    ("k0", Ipv4Addr::new(10, 91, 0, 1)),
    ("k1", Ipv4Addr::new(10, 92, 0, 1)),
];

/// What went on after an interface was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    /// The image is the one from before.
    image: bool,
    /// Every message was read, and some were sent long after the loss.
    data: bool,
    /// A datagram that was dropped afterwards came again after a NAK.
    repair: bool,
    /// A path had another round trip sample.
    samples: bool,
    /// The publisher took SMs at the end of the watch.
    membership: bool,
}

impl Kept {
    fn each(self) -> [bool; 5] {
        [
            self.image,
            self.data,
            self.repair,
            self.samples,
            self.membership,
        ]
    }

    /// Nothing that `before` kept is missing here.
    fn no_worse_than(self, before: Self) -> bool {
        self.each()
            .iter()
            .zip(before.each())
            .all(|(now, before)| *now || !before)
    }
}

/// Writes `line` to the standard output, where the log of the job keeps it.
pub(super) fn say(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// `unshare` into a user and a network namespace, as root there.
fn in_namespaces() -> Command {
    let mut command = Command::new("unshare");
    let _ = command.args(["--user", "--map-root-user", "--net"]);
    command
}

/// Runs `program` with `args`, separated by spaces, which must succeed.
pub(super) fn runs(program: &str, args: &str) {
    let output = Command::new(program).args(args.split(' ')).output();
    let done = output.as_ref().is_ok_and(|output| output.status.success());
    assert!(done, "{program} {args}: {output:?}");
}

pub(super) fn ip(args: &str) {
    runs("ip", args);
}

/// Whether this run is the one inside the namespaces. If not, it runs the current
/// test there, and the test has nothing more to do.
pub(super) fn inside() -> bool {
    if std::env::var_os(INSIDE).is_some() {
        ip("link set lo up");
        return true;
    }
    let probe = in_namespaces().args(["ip", "link", "show", "lo"]).output();
    let refused = match &probe {
        Ok(output) if output.status.success() => None,
        Ok(output) => Some(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
        Err(error) => Some(error.to_string()),
    };
    if let Some(refused) = refused {
        assert!(
            std::env::var_os(REQUIRED).is_none(),
            "{REQUIRED} is set and this user cannot make the namespaces: {refused}"
        );
        crate::test_ports::skipped(
            "host",
            format_args!("this user cannot make a network namespace here: {refused}"),
        );
        return false;
    }
    let output = in_namespaces()
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", std::thread::current().name().unwrap()])
        .args(["--nocapture", "--test-threads=1"])
        .env(INSIDE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    say(&said);
    assert!(
        output.status.success() && said.contains("test result: ok. 1 passed"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// Both links, with their addresses and the route of the groups.
fn links_up() {
    for link in LINKS {
        link_up(link);
    }
    ip(&format!("route add 239.0.0.0/8 dev {}", LINKS[0].0));
}

fn link_up((name, address): (&str, Ipv4Addr)) {
    ip(&format!("link add {name} type veth peer name {name}p"));
    ip(&format!("addr add {address}/24 dev {name}"));
    ip(&format!("link set {name} up"));
    ip(&format!("link set {name}p up"));
}

fn links_gone() {
    for (name, _) in LINKS {
        ip(&format!("link del {name}"));
    }
}

fn on(interface: Option<Ipv4Addr>, port: u16) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from(([239, 255, 45, 12], port)),
            ttl: None,
        },
        interface: interface.map(|address| Interface::Address(IpAddr::V4(address))),
        ..channel(ANY_PORT, true)
    }
}

/// Publishes over `interfaces` to one image that two subscriptions made, runs
/// `lose`, and says what the image kept. The subscriptions name an interface each,
/// or, if `mixed`, one names none and the other declares both as its paths. The line
/// it writes begins with `case`.
fn kept_after(
    case: &str,
    interfaces: [Ipv4Addr; 2],
    (control, mixed): (bool, bool),
    lose: impl FnOnce(),
) -> Kept {
    let agents = AgentConfig {
        image_liveness_timeout: LIVENESS,
        ..AgentConfig::default()
    };
    let mut a = driver_with(ThreadingMode::Shared, agents);
    let mut b = EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            control_endpoint: control,
            agents,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap();
    let port = free_port();
    let both = UdpConfig {
        paths: interfaces
            .map(|address| Interface::Address(IpAddr::V4(address)))
            .to_vec(),
        ..on(None, port)
    };
    let subscriptions = if mixed {
        [on(None, port), both.clone()]
    } else {
        interfaces.map(|address| on(Some(address), port))
    };
    for to in &subscriptions {
        let _ = b.add_network_subscription(STREAM, to).unwrap();
    }
    let publication = a
        .add_network_publication(aggregate(STREAM, 12, 1), &both)
        .unwrap();
    let paths = if mixed { 3 } else { 2 };
    let samples = |b: &mut EmbeddedDriver| shared(b).receiver.path_samples();
    pump(&mut [&mut a, &mut b], |drivers| {
        let taken = samples(&mut *drivers[1]);
        taken.iter().filter(|samples| **samples > 0).count() >= paths
    });
    assert_eq!(b.network_solicit_endpoints().len(), usize::from(control));
    let image = b.network_image(STREAM, 12).unwrap();
    let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut read) = (0u32, 0u32);
    let mut run = |a: &mut EmbeddedDriver, b: &mut EmbeddedDriver, time: Duration, offers: bool| {
        let begin = Instant::now();
        let mut next = begin;
        while begin.elapsed() < time {
            if offers && Instant::now() >= next {
                next += Duration::from_millis(5);
                let mut message = [0u8; 1000];
                message[..4].copy_from_slice(&sent.to_le_bytes());
                if matches!(lane.offer(&message), Ok(OfferOutcome::Accepted { .. })) {
                    sent += 1;
                }
            }
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            let _ = reader.poll(
                |bytes, _, _| {
                    let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    assert_eq!(index, read, "in order, exactly once");
                    read += 1;
                },
                BUDGET,
            );
            std::thread::sleep(Duration::from_micros(100));
        }
        (sent, read)
    };
    let counters = |b: &EmbeddedDriver| b.net.as_ref().unwrap().receiver_counters().unwrap();
    let before = run(&mut a, &mut b, Duration::from_millis(500), true);
    assert!(before.1 > 0, "{before:?}");
    lose();
    let watched = run(&mut a, &mut b, WATCHED, true);
    // From here on only what works without the lost interface counts.
    let (naks, sampled) = (counters(&b).naks, counters(&b).rttm_samples);
    let accepted = shared(&mut a).sender.counters().sm_accepted;
    // Each path has its own copy of a datagram: a few in a row are lost on all.
    shared(&mut b).receiver.drop_data(&[1, 2, 3, 4, 5, 6]);
    let last = run(&mut a, &mut b, Duration::from_secs(2), true);
    let (sent, read) = run(&mut a, &mut b, Duration::from_secs(1), false);
    let now = b.network_image(STREAM, 12);
    let kept = Kept {
        image: now.is_some_and(|now| now.registration() == image.registration()),
        data: sent == read && last.0 > watched.0,
        repair: counters(&b).naks > naks && sent == read,
        samples: counters(&b).rttm_samples > sampled,
        membership: shared(&mut a).sender.counters().sm_accepted > accepted,
    };
    let publisher = shared(&mut a).sender.counters();
    say(&format!(
        "case {case}: {kept:?}; sent {sent} read {read}, adopted {}, \
         expired {}, sm_unbound {}, failed endpoints {} and {}, recoveries {:?}",
        publisher.bindings_adopted,
        publisher.bindings_expired,
        publisher.sm_unbound,
        a.net.as_ref().unwrap().endpoints_failed(),
        b.net.as_ref().unwrap().endpoints_failed(),
        b.network_control_recoveries(),
    ));
    kept
}

/// Either of two interfaces goes down, under two subscriptions that name one each
/// and under mixed ones. With the controls from the control endpoint the image lives
/// and gets all the data of the time after the loss, and it keeps what else it keeps
/// with those of the receive endpoints.
#[test]
fn an_image_keeps_what_it_kept_when_an_interface_is_lost() {
    if !inside() {
        return;
    }
    let mut failed = Vec::new();
    for mixed in [false, true] {
        for (lost, _) in LINKS {
            let [before, now] = [false, true].map(|control| {
                links_up();
                let case = format!("{lost} lost, mixed {mixed}, control {control}");
                let down = || ip(&format!("link set {lost} down"));
                let interfaces = LINKS.map(|(_, address)| address);
                let kept = kept_after(&case, interfaces, (control, mixed), down);
                links_gone();
                kept
            });
            if !(now.image && now.data && now.no_worse_than(before)) {
                failed.push((mixed, lost, before, now));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Two drivers on this host declare both links as the paths of one channel. Each path
/// of each driver has its controls on its own link and gets replies. When a link goes
/// down each driver loses that path alone: its image goes on with every message, and
/// the other path still has replies.
#[test]
fn two_drivers_lose_only_the_path_of_a_lost_link() {
    use crate::net::PathControls;

    if !inside() {
        return;
    }
    for (lost, (name, _)) in LINKS.into_iter().enumerate() {
        links_up();
        let agents = AgentConfig {
            image_liveness_timeout: LIVENESS,
            ..AgentConfig::default()
        };
        let mut drivers: Vec<_> = (0..3)
            .map(|_| driver_with(ThreadingMode::Shared, agents))
            .collect();
        let both = UdpConfig {
            paths: LINKS
                .map(|(_, address)| Interface::Address(IpAddr::V4(address)))
                .to_vec(),
            ..on(None, free_port())
        };
        // The first driver publishes.
        let handles: Vec<_> = drivers[1..]
            .iter_mut()
            .map(|driver| driver.add_network_subscription(STREAM, &both).unwrap())
            .collect();
        let publication = drivers[0]
            .add_network_publication(aggregate(STREAM, 12, 1), &both)
            .unwrap();
        let states = |drivers: &[EmbeddedDriver]| -> Vec<Vec<crate::net::NetworkPathState>> {
            let each = drivers[1..].iter().zip(&handles);
            each.map(|(driver, handle)| driver.network_path_states(handle))
                .collect()
        };
        let begin = Instant::now();
        while !states(&drivers)
            .iter()
            .all(|paths| paths.len() == 2 && paths.iter().all(|path| path.last_reply_ns.is_some()))
        {
            let seen = states(&drivers);
            assert!(begin.elapsed() < Duration::from_secs(30), "{seen:#?}");
            for driver in &mut drivers {
                let _ = driver.do_work().unwrap();
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        let before = states(&drivers);
        for paths in &before {
            let [PathControls::Interface(one), PathControls::Interface(other)] =
                [paths[0].controls, paths[1].controls]
            else {
                panic!("{paths:#?}");
            };
            assert!(one != other && one != 0 && other != 0, "{paths:#?}");
        }
        let images: Vec<_> = drivers[1..]
            .iter()
            .map(|driver| driver.network_image(STREAM, 12).unwrap())
            .collect();
        let mut readers: Vec<_> = drivers[1..]
            .iter_mut()
            .zip(&images)
            .map(|(driver, image)| driver.subscribe_aggregate(image, Role::Required).unwrap())
            .collect();
        let mut lane = drivers[0]
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();

        let (mut sent, mut read) = (0u32, [0u32; 2]);
        let mut run = |drivers: &mut Vec<EmbeddedDriver>, time: Duration, offers: bool| {
            let begin = Instant::now();
            let mut next = begin;
            while begin.elapsed() < time {
                if offers && Instant::now() >= next {
                    next += Duration::from_millis(5);
                    let mut message = [0u8; 1000];
                    message[..4].copy_from_slice(&sent.to_le_bytes());
                    if matches!(lane.offer(&message), Ok(OfferOutcome::Accepted { .. })) {
                        sent += 1;
                    }
                }
                for driver in drivers.iter_mut() {
                    let _ = driver.do_work().unwrap();
                }
                for (reader, read) in readers.iter_mut().zip(&mut read) {
                    let _ = reader.poll(
                        |bytes, _, _| {
                            let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                            assert_eq!(index, *read, "in order, exactly once");
                            *read += 1;
                        },
                        BUDGET,
                    );
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            (sent, read)
        };
        let (before_loss, _) = run(&mut drivers, Duration::from_millis(500), true);
        ip(&format!("link set {name} down"));
        let (sent_after, _) = run(&mut drivers, WATCHED, true);
        // One is offered every 5 ms: most have to be taken after the loss too.
        let offers = u32::try_from(WATCHED.as_millis() / 5).unwrap();
        assert!(
            sent_after - before_loss > offers / 2,
            "{before_loss} and {sent_after}"
        );
        let after = states(&drivers);
        let (sent, read) = run(&mut drivers, Duration::from_secs(1), false);
        say(&format!(
            "case two drivers, {name} lost: sent {sent}, {before_loss} of them before the \
             loss, read {read:?}, before {before:?}, \
             after {after:?}"
        ));
        assert_eq!(read, [sent; 2]);
        for ((driver, image), (before, after)) in drivers[1..]
            .iter()
            .zip(&images)
            .zip(before.iter().zip(&after))
        {
            let now = driver.network_image(STREAM, 12).unwrap();
            assert_eq!(now.registration(), image.registration());
            let kept = 1 - lost;
            assert_eq!(after[kept].controls, before[kept].controls);
            assert!(!after[kept].without_replies, "{after:#?}");
            // A reply of the last second or so: the paths are probed once per second.
            let took = after[kept].last_reply_ns.unwrap() - before[kept].last_reply_ns.unwrap();
            assert!(took > LIVENESS, "{took}: {after:#?}");
        }
        links_gone();
    }
}

/// An interface is deleted and made again under its name and address, at once or after a
/// time: it has another index. Nobody resets an endpoint. The path of that interface comes
/// back within some seconds, with both sockets on the new interface, and a new publisher
/// reaches it. The other path never stops: the image has every message in order, and
/// replies go on there. The line of the case has the times, and those of one look.
#[test]
fn a_path_comes_back_on_an_interface_that_is_made_again() {
    use crate::net::{PathAway, PathControls};
    use karyos_io::backend::driver::OnInterface::{No, Yes};
    use karyos_io::sockets::path_interface::on_interface;

    if !inside() {
        return;
    }
    let agents = AgentConfig {
        image_liveness_timeout: LIVENESS,
        ..AgentConfig::default()
    };
    for (gone, link) in LINKS.into_iter().enumerate() {
        for away_ms in [0, 3_000] {
            links_up();
            let mut a = driver_with(ThreadingMode::Shared, agents);
            let mut b = driver_with(ThreadingMode::Shared, agents);
            let both = UdpConfig {
                paths: LINKS
                    .map(|(_, address)| Interface::Address(IpAddr::V4(address)))
                    .to_vec(),
                ..on(None, free_port())
            };
            let handle = b.add_network_subscription(STREAM, &both).unwrap();
            let publication = a
                .add_network_publication(aggregate(STREAM, 12, 1), &both)
                .unwrap();
            let states = |b: &EmbeddedDriver| b.network_path_states(&handle);
            let replied = |b: &EmbeddedDriver| {
                let states = states(b);
                states.len() == 2 && states.iter().all(|path| path.last_reply_ns.is_some())
            };
            let begin = Instant::now();
            while !replied(&b) {
                assert!(
                    begin.elapsed() < Duration::from_secs(30),
                    "{:#?}",
                    states(&b)
                );
                let _ = (a.do_work().unwrap(), b.do_work().unwrap());
                std::thread::sleep(Duration::from_micros(100));
            }
            let before = states(&b);
            let kept = 1 - gone;
            let image = b.network_image(STREAM, 12).unwrap();
            let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
            let mut lane = a
                .publication(publication.lane(Lane::ZERO).unwrap())
                .unwrap();
            let (mut sent, mut read) = (0u32, 0u32);
            // Runs until `done`, or for `limit`; how long it took.
            let mut run = |b: &mut EmbeddedDriver,
                           limit: Duration,
                           offers: bool,
                           done: &dyn Fn(PathControls) -> bool| {
                let begin = Instant::now();
                let mut next = begin;
                while begin.elapsed() < limit {
                    if offers && Instant::now() >= next {
                        next += Duration::from_millis(5);
                        let mut message = [0u8; 1000];
                        message[..4].copy_from_slice(&sent.to_le_bytes());
                        if matches!(lane.offer(&message), Ok(OfferOutcome::Accepted { .. })) {
                            sent += 1;
                        }
                    }
                    let _ = (a.do_work().unwrap(), b.do_work().unwrap());
                    let _ = reader.poll(
                        |bytes, _, _| {
                            let index = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                            assert_eq!(index, read, "in order, exactly once");
                            read += 1;
                        },
                        BUDGET,
                    );
                    let now = states(b);
                    assert_eq!(now[kept].controls, before[kept].controls);
                    if done(now[gone].controls) {
                        break;
                    }
                    std::thread::sleep(Duration::from_micros(100));
                }
                (sent, read, begin.elapsed())
            };
            let (before_loss, ..) = run(&mut b, Duration::from_millis(500), true, &|_| false);
            ip(&format!("link del {}", link.0));
            if away_ms > 0 {
                let away = Duration::from_millis(away_ms);
                let _ = run(&mut b, away, true, &|_| false);
                let waits = PathControls::Away(PathAway::InterfaceGone);
                assert_eq!(states(&b)[gone].controls, waits);
            }
            link_up(link);
            if gone == 0 {
                ip(&format!("route add 239.0.0.0/8 dev {}", link.0));
            }
            let old = before[gone].controls;
            let is_back = |now| matches!(now, PathControls::Interface(_)) && now != old;
            let (.., took) = run(&mut b, WATCHED, true, &is_back);
            let after = states(&b);
            assert!(is_back(after[gone].controls), "{after:#?}");
            // Long enough for further replies on the other path.
            let (sent_after, ..) = run(&mut b, WATCHED, true, &|_| false);
            let (sent, read, _) = run(&mut b, Duration::from_secs(1), false, &|_| false);
            let after = states(&b);

            // One look: at an address that the interface has, and at one of the other link.
            let PathControls::Interface(index) = after[kept].controls else {
                panic!("{after:#?}");
            };
            let each = |address: Ipv4Addr, expected| {
                let begin = Instant::now();
                for _ in 0..1_000 {
                    assert_eq!(on_interface(index, IpAddr::V4(address)), Some(expected));
                }
                begin.elapsed() / 1_000
            };
            let (own, other) = (each(LINKS[kept].1, Yes), each(LINKS[gone].1, No));
            say(&format!(
                "case {} made again after {away_ms} ms: back in {took:?}, sent {sent}, \
                 {before_loss} of them before the loss, read {read}; one look takes {own:?}, \
                 {other:?} with the list of the addresses; before {before:?}, after {after:?}",
                link.0
            ));
            assert_eq!(read, sent);
            assert!(
                sent_after - before_loss > 500,
                "{before_loss} and {sent_after}"
            );
            let now = b.network_image(STREAM, 12).unwrap();
            assert_eq!(now.registration(), image.registration());
            assert!(!after[kept].without_replies, "{after:#?}");
            assert!(
                after[kept].last_reply_ns.unwrap() - before[kept].last_reply_ns.unwrap() > LIVENESS
            );

            // A new publisher: the sockets of the old one are on the interface that is gone.
            drop((reader, lane));
            drop(a);
            let mut c = driver_with(ThreadingMode::Shared, agents);
            let _ = c
                .add_network_publication(aggregate(STREAM, 13, 1), &both)
                .unwrap();
            let since = after[gone].last_reply_ns;
            let begin = Instant::now();
            while states(&b)[gone].last_reply_ns == since {
                assert!(
                    begin.elapsed() < Duration::from_secs(30),
                    "{:#?}",
                    states(&b)
                );
                let _ = (c.do_work().unwrap(), b.do_work().unwrap());
                std::thread::sleep(Duration::from_micros(100));
            }
            drop((b, c));
            links_gone();
        }
    }
}

/// What the network of a host does with the ports of a receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Network {
    Open,
    /// The filter lets a datagram in if it answers one that went out.
    Stateful,
    /// The filter lets only the port of the group in.
    GroupPortOnly,
    /// Only datagrams from the port of the group have a route to the publisher.
    RoutedByPort,
}

impl Network {
    /// Sets it up between the receivers of the port `group` and `publisher`. Both
    /// are on this host: the rules spare what goes to the publisher or from it.
    fn begins(self, group: u16, publisher: SocketAddr) {
        let (address, from) = (publisher.ip(), publisher.port());
        if self == Self::Stateful {
            let known = "-m conntrack --ctstate ESTABLISHED";
            runs("iptables", &format!("-A INPUT -p udp {known} -j ACCEPT"));
        }
        if matches!(self, Self::Stateful | Self::GroupPortOnly) {
            let other = format!("--sport {from} ! --dport {group}");
            runs("iptables", &format!("-A INPUT -p udp {other} -j DROP"));
        }
        if self == Self::RoutedByPort {
            for (at, port) in [(5, group), (6, from)] {
                let by_port = format!("to {address} ipproto udp sport {port}");
                ip(&format!("rule add pref {at} {by_port} lookup local"));
            }
            let others = format!("to {address} ipproto udp");
            ip(&format!("rule add pref 7 {others} unreachable"));
        }
    }

    fn ends(self) {
        match self {
            Self::Open => {}
            Self::Stateful | Self::GroupPortOnly => runs("iptables", "-F INPUT"),
            Self::RoutedByPort => (5..=7).for_each(|at| ip(&format!("rule del pref {at}"))),
        }
    }
}

/// What a receiver got, and what its publisher sent for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Got {
    /// An image.
    image: bool,
    /// A round trip sample.
    sample: bool,
    /// The answer to a NAK for data that the publisher has no longer: it closes the
    /// image.
    answer: bool,
    /// The publisher sent replies to its round trip requests and to its NAK.
    replies: bool,
    /// The image was still the first one at the end, if no answer closed it.
    kept: bool,
}

impl Got {
    const NO_IMAGE: Self = Self {
        image: false,
        sample: false,
        answer: false,
        replies: false,
        kept: false,
    };
    const ALL: Self = Self {
        image: true,
        sample: true,
        answer: true,
        replies: true,
        kept: true,
    };
    /// The image lives, and only what the publisher sends to it is stopped.
    const NO_REPLY: Self = Self {
        sample: false,
        answer: false,
        ..Self::ALL
    };
}

fn got_in(interface: Ipv4Addr, network: Network, control: bool) -> Got {
    const EXTENT: u32 = 1056;
    let open = |control_endpoint| {
        EmbeddedDriver::with_config(DriverConfig {
            network: Some(NetworkConfig {
                threading: ThreadingMode::Shared,
                control_endpoint,
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        })
        .unwrap()
    };
    let (mut a, mut b) = (open(true), open(control));
    let port = free_port();
    let channel = UdpConfig {
        retransmit_window: Some(4096),
        ..on(Some(interface), port)
    };
    let _ = b.add_network_subscription(STREAM, &channel).unwrap();
    let publication = a
        .add_network_publication(aggregate(STREAM, 12, 1), &channel)
        .unwrap();
    let mut publisher = None;
    pump(&mut [&mut a], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        let mut rows = net.send_endpoints.iter();
        publisher = rows.find_map(|row| net.endpoints.local_address(row.endpoint));
        publisher.is_some_and(|address| address.port() != 0)
    });
    network.begins(port, publisher.unwrap());
    let within = |a: &mut EmbeddedDriver,
                  b: &mut EmbeddedDriver,
                  seen: &dyn Fn(&mut EmbeddedDriver) -> bool| {
        let begin = Instant::now();
        while begin.elapsed() < WATCHED {
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            if seen(b) {
                return true;
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        false
    };
    let bound = within(&mut a, &mut b, &|b| b.network_image(STREAM, 12).is_some());
    let mut got = Got {
        image: bound,
        ..Got::NO_IMAGE
    };
    if bound {
        let replied = shared(&mut a).sender.counters();
        let image = b.network_image(STREAM, 12).unwrap();
        let _reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        got.sample = within(&mut a, &mut b, &|b| {
            let samples = shared(b).receiver.path_samples();
            samples.iter().any(|samples| *samples > 0)
        });
        shared(&mut a).sender.ignore_naks();
        shared(&mut b).receiver.drop_data_at(&[4 * EXTENT]);
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        let mut sent = 0;
        pump(&mut [&mut a, &mut b], |_| {
            let offered = lane.offer(&[7u8; 1000]).unwrap();
            sent += u32::from(matches!(offered, OfferOutcome::Accepted { .. }));
            sent == 32
        });
        for _ in 0..50 {
            let _ = a.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
        shared(&mut a).sender.heed_naks();
        got.answer = within(&mut a, &mut b, &|b| {
            let counters = b.net.as_ref().unwrap().receiver_counters().unwrap();
            counters.images_closed_unrecoverable > 0
        });
        let now = shared(&mut a).sender.counters();
        got.replies =
            now.rttm_replied > replied.rttm_replied && now.nak_replies > replied.nak_replies;
        let held = b.network_image(STREAM, 12);
        got.kept =
            got.answer || held.is_some_and(|held| held.registration() == image.registration());
    }
    network.ends();
    say(&format!("case {network:?}, control {control}: {got:?}"));
    got
}

/// The replies to the control endpoint come through a filter that keeps state. One
/// that lets only the port of the group in stops them: the publisher sends them, and
/// the image lives on without samples and answers. Where only that port has a route
/// there is no image. In both `control_endpoint = false` brings everything back.
#[test]
fn ports_that_a_network_treats_apart_do_what_the_notes_say() {
    if !inside() {
        return;
    }
    links_up();
    // The rules of a test have to come before the local addresses.
    ip("rule add pref 100 lookup local");
    ip("rule del pref 0");
    let mut other = Vec::new();
    for (network, with_control) in [
        (Network::Open, Got::ALL),
        (Network::Stateful, Got::ALL),
        (Network::GroupPortOnly, Got::NO_REPLY),
        (Network::RoutedByPort, Got::NO_IMAGE),
    ] {
        for (control, expected) in [(true, with_control), (false, Got::ALL)] {
            let got = got_in(LINKS[0].1, network, control);
            if got != expected {
                other.push((network, control, got, expected));
            }
        }
    }
    assert!(other.is_empty(), "{other:#?}");
}
