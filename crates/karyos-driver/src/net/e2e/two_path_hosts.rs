// SPDX-License-Identifier: Apache-2.0

//! Two receivers with two paths each on one host, and their publisher on another
//! (karyos#1790). The hosts are network namespaces of the test, as in
//! `own_namespace.rs`, with a link for each path. These tests measure and write what
//! they see on lines that begin with `case` or `way`: they fail only when a
//! measurement cannot be made.

use std::fs::File;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use rustix::fd::AsFd as _;
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

use super::own_namespace::{LINKS, inside, ip, runs, say};
use super::*;

const STREAM: i32 = 10;
const EXTENT: u32 = 1056;
const LIVENESS: u64 = 2_000_000_000;
/// The addresses of the publisher on the links.
const PUBLISHER: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 91, 0, 9), Ipv4Addr::new(10, 92, 0, 9)];

/// The host of the publisher: a network namespace that a process of its own keeps.
struct Host {
    keeper: Child,
    here: File,
    there: File,
}

impl Host {
    fn new() -> Self {
        let here = File::open("/proc/thread-self/ns/net").unwrap();
        let keeper = Command::new("unshare")
            .args(["--net", "sleep", "3600"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let path = format!("/proc/{}/ns/net", keeper.id());
        let ours = std::fs::read_link("/proc/thread-self/ns/net").unwrap();
        let begin = Instant::now();
        while std::fs::read_link(&path).unwrap() == ours {
            assert!(begin.elapsed() < Duration::from_secs(10), "no namespace");
            std::thread::sleep(Duration::from_millis(5));
        }
        let there = File::open(path).unwrap();
        Self {
            keeper,
            here,
            there,
        }
    }

    /// Runs `work` on this host: the sockets that it opens stay there.
    fn on<T>(&self, work: impl FnOnce() -> T) -> T {
        let enter = |host: &File| {
            move_into_link_name_space(host.as_fd(), Some(LinkNameSpaceType::Network)).unwrap();
        };
        enter(&self.there);
        let done = work();
        enter(&self.here);
        done
    }

    fn ip(&self, args: &str) {
        let net = format!("--net=/proc/{}/ns/net", self.keeper.id());
        runs("nsenter", &format!("{net} ip {args}"));
    }

    /// A link for each path, with an address on both hosts.
    fn links_up(&self) {
        self.ip("link set lo up");
        for ((name, address), publisher) in LINKS.into_iter().zip(PUBLISHER) {
            ip(&format!("link add {name} type veth peer name {name}p"));
            ip(&format!("link set {name}p netns {}", self.keeper.id()));
            ip(&format!("addr add {address}/24 dev {name}"));
            self.ip(&format!("addr add {publisher}/24 dev {name}p"));
            ip(&format!("link set {name} up"));
            self.ip(&format!("link set {name}p up"));
        }
        ip(&format!("route add 239.0.0.0/8 dev {}", LINKS[0].0));
        self.ip(&format!("route add 239.0.0.0/8 dev {}p", LINKS[0].0));
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.keeper.kill();
        let _ = self.keeper.wait();
    }
}

/// A channel to the group `last` with a path on each of `addresses`.
fn over(addresses: [Ipv4Addr; 2], last: u8, port: u16) -> UdpConfig {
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

/// Two drivers subscribe to `groups`, one each in this order, over both links. Then
/// the link `lost` goes down, and at last each driver loses data that the publisher
/// has no longer. Writes a line for each driver.
fn measure(host: &Host, groups: [u8; 2], lost: Option<&str>) {
    let agents = AgentConfig {
        image_liveness_timeout: LIVENESS,
        ..AgentConfig::default()
    };
    host.links_up();
    let port = free_port();
    let mut drivers = groups.map(|_| driver_with(ThreadingMode::Shared, agents));
    for (driver, last) in drivers.iter_mut().zip(groups) {
        let paths = over(LINKS.map(|(_, address)| address), last, port);
        let _ = driver.add_network_subscription(STREAM, &paths).unwrap();
    }
    let mut published = groups.to_vec();
    published.dedup();
    let (mut a, mut lanes) = host.on(|| {
        let mut a = driver_with(ThreadingMode::Shared, agents);
        let lanes: Vec<_> = published
            .iter()
            .map(|last| {
                let paths = UdpConfig {
                    retransmit_window: Some(4096),
                    ..over(PUBLISHER, *last, port)
                };
                let made = a
                    .add_network_publication(aggregate(STREAM, i32::from(*last), 1), &paths)
                    .unwrap();
                a.publication(made.lane(Lane::ZERO).unwrap()).unwrap()
            })
            .collect();
        (a, lanes)
    });
    let work = |a: &mut EmbeddedDriver, drivers: &mut [EmbeddedDriver; 2]| {
        host.on(|| {
            let _ = a.do_work().unwrap();
        });
        for driver in drivers {
            let _ = driver.do_work().unwrap();
        }
        std::thread::sleep(Duration::from_micros(100));
    };
    let run = |a: &mut EmbeddedDriver, drivers: &mut [EmbeddedDriver; 2], time: Duration| {
        let begin = Instant::now();
        while begin.elapsed() < time {
            work(a, drivers);
        }
    };
    let images = |drivers: &[EmbeddedDriver; 2]| {
        let mut of = groups.iter();
        drivers.each_ref().map(|driver| {
            let image = driver.network_image(STREAM, i32::from(*of.next().unwrap()));
            image.map(|image| image.registration())
        })
    };
    let begin = Instant::now();
    while images(&drivers).iter().any(Option::is_none) {
        assert!(begin.elapsed() < Duration::from_secs(60), "no image");
        work(&mut a, &mut drivers);
    }
    let first = images(&drivers);
    let mut of = groups.iter();
    let _readers = drivers.each_mut().map(|driver| {
        let session = i32::from(*of.next().unwrap());
        let image = driver.network_image(STREAM, session).unwrap();
        driver.subscribe_aggregate(&image, Role::Required).unwrap()
    });
    let samples = |drivers: &mut [EmbeddedDriver; 2]| {
        drivers
            .each_mut()
            .map(|driver| shared(driver).receiver.path_samples())
    };
    run(&mut a, &mut drivers, Duration::from_secs(3));
    let before = samples(&mut drivers);
    if let Some(lost) = lost {
        ip(&format!("link set {lost} down"));
    }
    // Two liveness times and a half: a binding without SMs has expired.
    run(&mut a, &mut drivers, Duration::from_nanos(LIVENESS * 5 / 2));
    let after = samples(&mut drivers);
    let kept = images(&drivers);
    let publisher = shared(&mut a).sender.counters();

    shared(&mut a).sender.ignore_naks();
    for driver in &mut drivers {
        shared(driver).receiver.drop_data_at(&[4 * EXTENT]);
    }
    for lane in &mut lanes {
        let (mut sent, begin) = (0, Instant::now());
        while sent < 32 {
            assert!(begin.elapsed() < Duration::from_secs(60), "no room");
            if matches!(lane.offer(&[7u8; 1000]), Ok(OfferOutcome::Accepted { .. })) {
                sent += 1;
            }
            work(&mut a, &mut drivers);
        }
    }
    host.on(|| {
        for _ in 0..50 {
            let _ = a.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(100));
        }
    });
    shared(&mut a).sender.heed_naks();
    let closed = |driver: &EmbeddedDriver| {
        let counters = driver.net.as_ref().unwrap().receiver_counters().unwrap();
        counters.images_closed_unrecoverable > 0
    };
    let begin = Instant::now();
    while begin.elapsed() < Duration::from_secs(3) && !drivers.iter().all(closed) {
        work(&mut a, &mut drivers);
    }
    let state = lost.map_or("both links up".to_owned(), |lost| format!("{lost} down"));
    for (at, driver) in drivers.iter().enumerate() {
        say(&format!(
            "case groups {groups:?}, {state}, driver {at}: samples of the paths {:?} then {:?}, \
             image kept {}, closed by the answer {}; publisher: adopted {}, expired {}, \
             sm_unbound {}",
            before[at],
            after[at],
            kept[at] == first[at],
            closed(driver),
            publisher.bindings_adopted,
            publisher.bindings_expired,
            publisher.sm_unbound,
        ));
    }
    drop(lanes);
    drop(a);
    for (name, _) in LINKS {
        ip(&format!("link del {name}"));
    }
}

/// What each of two drivers with two paths gets today, by the order in which they
/// took the port, on one group and on two, and with a link down.
#[test]
fn what_two_drivers_with_two_paths_get_is_measured() {
    if !inside() {
        return;
    }
    let host = Host::new();
    for groups in [[1, 1], [1, 2]] {
        for lost in [None, Some(LINKS[0].0), Some(LINKS[1].0)] {
            measure(&host, groups, lost);
        }
    }
}

/// What the kernel lets a process bind to a device, by its rights, on the interfaces
/// `first` and `second`: `two_path_hosts/rights.py` says what its lines mean.
fn device_rights(who: &str, first: &str, second: &str) {
    let done = Command::new("python3")
        .args(["-I", "-c", include_str!("two_path_hosts/rights.py")])
        .args([who, first, second])
        .output()
        .unwrap();
    say(&String::from_utf8_lossy(&done.stdout));
    let error = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{error}");
}

/// The binding to a device: by the user that runs the test on its own host, and by
/// the root of a network namespace, with its capabilities and without any.
#[test]
fn the_rights_that_a_binding_to_a_device_needs_are_measured() {
    if std::env::var_os(super::own_namespace::INSIDE).is_none()
        && std::env::var_os(super::own_namespace::REQUIRED).is_some()
    {
        let others = std::fs::read_dir("/sys/class/net").unwrap();
        let other = others
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .find(|name| std::path::Path::new("/sys/class/net").join(name).is_dir() && name != "lo")
            .expect("a second interface");
        device_rights("user of the host", "lo", &other);
    }
    if !inside() {
        return;
    }
    ip("link add k0 type veth peer name k1");
    device_rights("root of a namespace", "k0", "k1");
}

/// The ways to give the controls of each path a source, with plain sockets:
/// `two_path_hosts/ways.py` says what its lines mean.
#[test]
fn the_ways_of_a_control_source_for_each_path_are_measured() {
    if !inside() {
        return;
    }
    let host = Host::new();
    let done = Command::new("python3")
        .args(["-I", "-c", include_str!("two_path_hosts/ways.py")])
        .arg(host.keeper.id().to_string())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&done.stdout);
    say(&said);
    assert!(
        done.status.success() && said.ends_with("ways 192\n"),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}
