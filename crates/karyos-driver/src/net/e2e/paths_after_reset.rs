// SPDX-License-Identifier: Apache-2.0

//! The paths of a channel once their endpoints have been opened again
//! (karyos#1711): two that are on one interface then both stay, and the driver
//! reports them. Over scripted sockets whose interfaces the test chooses.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use karyos_io::backend::OpenError;
use karyos_io::sockets::endpoint::{InterfaceSel, MulticastConfig};

use super::*;
use crate::agents::EndpointId;
use crate::agents::tests::any_backend::{Call, Device, Local};
use crate::capabilities::NOT_APART_LABEL;
use crate::clock::SystemClock;
use crate::diagnostics::ErrorCode;
use crate::net::NetworkSubscription;
use crate::net::subscribe::tests::entry;

/// The group of the channels.
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 0, 1);

struct Rig {
    driver: EmbeddedDriver<HeapTerms, Local>,
    device: Arc<Mutex<Device>>,
    /// The most channels that the gauge has shown.
    most: u64,
}

impl Rig {
    /// A driver whose interfaces isolate paths; `10.0.0.n` is on interface `n`, and
    /// the route to the group leaves over interface 2.
    fn new() -> Self {
        let mut backend = Local::new();
        backend.isolates = true;
        backend.routes = vec![(GROUP, 2)];
        let device = Arc::clone(&backend.device);
        device.lock().unwrap().interfaces = (1..=4).map(|at| (address(at), at)).collect();
        let config = DriverConfig {
            network: Some(NetworkConfig {
                threading: ThreadingMode::Shared,
                ..NetworkConfig::default()
            }),
            ..DriverConfig::default()
        };
        let driver =
            EmbeddedDriver::with_backend(config, Box::new(SystemClock::new()), backend).unwrap();
        Self {
            driver,
            device,
            most: 0,
        }
    }

    /// Subscribes `stream_id` on the `paths`, each on the endpoint of its address.
    fn subscribe(&mut self, stream_id: i32, paths: &[u32]) -> NetworkSubscription {
        let endpoints = paths.iter().map(|at| self.hold(*at)).collect::<Vec<_>>();
        let net = self.driver.net.as_mut().unwrap();
        let later: Vec<u32> = endpoints[1..].iter().map(|endpoint| endpoint.0).collect();
        net.subscriptions
            .push(entry(endpoints[0].0, stream_id, &later));
        net.compare_paths = true;
        NetworkSubscription {
            endpoint: endpoints[0],
            stream_id,
        }
    }

    /// The endpoint of the path on `10.0.0.at`, opened if there is none.
    fn hold(&mut self, at: u32) -> EndpointId {
        let IpAddr::V4(address) = address(at) else {
            unreachable!()
        };
        let config = MulticastConfig::new(GROUP.into(), InterfaceSel::Address(address));
        // A port for each, since a scripted socket has no kernel to share it.
        let bind = SocketAddr::from(([0, 0, 0, 0], 4000 + u16::try_from(at).unwrap()));
        let net = self.driver.net.as_mut().unwrap();
        net.hold_endpoint(bind, Some(config)).unwrap()
    }

    /// Moves `10.0.0.at` to `interface`; its open endpoint does not notice.
    fn move_to(&self, at: u32, interface: u32) {
        let mut device = self.device.lock().unwrap();
        for (of, on) in &mut device.interfaces {
            if *of == address(at) {
                *on = interface;
            }
        }
    }

    /// Starts a reset of the endpoint of the path on `10.0.0.at`.
    fn reset(&mut self, at: u32) {
        let endpoint = self.hold(at);
        let net = self.driver.net.as_mut().unwrap();
        net.release_send_endpoint(endpoint);
        let (endpoints, links) = net.endpoints_mut();
        endpoints.reset(links, endpoint).unwrap();
    }

    fn cycle(&mut self) {
        let _ = self.driver.do_work().unwrap();
        self.most = self.most.max(self.gauge());
    }

    /// Runs until every endpoint is active, and a while longer.
    fn settle(&mut self) {
        self.run_until(|rig| {
            let net = rig.driver.net.as_mut().unwrap();
            let held: Vec<_> = net.send_endpoints.iter().map(|row| row.endpoint).collect();
            held.iter()
                .all(|endpoint| net.endpoints.is_active(*endpoint))
        });
        for _ in 0..3 {
            self.cycle();
        }
    }

    fn run_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            self.cycle();
            if done(self) {
                return;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    fn gauge(&self) -> u64 {
        cells(&self.driver, NOT_APART_LABEL)[0].0
    }

    /// The records: key, occurrences and message.
    fn records(&self) -> Vec<([u64; 2], u64, String)> {
        records(&self.driver)
    }
}

/// The records of paths that are not apart: key, occurrences and message.
pub(super) fn records<T: StreamTerms, B: Backend>(
    driver: &EmbeddedDriver<T, B>,
) -> Vec<([u64; 2], u64, String)> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        if record.code == ErrorCode::PathsNotApart as u32 {
            found.push((record.key, record.occurrences, record.message.to_string()));
        }
    });
    found
}

fn address(at: u32) -> IpAddr {
    Ipv4Addr::from(0x0a00_0000 + at).into()
}

/// Two channels with two paths and one with a single path share the endpoint that is
/// reset. Each of the two has a record and the gauge counts both; the third goes on
/// with none. A reset that changes nothing adds nothing, and one that parts the paths
/// ends it.
#[test]
fn paths_on_one_interface_after_a_reset_are_reported_for_each_channel() {
    let mut rig = Rig::new();
    let first = rig.subscribe(10, &[1, 2]);
    let second = rig.subscribe(11, &[1, 2]);
    let _ = rig.subscribe(12, &[1]);
    rig.settle();
    assert_eq!((rig.gauge(), rig.records().len()), (0, 0));

    rig.move_to(1, 2);
    rig.settle();
    assert_eq!(rig.most, 0, "an open endpoint stays where it is");
    for _ in 0..2 {
        rig.reset(1);
        rig.settle();
        assert_eq!(rig.gauge(), 2);
        let records = rig.records();
        assert_eq!(records.len(), 2, "{records:?}");
        for ((key, occurrences, message), channel) in records.iter().zip([first, second]) {
            let stream = u64::from(channel.stream_id.cast_unsigned());
            let key_of = u64::from(channel.endpoint.0) << 32 | stream;
            assert_eq!(*key, [key_of, 2 << 32 | 2]);
            assert_eq!(*occurrences, 1);
            assert_eq!(
                *message,
                format!(
                    "subscription to stream {stream}: paths 10.0.0.1 and 10.0.0.2 share \
                     interface 2: both work, but are not redundant"
                )
            );
        }
    }
    let net = rig.driver.net.as_ref().unwrap();
    assert_eq!(net.subscriptions.len(), 3);
    assert!(
        net.subscriptions[..2]
            .iter()
            .all(|held| held.later[0].is_some())
    );

    rig.move_to(1, 1);
    rig.reset(1);
    rig.settle();
    assert_eq!((rig.gauge(), rig.records().len()), (0, 2));
}

/// Two endpoints whose interfaces changed places are reset at the same time. There is
/// never a report, whichever comes back first, also if one waits for its port.
#[test]
fn paths_that_change_places_in_one_reset_are_not_reported() {
    for waits in [None, Some(1), Some(2)] {
        for order in [[1, 2], [2, 1]] {
            let mut rig = Rig::new();
            let _ = rig.subscribe(10, &order);
            rig.settle();
            rig.move_to(1, 2);
            rig.move_to(2, 1);
            rig.device.lock().unwrap().taken = waits.map(address);
            rig.reset(order[0]);
            rig.reset(order[1]);
            if let Some(waits) = waits {
                // The other one is back while this one still waits.
                let back = rig.hold(3 - waits);
                rig.run_until(|rig| {
                    let net = rig.driver.net.as_ref().unwrap();
                    net.reopens_waited() == 1 && net.endpoints.is_active(back)
                });
                rig.device.lock().unwrap().taken = None;
            }
            rig.settle();
            assert_eq!(rig.most, 0, "{waits:?} {order:?}");
            assert_eq!(rig.records(), [], "{waits:?} {order:?}");
            assert!(rig.driver.net.as_ref().unwrap().subscriptions[0].later[0].is_some());
        }
    }
}

/// Of two paths on one interface one fails for good: the other is alone there.
#[test]
fn a_path_that_fails_for_good_ends_the_report() {
    let mut rig = Rig::new();
    let _ = rig.subscribe(10, &[1, 2]);
    rig.settle();
    rig.move_to(1, 2);
    rig.reset(1);
    rig.settle();
    assert_eq!(rig.gauge(), 1);
    rig.device.lock().unwrap().busy = Some((Call::Reopen, Err(OpenError::BoundExpired)));
    rig.reset(1);
    rig.run_until(|rig| rig.driver.net.as_ref().unwrap().endpoints_failed() == 1);
    rig.cycle();
    assert_eq!((rig.gauge(), rig.records().len()), (0, 1));
}

/// A channel that is removed takes its report with it, and another one on the same
/// endpoints is judged afresh.
#[test]
fn a_removed_channel_leaves_no_report_behind() {
    let mut rig = Rig::new();
    let first = rig.subscribe(10, &[1, 2]);
    let _ = rig.subscribe(11, &[1]);
    let _ = rig.subscribe(12, &[2]);
    rig.settle();
    rig.move_to(1, 2);
    rig.reset(1);
    rig.settle();
    assert_eq!(rig.gauge(), 1);
    let net = rig.driver.net.as_mut().unwrap();
    assert!(net.remove_subscription(first).unwrap());
    rig.settle();
    assert_eq!((rig.gauge(), rig.records().len()), (0, 1));
    let _ = rig.subscribe(13, &[1, 2]);
    rig.settle();
    assert_eq!((rig.gauge(), rig.records().len()), (1, 2));
}

/// The gauge no longer counts a channel in the cycle that takes it away, also if its
/// removal had to wait for room in the ring, or an agent fails in that cycle or has
/// failed before.
#[test]
fn a_channel_that_goes_is_not_counted_in_that_cycle() {
    let affected = || {
        let mut rig = Rig::new();
        let channel = rig.subscribe(10, &[1, 2]);
        rig.settle();
        rig.move_to(1, 2);
        rig.reset(1);
        rig.settle();
        assert_eq!(rig.gauge(), 1);
        (rig, channel)
    };
    let (mut rig, channel) = affected();
    let net = rig.driver.net.as_mut().unwrap();
    let _ = net.fill_receiver_ring();
    net.remove_subscription_later(channel);
    assert_eq!(net.pending_unsubscribes(), 1);
    rig.run_until(|rig| rig.driver.net.as_ref().unwrap().pending_unsubscribes() == 0);
    assert_eq!(rig.gauge(), 0);

    // Removed before the cycle in which the agent fails, and after it.
    for before in [true, false] {
        let (mut rig, channel) = affected();
        let net = rig.driver.net.as_mut().unwrap();
        if before {
            assert!(net.remove_subscription(channel).unwrap());
        }
        net.links
            .sender
            .post(|_reply| crate::agents::AgentCommand::Panic)
            .unwrap();
        assert!(rig.driver.do_work().is_err());
        assert_eq!(rig.gauge(), u64::from(!before));
        if !before {
            let net = rig.driver.net.as_mut().unwrap();
            assert!(net.remove_subscription(channel).unwrap());
            assert!(rig.driver.do_work().is_err());
            assert_eq!(rig.gauge(), 0);
        }
    }
}

/// Two paths that shared an interface share another one after a reset of both, or
/// after they had parted: a record of its own names that one.
#[test]
fn paths_that_share_another_interface_have_another_record() {
    let mut rig = Rig::new();
    let _ = rig.subscribe(10, &[1, 2]);
    rig.settle();
    for (places, records) in [([2, 2], 1), ([3, 3], 2), ([1, 2], 2), ([4, 4], 3)] {
        for (at, place) in [1, 2].into_iter().zip(places) {
            rig.move_to(at, place);
            rig.reset(at);
        }
        rig.settle();
        assert_eq!(rig.records().len(), records, "{places:?}");
    }
    for ((key, occurrences, message), on) in rig.records().iter().zip([2, 3, 4]) {
        assert_eq!((key[1], *occurrences), (on << 32 | 2, 1));
        assert!(
            message.contains(&format!("share interface {on}:")),
            "{message}"
        );
    }
}

/// Of four paths two come to share an interface, then the other two: the second pair
/// has a record too, and the channel counts once until both have parted.
#[test]
fn a_second_pair_of_one_channel_is_reported_too() {
    let mut rig = Rig::new();
    let _ = rig.subscribe(10, &[1, 2, 3, 4]);
    rig.settle();
    for (moved, to, gauge, records) in [(1, 2, 1, 1), (3, 4, 1, 2), (1, 1, 1, 2), (3, 3, 0, 2)] {
        rig.move_to(moved, to);
        rig.reset(moved);
        rig.settle();
        let found = (rig.gauge(), rig.records().len());
        assert_eq!(found, (gauge, records), "{moved} to {to}");
    }
    let found: Vec<_> = rig.records().iter().map(|(key, ..)| key[1]).collect();
    assert_eq!(found, [2 << 32 | 2, 4 << 32 | 5 << 8 | 2]);
}

/// A path that no longer names its interface after a reset is reported as such.
#[test]
fn a_path_without_an_interface_after_a_reset_is_reported() {
    let mut rig = Rig::new();
    let _ = rig.subscribe(10, &[1, 2]);
    // With one path there is nothing to tell apart.
    let _ = rig.subscribe(11, &[2]);
    rig.settle();
    rig.device.lock().unwrap().interfaces.remove(1);
    rig.reset(2);
    rig.settle();
    assert_eq!(rig.gauge(), 1);
    let records = rig.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0[1], 7 << 8 | 2);
    assert!(
        records[0]
            .2
            .contains("the interface of path 10.0.0.2 is not known"),
        "{records:?}"
    );
}

/// The same for publications, which the driver adds itself: two of them with the same
/// paths, and one with a single path.
#[cfg(target_os = "linux")]
#[test]
fn publications_on_one_interface_after_a_reset_are_reported() {
    use karyos_protocol::channel::{Destination, Interface, UdpConfig};

    let mut rig = Rig::new();
    let any = IpAddr::from(Ipv4Addr::UNSPECIFIED);
    rig.device.lock().unwrap().interfaces = vec![(LOOPBACK, 1), (any, 2)];
    let two = UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from((GROUP, 4001)),
            ttl: Some(0),
        },
        interface: None,
        paths: vec![Interface::Address(LOOPBACK), Interface::Address(any)],
        ..channel(ANY_PORT, true)
    };
    let one = UdpConfig {
        interface: Some(Interface::Address(LOOPBACK)),
        paths: Vec::new(),
        ..two.clone()
    };
    let mut added = Vec::new();
    for (stream, channel) in [(10, &two), (11, &two), (12, &one)] {
        // The table and the route of the rig answer for the host, and its sockets are
        // scripted: no host refuses this.
        let publication = rig
            .driver
            .add_network_publication(aggregate(stream, 3, 1), channel);
        added.push(publication.unwrap());
    }
    rig.settle();
    assert_eq!((rig.gauge(), rig.records().len()), (0, 0));
    let net = rig.driver.net.as_ref().unwrap();
    let shared = net.publications[0].endpoint;
    assert!(
        net.publications
            .iter()
            .all(|entry| entry.endpoint == shared)
    );
    rig.device.lock().unwrap().interfaces[0].1 = 2;
    let (endpoints, links) = rig.driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, shared).unwrap();
    rig.settle();
    assert_eq!(rig.gauge(), 2);
    let records = rig.records();
    let keys: Vec<_> = records.iter().map(|(key, ..)| *key).collect();
    let expected: Vec<_> = added[..2]
        .iter()
        .map(|publication| [publication.registration(), 2 << 32 | 1])
        .collect();
    assert_eq!(keys, expected);
    assert!(
        records[0]
            .2
            .starts_with("publication of stream 10, session 3: paths 127.0.0.1 and 0.0.0.0 share"),
        "{records:?}"
    );
    for (publication, left) in added[..2].iter().zip([1, 0]) {
        rig.driver.remove_aggregate(publication).unwrap();
        rig.run_until(|rig| rig.gauge() == left);
    }
}
