// SPDX-License-Identifier: Apache-2.0

//! The unicast replies of a publisher to an image of a multicast subscription,
//! where the driver has more endpoints on the port of the group (karyos#1728).
//! Linux gives a unicast datagram to only one of the sockets that share a port,
//! in practice the one that was bound last.

use std::time::Instant;

use super::*;
use crate::agents::EndpointId;
use crate::agents::roles::{LOST_FROM_START, ReceiverCounters};

const STREAM: i32 = 10;
/// The extent of a message of 1000 bytes in the log.
const EXTENT: u32 = 1056;
/// How long a case is watched. With its replies an image closes in milliseconds.
const WATCHED: Duration = Duration::from_secs(3);

/// Which endpoint is reset once both subscriptions exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reset {
    None,
    Own,
    Other,
}

/// What an image got after a loss that the publisher can no longer repair.
#[derive(Debug)]
struct Seen {
    /// Until the image closed as unrecoverable.
    closed: Option<Duration>,
    /// The paths that measured a round trip, and how many the image has.
    sampled: (usize, usize),
    /// Replies that found no image: to NAKs, and to round trip requests.
    unbound: (u64, u64),
}

impl Seen {
    fn complete(&self) -> bool {
        self.closed.is_some() && self.sampled.0 == self.sampled.1 && self.unbound == (0, 0)
    }
}

fn to(last: u8, port: u16, ttl: Option<u8>) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from(([239, 255, 17, last], port)),
            ttl,
        },
        ..channel(ANY_PORT, true)
    }
}

fn open() -> EmbeddedDriver {
    driver(ThreadingMode::Shared)
}

/// A subscriber whose images send from its `control` endpoint (ADR-0154), or
/// from the port of their group: one that has none, or whose channel declares
/// paths.
fn subscriber(control: bool) -> EmbeddedDriver {
    EmbeddedDriver::with_config(DriverConfig {
        network: Some(NetworkConfig {
            threading: ThreadingMode::Shared,
            control_endpoint: control,
            ..NetworkConfig::default()
        }),
        ..DriverConfig::default()
    })
    .unwrap()
}

fn counters(driver: &EmbeddedDriver) -> ReceiverCounters {
    driver.net.as_ref().unwrap().receiver_counters().unwrap()
}

/// The paths of the images: the first of each, and the later ones.
fn bound_paths(driver: &EmbeddedDriver) -> usize {
    usize::try_from(counters(driver).paths_bound).unwrap() + 1
}

/// The paths of the image that measured a round trip.
fn measured(driver: &mut EmbeddedDriver) -> usize {
    let samples = shared(driver).receiver.path_samples();
    samples.iter().filter(|samples| **samples > 0).count()
}

fn reset(driver: &mut EmbeddedDriver, endpoint: EndpointId) {
    let before = driver.net.as_ref().unwrap().reopened();
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, endpoint).unwrap();
    pump(&mut [driver], |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        net.reopened() > before && net.endpoints.is_active(endpoint)
    });
}

/// Publishes to `channel`, loses one datagram on the way to the image of
/// `subscriber`, and lets the publisher hear of it only when it has the data no
/// longer. `paths` is how many of them the image has.
fn lose_for_good(subscriber: &mut EmbeddedDriver, channel: &UdpConfig, paths: usize) -> Seen {
    let mut a = open();
    let small = UdpConfig {
        retransmit_window: Some(4096),
        ..channel.clone()
    };
    let publication = a
        .add_network_publication(aggregate(STREAM, 3, 1), &small)
        .unwrap();
    let mut image = None;
    pump(&mut [&mut a, &mut *subscriber], |drivers| {
        image = drivers[1].network_image(STREAM, 3);
        image.is_some() && bound_paths(&*drivers[1]) >= paths
    });
    let _reader = subscriber
        .subscribe_aggregate(&image.unwrap(), Role::Required)
        .unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    // Each path asks for a round trip at once.
    let begin = Instant::now();
    let mut sampled = 0;
    while begin.elapsed() < WATCHED {
        sampled = measured(subscriber);
        if sampled >= paths {
            break;
        }
        let _ = a.do_work().unwrap();
        let _ = subscriber.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
    shared(&mut a).sender.ignore_naks();
    shared(subscriber).receiver.drop_data_at(&[4 * EXTENT]);
    let mut sent = 0;
    pump(&mut [&mut a, &mut *subscriber], |_| {
        if matches!(
            lane.offer(&[7u8; 1000]).unwrap(),
            OfferOutcome::Accepted { .. }
        ) {
            sent += 1;
        }
        sent == 32
    });
    for _ in 0..50 {
        let _ = a.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
    shared(&mut a).sender.heed_naks();
    let begin = Instant::now();
    let mut closed = None;
    while begin.elapsed() < WATCHED {
        let _ = a.do_work().unwrap();
        let _ = subscriber.do_work().unwrap();
        let seen = counters(subscriber);
        if seen.images_closed_unrecoverable > 0 {
            closed = Some(begin.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    let seen = counters(subscriber);
    Seen {
        closed,
        sampled: (sampled, paths),
        unbound: (seen.nak_replies_unbound, seen.rttm_replies_unbound),
    }
}

fn missing(cases: &[(String, Seen)]) -> Vec<&(String, Seen)> {
    cases.iter().filter(|(_, seen)| !seen.complete()).collect()
}

/// Two subscriptions to different groups on one port: the image of each gets its
/// replies, whichever was added first, also after a reset of either endpoint.
#[test]
fn each_of_two_groups_on_a_port_gets_its_replies() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    for control in [true, false] {
        let mut cases = Vec::new();
        for last in [false, true] {
            for again in [Reset::None, Reset::Own, Reset::Other] {
                let port = free_port();
                let (own, other) = (to(1, port, None), to(2, port, None));
                let mut b = subscriber(control);
                let mut add = |stream, channel| {
                    let handle = b.add_network_subscription(stream, channel).unwrap();
                    pump(&mut [&mut b], |drivers| {
                        let endpoints = &drivers[0].net.as_ref().unwrap().endpoints;
                        endpoints.is_active(handle.endpoint())
                    });
                    handle.endpoint()
                };
                let (mine, others) = if last {
                    let others = add(STREAM + 1, &other);
                    (add(STREAM, &own), others)
                } else {
                    let mine = add(STREAM, &own);
                    (mine, add(STREAM + 1, &other))
                };
                assert_ne!(mine, others);
                match again {
                    Reset::None => {}
                    Reset::Own => reset(&mut b, mine),
                    Reset::Other => reset(&mut b, others),
                }
                let seen = lose_for_good(&mut b, &own, 1);
                cases.push((
                    format!("control {control}, added last {last}, reset {again:?}"),
                    seen,
                ));
            }
        }
        let missing = missing(&cases);
        assert!(missing.is_empty(), "without their replies: {missing:#?}");
    }
}

/// One subscription over two paths: the replies on each of them count.
#[test]
fn each_path_of_a_subscription_gets_its_replies() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let channel = UdpConfig {
        paths: vec![
            Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ],
        ..to(3, free_port(), None)
    };
    let mut b = open();
    let _ = b.add_network_subscription(STREAM, &channel).unwrap();
    if b.network_path_counters().1 > 0 {
        crate::test_ports::skipped("host", "the second path did not join");
        return;
    }
    let cases = [("two paths".to_owned(), lose_for_good(&mut b, &channel, 2))];
    let missing = missing(&cases);
    assert!(missing.is_empty(), "without their replies: {missing:#?}");
}

/// Two subscriptions to one group that name different TTLs share the endpoint
/// that receives, so they have the replies in common.
#[test]
fn two_ttls_of_a_group_share_the_endpoint_of_the_replies() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    for control in [true, false] {
        let port = free_port();
        let own = to(4, port, Some(1));
        let mut b = subscriber(control);
        let mine = b.add_network_subscription(STREAM, &own).unwrap();
        let other = b
            .add_network_subscription(STREAM + 1, &to(4, port, Some(2)))
            .unwrap();
        assert_eq!(mine.endpoint(), other.endpoint());
        let cases = [("two TTLs".to_owned(), lose_for_good(&mut b, &own, 1))];
        let missing = missing(&cases);
        assert!(missing.is_empty(), "without their replies: {missing:#?}");
    }
}

/// Two subscriptions to one group, one of which names its interface, have an
/// endpoint each: the image of the one added first gets its replies.
#[test]
fn a_group_on_a_named_and_an_unnamed_interface_gets_its_replies() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    for control in [true, false] {
        let named = UdpConfig {
            interface: Some(Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            ..to(5, free_port(), None)
        };
        let own = UdpConfig {
            interface: None,
            ..named.clone()
        };
        let mut b = subscriber(control);
        let mine = b.add_network_subscription(STREAM, &own).unwrap();
        let other = b.add_network_subscription(STREAM + 1, &named).unwrap();
        assert_ne!(mine.endpoint(), other.endpoint());
        let cases = [(
            "a named interface".to_owned(),
            lose_for_good(&mut b, &own, 1),
        )];
        let missing = missing(&cases);
        assert!(missing.is_empty(), "without their replies: {missing:#?}");
    }
}

/// The image of the group added first closes in every threading mode once its
/// loss can no longer be repaired, with one path and with two.
#[test]
fn an_image_hears_of_its_loss_in_every_threading_mode() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let any = Interface::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let local = Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut open_ends = Vec::new();
    for mode in [
        ThreadingMode::Shared,
        ThreadingMode::SharedNetwork,
        ThreadingMode::Dedicated,
    ] {
        for paths in [Vec::new(), vec![any.clone(), local.clone()]] {
            let case = format!("{mode:?}, paths {}", paths.len());
            let port = free_port();
            let own = UdpConfig {
                paths,
                ..to(6, port, None)
            };
            // Its receiver runs where no test reaches it.
            LOST_FROM_START.set(vec![4 * EXTENT]);
            let mut b = driver(mode);
            LOST_FROM_START.take();
            let _ = b.add_network_subscription(STREAM, &own).unwrap();
            let _ = b
                .add_network_subscription(STREAM + 1, &to(7, port, None))
                .unwrap();
            let mut a = open();
            let small = UdpConfig {
                retransmit_window: Some(4096),
                ..own.clone()
            };
            let publication = a
                .add_network_publication(aggregate(STREAM, 3, 1), &small)
                .unwrap();
            let mut image = None;
            pump(&mut [&mut a, &mut b], |drivers| {
                image = drivers[1].network_image(STREAM, 3);
                image.is_some()
            });
            let image = image.unwrap().registration();
            let mut lane = a
                .publication(publication.lane(Lane::ZERO).unwrap())
                .unwrap();
            shared(&mut a).sender.ignore_naks();
            let mut sent = 0;
            pump(&mut [&mut a, &mut b], |_| {
                if matches!(
                    lane.offer(&[7u8; 1000]).unwrap(),
                    OfferOutcome::Accepted { .. }
                ) {
                    sent += 1;
                }
                sent == 32
            });
            for _ in 0..50 {
                let _ = a.do_work().unwrap();
                std::thread::sleep(Duration::from_micros(100));
            }
            shared(&mut a).sender.heed_naks();
            let begin = Instant::now();
            let mut closed = None;
            while closed.is_none() && begin.elapsed() < WATCHED {
                let _ = a.do_work().unwrap();
                let _ = b.do_work().unwrap();
                let held = b.network_image(STREAM, 3);
                if held.is_none_or(|held| held.registration() != image) {
                    closed = Some(begin.elapsed());
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            if closed.is_none() {
                open_ends.push(case);
            }
        }
    }
    assert!(open_ends.is_empty(), "never closed: {open_ends:?}");
}
