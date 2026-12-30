// SPDX-License-Identifier: Apache-2.0

//! Two drivers on one host whose images receive a group on one port
//! (karyos#1745).

use std::time::Instant;

use super::*;

const STREAM: i32 = 10;
const EXTENT: u32 = 1056;
const WATCHED: Duration = Duration::from_secs(3);
/// The liveness of an image in the test that waits for longer.
const LIVENESS: u64 = 2_000_000_000;

fn to(last: u8, port: u16) -> UdpConfig {
    UdpConfig {
        destination: Destination::Multicast {
            group: SocketAddr::from(([239, 255, 45, last], port)),
            ttl: None,
        },
        ..channel(ANY_PORT, true)
    }
}

/// The session that is published to the group of `channel`.
fn session(channel: &UdpConfig) -> i32 {
    match channel.destination {
        Destination::Multicast {
            group: SocketAddr::V4(group),
            ..
        } => i32::from(group.ip().octets()[3]),
        _ => 0,
    }
}

#[derive(Debug)]
#[allow(dead_code, reason = "read by its debug text")]
struct Seen {
    closed: Option<Duration>,
    sampled: bool,
    nak_replies_unbound: u64,
    rttm_replies_unbound: u64,
}

/// What the image of each driver got after the same loss, in the order in which
/// the drivers bound the port.
fn lose_in_each(groups: &[u8]) -> Vec<Seen> {
    let port = free_port();
    let channels: Vec<_> = groups.iter().map(|last| to(*last, port)).collect();
    let mut drivers: Vec<_> = groups
        .iter()
        .map(|_| driver(ThreadingMode::Shared))
        .collect();
    for (driver, channel) in drivers.iter_mut().zip(&channels) {
        let _ = driver.add_network_subscription(STREAM, channel).unwrap();
    }
    let mut a = driver(ThreadingMode::Shared);
    let mut published: Vec<UdpConfig> = channels.clone();
    published.dedup_by(|a, b| a.destination == b.destination);
    let mut lanes = Vec::new();
    for channel in &published {
        let small = UdpConfig {
            retransmit_window: Some(4096),
            ..channel.clone()
        };
        let publication = a
            .add_network_publication(aggregate(STREAM, session(channel), 1), &small)
            .unwrap();
        lanes.push(
            a.publication(publication.lane(Lane::ZERO).unwrap())
                .unwrap(),
        );
    }
    let work = |a: &mut EmbeddedDriver, drivers: &mut Vec<EmbeddedDriver>| {
        let _ = a.do_work().unwrap();
        for driver in drivers.iter_mut() {
            let _ = driver.do_work().unwrap();
        }
        std::thread::sleep(Duration::from_micros(100));
    };
    let begin = Instant::now();
    while !drivers
        .iter()
        .zip(&channels)
        .all(|(d, channel)| d.network_image(STREAM, session(channel)).is_some())
    {
        assert!(begin.elapsed() < Duration::from_secs(60), "no image");
        work(&mut a, &mut drivers);
    }
    let _readers: Vec<_> = drivers
        .iter_mut()
        .zip(&channels)
        .map(|(driver, channel)| {
            let image = driver.network_image(STREAM, session(channel)).unwrap();
            driver.subscribe_aggregate(&image, Role::Required).unwrap()
        })
        .collect();
    let mut sampled = vec![false; drivers.len()];
    let begin = Instant::now();
    while begin.elapsed() < WATCHED && !sampled.iter().all(|seen| *seen) {
        work(&mut a, &mut drivers);
        for (driver, sampled) in drivers.iter_mut().zip(&mut sampled) {
            *sampled = shared(driver)
                .receiver
                .path_samples()
                .iter()
                .any(|n| *n > 0);
        }
    }
    shared(&mut a).sender.ignore_naks();
    for driver in &mut drivers {
        shared(driver).receiver.drop_data_at(&[4 * EXTENT]);
    }
    for lane in &mut lanes {
        let mut sent = 0;
        while sent < 32 {
            if matches!(
                lane.offer(&[7u8; 1000]).unwrap(),
                OfferOutcome::Accepted { .. }
            ) {
                sent += 1;
            }
            work(&mut a, &mut drivers);
        }
    }
    for _ in 0..50 {
        let _ = a.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
    shared(&mut a).sender.heed_naks();
    let counters =
        |driver: &EmbeddedDriver| driver.net.as_ref().unwrap().receiver_counters().unwrap();
    let begin = Instant::now();
    let mut closed = vec![None; drivers.len()];
    while begin.elapsed() < WATCHED && closed.iter().any(Option::is_none) {
        work(&mut a, &mut drivers);
        for (driver, closed) in drivers.iter().zip(&mut closed) {
            if closed.is_none() && counters(driver).images_closed_unrecoverable > 0 {
                *closed = Some(begin.elapsed());
            }
        }
    }
    drivers
        .iter()
        .zip(closed.into_iter().zip(sampled))
        .map(|(driver, (closed, sampled))| Seen {
            closed,
            sampled,
            nak_replies_unbound: counters(driver).nak_replies_unbound,
            rttm_replies_unbound: counters(driver).rttm_replies_unbound,
        })
        .collect()
}

/// One subscription names its paths and one does not, to one stream of one
/// publisher: each path has the endpoint of its channel, whichever subscription
/// came first. When either is removed the publisher still takes the SMs of the
/// image, for longer than twice its liveness, and a loss is repaired.
#[test]
fn a_mixed_image_outlives_either_subscription() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    // The address of the interface that the default route takes.
    let host = {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let _ = socket.connect("239.255.45.9:9");
        socket.local_addr().unwrap().ip()
    };
    if host.is_loopback() || host.is_unspecified() {
        crate::test_ports::skipped("host", "no second interface");
        return;
    }
    let agents = AgentConfig {
        image_liveness_timeout: LIVENESS,
        ..AgentConfig::default()
    };
    for (declared_first, first_goes) in [(false, true), (false, false), (true, true), (true, false)]
    {
        let plain = UdpConfig {
            interface: None,
            ..to(9, free_port())
        };
        let declared = UdpConfig {
            paths: vec![
                Interface::Address(host),
                Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ],
            ..plain.clone()
        };
        let case = format!("declared first {declared_first}, first goes {first_goes}");
        let mut a = driver_with(ThreadingMode::Shared, agents);
        let mut b = driver_with(ThreadingMode::Shared, agents);
        let channels = if declared_first {
            [&declared, &plain]
        } else {
            [&plain, &declared]
        };
        let handles = channels.map(|to| b.add_network_subscription(STREAM, to).unwrap());
        let publication = a
            .add_network_publication(aggregate(STREAM, 9, 1), &plain)
            .unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            let net = drivers[1].net.as_ref().unwrap();
            drivers[1].network_image(STREAM, 9).is_some()
                && net.receiver_counters().unwrap().paths_bound >= 1
        });
        let image = b.network_image(STREAM, 9).unwrap();
        let _reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        b.remove_network_subscription(handles[usize::from(!first_goes)])
            .unwrap();
        let begin = Instant::now();
        while begin.elapsed() < Duration::from_nanos(LIVENESS * 5 / 2) {
            let _ = a.do_work().unwrap();
            let _ = b.do_work().unwrap();
            std::thread::sleep(Duration::from_micros(200));
        }
        let held = b.network_image(STREAM, 9).expect(&case);
        assert_eq!(held.registration(), image.registration(), "{case}");
        let seen = shared(&mut a).sender.counters();
        assert_eq!(
            (seen.bindings_adopted, seen.sm_unbound),
            (0, 0),
            "{case}: {seen:?}"
        );
        let counters = |b: &EmbeddedDriver| b.net.as_ref().unwrap().receiver_counters().unwrap();
        let before = counters(&b);
        shared(&mut b).receiver.drop_data(&[1, 2]);
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        let mut sent = 0;
        pump(&mut [&mut a, &mut b], |drivers| {
            if sent < 8 && matches!(lane.offer(&[7; 1000]), Ok(OfferOutcome::Accepted { .. })) {
                sent += 1;
            }
            let now = counters(&*drivers[1]);
            now.data_committed >= before.data_committed + 8 && now.naks > before.naks
        });
        assert_eq!(counters(&b).images_retired, 0, "{case}");
    }
}

/// Each of two drivers on one port gets the replies to its own requests.
#[test]
fn each_of_two_drivers_on_a_port_gets_its_replies() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let mut missing = Vec::new();
    for groups in [&[1][..], &[1, 1], &[1, 2], &[2, 1]] {
        let seen = lose_in_each(groups);
        if seen
            .iter()
            .any(|seen| seen.closed.is_none() || !seen.sampled)
        {
            missing.push((groups, seen));
        }
    }
    assert!(missing.is_empty(), "without their replies: {missing:#?}");
}

/// What the driver recorded of its control endpoints.
fn recoveries(driver: &EmbeddedDriver) -> Vec<[u64; 2]> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        if record.code == crate::diagnostics::ErrorCode::ControlEndpointRecovery as u32 {
            found.push(record.key);
        }
    });
    found
}

/// Two drivers on a group, the control endpoint of the second of which fails for
/// good because another socket has its port after a reset. Once the port is free
/// the image goes on from the same address, with the binding that it had. If it
/// stays taken, the image ends half a liveness later, and a new one comes from a
/// new port.
#[test]
fn a_failed_control_endpoint_comes_back_or_its_image_ends() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let mut agents = AgentConfig {
        image_liveness_timeout: 2 * LIVENESS,
        ..AgentConfig::default()
    };
    agents.sessions.alias_quarantine = 100_000_000;
    for freed in [true, false] {
        let channel = UdpConfig {
            interface: None,
            ..to(8, free_port())
        };
        let mut a = driver_with(ThreadingMode::Shared, agents);
        let mut b = driver_with(ThreadingMode::Shared, agents);
        let _ = b.add_network_subscription(STREAM, &channel).unwrap();
        let _ = a
            .add_network_publication(aggregate(STREAM, 8, 1), &channel)
            .unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].network_image(STREAM, 8).is_some()
        });
        let image = b.network_image(STREAM, 8).unwrap().registration();
        let address = b.network_solicit_endpoints()[0];
        let net = b.net.as_mut().unwrap();
        let old = net.solicit_endpoint_id().unwrap();
        net.occupy_ports_on_reset();
        let (endpoints, links) = net.endpoints_mut();
        endpoints.reset(links, old).unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].net.as_ref().unwrap().endpoints_failed() == 1
        });
        let taken = b.net.as_mut().unwrap().take_occupied();
        assert_eq!(taken.len(), 1);
        let held = (!freed).then_some(taken);
        let failed_at = Instant::now();
        pump(&mut [&mut a, &mut b], |drivers| {
            !recoveries(drivers[1]).is_empty()
        });
        let took = failed_at.elapsed();
        assert!(took < Duration::from_nanos(LIVENESS * 2), "{took:?}");
        if freed {
            assert_eq!(recoveries(&b), [[u64::from(old.0), 1]]);
            assert_eq!(b.network_solicit_endpoints(), [address]);
            let begin = Instant::now();
            pump(&mut [&mut a, &mut b], |_| {
                begin.elapsed() > Duration::from_nanos(LIVENESS * 5 / 2)
            });
            let now = b.network_image(STREAM, 8).unwrap().registration();
            assert_eq!(now, image);
            let seen = shared(&mut a).sender.counters();
            assert_eq!((seen.bindings_adopted, seen.sm_unbound), (0, 0), "{seen:?}");
        } else {
            assert_eq!(recoveries(&b), [[u64::from(old.0), 2]]);
            pump(&mut [&mut a, &mut b], |drivers| {
                let now = drivers[1].network_image(STREAM, 8);
                now.is_some_and(|now| now.registration() != image)
            });
            assert_ne!(b.network_solicit_endpoints(), [address]);
        }
        let ended = u64::from(!freed);
        let expected = crate::net::ControlRecoveries {
            recovered: 1 - ended,
            failed: ended,
            images_ended: ended,
        };
        assert_eq!(b.network_control_recoveries(), expected);
        drop(held);
    }
}

/// More images of one publisher than it answers probes for in a second: each has
/// its turn, again and again, and the publisher refuses none.
#[test]
fn the_images_of_a_publisher_take_turns_with_their_probes() {
    const IMAGES: i32 = 24;
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let channel = UdpConfig {
        interface: None,
        ..to(7, free_port())
    };
    let mut a = driver(ThreadingMode::Shared);
    let mut b = driver(ThreadingMode::Shared);
    let _ = b.add_network_subscription(STREAM, &channel).unwrap();
    for session in 1..=IMAGES {
        let _ = a
            .add_network_publication(aggregate(STREAM, session, 1), &channel)
            .unwrap();
    }
    pump(&mut [&mut a, &mut b], |drivers| {
        let taken = shared(drivers[1]).receiver.samples_taken();
        taken.len() == 24 && taken.iter().all(|(_, samples)| *samples >= 3)
    });
    let counters = b.net.as_ref().unwrap().receiver_counters().unwrap();
    assert!(counters.rttm_waited > 0, "{counters:?}");
    let replies = shared(&mut a).sender.counters();
    assert_eq!(replies.rttm_refused, 0, "{replies:?}");
}

/// The publisher forgets the receiver before its control endpoint is back: the
/// recovery is no membership. The publisher refuses the SMs of the image and
/// adopts nothing, and a required receiver stays lost.
#[test]
fn a_recovery_does_not_bring_an_expired_member_back() {
    use crate::membership::{PublicationRoles, ReceiverIdentity, Strategy};
    use karyos_protocol::cnc::NetworkAdmission;

    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    let timeout = |image_liveness_timeout| AgentConfig {
        image_liveness_timeout,
        ..AgentConfig::default()
    };
    for required in [vec![], vec![77]] {
        let channel = UdpConfig {
            interface: None,
            ..to(11, free_port())
        };
        let lost = if required.is_empty() {
            NetworkAdmission::Open
        } else {
            NetworkAdmission::LostRequired
        };
        let mut a = driver_with(ThreadingMode::Shared, timeout(LIVENESS / 2));
        let mut b = driver_with(ThreadingMode::Shared, timeout(LIVENESS * 4));
        let identity = ReceiverIdentity {
            receiver_id: core::num::NonZeroU64::new(77).unwrap(),
            group_tag: 0,
        };
        let _ = b
            .add_network_subscription_as(STREAM, &channel, identity)
            .unwrap();
        let roles = PublicationRoles {
            strategy: Strategy::Min,
            required,
            tags: Vec::new(),
        };
        let publication = a
            .add_network_publication_with_roles(aggregate(STREAM, 11, 1), &channel, roles)
            .unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].network_image(STREAM, 11).is_some()
                && drivers[0].network_publication_admission(&publication)
                    == Some(NetworkAdmission::Open)
        });
        let net = b.net.as_mut().unwrap();
        let old = net.solicit_endpoint_id().unwrap();
        net.occupy_ports_on_reset();
        let (endpoints, links) = net.endpoints_mut();
        endpoints.reset(links, old).unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].net.as_ref().unwrap().endpoints_failed() == 1
                && shared(drivers[0]).sender.counters().bindings_expired >= 1
                && drivers[0].network_publication_admission(&publication) == Some(lost)
        });
        drop(b.net.as_mut().unwrap().take_occupied());
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].network_control_recoveries().recovered == 1
        });
        let begin = Instant::now();
        pump(&mut [&mut a, &mut b], |_| begin.elapsed() > WATCHED);
        let seen = shared(&mut a).sender.counters();
        assert!(seen.sm_unbound > 0, "{lost:?}: {seen:?}");
        assert_eq!(seen.bindings_adopted, 0, "{lost:?}: {seen:?}");
        assert_eq!(a.network_publication_admission(&publication), Some(lost));
    }
}
