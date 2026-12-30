// SPDX-License-Identifier: Apache-2.0

//! Two drivers on one host whose images receive a group on one port
//! (karyos#1745).

use std::time::Instant;

use super::*;

const STREAM: i32 = 10;
const EXTENT: u32 = 1056;
const WATCHED: Duration = Duration::from_secs(3);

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
        eprintln!("groups {groups:?}: {seen:#?}");
        if seen
            .iter()
            .any(|seen| seen.closed.is_none() || !seen.sampled)
        {
            missing.push(groups);
        }
    }
    assert!(missing.is_empty(), "without their replies: {missing:?}");
}
