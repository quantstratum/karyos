// SPDX-License-Identifier: Apache-2.0

//! A receiving half that stops on an error of its socket (karyos#1572), on
//! real sockets and in every threading mode: the driver resets the endpoint
//! by itself and data arrives again. One test destroys the socket for real,
//! in the privileged gate (`scripts/privileged-test.sh`); the others give
//! the half the error that such a destroy gives.

use karyos_client::ClientPublication;
use karyos_io::sockets::ops::Errno;

use super::*;
use crate::agents::{AgentCommand, EndpointId};
use crate::net::NetworkPublicationState;

const MODES: [ThreadingMode; 3] = [
    ThreadingMode::Shared,
    ThreadingMode::Dedicated,
    ThreadingMode::SharedNetwork,
];

/// Stops the receiving half of `endpoint` as a destroyed socket does.
fn fail_receive(driver: &EmbeddedDriver, endpoint: EndpointId) {
    let links = driver.net.as_ref().unwrap().links();
    links
        .receiver
        .post(|_reply| AgentCommand::FailReceive {
            endpoint,
            errno: Errno::CONNABORTED,
        })
        .unwrap();
}

/// Sends `count` numbered messages of 1000 bytes on `lane` and reads each
/// of them, once and in order: more than a window of them needs the
/// receiver's status messages.
fn delivers(
    drivers: &mut [&mut EmbeddedDriver],
    lane: &mut ClientPublication<HeapTerms>,
    reader: &mut AggregateSubscription<HeapTerms>,
    count: u32,
) {
    let (mut sent, mut seen) = (0u32, 0u32);
    pump(drivers, |_| {
        while sent < count {
            let mut message = [0; 1000];
            message[..4].copy_from_slice(&sent.to_le_bytes());
            match lane.offer(&message).unwrap() {
                OfferOutcome::Accepted { .. } => sent += 1,
                _ => break,
            }
        }
        let _ = reader.poll(
            |bytes, _, _| {
                assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), seen);
                seen += 1;
            },
            BUDGET,
        );
        seen >= count
    });
}

/// The `EndpointHalfFailed` records of the error log: key and message.
fn records(driver: &EmbeddedDriver) -> Vec<([u64; 2], String)> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        #[allow(clippy::as_conversions)] // ErrorCode is #[repr(u32)]; no From impl available
        if record.code == crate::diagnostics::ErrorCode::EndpointHalfFailed as u32 {
            found.push((record.key, record.message.to_string()));
        }
    });
    found
}

/// Pumps until `driver`, one of `drivers`, has reset an endpoint.
fn wait_reopened(drivers: &mut [&mut EmbeddedDriver], driver: usize, count: u64) {
    pump(drivers, |drivers| {
        drivers[driver].net.as_ref().unwrap().reopened() >= count
    });
}

/// A subscriber whose receiving half stopped gets data again, on the same
/// image and from the same publication, and the error log names the
/// endpoint, its address and the error, once.
#[test]
fn a_subscriber_receives_again_after_its_receiving_half_failed() {
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);
        let address = b.network_subscription_address(10).unwrap();
        let endpoint = only_endpoint(&mut b);

        fail_receive(&b, endpoint);
        wait_reopened(&mut [&mut a, &mut b], 1, 1);
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
        assert_eq!(b.network_subscription_address(10), Some(address));
        let records = records(&b);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(endpoint.0), 2], "{mode:?}");
        for part in ["receiving half", &address.to_string(), "recv", "resets"] {
            assert!(records[0].1.contains(part), "{part}: {records:?}");
        }
    }
}

/// A publisher whose receiving half stopped gets the status messages again:
/// it sends more than a window, and the publication stays `Active`.
#[test]
fn a_publisher_sends_on_after_its_receiving_half_failed() {
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);
        let net = a.net.as_ref().unwrap();
        let endpoint = net.publication_route(publication.registration()).unwrap().0;

        fail_receive(&a, endpoint);
        wait_reopened(&mut [&mut a, &mut b], 0, 1);
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
        assert_eq!(
            a.network_publication_state(&publication),
            Some(NetworkPublicationState::Active),
            "{mode:?}"
        );
        let records = records(&a);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(endpoint.0), 2], "{mode:?}");
    }
}

/// The endpoints of a multicast subscription, its data group and its control
/// endpoints, each come back after their receiving halves stopped, and the
/// group's data arrives again.
#[cfg(target_os = "linux")]
#[test]
fn every_endpoint_of_a_multicast_subscription_comes_back() {
    if let Err(why) = multicast_probe() {
        crate::test_ports::skipped("host", why);
        return;
    }
    for mode in MODES {
        let at = |last| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 15, last)), free_port());
        let channel = UdpConfig {
            destination: Destination::Multicast {
                group: at(72),
                ttl: None,
            },
            nak_control: vec![at(73)],
            ..channel(ANY_PORT, true)
        };
        let (mut a, mut b) = (driver(mode), driver(mode));
        let _ = b.add_network_subscription(10, &channel).unwrap();
        let publication = a
            .add_network_publication(aggregate(10, 3, 1), &channel)
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(10, 3);
            image.is_some()
        });
        let mut reader = b
            .subscribe_aggregate(&image.unwrap(), Role::Required)
            .unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);

        let endpoints = endpoints(&mut b);
        assert!(endpoints.len() >= 2, "{mode:?}: {endpoints:?}");
        for endpoint in &endpoints {
            fail_receive(&b, *endpoint);
        }
        let count = u64::try_from(endpoints.len()).unwrap();
        wait_reopened(&mut [&mut a, &mut b], 1, count);
        assert_eq!(b.net.as_ref().unwrap().endpoints_failed(), 0, "{mode:?}");
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
        assert_eq!(records(&b).len(), endpoints.len(), "{mode:?}");
    }
}

/// The endpoints `driver` has.
fn endpoints(driver: &mut EmbeddedDriver) -> Vec<EndpointId> {
    let (endpoints, _) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.capabilities().map(|(id, _)| id).collect()
}

/// The endpoint of a driver that has one.
fn only_endpoint(driver: &mut EmbeddedDriver) -> EndpointId {
    let endpoints = endpoints(driver);
    assert_eq!(endpoints.len(), 1);
    endpoints[0]
}

/// The kernel destroys the socket of a subscriber, then of its publisher
/// (`ss -K`, `SOCK_DESTROY`): it answers one call of either half with
/// `ECONNABORTED` and unbinds the socket. Data arrives again both times.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs CAP_NET_ADMIN and ss: scripts/privileged-test.sh"]
fn privileged_a_destroyed_socket_is_opened_again() {
    assert!(
        std::env::var_os("KARYOS_PRIVILEGED_NET").is_some(),
        "run under scripts/privileged-test.sh"
    );
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let mut reader = b.subscribe_aggregate(&image, Role::Required).unwrap();
        let mut lane = a
            .publication(publication.lane(Lane::ZERO).unwrap())
            .unwrap();
        delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 16);
        for victim in [1, 0] {
            let side = if victim == 0 { &mut a } else { &mut b };
            let endpoint = only_endpoint(side);
            let (table, _) = side.net.as_mut().unwrap().endpoints_mut();
            let address = table.local_address(endpoint).unwrap();
            let killed = std::process::Command::new("ss")
                .args(["-K", "-u", "-a", "-n", "-H", "src", &address.to_string()])
                .output()
                .unwrap();
            let shown = String::from_utf8_lossy(&killed.stdout).into_owned();
            assert!(
                killed.status.success() && shown.contains(&address.to_string()),
                "{mode:?}: {killed:?}"
            );
            wait_reopened(&mut [&mut a, &mut b], victim, 1);
            delivers(&mut [&mut a, &mut b], &mut lane, &mut reader, 2000);
            let records = records(if victim == 0 { &a } else { &b });
            assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
            assert!(records[0].1.contains("103"), "{records:?}");
        }
    }
}
