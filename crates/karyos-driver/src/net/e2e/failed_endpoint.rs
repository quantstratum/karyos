// SPDX-License-Identifier: Apache-2.0

//! An endpoint that fails for good leaves its address free for the next
//! publication or subscription (karyos#1567), on real sockets and in every
//! threading mode. The failure is a reset that cannot bind the port again,
//! because another socket took it.

use karyos_client::ClientPublication;

use super::*;
use crate::agents::EndpointId;
use crate::net::{NetworkPublicationState, NetworkSubscription};

const MODES: [ThreadingMode; 3] = [
    ThreadingMode::Shared,
    ThreadingMode::Dedicated,
    ThreadingMode::SharedNetwork,
];

/// Pumps until `driver`, the first of `drivers`, has lost an endpoint for
/// good, then frees the port the other socket took.
fn wait_failed(drivers: &mut [&mut EmbeddedDriver]) {
    pump(drivers, |drivers| {
        let net = drivers[0].net.as_ref().unwrap();
        assert_eq!(net.reopened(), 0, "the port was not taken");
        net.endpoints_failed() >= 1
    });
    let net = drivers[0].net.as_mut().unwrap();
    assert_eq!(net.endpoints_failed(), 1);
    assert_eq!(net.take_occupied().len(), 1);
}

/// Sends 16 messages on `publication` of `a` and reads each of them from
/// `image` of `b`, once and in order. Returns the lane it sent on.
fn delivers(
    a: &mut EmbeddedDriver,
    b: &mut EmbeddedDriver,
    publication: &AggregateHandle,
    image: &AggregateHandle,
) -> ClientPublication<HeapTerms> {
    let mut reader = b.subscribe_aggregate(image, Role::Required).unwrap();
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    let (mut sent, mut seen) = (0u32, 0u32);
    pump(&mut [a, b], |_| {
        while sent < 16 {
            match lane.offer(&sent.to_le_bytes()).unwrap() {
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
        seen >= 16
    });
    lane
}

/// The endpoint `publication` sends on.
fn route(driver: &EmbeddedDriver, publication: &AggregateHandle) -> EndpointId {
    let net = driver.net.as_ref().unwrap();
    net.publication_route(publication.registration()).unwrap().0
}

/// The `EndpointFailed` records of the error log: key and message.
fn failures(driver: &EmbeddedDriver) -> Vec<([u64; 2], String)> {
    let mut found = Vec::new();
    let _ = driver.error_log().scan(&mut 0, |record| {
        if record.code == crate::diagnostics::ErrorCode::EndpointFailed as u32 {
            found.push((record.key, record.message.to_string()));
        }
    });
    found
}

/// A publisher A whose publication of stream 10 lost its endpoint for good,
/// and its receiver B, with the publication's lane.
fn publisher_with_a_failed_endpoint(
    mode: ThreadingMode,
) -> (
    EmbeddedDriver,
    EmbeddedDriver,
    AggregateHandle,
    ClientPublication<HeapTerms>,
) {
    let (mut a, mut b) = (fixed_port_driver(mode), driver(mode));
    let (publication, image) = connected(&mut a, &mut b, true, 10);
    // Traffic first: the reset asked for below is one the sender acts on.
    let lane = delivers(&mut a, &mut b, &publication, &image);
    a.net.as_mut().unwrap().occupy_ports_on_reset();
    force_reset(&a, &publication);
    wait_failed(&mut [&mut a, &mut b]);
    (a, b, publication, lane)
}

/// The next publication on the address opens a new endpoint and its data
/// arrives. The one that used the failed endpoint says so, and removing it
/// leaves the new endpoint alone.
#[test]
fn a_publication_after_a_final_failure_opens_a_new_endpoint_and_is_received() {
    for mode in MODES {
        let (mut a, mut b, first, _lane) = publisher_with_a_failed_endpoint(mode);
        let failed = route(&a, &first);
        assert_eq!(
            a.network_publication_state(&first),
            Some(NetworkPublicationState::EndpointFailed),
            "{mode:?}"
        );
        assert_eq!(a.net.as_ref().unwrap().send_endpoints(), 0, "{mode:?}");
        let records = failures(&a);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(failed.0), 0]);
        for part in [
            "cannot open",
            "opened for 127.0.0.1:0",
            "users 1",
            "add them again",
        ] {
            assert!(records[0].1.contains(part), "{part}: {records:?}");
        }

        let (second, image) = connected(&mut a, &mut b, true, 11);
        assert_ne!(route(&a, &second), failed, "{mode:?}");
        let _ = delivers(&mut a, &mut b, &second, &image);
        assert_eq!(
            a.network_publication_state(&second),
            Some(NetworkPublicationState::Active),
            "{mode:?}"
        );

        a.remove_aggregate(&first).unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[0].network_publication_state(&first).is_none()
        });
        assert_eq!(a.net.as_ref().unwrap().send_endpoint_users(), 1);
        let (third, image) = connected(&mut a, &mut b, true, 12);
        assert_eq!(route(&a, &third), route(&a, &second), "shared again");
        let _ = delivers(&mut a, &mut b, &third, &image);
        assert_eq!(failures(&a).len(), 1, "recorded once");
    }
}

/// No row stays when the publications of a failed endpoint go before the
/// next one comes.
#[test]
fn a_failed_endpoint_leaves_nothing_once_its_publication_is_removed() {
    for mode in MODES {
        let (mut a, mut b, first, _lane) = publisher_with_a_failed_endpoint(mode);
        let failed = route(&a, &first);
        a.remove_aggregate(&first).unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[0].network_publication_state(&first).is_none()
        });
        assert_eq!(a.net.as_ref().unwrap().send_endpoints(), 0, "{mode:?}");
        let (second, image) = connected(&mut a, &mut b, true, 11);
        assert_ne!(route(&a, &second), failed, "{mode:?}");
        let _ = delivers(&mut a, &mut b, &second, &image);
    }
}

/// Resets the endpoint of `subscription`.
fn reset(driver: &mut EmbeddedDriver, subscription: &NetworkSubscription) {
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, subscription.endpoint()).unwrap();
}

/// The next subscription on the fixed address of a failed endpoint binds a
/// socket there and receives, also one of the same stream, while the old
/// handle still exists. Removing that one leaves the new endpoint alone.
#[test]
fn a_subscription_after_a_final_failure_binds_the_address_and_receives() {
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let address = SocketAddr::new(LOOPBACK, free_port());
        let first = b
            .add_network_subscription(20, &channel(address, true))
            .unwrap();
        pump(&mut [&mut b], |drivers| {
            let (endpoints, _) = drivers[0].net.as_mut().unwrap().endpoints_mut();
            endpoints.is_active(first.endpoint())
        });
        b.net.as_mut().unwrap().occupy_ports_on_reset();
        reset(&mut b, &first);
        wait_failed(&mut [&mut b]);
        assert_eq!(b.network_subscription_address(20), None, "{mode:?}");
        assert_eq!(failures(&b).len(), 1, "{mode:?}");

        for stream in [20, 21] {
            let next = b
                .add_network_subscription(stream, &channel(address, true))
                .unwrap();
            assert_ne!(next.endpoint(), first.endpoint(), "{mode:?}");
            assert_eq!(b.network_subscription_address(stream), Some(address));
            assert!(UdpSocket::bind(address).is_err(), "a socket is bound");
            let publication = a
                .add_network_publication(aggregate(stream, 3, 1), &channel(address, true))
                .unwrap();
            let mut image = None;
            pump(&mut [&mut a, &mut b], |drivers| {
                image = drivers[1].network_image(stream, 3);
                image.is_some()
            });
            let _ = delivers(&mut a, &mut b, &publication, &image.unwrap());
        }
        assert!(b.remove_network_subscription(first).unwrap());
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].net.as_ref().unwrap().pending_unsubscribes() == 0
        });
        let net = b.net.as_ref().unwrap();
        assert_eq!((net.send_endpoints(), net.send_endpoint_users()), (1, 2));
        assert_eq!(b.network_subscription_address(20), Some(address));
    }
}

/// What the users of a failed endpoint see: a publication's offers stop at
/// `BackPressured`, a subscription's image ends by its liveness.
#[test]
fn a_failed_endpoint_back_pressures_its_publication_and_ends_its_images() {
    for mode in MODES {
        let (mut a, mut b, _publication, mut lane) = publisher_with_a_failed_endpoint(mode);
        pump(&mut [&mut a, &mut b], |_| {
            loop {
                match lane.offer(&[0; 1024]).unwrap() {
                    OfferOutcome::Accepted { .. } => {}
                    OfferOutcome::BackPressured => return true,
                    _ => return false,
                }
            }
        });

        let (mut a, mut b) = (driver(mode), fast_driver(mode));
        let address = SocketAddr::new(LOOPBACK, free_port());
        let subscription = b
            .add_network_subscription(20, &channel(address, true))
            .unwrap();
        let _ = a
            .add_network_publication(aggregate(20, 3, 1), &channel(address, true))
            .unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].network_image(20, 3).is_some()
        });
        b.net.as_mut().unwrap().occupy_ports_on_reset();
        reset(&mut b, &subscription);
        wait_failed(&mut [&mut b, &mut a]);
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].network_image(20, 3).is_none()
        });
    }
}
