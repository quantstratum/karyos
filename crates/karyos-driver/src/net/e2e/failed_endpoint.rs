// SPDX-License-Identifier: Apache-2.0

//! An endpoint that fails for good leaves its address free for the next
//! publication or subscription (karyos#1567), on real sockets and in every
//! threading mode. The failure is a reset that cannot bind the port again,
//! because another socket took it.

use karyos_client::ClientPublication;
use karyos_protocol::channel::{ChannelConfig, Media};

use super::*;
use crate::agents::EndpointId;
use crate::agents::endpoints::EndpointError;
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

/// How often a test tries an address again that was just given up, 1 ms
/// apart.
const TRIES: u32 = 5000;

/// Subscribes to `stream` at `address`, whose socket the test closed a
/// moment ago. A child process that another test starts holds a copy of that
/// socket until its `exec` (karyos#1573), and the driver does not wait for it
/// on a new endpoint (ADR-0146), so this does. Only for an address in use: any
/// other failure ends the test at once.
fn subscribe_once_free(
    driver: &mut EmbeddedDriver,
    stream: i32,
    address: SocketAddr,
) -> NetworkSubscription {
    let _ = driver.net.as_mut().unwrap().take_open_failure();
    for _ in 0..TRIES {
        let error = match driver.add_network_subscription(stream, &channel(address, true)) {
            Ok(subscription) => return subscription,
            Err(error) => error,
        };
        match driver.net.as_mut().unwrap().take_open_failure() {
            Some((tried, EndpointError::Open(open)))
                if tried == address && open.address_in_use() => {}
            failure => panic!("{error:?}: {failure:?}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("{address} is still in use");
}

/// Sends 16 messages on `publication` of `a` and reads each of them from
/// `image` of `b`, once and in order. Returns the lane it sent on.
fn delivers(
    a: &mut EmbeddedDriver,
    b: &mut EmbeddedDriver,
    publication: &AggregateHandle,
    image: &AggregateHandle,
) -> ClientPublication<HeapTerms> {
    let mut lane = a
        .publication(publication.lane(Lane::ZERO).unwrap())
        .unwrap();
    delivers_on(a, b, &mut lane, image);
    lane
}

/// [`delivers`] on a lane already taken, to a new reader.
fn delivers_on(
    a: &mut EmbeddedDriver,
    b: &mut EmbeddedDriver,
    lane: &mut ClientPublication<HeapTerms>,
    image: &AggregateHandle,
) {
    let mut reader = b.subscribe_aggregate(image, Role::Required).unwrap();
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
            "cannot open the endpoint again",
            "tried for 1",
            "opened for 127.0.0.1:",
            "users 1",
            "add them again",
        ] {
            assert!(records[0].1.contains(part), "{part}: {records:?}");
        }
        // The port in the "opened for" address must be the fixed port, not 0.
        let opened_port: u16 = records[0]
            .1
            .split_once("opened for ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .and_then(|addr| addr.trim_end_matches(',').rsplit_once(':'))
            .and_then(|(_, p)| p.parse().ok())
            .unwrap_or(0);
        assert_ne!(
            opened_port, 0,
            "opened-for port must be nonzero: {records:?}"
        );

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
            let next = subscribe_once_free(&mut b, stream, address);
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

/// Every user of a failed endpoint loses it at once, not only a single one:
/// three handles of two streams share it. While the port is still taken the
/// next subscription is refused and leaves nothing; once it is free, the
/// next one binds it, and removing the old handles leaves that one alone.
#[test]
fn an_endpoint_that_several_subscriptions_share_fails_for_all_of_them() {
    for mode in MODES {
        let mut b = driver(mode);
        let address = SocketAddr::new(LOOPBACK, free_port());
        let shared = [20, 21, 21].map(|stream| {
            b.add_network_subscription(stream, &channel(address, true))
                .unwrap()
        });
        let failed = shared[0].endpoint();
        assert!(shared.iter().all(|handle| handle.endpoint() == failed));
        pump(&mut [&mut b], |drivers| {
            let (endpoints, _) = drivers[0].net.as_mut().unwrap().endpoints_mut();
            endpoints.is_active(failed)
        });
        b.net.as_mut().unwrap().occupy_ports_on_reset();
        reset(&mut b, &shared[0]);
        pump(&mut [&mut b], |drivers| {
            drivers[0].net.as_ref().unwrap().endpoints_failed() == 1
        });
        let records = failures(&b);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert!(records[0].1.contains("users 3"), "{mode:?}: {records:?}");
        assert_eq!(published_waits(&b), 1, "{mode:?}: a wait in vain counts");
        assert_eq!(b.net.as_ref().unwrap().send_endpoints(), 0, "{mode:?}");

        let refused = b.add_network_subscription(22, &channel(address, true));
        assert!(refused.is_err(), "{mode:?}: the port is still taken");
        assert_eq!(b.net.as_ref().unwrap().send_endpoints(), 0, "{mode:?}");
        assert_eq!(b.net.as_mut().unwrap().take_occupied().len(), 1);

        let next = subscribe_once_free(&mut b, 21, address);
        assert_ne!(next.endpoint(), failed, "{mode:?}");
        assert!(UdpSocket::bind(address).is_err(), "a socket is bound");
        for old in shared {
            assert!(b.remove_network_subscription(old).unwrap());
        }
        pump(&mut [&mut b], |drivers| {
            let net = drivers[0].net.as_mut().unwrap();
            net.pending_unsubscribes() == 0 && net.endpoints_mut().0.is_active(next.endpoint())
        });
        let net = b.net.as_ref().unwrap();
        assert_eq!((net.send_endpoints(), net.send_endpoint_users()), (1, 1));
        assert_eq!(b.network_subscription_address(21), Some(address));
    }
}

/// `endpoint reopens waited` as a tool reads it from the counters.
fn published_waits(driver: &EmbeddedDriver) -> u64 {
    use karyos_sys::counters::CellRead;
    let reader = driver.counters();
    (0..reader.capacity())
        .find_map(|index| match reader.read(index) {
            CellRead::Allocated {
                metadata, value, ..
            } if metadata.label() == b"endpoint reopens waited" => Some(value),
            _ => None,
        })
        .unwrap()
}

/// karyos#1573: a reset whose port is taken for a moment waits for it and
/// binds it again: nothing fails, and the subscription goes on at the same
/// address with the same image. A tool sees the wait once (karyos#1580).
#[test]
fn a_reset_waits_for_a_port_that_is_free_again_in_time() {
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let address = SocketAddr::new(LOOPBACK, free_port());
        let subscription = b
            .add_network_subscription(20, &channel(address, true))
            .unwrap();
        let publication = a
            .add_network_publication(aggregate(20, 3, 1), &channel(address, true))
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(20, 3);
            image.is_some()
        });
        let image = image.unwrap();
        let mut lane = delivers(&mut a, &mut b, &publication, &image);

        b.net.as_mut().unwrap().occupy_ports_on_reset();
        reset(&mut b, &subscription);
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[1].net.as_ref().unwrap().reopens_waited() == 1
        });
        assert_eq!(b.net.as_ref().unwrap().reopened(), 0, "{mode:?}");
        assert_eq!(b.net.as_mut().unwrap().take_occupied().len(), 1);
        pump(&mut [&mut a, &mut b], |drivers| {
            let net = drivers[1].net.as_ref().unwrap();
            net.reopened() == 1 || net.endpoints_failed() > 0
        });
        assert_eq!(b.net.as_ref().unwrap().endpoints_failed(), 0, "{mode:?}");
        assert_eq!(failures(&b), [], "{mode:?}: nothing to report");
        assert_eq!(b.network_subscription_address(20), Some(address));
        delivers_on(&mut a, &mut b, &mut lane, &image);
        assert_eq!(
            (published_waits(&a), published_waits(&b)),
            (0, 1),
            "{mode:?}"
        );
    }
}

/// karyos#1573: an endpoint that waits for its port is gone as soon as its
/// last subscription is, and does not come back when the port is free. An
/// add there is retryable, and taken once the port is free.
#[test]
fn a_remove_while_a_reset_waits_drops_the_endpoint_at_once() {
    for mode in MODES {
        let mut b = driver(mode);
        let address = SocketAddr::new(LOOPBACK, free_port());
        let subscription = b
            .add_network_subscription(20, &channel(address, true))
            .unwrap();
        pump(&mut [&mut b], |drivers| {
            let net = drivers[0].net.as_mut().unwrap();
            let endpoint = net.subscription_endpoints(20)[0];
            net.endpoints_mut().0.is_active(endpoint)
        });
        b.net.as_mut().unwrap().occupy_ports_on_reset();
        reset(&mut b, &subscription);
        pump(&mut [&mut b], |drivers| {
            drivers[0].net.as_ref().unwrap().reopens_waited() == 1
        });
        assert!(b.remove_network_subscription(subscription).unwrap());
        let held = b.net.as_mut().unwrap().take_occupied();
        assert_eq!(held.len(), 1);
        pump(&mut [&mut b], |drivers| {
            drivers[0].net.as_ref().unwrap().send_endpoints() == 0
        });
        assert_eq!(
            b.add_network_subscription(20, &channel(address, true))
                .map(drop),
            Err(DriverError::NetworkBusy),
            "{mode:?}"
        );
        drop(held);
        pump(&mut [&mut b], |drivers| {
            match drivers[0].add_network_subscription(20, &channel(address, true)) {
                Ok(_) => true,
                Err(error) => {
                    assert_eq!(error, DriverError::NetworkBusy, "{mode:?}");
                    false
                }
            }
        });
        let net = b.net.as_ref().unwrap();
        assert_eq!((net.reopened(), net.endpoints_failed()), (0, 0), "{mode:?}");
        assert_eq!(failures(&b), [], "{mode:?}");
    }
}

/// karyos#1573: an add at an address whose endpoint just retired, and that
/// is still in use, is refused as retryable, and taken once it is free. An
/// address that no endpoint had is refused for good.
#[test]
fn an_add_after_a_remove_is_retryable_while_the_port_is_still_held() {
    for mode in MODES {
        let mut b = driver(mode);
        let address = SocketAddr::new(LOOPBACK, free_port());
        let first = b
            .add_network_subscription(20, &channel(address, true))
            .unwrap();
        // What a child process does until its `exec`: it holds the port
        // after the driver closed its socket.
        let mut held = None;
        assert!(b.remove_network_subscription(first).unwrap());
        pump(&mut [&mut b], |_| {
            held = UdpSocket::bind(address).ok();
            held.is_some()
        });
        assert_eq!(
            b.add_network_subscription(20, &channel(address, true))
                .map(drop),
            Err(DriverError::NetworkBusy),
            "{mode:?}"
        );
        drop(held);
        let mut added = None;
        pump(&mut [&mut b], |drivers| {
            match drivers[0].add_network_subscription(20, &channel(address, true)) {
                Ok(subscription) => added = Some(subscription),
                Err(error) => assert_eq!(error, DriverError::NetworkBusy, "{mode:?}"),
            }
            added.is_some()
        });

        let other = UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let taken = other.local_addr().unwrap();
        assert_eq!(
            b.add_network_subscription(21, &channel(taken, true))
                .map(drop),
            Err(DriverError::NetworkEndpoint),
            "{mode:?}"
        );
    }
}

/// An add at an address given up a moment ago succeeds when the port is free:
/// only a port in use makes it wait.
#[test]
fn an_add_right_after_a_remove_takes_a_free_port() {
    let mut b = driver(ThreadingMode::Shared);
    // The clock stands still, so the address never stops to count as just
    // given up.
    b.net.as_mut().unwrap().set_clock(|| 1);
    let address = SocketAddr::new(LOOPBACK, free_port());
    let first = b
        .add_network_subscription(20, &channel(address, true))
        .unwrap();
    assert!(b.remove_network_subscription(first).unwrap());
    pump(&mut [&mut b], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    assert!(b.net.as_ref().unwrap().endpoints.vacated(address, 1));
    // A child process of another test can hold the port for a moment.
    let mut added = Err(DriverError::NetworkBusy);
    for _ in 0..TRIES {
        added = b
            .add_network_subscription(20, &channel(address, true))
            .map(drop);
        if added != Err(DriverError::NetworkBusy) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(added, Ok(()));
}

/// An add that fails for another reason than a used address is final, also
/// at an address whose endpoint retired a moment ago.
#[test]
fn an_add_that_fails_for_another_reason_after_a_remove_is_final() {
    use karyos_io::backend::Capability;
    use karyos_io::sockets::endpoint::CapabilitySet;

    let mut b = driver(ThreadingMode::Shared);
    // The clock stands still, so the address counts as just given up.
    b.net.as_mut().unwrap().set_clock(|| 1);
    let address = SocketAddr::new(LOOPBACK, free_port());
    let first = b
        .add_network_subscription(20, &channel(address, true))
        .unwrap();
    assert!(b.remove_network_subscription(first).unwrap());
    pump(&mut [&mut b], |drivers| {
        drivers[0].net.as_ref().unwrap().endpoints.is_empty()
    });
    let net = b.net.as_mut().unwrap();
    assert!(net.endpoints.vacated(address, 1));
    // The sockets backend has no UDP segmentation offload.
    net.require = CapabilitySet::EMPTY.with(Capability::Gso);
    // The open binds before it checks the capabilities, and a child process
    // can still hold the port then: that refusal is the retryable one.
    let mut refused = Err(DriverError::NetworkBusy);
    for _ in 0..TRIES {
        refused = b
            .add_network_subscription(20, &channel(address, true))
            .map(drop);
        if refused != Err(DriverError::NetworkBusy) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(refused, Err(DriverError::NetworkEndpoint));
}

/// A cycle that tries a waiting reopen again did work, so an idle driver
/// goes on to the next endpoint that is due; one that only waits did none.
#[test]
fn a_cycle_that_tries_a_reopen_again_counts_as_work() {
    let mut b = driver(ThreadingMode::Shared);
    let address = SocketAddr::new(LOOPBACK, free_port());
    let subscription = b
        .add_network_subscription(20, &channel(address, true))
        .unwrap();
    pump(&mut [&mut b], |drivers| {
        let net = drivers[0].net.as_mut().unwrap();
        net.endpoints_mut().0.is_active(subscription.endpoint())
    });
    b.net.as_mut().unwrap().occupy_ports_on_reset();
    reset(&mut b, &subscription);
    pump(&mut [&mut b], |drivers| {
        drivers[0].net.as_ref().unwrap().reopens_waited() == 1
    });
    let (mut tries, mut idle) = (0, 0);
    while tries < 3 || idle < 3 {
        let (work, error) = b.serve_network();
        assert!(error.is_none());
        let net = b.net.as_ref().unwrap();
        assert_eq!(net.endpoints_failed(), 0, "{tries} tries, {idle} idle");
        let tried = net.endpoints.retried();
        assert_eq!(work, u32::from(tried));
        if tried {
            tries += 1;
        } else {
            idle += 1;
        }
    }
}

/// The address of this host that leads out, for a path beside [`LOOPBACK`];
/// `None` on a host without one. Connecting a UDP socket sends nothing.
fn second_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then_some(address)
}

/// A publication that lost one of its two paths still reads `Active` and
/// delivers on the other one, whichever failed; the error log names the
/// lost one. The next publication shares the path that is left and opens a
/// new endpoint for the other.
#[test]
fn a_publication_that_lost_one_of_two_paths_goes_on_with_the_other() {
    let Some(second) = second_address() else {
        crate::test_ports::skipped("host", "no address beside the loopback for a second path");
        return;
    };
    for (mode, lost) in MODES.into_iter().flat_map(|mode| [(mode, 0), (mode, 1)]) {
        let (mut a, mut b) = (driver(mode), driver(mode));
        for side in [&mut a, &mut b] {
            side.net.as_mut().unwrap().assume_isolated_paths();
        }
        let uri = format!(
            "karyos:udp?paths={LOOPBACK}@{LOOPBACK}:{};{second}@{second}:{}|reliable=true",
            free_port(),
            free_port()
        );
        let Ok(ChannelConfig {
            media: Media::Udp(paired),
            ..
        }) = ChannelConfig::parse(&uri)
        else {
            panic!("{uri} does not parse");
        };
        let _ = b.add_network_subscription(10, &paired).unwrap();
        let first = a
            .add_network_publication(aggregate(10, 3, 1), &paired)
            .unwrap();
        let mut image = None;
        pump(&mut [&mut a, &mut b], |drivers| {
            image = drivers[1].network_image(10, 3);
            image.is_some()
        });
        let image = image.unwrap();
        let mut lane = delivers(&mut a, &mut b, &first, &image);

        let net = a.net.as_mut().unwrap();
        let paths = net.publication_paths(first.registration());
        assert_eq!(paths.len(), 2, "{mode:?}");
        // Neither moves to another port, as a fixed port one does not.
        for path in &paths {
            net.pin_endpoint(*path);
        }
        net.occupy_ports_on_reset();
        let (endpoints, links) = net.endpoints_mut();
        endpoints.reset(links, paths[lost]).unwrap();
        wait_failed(&mut [&mut a, &mut b]);
        assert_eq!(
            a.network_publication_state(&first),
            Some(NetworkPublicationState::Active),
            "{mode:?}, path {lost}"
        );
        let records = failures(&a);
        assert_eq!(records.len(), 1, "{mode:?}: {records:?}");
        assert_eq!(records[0].0, [u64::from(paths[lost].0), 0]);
        assert_eq!(a.net.as_ref().unwrap().send_endpoints(), 1, "{mode:?}");
        delivers_on(&mut a, &mut b, &mut lane, &image);
        // The sender has run since the failure: it has one path left.
        assert_eq!(admission_gauge(&a, &first), Some(1), "{mode:?}");

        let next = a
            .add_network_publication(aggregate(11, 3, 1), &paired)
            .unwrap();
        let net = a.net.as_ref().unwrap();
        let new = net.publication_paths(next.registration());
        assert_ne!(new[lost], paths[lost], "{mode:?}");
        assert_eq!(new[1 - lost], paths[1 - lost], "{mode:?}");
        a.remove_aggregate(&first).unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            drivers[0].network_publication_state(&first).is_none()
        });
        let net = a.net.as_ref().unwrap();
        assert_eq!((net.send_endpoints(), net.send_endpoint_users()), (2, 2));
    }
}

/// karyos#1569: when a multicast subscription's unicast SOLICIT control
/// endpoint fails for good, the driver opens a new one and updates the
/// receiver so existing subscriptions keep sending SOLICITs and receive.
#[test]
fn a_multicast_subscription_replaces_a_failed_solicit_endpoint() {
    use karyos_protocol::channel::Destination;
    use std::net::Ipv4Addr;

    let group_ip = Ipv4Addr::new(239, 255, 0, 169);
    let multicast_ok = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        .and_then(|rx| {
            rx.join_multicast_v4(&group_ip, &Ipv4Addr::UNSPECIFIED)?;
            rx.set_read_timeout(Some(Duration::from_millis(200)))?;
            let port = rx.local_addr()?.port();
            let tx = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))?;
            tx.send_to(b"probe", SocketAddr::new(IpAddr::V4(group_ip), port))?;
            let mut buf = [0u8; 8];
            Ok(matches!(rx.recv(&mut buf), Ok(5) if &buf[..5] == b"probe"))
        })
        .unwrap_or(false);
    for mode in MODES {
        let (mut a, mut b) = (driver(mode), driver(mode));
        let group = SocketAddr::new(IpAddr::V4(group_ip), free_port());
        let mut mc = channel(group, true);
        mc.destination = Destination::Multicast { group, ttl: None };
        mc.interface =
            (!multicast_ok).then_some(Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        let _sub = b.add_network_subscription(30, &mc).unwrap();
        let mut old_solicit = None;
        pump(&mut [&mut b], |drivers| {
            let net = drivers[0].net.as_mut().unwrap();
            let Some(ep) = net.solicit_endpoint_id() else {
                return false;
            };
            let (endpoints, _) = net.endpoints_mut();
            if endpoints.is_active(ep) {
                old_solicit = Some(ep);
                true
            } else {
                false
            }
        });
        let old_solicit = old_solicit.unwrap();

        b.net.as_mut().unwrap().occupy_ports_on_reset();
        let (endpoints, links) = b.net.as_mut().unwrap().endpoints_mut();
        endpoints.reset(links, old_solicit).unwrap();
        wait_failed(&mut [&mut b]);
        assert_eq!(failures(&b).len(), 1, "{mode:?}");

        let mut new_solicit = None;
        pump(&mut [&mut b], |drivers| {
            let net = drivers[0].net.as_mut().unwrap();
            let Some(ep) = net.solicit_endpoint_id() else {
                return false;
            };
            if ep == old_solicit {
                return false;
            }
            let (endpoints, _) = net.endpoints_mut();
            if endpoints.is_active(ep) {
                new_solicit = Some(ep);
                true
            } else {
                false
            }
        });
        assert_ne!(new_solicit, Some(old_solicit), "{mode:?}");

        if multicast_ok {
            let publication = a.add_network_publication(aggregate(30, 3, 1), &mc).unwrap();
            let mut image = None;
            pump(&mut [&mut a, &mut b], |drivers| {
                image = drivers[1].network_image(30, 3);
                image.is_some()
            });
            let _ = delivers(&mut a, &mut b, &publication, &image.unwrap());
        } else {
            crate::test_ports::skipped(
                "host",
                format_args!("failed_endpoint multicast loopback {mode:?}"),
            );
        }
    }
}

/// karyos#1569: when reopening a failed SOLICIT control endpoint fails, the
/// driver spaces its retries with a doubling pause instead of trying on
/// every duty cycle.
#[test]
fn a_failed_solicit_endpoint_spaces_its_reopen_tries() {
    use karyos_protocol::channel::Destination;
    use std::net::Ipv4Addr;
    use std::time::Instant;

    let mut b = driver(ThreadingMode::Shared);
    let group = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 0, 170)), free_port());
    let mut mc = channel(group, true);
    mc.destination = Destination::Multicast { group, ttl: None };
    mc.interface = Some(Interface::Address(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let _sub = b.add_network_subscription(31, &mc).unwrap();
    let mut old_solicit = None;
    pump(&mut [&mut b], |drivers| {
        let net = drivers[0].net.as_mut().unwrap();
        let Some(ep) = net.solicit_endpoint_id() else {
            return false;
        };
        let (endpoints, _) = net.endpoints_mut();
        if endpoints.is_active(ep) {
            old_solicit = Some(ep);
            true
        } else {
            false
        }
    });
    let old_solicit = old_solicit.unwrap();

    b.net.as_mut().unwrap().occupy_ports_on_reset();
    b.net.as_mut().unwrap().fail_control_endpoint();
    let (endpoints, links) = b.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, old_solicit).unwrap();
    wait_failed(&mut [&mut b]);

    let start = Instant::now();
    let mut cycles = 0u64;
    while start.elapsed() < Duration::from_millis(120) || cycles < 28 {
        let _ = b.do_work().unwrap();
        cycles += 1;
        std::thread::sleep(Duration::from_millis(1));
    }
    let tries = b.net.as_ref().unwrap().solicit_endpoint_failures();
    assert!(
        (1..=6).contains(&tries) && tries < cycles / 4,
        "expected spaced retries (10ms doubling), got {tries} tries in {cycles} cycles"
    );
}

/// A publication whose endpoint failed for good reports
/// `NetworkAdmission::EndpointFailed` from `network_publication_admission`
/// (karyos#1571): every path's local address is `None` once the endpoint
/// fails, so the check sees no live path.
#[test]
fn a_publication_with_a_failed_endpoint_reports_endpoint_failed_admission() {
    use karyos_protocol::cnc::NetworkAdmission;

    // One mode: the admission check is a straight data-path read with no
    // threading-mode-specific behaviour.
    let (a, _b, publication, _lane) = publisher_with_a_failed_endpoint(ThreadingMode::Shared);
    assert_eq!(
        a.network_publication_admission(&publication),
        Some(NetworkAdmission::EndpointFailed),
    );
}

/// The gauge `network admission` of `publication`: `None` once its cells are
/// freed.
fn admission_gauge(driver: &EmbeddedDriver, publication: &AggregateHandle) -> Option<u64> {
    let mut found = cells(driver, "network admission")
        .into_iter()
        .filter(|(_, keys)| keys.stream == publication.registration());
    let value = found.next().map(|(value, _)| value);
    assert!(found.next().is_none(), "one cell for a publication");
    value
}

/// The gauge `network admission` goes from open to 4 once the endpoint of a
/// publication failed for good (karyos#1761). Its sender owns the cell and goes on
/// writing it, so it stays 4 while that runs, until the publication is removed.
#[test]
fn the_admission_gauge_shows_a_failed_endpoint_until_the_publication_is_removed() {
    for mode in MODES {
        let (mut a, mut b) = (fixed_port_driver(mode), driver(mode));
        let (publication, image) = connected(&mut a, &mut b, true, 10);
        let _lane = delivers(&mut a, &mut b, &publication, &image);
        pump(&mut [&mut a, &mut b], |drivers| {
            admission_gauge(drivers[0], &publication) == Some(1)
        });
        a.net.as_mut().unwrap().occupy_ports_on_reset();
        force_reset(&a, &publication);
        wait_failed(&mut [&mut a, &mut b]);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while admission_gauge(&a, &publication) != Some(4) {
            let read = admission_gauge(&a, &publication);
            assert!(
                std::time::Instant::now() < deadline,
                "{mode:?}: it reads {read:?}"
            );
            let _ = a.do_work().unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        for _ in 0..50 {
            let _ = a.do_work().unwrap();
            std::thread::sleep(Duration::from_millis(1));
            assert_eq!(admission_gauge(&a, &publication), Some(4), "{mode:?}");
        }
        // The removal lingers, so one mode is enough for it.
        if mode != ThreadingMode::Shared {
            continue;
        }
        a.remove_aggregate(&publication).unwrap();
        pump(&mut [&mut a, &mut b], |drivers| {
            let gauge = admission_gauge(drivers[0], &publication);
            assert!(matches!(gauge, None | Some(4)), "{mode:?}: {gauge:?}");
            gauge.is_none()
        });
    }
}

/// A subscription whose endpoint failed for good is flagged by
/// `network_subscription_endpoint_failed` (karyos#1571): once every path's
/// local address is `None` the check returns `true`.
#[test]
fn a_subscription_with_a_failed_endpoint_is_reported_by_subscription_endpoint_failed() {
    // One mode: the check is a straight data-path read with no
    // threading-mode-specific behaviour.
    let (mut a, mut b) = (driver(ThreadingMode::Shared), driver(ThreadingMode::Shared));
    let address = SocketAddr::new(LOOPBACK, free_port());
    let subscription = b
        .add_network_subscription(30, &channel(address, true))
        .unwrap();
    let _ = a
        .add_network_publication(aggregate(30, 3, 1), &channel(address, true))
        .unwrap();
    pump(&mut [&mut a, &mut b], |drivers| {
        drivers[1].network_image(30, 3).is_some()
    });
    assert!(!b.network_subscription_endpoint_failed(&subscription));
    b.net.as_mut().unwrap().occupy_ports_on_reset();
    reset(&mut b, &subscription);
    wait_failed(&mut [&mut b, &mut a]);
    assert!(b.network_subscription_endpoint_failed(&subscription));
}
