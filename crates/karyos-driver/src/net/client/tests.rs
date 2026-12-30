// SPDX-License-Identifier: Apache-2.0

//! Clients naming network channels by URI (W5b): two embedded drivers over
//! loopback, each driven only through a client conductor.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use karyos_client::{ClientConductor, MessageLimit, OfferOutcome, Outcome};
use karyos_protocol::cnc::{ErrorCode, Event, StreamKey, SubscriberRole};

use crate::agents::ThreadingMode;
use crate::embedded::{DriverConfig, EmbeddedDriver};
use crate::net::NetworkConfig;

fn driver() -> EmbeddedDriver {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.stream_defaults.term_length = 64 * 1024;
    EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap()
}

/// A loopback port for a client's subscription: a channel URI refuses
/// port 0, so a client cannot bind on any port and read it back. Picked
/// outside the ephemeral range (karyos#520, [`crate::test_ports`]).
fn port() -> u16 {
    crate::test_ports::test_port()
}

/// A loopback socket nobody reads, for a publication with no receiver to
/// send to: held while the test runs, so no other process takes its port.
fn silent() -> UdpSocket {
    UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap()
}

/// Runs the drivers until `done`, polling every client into `outcomes`.
fn run(
    drivers: &mut [&mut EmbeddedDriver],
    clients: &mut [&mut ClientConductor],
    outcomes: &mut Vec<(usize, u64, Outcome)>,
    mut done: impl FnMut(&[(usize, u64, Outcome)], &mut [&mut ClientConductor]) -> bool,
) {
    for _ in 0..20_000 {
        for driver in drivers.iter_mut() {
            let _ = driver.do_work().unwrap();
        }
        for (index, client) in clients.iter_mut().enumerate() {
            let _ = client.poll(usize::MAX, |completion| {
                outcomes.push((index, completion.sequence, completion.outcome));
            });
        }
        if done(outcomes, clients) {
            return;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    panic!("not reached: {outcomes:?}");
}

/// The outcome of request `sequence` of client `client`.
fn take_of(outcomes: &mut Vec<(usize, u64, Outcome)>, client: usize, sequence: u64) -> Outcome {
    let index = outcomes
        .iter()
        .position(|(of, found, _)| (*of, *found) == (client, sequence))
        .unwrap();
    outcomes.remove(index).2
}

/// The outcome of request `sequence` of the only client.
fn take(outcomes: &mut Vec<(usize, u64, Outcome)>, sequence: u64) -> Outcome {
    take_of(outcomes, 0, sequence)
}

/// W5b end to end: a client of A publishes by URI, a client of B
/// subscribes by URI, learns the image from `ImageAvailable`, attaches
/// with `AddSubscription` naming its alias, and reads every message.
#[test]
fn clients_exchange_messages_by_channel_uri() {
    let (mut a, mut b) = (driver(), driver());
    let mut publisher = a.connect().unwrap();
    let mut subscriber = b.connect().unwrap();
    let port = port();
    let receive = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    let send = format!("karyos:udp?endpoint=127.0.0.1:{port}|interface=127.0.0.1");
    let mut outcomes = Vec::new();
    let subscribed = subscriber
        .add_network_subscription(&receive, 10, SubscriberRole::Required)
        .unwrap();
    let published = publisher.add_network_publication(&send, 10, true).unwrap();
    let mut image = None;
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |_, clients| {
            for event in clients[1].take_events() {
                if let Event::ImageAvailable { stream, .. } = event {
                    image = Some(stream);
                }
            }
            image.is_some()
        },
    );
    let Outcome::NetworkSubscription { registration, .. } = take_of(&mut outcomes, 1, subscribed)
    else {
        panic!("not a network subscription");
    };
    assert!(registration > 0);
    let Outcome::Publication(mut publication) = take_of(&mut outcomes, 0, published) else {
        panic!("not a publication");
    };
    let image: StreamKey = image.unwrap();
    assert_eq!(image.stream_id, 10);
    assert_ne!(image.session_id, 0, "the driver drew the alias");
    let attach = subscriber
        .add_subscription(image, SubscriberRole::Required)
        .unwrap();
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |outcomes, _| {
            outcomes
                .iter()
                .any(|(client, sequence, _)| (*client, *sequence) == (1, attach))
        },
    );
    let Outcome::Subscription(mut reading) = take_of(&mut outcomes, 1, attach) else {
        panic!("not a subscription");
    };
    let (mut sent, mut seen) = (0u32, 0u32);
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |_, _| {
            while sent < 64 {
                match publication.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let _ = reading.poll(
                |bytes, _| {
                    assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), seen);
                    seen += 1;
                },
                MessageLimit::new(64),
            );
            seen == 64
        },
    );
}

/// `karyos:ipc` resolves the configured stream by id; an id with two
/// sessions is ambiguous, an unparsable URI is `InvalidChannel` with the
/// parse error's code, and an IPC subscription is `AddSubscription`'s.
#[test]
fn ipc_uris_and_refusals() {
    let mut driver = driver();
    let config = |stream_id, session_id| {
        let mut stream = crate::net::e2e_config(stream_id);
        stream.buffer.session_id = session_id;
        stream
    };
    let _ = driver.add_stream(config(20, 1)).unwrap();
    let _ = driver.add_stream(config(21, 1)).unwrap();
    let _ = driver.add_stream(config(21, 2)).unwrap();
    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let resolved = client
        .add_network_publication("karyos:ipc", 20, true)
        .unwrap();
    let ambiguous = client
        .add_network_publication("karyos:ipc", 21, true)
        .unwrap();
    // A URI that does not parse is refused on the client side (W5a).
    let code = karyos_protocol::channel::ChannelConfig::parse("karyos:tcp")
        .unwrap_err()
        .code();
    assert_eq!(
        client.add_network_publication("karyos:tcp", 20, true),
        Err(karyos_client::ConductorError::InvalidChannel { code })
    );
    let ipc_subscription = client
        .add_network_subscription("karyos:ipc", 20, SubscriberRole::Optional)
        .unwrap();
    let ambiguous_subscription = client
        .add_network_subscription("karyos:ipc", 21, SubscriberRole::Optional)
        .unwrap();
    let sequences = [
        resolved,
        ambiguous,
        ipc_subscription,
        ambiguous_subscription,
    ];
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            sequences
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    assert!(matches!(
        take(&mut outcomes, resolved),
        Outcome::Publication(_)
    ));
    assert!(matches!(
        take(&mut outcomes, ambiguous),
        Outcome::Refused {
            code: ErrorCode::UnknownStream,
            ..
        }
    ));
    // W7: an IPC URI subscribes the only stream of the id.
    assert!(matches!(
        take(&mut outcomes, ipc_subscription),
        Outcome::Subscription(_)
    ));
    assert!(matches!(
        take(&mut outcomes, ambiguous_subscription),
        Outcome::Refused {
            code: ErrorCode::UnknownStream,
            ..
        }
    ));
}

/// Owner item 7, karyos#637: a client's network publication by URI with
/// `fc=max`, `fc=tagged:<group>` or `fc=min` is granted, its `fc` the
/// strategy; `fc=tagged:0` names no group and is refused
/// (`UnsupportedChannel`), never run as `min`.
#[test]
fn flow_control_is_granted_by_uri() {
    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let group = |fc: &str| {
        format!(
            "karyos:udp?group=239.255.0.9:{}|interface=127.0.0.1|fc={fc}",
            port()
        )
    };
    let max = client
        .add_network_publication(&group("max"), 30, true)
        .unwrap();
    let tagged = client
        .add_network_publication(&group("tagged:7"), 31, true)
        .unwrap();
    let min = client
        .add_network_publication(&group("min"), 32, true)
        .unwrap();
    let zero = client
        .add_network_publication(&group("tagged:0"), 33, true)
        .unwrap();
    let sequences = [max, tagged, min, zero];
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            sequences
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    for granted in [max, tagged, min] {
        assert!(matches!(
            take(&mut outcomes, granted),
            Outcome::Publication(_)
        ));
    }
    assert!(matches!(
        take(&mut outcomes, zero),
        Outcome::Refused {
            code: ErrorCode::UnsupportedChannel,
            ..
        }
    ));
}

/// Owner item 7, karyos#637: a client's network publication with roles
/// is granted when the roles' strategy is the URI's `fc` (`min` without
/// one), and refused with `StrategyConflict` otherwise, whichever way
/// round; a `karyos:ipc` URI has no receivers and is refused with
/// `UnsupportedChannel`. Roles a membership cannot hold (more required ids
/// than `DEFAULT_MAX_RECEIVERS`) are refused with `InvalidRoles`.
#[test]
fn roles_travel_by_command_and_must_name_the_fc() {
    use karyos_protocol::roles::{PublicationRoles, Strategy};

    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let group = |fc: &str| {
        let fc = if fc.is_empty() {
            String::new()
        } else {
            format!("|fc={fc}")
        };
        format!(
            "karyos:udp?group=239.255.0.10:{}|interface=127.0.0.1{fc}",
            port()
        )
    };
    let roles = |strategy, required: Vec<u64>| PublicationRoles {
        strategy,
        required,
        tags: vec![(88, 9)],
    };
    let mut submit = |uri: &str, stream_id: i32, roles: PublicationRoles| {
        client
            .add_network_publication_with_roles(uri, stream_id, true, &roles)
            .unwrap()
    };
    let granted = [
        submit(&group("max"), 40, roles(Strategy::Max, vec![77])),
        submit(&group("tagged:9"), 41, roles(Strategy::Tagged(9), vec![77])),
        submit(&group(""), 42, roles(Strategy::Min, vec![77, 78])),
    ];
    let conflicts = [
        submit(&group("max"), 43, roles(Strategy::Min, vec![77])),
        submit(&group(""), 44, roles(Strategy::Max, vec![77])),
        submit(&group("tagged:9"), 45, roles(Strategy::Tagged(8), vec![77])),
    ];
    let ipc = submit("karyos:ipc", 46, roles(Strategy::Min, vec![77]));
    let many = submit(
        &group("max"),
        47,
        roles(
            Strategy::Max,
            (1..=u64::from(crate::membership::DEFAULT_MAX_RECEIVERS) + 1).collect(),
        ),
    );
    let mut all = granted.to_vec();
    all.extend(conflicts);
    all.extend([ipc, many]);
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            all.iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    for sequence in granted {
        assert!(matches!(
            take(&mut outcomes, sequence),
            Outcome::Publication(_)
        ));
    }
    for sequence in conflicts {
        assert!(matches!(
            take(&mut outcomes, sequence),
            Outcome::Refused {
                code: ErrorCode::StrategyConflict,
                ..
            }
        ));
    }
    assert!(matches!(
        take(&mut outcomes, ipc),
        Outcome::Refused {
            code: ErrorCode::UnsupportedChannel,
            ..
        }
    ));
    assert!(matches!(
        take(&mut outcomes, many),
        Outcome::Refused {
            code: ErrorCode::InvalidRoles,
            ..
        }
    ));
}

/// karyos#637: a client's roles that are not well formed are refused before
/// anything is submitted, so the driver never retires the client for a
/// malformed command; roles too many for the ring's largest record are
/// refused as too large, and a large enough ring carries them.
#[test]
fn malformed_or_oversized_roles_are_refused_by_the_client() {
    use karyos_client::ConductorError;
    use karyos_protocol::roles::{PublicationRoles, Strategy};

    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let uri = format!(
        "karyos:udp?group=239.255.0.10:{}|interface=127.0.0.1|fc=max",
        port()
    );
    for roles in [
        PublicationRoles {
            strategy: Strategy::Max,
            required: vec![0],
            tags: Vec::new(),
        },
        PublicationRoles {
            strategy: Strategy::Max,
            required: vec![77, 77],
            tags: Vec::new(),
        },
        PublicationRoles {
            strategy: Strategy::Max,
            required: Vec::new(),
            tags: vec![(88, 0)],
        },
        PublicationRoles {
            strategy: Strategy::Tagged(0),
            required: Vec::new(),
            tags: Vec::new(),
        },
    ] {
        assert_eq!(
            client.add_network_publication_with_roles(&uri, 50, true, &roles),
            Err(ConductorError::InvalidRoles),
            "{roles:?}"
        );
    }
    let oversized = PublicationRoles {
        strategy: Strategy::Max,
        required: (1..=200).collect(),
        tags: Vec::new(),
    };
    assert_eq!(
        client.add_network_publication_with_roles(&uri, 50, true, &oversized),
        Err(ConductorError::CommandTooLarge)
    );
    // The client is still served.
    assert!(client.add_network_publication(&uri, 51, true).is_ok());
}

/// karyos#637: a subscription's receiver identity travels by command; a
/// second subscription of the stream on the same endpoint with another
/// identity is refused with `ReceiverIdentityMismatch`, and a `karyos:ipc`
/// URI with `UnsupportedChannel`.
#[test]
fn an_identity_travels_by_command() {
    use karyos_protocol::roles::ReceiverIdentity;

    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let identity = |id: u64| ReceiverIdentity {
        receiver_id: core::num::NonZeroU64::new(id).unwrap(),
        group_tag: 9,
    };
    let uri = format!(
        "karyos:udp?group=239.255.0.11:{}|interface=127.0.0.1",
        port()
    );
    let first = client
        .add_network_subscription_as(&uri, 60, SubscriberRole::Required, identity(77))
        .unwrap();
    let other = client
        .add_network_subscription_as(&uri, 60, SubscriberRole::Required, identity(78))
        .unwrap();
    let ipc = client
        .add_network_subscription_as("karyos:ipc", 61, SubscriberRole::Required, identity(77))
        .unwrap();
    let all = [first, other, ipc];
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            all.iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    assert!(matches!(
        take(&mut outcomes, first),
        Outcome::NetworkSubscription { .. }
    ));
    assert!(matches!(
        take(&mut outcomes, other),
        Outcome::Refused {
            code: ErrorCode::ReceiverIdentityMismatch,
            ..
        }
    ));
    assert!(matches!(
        take(&mut outcomes, ipc),
        Outcome::Refused {
            code: ErrorCode::UnsupportedChannel,
            ..
        }
    ));
}

/// Owner item 7, karyos#637: a client's network publication reports its
/// admission state as its sender observes it: with no required receiver it
/// is `Open` from the sender's first cycle, `None` before. A lap of the
/// client's broadcast receiver may lose the event, so the state is unknown
/// again until the conductor's resync query has the driver send it again.
#[test]
fn a_network_publication_reports_its_admission_to_its_client() {
    use karyos_protocol::cnc::NetworkAdmission;

    let mut driver = patient_driver();
    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let unread = silent();
    let uri = format!(
        "karyos:udp?endpoint={}|interface=127.0.0.1",
        unread.local_addr().unwrap()
    );
    let sequence = client.add_network_publication(&uri, 70, true).unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == sequence),
    );
    let Outcome::Publication(publication) = take(&mut outcomes, sequence) else {
        panic!("not granted");
    };
    let registration = publication.origin().unwrap().registration();
    // The embedded driver's own reading, from the sender's slot.
    let handle = driver
        .net_owned
        .iter()
        .find(|owned| owned.registration == registration)
        .map(|owned| owned.owned);
    let Some(crate::net::client::Owned::Publication(handle)) = handle else {
        panic!("not a network publication");
    };
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |_, clients| clients[0].network_admission(registration) == Some(NetworkAdmission::Open),
    );
    // Another client's answers fill the broadcast many times over while
    // this one does not poll: it is lapped.
    let mut other = driver.connect().unwrap();
    for _ in 0..200 {
        for _ in 0..32 {
            let _ = other.add_subscription(
                StreamKey {
                    stream_id: 99,
                    session_id: 1,
                },
                SubscriberRole::Optional,
            );
        }
        for _ in 0..40 {
            let _ = driver.do_work().unwrap();
        }
        let _ = other.poll(usize::MAX, |_| {});
    }
    let _ = client.poll(usize::MAX, |_| {});
    assert_eq!(
        client.network_admission(registration),
        None,
        "unknown after the lap"
    );
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |_, clients| clients[0].network_admission(registration) == Some(NetworkAdmission::Open),
    );
    assert_eq!(
        driver.network_publication_admission(&handle),
        Some(NetworkAdmission::Open)
    );
    // A registration that is not a network publication of this client has
    // no state.
    assert_eq!(client.network_admission(registration + 1000), None);
    drop(publication);
}

/// Creates a driver that pins data ports so a reset cannot rebind them
/// (the port is taken by the existing socket during the reset window),
/// causing the endpoint to fail for good.
fn fixed_port_driver() -> EmbeddedDriver {
    let mut d = driver();
    d.net.as_mut().unwrap().pin_data_ports();
    d
}

/// Forces the PUBLICATION endpoint of `registration` on `driver` to fail:
/// occupies the port so a reset cannot rebind, then sends the reset command.
fn force_publication_endpoint_failure(driver: &mut EmbeddedDriver, registration: u64) {
    driver.net.as_mut().unwrap().occupy_ports_on_reset();
    let (endpoint, alias) = driver
        .net
        .as_ref()
        .unwrap()
        .publication_route(registration)
        .unwrap();
    driver
        .net
        .as_ref()
        .unwrap()
        .links()
        .sender
        .post(|_| crate::agents::AgentCommand::ForceReset { endpoint, alias })
        .unwrap();
}

/// Forces the SUBSCRIPTION endpoint of `registration` on `driver` to fail:
/// occupies the port so a reset cannot rebind, then resets the endpoint.
fn force_subscription_endpoint_failure(driver: &mut EmbeddedDriver, registration: u64) {
    // Get the endpoint id without holding a borrow into driver.
    let endpoint_id = driver
        .net_owned
        .iter()
        .find(|owned| owned.registration == registration)
        .and_then(|owned| {
            if let crate::net::client::Owned::Subscription { handle, .. } = owned.owned {
                Some(handle.endpoint())
            } else {
                None
            }
        })
        .unwrap();
    driver.net.as_mut().unwrap().occupy_ports_on_reset();
    let (endpoints, links) = driver.net.as_mut().unwrap().endpoints_mut();
    endpoints.reset(links, endpoint_id).unwrap();
}

/// karyos#1571: a client's network publication reports `EndpointFailed`
/// admission once its sender endpoint fails for good.
#[test]
fn a_connected_client_reads_endpoint_failed_for_its_publication() {
    use karyos_protocol::cnc::NetworkAdmission;

    let mut driver = fixed_port_driver();
    let mut publisher = driver.connect().unwrap();
    let unread = silent();
    let pub_uri = format!(
        "karyos:udp?endpoint={}|interface=127.0.0.1",
        unread.local_addr().unwrap()
    );
    let mut outcomes = Vec::new();

    let pub_seq = publisher
        .add_network_publication(&pub_uri, 10, true)
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut publisher],
        &mut outcomes,
        |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == pub_seq),
    );

    let Outcome::Publication(publication) = take(&mut outcomes, pub_seq) else {
        panic!("not granted");
    };
    let pub_registration = publication.origin().unwrap().registration();

    run(
        &mut [&mut driver],
        &mut [&mut publisher],
        &mut outcomes,
        |_, clients| clients[0].network_admission(pub_registration) == Some(NetworkAdmission::Open),
    );

    force_publication_endpoint_failure(&mut driver, pub_registration);

    run(
        &mut [&mut driver],
        &mut [&mut publisher],
        &mut outcomes,
        |_, clients| {
            clients[0].network_admission(pub_registration) == Some(NetworkAdmission::EndpointFailed)
        },
    );
    drop(publication);
}

/// karyos#1571: a client's network subscription reports `true` from
/// `network_subscription_endpoint_failed` once its receiver endpoint fails.
/// A second client with a different registration reads `false` even after
/// the event is broadcast (second-client guard).
#[test]
fn a_connected_client_reads_true_for_its_own_subscription_once_endpoint_fails() {
    use karyos_client::Outcome;

    let mut driver = driver();
    let p = port();
    let p2 = port();
    let sub_uri = format!("karyos:udp?endpoint=127.0.0.1:{p}");
    let second_sub_uri = format!("karyos:udp?endpoint=127.0.0.1:{p2}");

    let mut subscriber = driver.connect().unwrap();
    let mut second = driver.connect().unwrap();
    let mut outcomes = Vec::new();

    let sub_seq = subscriber
        .add_network_subscription(&sub_uri, 30, karyos_protocol::cnc::SubscriberRole::Optional)
        .unwrap();
    let second_sub_seq = second
        .add_network_subscription(
            &second_sub_uri,
            30,
            karyos_protocol::cnc::SubscriberRole::Optional,
        )
        .unwrap();

    run(
        &mut [&mut driver],
        &mut [&mut subscriber, &mut second],
        &mut outcomes,
        |outcomes, _| {
            [sub_seq, second_sub_seq]
                .iter()
                .all(|seq| outcomes.iter().any(|(_, found, _)| found == seq))
        },
    );

    let sub_registration = match take_of(&mut outcomes, 0, sub_seq) {
        Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };
    let second_registration = match take_of(&mut outcomes, 1, second_sub_seq) {
        Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };

    // Before failure: both read false.
    assert!(
        !subscriber.network_subscription_endpoint_failed(sub_registration),
        "subscriber: false before failure"
    );
    assert!(
        !second.network_subscription_endpoint_failed(second_registration),
        "second: false before failure"
    );

    // Force only the first subscription's endpoint to fail.
    force_subscription_endpoint_failure(&mut driver, sub_registration);

    run(
        &mut [&mut driver],
        &mut [&mut subscriber, &mut second],
        &mut outcomes,
        |_, clients| clients[0].network_subscription_endpoint_failed(sub_registration),
    );

    // Second client's own subscription still reads false (different registration).
    let _ = second.poll(usize::MAX, |_| {});
    assert!(
        !second.network_subscription_endpoint_failed(second_registration),
        "second: still false after first subscription's endpoint fails"
    );
    // Unowned registration also reads false for the second client.
    assert!(
        !second.network_subscription_endpoint_failed(sub_registration),
        "second: false for unowned registration"
    );
}

/// karyos#1571: after a client laps the broadcast buffer, the endpoint-failed
/// state for its own subscription is reset and re-synchronised via
/// `QueryCutover`. After resync the client reads `true` again.
#[test]
fn subscription_endpoint_failed_state_is_restored_after_a_lap() {
    use karyos_client::Outcome;

    let mut driver = patient_driver();
    let p = port();
    let sub_uri = format!("karyos:udp?endpoint=127.0.0.1:{p}");

    let mut subscriber = driver.connect().unwrap();
    let mut outcomes = Vec::new();

    let sub_seq = subscriber
        .add_network_subscription(&sub_uri, 40, karyos_protocol::cnc::SubscriberRole::Optional)
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut subscriber],
        &mut outcomes,
        |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == sub_seq),
    );

    let sub_registration = match take(&mut outcomes, sub_seq) {
        Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };

    force_subscription_endpoint_failure(&mut driver, sub_registration);

    run(
        &mut [&mut driver],
        &mut [&mut subscriber],
        &mut outcomes,
        |_, clients| clients[0].network_subscription_endpoint_failed(sub_registration),
    );

    // Lap the client by filling the broadcast many times over.
    let mut filler = driver.connect().unwrap();
    for _ in 0..200 {
        for _ in 0..32 {
            let _ = filler.add_subscription(
                karyos_protocol::cnc::StreamKey {
                    stream_id: 99,
                    session_id: 1,
                },
                karyos_protocol::cnc::SubscriberRole::Optional,
            );
        }
        for _ in 0..40 {
            let _ = driver.do_work().unwrap();
        }
        let _ = filler.poll(usize::MAX, |_| {});
    }
    let _ = subscriber.poll(usize::MAX, |_| {});
    assert!(
        !subscriber.network_subscription_endpoint_failed(sub_registration),
        "sub: false immediately after lap (reset for resync)"
    );

    // After resync, reads true again.
    run(
        &mut [&mut driver],
        &mut [&mut subscriber],
        &mut outcomes,
        |_, clients| clients[0].network_subscription_endpoint_failed(sub_registration),
    );
}

/// karyos#1571: when two clients subscribe to the same endpoint URI, both see
/// `true` once the endpoint fails: the event carries each client's own
/// registration, so the second-client guard passes for each.
#[test]
fn two_subscriptions_to_the_same_endpoint_both_read_true_when_the_endpoint_fails() {
    let mut driver = driver();
    let p = port();
    let sub_uri = format!("karyos:udp?endpoint=127.0.0.1:{p}");

    let mut first = driver.connect().unwrap();
    let mut second = driver.connect().unwrap();
    let mut outcomes = Vec::new();

    let first_seq = first
        .add_network_subscription(&sub_uri, 50, karyos_protocol::cnc::SubscriberRole::Optional)
        .unwrap();
    let second_seq = second
        .add_network_subscription(&sub_uri, 50, karyos_protocol::cnc::SubscriberRole::Optional)
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut first, &mut second],
        &mut outcomes,
        |outcomes, _| {
            [first_seq, second_seq]
                .iter()
                .all(|seq| outcomes.iter().any(|(_, found, _)| found == seq))
        },
    );
    let first_registration = match take_of(&mut outcomes, 0, first_seq) {
        Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };
    let second_registration = match take_of(&mut outcomes, 1, second_seq) {
        Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };

    // Force failure via the first subscription's endpoint; both share it.
    force_subscription_endpoint_failure(&mut driver, first_registration);

    // Both clients eventually read true.
    run(
        &mut [&mut driver],
        &mut [&mut first, &mut second],
        &mut outcomes,
        |_, clients| {
            clients[0].network_subscription_endpoint_failed(first_registration)
                && clients[1].network_subscription_endpoint_failed(second_registration)
        },
    );
}

/// karyos#1571: a network publication in `Open` admission (endpoint working)
/// does not read `EndpointFailed`; `EndpointFailed` is set only once the
/// endpoint actually fails. This guards against the `state == Active &&
/// all-paths-None` condition falsely firing while the endpoint still has a
/// local address.
#[test]
fn a_publication_with_a_working_endpoint_does_not_read_endpoint_failed() {
    use karyos_protocol::cnc::NetworkAdmission;

    let mut driver = fixed_port_driver();
    let mut client = driver.connect().unwrap();
    let silent = silent();
    let pub_uri = format!(
        "karyos:udp?endpoint={}|interface=127.0.0.1",
        silent.local_addr().unwrap()
    );
    let mut outcomes = Vec::new();

    let seq = client.add_network_publication(&pub_uri, 10, true).unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == seq),
    );
    let Outcome::Publication(publication) = take(&mut outcomes, seq) else {
        panic!("not granted");
    };
    let pub_registration = publication.origin().unwrap().registration();

    // With a working endpoint the admission becomes Open, never EndpointFailed.
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |_, clients| clients[0].network_admission(pub_registration) == Some(NetworkAdmission::Open),
    );
    assert_ne!(
        client.network_admission(pub_registration),
        Some(NetworkAdmission::EndpointFailed),
        "working publication must not read EndpointFailed"
    );
    drop(publication);
}

/// W5b B3: what a client created goes with it: its network publication
/// and its network subscription are removed once its conductor is gone.
#[test]
fn a_lost_client_takes_its_network_resources_with_it() {
    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let silent = silent();
    let destination = silent.local_addr().unwrap();
    let mut outcomes = Vec::new();
    let published = client
        .add_network_publication(
            &format!("karyos:udp?endpoint={destination}|interface=127.0.0.1"),
            10,
            true,
        )
        .unwrap();
    let subscribed = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{}", port()),
            11,
            SubscriberRole::Optional,
        )
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            [published, subscribed]
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    let net = driver.net.as_ref().unwrap();
    assert_eq!((net.publication_count(), net.subscription_count()), (1, 1));
    // The client goes, with its handles. The sender's answer to the
    // removal takes a few cycles of the agents: bounded by time, not by a
    // cycle count, which a loaded machine runs through first.
    drop(outcomes);
    drop(client);
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        let _ = driver.do_work().unwrap();
        let net = driver.net.as_ref().unwrap();
        if (net.publication_count(), net.subscription_count()) == (0, 0) {
            assert!(driver.net_owned.is_empty());
            return;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    panic!("the client's network resources outlived it");
}

/// karyos#1571: when a single-path subscription and a two-path subscription
/// share only the first endpoint, failing that endpoint reads true for the
/// single-path one (every endpoint failed) but false for the two-path one
/// (the second endpoint is still alive). The order of addition does not matter.
#[test]
fn a_subscription_with_a_shared_endpoint_reads_false_while_the_other_endpoint_is_alive() {
    use std::net::IpAddr;
    // Paired-path subscriptions need two different interfaces; skip on hosts
    // that only have the loopback.
    fn second_address() -> Option<IpAddr> {
        let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket
            .connect((std::net::Ipv4Addr::new(192, 0, 2, 1), 9))
            .ok()?;
        let addr = socket.local_addr().ok()?.ip();
        (!addr.is_loopback() && !addr.is_unspecified()).then_some(addr)
    }
    let Some(second) = second_address() else {
        crate::test_ports::skipped(
            "host",
            "no non-loopback address for the second path of a paired subscription",
        );
        return;
    };

    let mut driver = fixed_port_driver();
    // The standard UDP backend does not isolate paths; override for this test.
    driver.net.as_mut().unwrap().assume_isolated_paths();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let p1 = port();
    let p2 = port();
    let single_uri = format!("karyos:udp?endpoint=127.0.0.1:{p1}");
    // Paired-path URI: first path on loopback (shared with single_uri),
    // second path on the host's non-loopback address.
    let paired_uri = format!("karyos:udp?paths={loopback}@{loopback}:{p1};{second}@{second}:{p2}");

    // Add single-path first, then two-path.
    let mut single_client = driver.connect().unwrap();
    let mut paired_client = driver.connect().unwrap();
    let mut outcomes = Vec::new();

    let single_seq = single_client
        .add_network_subscription(
            &single_uri,
            10,
            karyos_protocol::cnc::SubscriberRole::Optional,
        )
        .unwrap();
    let paired_seq = paired_client
        .add_network_subscription(
            &paired_uri,
            11,
            karyos_protocol::cnc::SubscriberRole::Optional,
        )
        .unwrap();

    run(
        &mut [&mut driver],
        &mut [&mut single_client, &mut paired_client],
        &mut outcomes,
        |outcomes, _| {
            [single_seq, paired_seq]
                .iter()
                .all(|seq| outcomes.iter().any(|(_, found, _)| found == seq))
        },
    );
    let single_reg = match take_of(&mut outcomes, 0, single_seq) {
        karyos_client::Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };
    let _paired_reg = match take_of(&mut outcomes, 1, paired_seq) {
        karyos_client::Outcome::NetworkSubscription { registration, .. } => registration,
        other => panic!("expected NetworkSubscription, got {other:?}"),
    };

    // Force p1 (the shared endpoint) to fail.
    force_subscription_endpoint_failure(&mut driver, single_reg);

    // After the failure broadcast, single reads true; paired reads false
    // (its second endpoint at p2 is still alive).
    run(
        &mut [&mut driver],
        &mut [&mut single_client, &mut paired_client],
        &mut outcomes,
        |_, clients| {
            clients[0].network_subscription_endpoint_failed(single_reg)
                && !clients[1].network_subscription_endpoint_failed(_paired_reg)
        },
    );
    assert!(
        single_client.network_subscription_endpoint_failed(single_reg),
        "single-path sub: true (only endpoint failed)"
    );
    assert!(
        !paired_client.network_subscription_endpoint_failed(_paired_reg),
        "two-path sub: false (second endpoint still alive)"
    );
}

/// W5b B5: a full receiver table refuses a client's network subscription
/// at once, with `ResourcesUnavailable`.
#[test]
fn a_full_subscription_table_refuses_at_once() {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.agents.subscriptions = 1;
    let mut driver = EmbeddedDriver::with_config(DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    })
    .unwrap();
    let mut client = driver.connect().unwrap();
    let port = port();
    let mut outcomes = Vec::new();
    let first = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            10,
            SubscriberRole::Optional,
        )
        .unwrap();
    let second = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            11,
            SubscriberRole::Optional,
        )
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            [first, second]
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    assert!(matches!(
        take(&mut outcomes, first),
        Outcome::NetworkSubscription { .. }
    ));
    assert!(matches!(
        take(&mut outcomes, second),
        Outcome::Refused {
            code: ErrorCode::ResourcesUnavailable,
            ..
        }
    ));
}

/// A second network subscription of one endpoint and stream with another
/// reliability is refused with `ReliabilityMismatch`, not given the
/// first's.
#[test]
fn a_subscription_with_another_reliability_is_refused() {
    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let port = port();
    let mut outcomes = Vec::new();
    let first = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            10,
            SubscriberRole::Optional,
        )
        .unwrap();
    let second = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}|reliable=false"),
            10,
            SubscriberRole::Optional,
        )
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            [first, second]
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    assert!(matches!(
        take(&mut outcomes, first),
        Outcome::NetworkSubscription { .. }
    ));
    assert!(matches!(
        take(&mut outcomes, second),
        Outcome::Refused {
            code: ErrorCode::ReliabilityMismatch,
            ..
        }
    ));
}

/// A driver whose configuration `change` adjusts.
fn driver_with(change: impl FnOnce(&mut DriverConfig)) -> EmbeddedDriver {
    let mut network = NetworkConfig {
        threading: ThreadingMode::Shared,
        ..NetworkConfig::default()
    };
    network.stream_defaults.term_length = 64 * 1024;
    let mut config = DriverConfig {
        network: Some(network),
        ..DriverConfig::default()
    };
    change(&mut config);
    EmbeddedDriver::with_config(config).unwrap()
}

/// A driver that waits long for a silent client. While another client fills the
/// broadcast, the lapped one does not poll; a slow host takes longer over that
/// than the default liveness, and the driver would drop the client for it.
fn patient_driver() -> EmbeddedDriver {
    driver_with(|config| config.client_liveness_timeout = 120_000_000_000)
}

/// Runs `driver` until `done`, for at most 30 s: bounded by time, never
/// by a cycle count, which a loaded machine runs through first.
fn eventually(driver: &mut EmbeddedDriver, mut done: impl FnMut(&EmbeddedDriver) -> bool) {
    let start = std::time::Instant::now();
    while !done(driver) {
        assert!(start.elapsed() < Duration::from_secs(30), "not reached");
        let _ = driver.do_work().unwrap();
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// Runs one driver and its client until request `sequence` completes.
fn complete(driver: &mut EmbeddedDriver, client: &mut ClientConductor, sequence: u64) -> Outcome {
    let mut outcomes = Vec::new();
    run(
        &mut [driver],
        &mut [client],
        &mut outcomes,
        |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == sequence),
    );
    take(&mut outcomes, sequence)
}

/// #294 P2: `karyos:ipc` counts an aggregate once, whatever its lanes, and
/// never the network's aggregates of the same id: a network publication
/// or an image.
#[test]
fn ipc_resolution_counts_aggregates_not_lanes_or_network_streams() {
    let (mut a, mut b) = (driver(), driver());
    let mut aggregate = crate::embedded::AggregateConfig {
        stream: crate::net::e2e_config(30),
        quanta: vec![u64::from(karyos_sys::sizing::DEFAULT_MTU) * 4; 2],
    };
    aggregate.stream.buffer.session_id = 5;
    let _ = b.add_aggregate(aggregate).unwrap();
    let mut ipc = crate::net::e2e_config(10);
    ipc.buffer.session_id = 7;
    let _ = a.add_stream(ipc).unwrap();
    let _ = b.add_stream(ipc).unwrap();
    let mut publisher = a.connect().unwrap();
    let mut subscriber = b.connect().unwrap();
    let port = port();
    let mut outcomes = Vec::new();
    // A network publication of id 10 beside A's IPC stream of id 10, and
    // its image on B beside B's.
    let subscribed = subscriber
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            10,
            SubscriberRole::Required,
        )
        .unwrap();
    let published = publisher
        .add_network_publication(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}|interface=127.0.0.1"),
            10,
            true,
        )
        .unwrap();
    let mut image = false;
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |_, clients| {
            image |= clients[1]
                .take_events()
                .any(|event| matches!(event, Event::ImageAvailable { .. }));
            image
        },
    );
    assert!(matches!(
        take_of(&mut outcomes, 1, subscribed),
        Outcome::NetworkSubscription { .. }
    ));
    assert!(matches!(
        take_of(&mut outcomes, 0, published),
        Outcome::Publication(_)
    ));
    let lanes = subscriber
        .add_network_publication("karyos:ipc", 30, true)
        .unwrap();
    let beside_image = subscriber
        .add_network_publication("karyos:ipc", 10, true)
        .unwrap();
    let beside_publication = publisher
        .add_network_publication("karyos:ipc", 10, true)
        .unwrap();
    let sequences = [(1, lanes), (1, beside_image), (0, beside_publication)];
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |outcomes, _| {
            sequences
                .iter()
                .all(|wanted| outcomes.iter().any(|(c, s, _)| (*c, *s) == *wanted))
        },
    );
    for (client, sequence) in sequences {
        assert!(
            matches!(
                take_of(&mut outcomes, client, sequence),
                Outcome::Publication(_)
            ),
            "request {sequence} of client {client}"
        );
    }
}

/// The image events of `registration` seen by `client` so far, as
/// (available, unavailable) counts.
fn image_events(client: &mut ClientConductor, counts: &mut [(u64, u32, u32)]) {
    for event in client.take_events() {
        let (registration, available) = match event {
            Event::ImageAvailable { registration, .. } => (registration, true),
            Event::ImageUnavailable { registration, .. } => (registration, false),
            _ => continue,
        };
        if let Some(entry) = counts.iter_mut().find(|entry| entry.0 == registration) {
            if available {
                entry.1 += 1;
            } else {
                entry.2 += 1;
            }
        }
    }
}

/// #294 P2: a subscription made before an image and one made after it
/// are each told of it once, and of its retirement once.
#[test]
fn each_subscription_learns_of_an_image_once_either_way() {
    // The receiver retires an image half a second after its sender goes.
    let (mut a, mut b) = (
        driver(),
        driver_with(|config| {
            if let Some(network) = &mut config.network {
                network.agents.image_liveness_timeout = 500_000_000;
            }
        }),
    );
    let mut publisher = a.connect().unwrap();
    let mut subscriber = b.connect().unwrap();
    let port = port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    let mut outcomes = Vec::new();
    let before = subscriber
        .add_network_subscription(&uri, 10, SubscriberRole::Required)
        .unwrap();
    let Outcome::NetworkSubscription {
        registration: first,
        ..
    } = complete(&mut b, &mut subscriber, before)
    else {
        panic!("not a network subscription");
    };
    let published = publisher
        .add_network_publication(&format!("{uri}|interface=127.0.0.1"), 10, true)
        .unwrap();
    let mut counts = vec![(first, 0, 0)];
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |_, clients| {
            image_events(clients[1], &mut counts);
            counts[0].1 > 0
        },
    );
    let Outcome::Publication(publication) = take_of(&mut outcomes, 0, published) else {
        panic!("not a publication");
    };
    // The second subscription shares the receiver's entry: it learns of
    // the image already there.
    let after = subscriber
        .add_network_subscription(&uri, 10, SubscriberRole::Required)
        .unwrap();
    let mut second = None;
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |outcomes, clients| {
            if second.is_none()
                && let Some((_, _, Outcome::NetworkSubscription { registration, .. })) =
                    outcomes.iter().find(|(_, s, _)| *s == after)
            {
                let registration = *registration;
                second = Some(registration);
                counts.push((registration, 0, 0));
            }
            image_events(clients[1], &mut counts);
            counts.len() == 2 && counts[1].1 > 0
        },
    );
    // The publication goes: its image retires once the receiver sees the
    // sender gone.
    drop(publication);
    let start = std::time::Instant::now();
    while !counts.iter().all(|entry| entry.2 > 0) {
        assert!(start.elapsed() < Duration::from_secs(30), "{counts:?}");
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = publisher.poll(usize::MAX, |_| {});
        let _ = subscriber.poll(usize::MAX, |_| {});
        image_events(&mut subscriber, &mut counts);
        std::thread::sleep(Duration::from_micros(100));
    }
    for _ in 0..200 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = subscriber.poll(usize::MAX, |_| {});
    }
    image_events(&mut subscriber, &mut counts);
    assert_eq!(
        counts
            .iter()
            .map(|entry| (entry.1, entry.2))
            .collect::<Vec<_>>(),
        [(1, 1), (1, 1)],
        "{counts:?}"
    );
}

/// #294 P2 (§14): a client owns at most `max_owned_per_client` network
/// resources by URI; another is refused at once and counted.
#[test]
fn a_client_owns_a_bounded_number_of_network_resources() {
    let mut driver = driver_with(|config| {
        if let Some(network) = &mut config.network {
            network.max_owned_per_client = 2;
        }
    });
    let mut client = driver.connect().unwrap();
    let port = port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    for expected in [true, true, false] {
        let sequence = client
            .add_network_subscription(&uri, 10, SubscriberRole::Required)
            .unwrap();
        let outcome = complete(&mut driver, &mut client, sequence);
        if expected {
            assert!(matches!(outcome, Outcome::NetworkSubscription { .. }));
        } else {
            assert!(matches!(
                outcome,
                Outcome::Refused {
                    code: ErrorCode::ResourcesUnavailable,
                    ..
                }
            ));
        }
    }
    let publication = client
        .add_network_publication(&format!("{uri}|interface=127.0.0.1"), 11, true)
        .unwrap();
    assert!(matches!(
        complete(&mut driver, &mut client, publication),
        Outcome::Refused {
            code: ErrorCode::ResourcesUnavailable,
            ..
        }
    ));
    assert_eq!(driver.network_owned_refusals(), 2);
    assert_eq!(driver.net.as_ref().unwrap().publication_count(), 0);
}

/// #294 tests: `RemoveSubscription` of a network subscription removes it
/// for its client only; another client's request names no registration of
/// its own.
#[test]
fn only_its_client_removes_a_network_subscription() {
    let mut driver = driver();
    let mut owner = driver.connect().unwrap();
    let mut other = driver.connect().unwrap();
    let port = port();
    let sequence = owner
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            10,
            SubscriberRole::Required,
        )
        .unwrap();
    let Outcome::NetworkSubscription { registration, .. } =
        complete(&mut driver, &mut owner, sequence)
    else {
        panic!("not a network subscription");
    };
    let refused = other.remove_network_subscription(registration).unwrap();
    assert!(matches!(
        complete(&mut driver, &mut other, refused),
        Outcome::Refused {
            code: ErrorCode::UnknownRegistration,
            ..
        }
    ));
    assert_eq!(driver.net.as_ref().unwrap().subscription_count(), 1);
    let removed = owner.remove_network_subscription(registration).unwrap();
    assert!(matches!(
        complete(&mut driver, &mut owner, removed),
        Outcome::Succeeded
    ));
    assert!(driver.net_owned.is_empty());
    eventually(&mut driver, |driver| {
        driver.net.as_ref().unwrap().subscription_count() == 0
    });
}

/// #294 tests: a client that stops heartbeating is no longer served, and
/// its network subscription goes with it.
#[test]
fn a_timed_out_client_loses_its_network_subscription() {
    let mut driver = driver_with(|config| {
        config.heartbeat_interval = 1_000_000;
        config.client_liveness_timeout = 20_000_000;
    });
    let mut client = driver.connect().unwrap();
    client.set_liveness(Duration::from_millis(1), Duration::from_secs(10));
    let port = port();
    let sequence = client
        .add_network_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            10,
            SubscriberRole::Required,
        )
        .unwrap();
    assert!(matches!(
        complete(&mut driver, &mut client, sequence),
        Outcome::NetworkSubscription { .. }
    ));
    // The client no longer polls, so it sends no heartbeat.
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        let _ = driver.do_work().unwrap();
        if driver.net_owned.is_empty() && driver.net.as_ref().unwrap().subscription_count() == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("the timed-out client's network subscription outlived its service");
}

/// #294 tests: a network publication whose grant is refused leaves
/// nothing behind.
#[test]
fn a_refused_grant_removes_its_network_publication() {
    let mut driver = driver_with(|config| config.max_hand_over = 1);
    let _ = driver.add_stream(crate::net::e2e_config(20)).unwrap();
    let mut client = driver.connect().unwrap();
    let silent = silent();
    let destination = silent.local_addr().unwrap();
    // The first grant stays held, untaken, so the second is refused.
    let held = client
        .add_network_publication("karyos:ipc", 20, true)
        .unwrap();
    let refused = client
        .add_network_publication(
            &format!("karyos:udp?endpoint={destination}|interface=127.0.0.1"),
            10,
            true,
        )
        .unwrap();
    // Both commands are served (one per cycle), then the refused grant's
    // publication is removed, once the sender answers.
    for _ in 0..2 {
        let _ = driver.do_work().unwrap();
    }
    assert!(driver.net_owned.is_empty());
    eventually(&mut driver, |driver| {
        driver.net.as_ref().unwrap().publication_count() == 0
    });
    let mut outcomes = Vec::new();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| outcomes.len() == 2,
    );
    assert!(matches!(take(&mut outcomes, held), Outcome::Publication(_)));
    assert!(matches!(
        take(&mut outcomes, refused),
        Outcome::Refused {
            code: ErrorCode::ResourcesUnavailable,
            ..
        }
    ));
}

/// #294 tests: a drawn session id is never 0 nor one of the id's streams;
/// a failed random source and endless collisions are refused distinctly.
#[test]
fn session_draws_skip_zero_and_collisions() {
    let mut driver = driver();
    let mut taken = crate::net::e2e_config(10);
    taken.buffer.session_id = 5;
    let _ = driver.add_stream(taken).unwrap();
    let mut words = [0u64, 5, 6].into_iter();
    assert_eq!(driver.draw_session(10, || words.next()), Ok(6));
    // The low 32 bits are the session id.
    assert_eq!(
        driver.draw_session(10, || Some(5 | 1 << 40)),
        Err(ErrorCode::IdentitiesExhausted)
    );
    assert_eq!(driver.draw_session(11, || Some(5)), Ok(5));
    assert_eq!(
        driver.draw_session(10, || None),
        Err(ErrorCode::ResourcesUnavailable)
    );
}

/// #294 tests: `karyos:udp` on a driver without a network is unsupported.
#[test]
fn udp_without_a_network_is_unsupported() {
    let mut driver = EmbeddedDriver::new().unwrap();
    let mut client = driver.connect().unwrap();
    let uri = "karyos:udp?endpoint=127.0.0.1:40999";
    let publication = client.add_network_publication(uri, 10, true).unwrap();
    let subscription = client
        .add_network_subscription(uri, 10, SubscriberRole::Required)
        .unwrap();
    for sequence in [publication, subscription] {
        assert!(matches!(
            complete(&mut driver, &mut client, sequence),
            Outcome::Refused {
                code: ErrorCode::UnsupportedChannel,
                ..
            }
        ));
    }
}

/// #294 tests: stream defaults that make no valid log are refused at
/// start.
#[test]
fn invalid_stream_defaults_are_refused_at_start() {
    for change in [
        (|network: &mut NetworkConfig| network.stream_defaults.term_length = 1000)
            as fn(&mut NetworkConfig),
        |network| network.stream_defaults.lanes = 0,
        |network| network.stream_defaults.lanes = 5,
        |network| network.stream_defaults.spare_slots = 0,
        |network| network.max_owned_per_client = 0,
        // Beyond the bound, and a product with max_clients that would
        // overflow: refused, never a capacity panic (#300 P2).
        |network| network.max_owned_per_client = 4097,
        |network| network.max_owned_per_client = usize::MAX / 2,
    ] {
        let mut network = NetworkConfig::default();
        change(&mut network);
        assert!(matches!(
            EmbeddedDriver::with_config(DriverConfig {
                network: Some(network),
                ..DriverConfig::default()
            }),
            Err(crate::DriverError::InvalidConfig)
        ));
    }
}

/// #294's race (#300 follow-up): a subscription created in the same cycle
/// as its image's `Installed` is told of the image once. One subscription
/// is created every cycle (one command per client ring and cycle) until
/// well after the image arrives, so one of them is created in the cycle
/// that installs it; every one of them sees exactly one `ImageAvailable`.
#[test]
fn a_subscription_made_in_the_installing_cycle_learns_of_the_image_once() {
    let mut a = driver();
    let mut b = driver_with(|config| {
        if let Some(network) = &mut config.network {
            network.max_owned_per_client = 4096;
        }
    });
    let mut publisher = a.connect().unwrap();
    let mut subscriber = b.connect().unwrap();
    let port = port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    let mut published = None;
    // The publication's handle is kept: dropping it would end it.
    let mut publication = None;
    let mut counts: Vec<(u64, u32, u32)> = Vec::new();
    let mut after_image = 0u32;
    let start = std::time::Instant::now();
    while after_image < 20 {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{} subscriptions",
            counts.len()
        );
        let _ = subscriber
            .add_network_subscription(&uri, 10, SubscriberRole::Required)
            .unwrap();
        // The publication follows the first subscription: its receiver
        // is bound when its first setup arrives.
        if published.is_none() && !counts.is_empty() {
            published = Some(
                publisher
                    .add_network_publication(&format!("{uri}|interface=127.0.0.1"), 10, true)
                    .unwrap(),
            );
        }
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = publisher.poll(usize::MAX, |completion| {
            assert_eq!(Some(completion.sequence), published);
            let Outcome::Publication(handle) = completion.outcome else {
                panic!("not a publication: {:?}", completion.outcome);
            };
            publication = Some(handle);
        });
        let _ = subscriber.poll(usize::MAX, |completion| {
            let Outcome::NetworkSubscription { registration, .. } = completion.outcome else {
                panic!("not a network subscription: {:?}", completion.outcome);
            };
            counts.push((registration, 0, 0));
        });
        image_events(&mut subscriber, &mut counts);
        if counts.iter().any(|entry| entry.1 > 0) {
            after_image += 1;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    // Late events of the last subscriptions.
    for _ in 0..20 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        let _ = subscriber.poll(usize::MAX, |completion| {
            if let Outcome::NetworkSubscription { registration, .. } = completion.outcome {
                counts.push((registration, 0, 0));
            }
        });
        image_events(&mut subscriber, &mut counts);
    }
    assert!(publication.is_some());
    assert!(
        counts.iter().all(|entry| entry.1 == 1),
        "every subscription saw the image exactly once: {:?}",
        counts
            .iter()
            .filter(|entry| entry.1 != 1)
            .collect::<Vec<_>>()
    );
}

/// Publish before subscribe, the usual order (#300 follow-up, ACS
/// 16256): a unicast publication announces to an endpoint nobody is bound
/// to yet; a subscription made later still gets its image, and messages
/// flow. The publication's handle is kept: dropping it would end it.
#[test]
fn a_publication_made_before_its_subscription_reaches_it() {
    let (mut a, mut b) = (driver(), driver());
    let mut publisher = a.connect().unwrap();
    let mut subscriber = b.connect().unwrap();
    let port = port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    let published = publisher
        .add_network_publication(&format!("{uri}|interface=127.0.0.1"), 10, true)
        .unwrap();
    let Outcome::Publication(mut publication) = complete(&mut a, &mut publisher, published) else {
        panic!("not a publication");
    };
    // Its announcements go unanswered for a while.
    for _ in 0..50 {
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let subscribed = subscriber
        .add_network_subscription(&uri, 10, SubscriberRole::Required)
        .unwrap();
    let mut outcomes = Vec::new();
    let mut image = None;
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |_, clients| {
            for event in clients[1].take_events() {
                if let Event::ImageAvailable { stream, .. } = event {
                    image = Some(stream);
                }
            }
            image.is_some()
        },
    );
    assert!(matches!(
        take_of(&mut outcomes, 1, subscribed),
        Outcome::NetworkSubscription { .. }
    ));
    let attach = subscriber
        .add_subscription(image.unwrap(), SubscriberRole::Required)
        .unwrap();
    let Outcome::Subscription(mut reading) = complete(&mut b, &mut subscriber, attach) else {
        panic!("not a subscription");
    };
    let (mut sent, mut seen) = (0u32, 0u32);
    run(
        &mut [&mut a, &mut b],
        &mut [&mut publisher, &mut subscriber],
        &mut outcomes,
        |_, _| {
            while sent < 32 {
                match publication.offer(&sent.to_le_bytes()).unwrap() {
                    OfferOutcome::Accepted { .. } => sent += 1,
                    _ => break,
                }
            }
            let _ = reading.poll(
                |bytes, _| {
                    assert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), seen);
                    seen += 1;
                },
                MessageLimit::new(32),
            );
            seen == 32
        },
    );
}

/// #306 review: a network subscription whose request timed out is
/// removed when its late grant arrives, so it holds nothing.
#[test]
fn a_late_network_subscription_grant_is_removed() {
    let mut driver = driver();
    let mut client = karyos_client::Client::with_conductor(
        driver.connect().unwrap(),
        karyos_client::Context::builder()
            .timeout(Duration::from_millis(20))
            .build()
            .unwrap(),
    );
    let port = port();
    // The driver runs on this thread: the request times out.
    assert!(matches!(
        client.add_subscription(
            &format!("karyos:udp?endpoint=127.0.0.1:{port}"),
            karyos_protocol::cnc::StreamId::new(10),
        ),
        Err(karyos_client::ClientError::Timeout)
    ));
    let start = std::time::Instant::now();
    // A loaded machine may take a while to answer: the bound only ends a
    // failing run.
    while client.late_grants_released() == 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "not released");
        let _ = driver.do_work().unwrap();
        let _ = client.poll();
    }
    eventually(&mut driver, |driver| {
        driver.net_owned.is_empty() && driver.net.as_ref().unwrap().subscription_count() == 0
    });
}

/// #306 review (P1): a lap of the client's broadcast receiver loses image
/// events, so the facade closes its network subscriptions with
/// `EventsLost` instead of keeping images it can no longer track.
#[test]
fn a_lap_closes_the_network_subscriptions() {
    let mut driver = driver();
    let mut client = karyos_client::Client::with_conductor(
        driver.connect().unwrap(),
        karyos_client::Context::builder().build().unwrap(),
    );
    let port = port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{port}");
    let mut reading = std::thread::scope(|scope| {
        let handle =
            scope.spawn(|| client.add_subscription(&uri, karyos_protocol::cnc::StreamId::new(10)));
        while !handle.is_finished() {
            let _ = driver.do_work().unwrap();
        }
        handle.join().unwrap().unwrap()
    });
    assert!(reading.poll(|_, _| {}, MessageLimit::new(1)).is_ok());
    // Another client's answers fill the broadcast many times over while
    // this client does not poll: its receiver is lapped.
    let mut other = driver.connect().unwrap();
    for _ in 0..200 {
        for _ in 0..32 {
            let _ = other.add_subscription(
                StreamKey {
                    stream_id: 99,
                    session_id: 1,
                },
                SubscriberRole::Optional,
            );
        }
        for _ in 0..40 {
            let _ = driver.do_work().unwrap();
        }
        let _ = other.poll(usize::MAX, |_| {});
    }
    let _ = client.poll();
    assert_eq!(
        reading.poll(|_, _| {}, MessageLimit::new(1)).err(),
        Some(karyos_client::SubscriptionError::Closed(
            karyos_client::ClientError::EventsLost
        ))
    );
}

/// Offers on `publication` while serving `drivers` until `done` holds
/// for its outcome, for at most 30 s.
fn offer_until(
    drivers: &mut [&mut EmbeddedDriver],
    publication: &mut karyos_client::ClientPublication,
    mut done: impl FnMut(&OfferOutcome) -> bool,
) {
    let start = std::time::Instant::now();
    loop {
        let outcome = publication.offer(b"m").unwrap();
        if done(&outcome) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "last {outcome:?}"
        );
        for driver in drivers.iter_mut() {
            let _ = driver.do_work().unwrap();
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

/// SPEC §4: a network publication is connected while at least one
/// receiver's status messages are live. With no receiver its offers are
/// `NotConnected`; once a receiver subscribes and its SMs arrive they are
/// accepted; once the receiver goes and its SMs lapse past the sender's
/// receiver timeout, `NotConnected` again.
#[test]
fn a_network_publication_is_connected_while_a_receivers_sms_are_live() {
    // The sender's receiver timeout is its image liveness timeout. One
    // second keeps a loaded machine's late SMs from lapsing the receiver
    // while it is still subscribed.
    let mut a = driver_with(|config| {
        if let Some(network) = &mut config.network {
            network.agents.image_liveness_timeout = 1_000_000_000;
        }
    });
    let mut publisher = a.connect().unwrap();
    // The receiver's endpoint is bound on any port first, so the
    // publication can name the port the kernel chose; its driver is not
    // driven until it subscribes, so until then it sends no SMs.
    let mut b = driver();
    // The URI's channel, rebound on port 0.
    let Ok(karyos_protocol::channel::ChannelConfig {
        media: karyos_protocol::channel::Media::Udp(mut receive),
        ..
    }) = karyos_protocol::channel::ChannelConfig::parse("karyos:udp?endpoint=127.0.0.1:9")
    else {
        panic!("not a udp channel");
    };
    receive.destination = karyos_protocol::channel::Destination::Unicast(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ));
    let _subscription = b.add_network_subscription(10, &receive).unwrap();
    let address = b.network_subscription_address(10).unwrap();
    let published = publisher
        .add_network_publication(
            &format!("karyos:udp?endpoint={address}|interface=127.0.0.1"),
            10,
            false,
        )
        .unwrap();
    let Outcome::Publication(mut publication) = complete(&mut a, &mut publisher, published) else {
        panic!("not a publication");
    };
    // No receiver: nothing is appended, for a while. The window is wall
    // time, so a slow machine checks fewer offers but no shorter span.
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(200) {
        assert_eq!(publication.offer(b"m").unwrap(), OfferOutcome::NotConnected);
        let _ = a.do_work().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    // The receiver's driver runs: its first SMs connect the publication.
    offer_until(&mut [&mut a, &mut b], &mut publication, |outcome| {
        matches!(outcome, OfferOutcome::Accepted { .. })
    });
    // The receiver goes: its SMs lapse, and the publication is unconnected
    // again.
    drop(b);
    offer_until(&mut [&mut a], &mut publication, |outcome| {
        *outcome == OfferOutcome::NotConnected
    });
}

/// `allow_unconnected` skips only the connection check: a network
/// publication with no receiver accepts offers.
#[test]
fn allow_unconnected_skips_the_network_connection_check() {
    let mut a = driver();
    let mut publisher = a.connect().unwrap();
    let silent = silent();
    let destination = silent.local_addr().unwrap();
    let published = publisher
        .add_network_publication(
            &format!("karyos:udp?endpoint={destination}|interface=127.0.0.1"),
            10,
            true,
        )
        .unwrap();
    let Outcome::Publication(mut publication) = complete(&mut a, &mut publisher, published) else {
        panic!("not a publication");
    };
    offer_until(&mut [&mut a], &mut publication, |outcome| {
        matches!(outcome, OfferOutcome::Accepted { .. })
    });
}

/// A network publication with a local reader of its stream reads as
/// connected without a receiver: the IPC rule still applies to local
/// readers (client-claims.md); only the sender's own cell waits for SMs.
#[test]
fn a_local_reader_keeps_a_network_publication_connected() {
    let mut a = driver();
    let silent = silent();
    let destination = silent.local_addr().unwrap();
    let Ok(karyos_protocol::channel::ChannelConfig {
        media: karyos_protocol::channel::Media::Udp(udp),
        ..
    }) = karyos_protocol::channel::ChannelConfig::parse(&format!(
        "karyos:udp?endpoint={destination}|interface=127.0.0.1"
    ))
    else {
        panic!("not a udp channel");
    };
    let defaults = crate::net::NetworkStreamDefaults {
        term_length: 64 * 1024,
        ..crate::net::NetworkStreamDefaults::default()
    };
    let config = super::aggregate(
        &defaults,
        &karyos_protocol::channel::CommonConfig::default(),
        10,
        5,
        false,
    )
    .unwrap();
    let handle = a.add_network_publication(config, &udp).unwrap();
    let lane = handle.lane(karyos_sys::frame::Lane::ZERO).unwrap();
    let mut publication = a.publication(lane).unwrap();
    assert_eq!(publication.offer(b"m").unwrap(), OfferOutcome::NotConnected);
    let _reader = a
        .subscribe(lane, karyos_sys::log_buffer::Role::Required)
        .unwrap();
    assert!(matches!(
        publication.offer(b"m").unwrap(),
        OfferOutcome::Accepted { .. }
    ));
}

/// Owner item 13 (karyos#638), the mixed case: a network publication with
/// a local reader and a live receiver is connected; when the receiver goes
/// and its SMs lapse it stays connected through the local reader alone,
/// which says nothing about the network; once the local reader goes too it
/// is `NotConnected`. With the three tests above (no reader, remote only,
/// local only) this is the matrix: connected means an eligible reader
/// exists, not that a remote one is reachable.
#[test]
fn a_network_publication_with_local_and_remote_readers_is_connected_by_either() {
    let mut a = driver_with(|config| {
        if let Some(network) = &mut config.network {
            network.agents.image_liveness_timeout = 1_000_000_000;
        }
    });
    let mut b = driver();
    let Ok(karyos_protocol::channel::ChannelConfig {
        media: karyos_protocol::channel::Media::Udp(mut receive),
        ..
    }) = karyos_protocol::channel::ChannelConfig::parse("karyos:udp?endpoint=127.0.0.1:9")
    else {
        panic!("not a udp channel");
    };
    receive.destination = karyos_protocol::channel::Destination::Unicast(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        0,
    ));
    let _subscription = b.add_network_subscription(10, &receive).unwrap();
    let address = b.network_subscription_address(10).unwrap();
    let Ok(karyos_protocol::channel::ChannelConfig {
        media: karyos_protocol::channel::Media::Udp(udp),
        ..
    }) = karyos_protocol::channel::ChannelConfig::parse(&format!(
        "karyos:udp?endpoint={address}|interface=127.0.0.1"
    ))
    else {
        panic!("not a udp channel");
    };
    let defaults = crate::net::NetworkStreamDefaults {
        term_length: 64 * 1024,
        ..crate::net::NetworkStreamDefaults::default()
    };
    let config = super::aggregate(
        &defaults,
        &karyos_protocol::channel::CommonConfig::default(),
        10,
        5,
        false,
    )
    .unwrap();
    let handle = a.add_network_publication(config, &udp).unwrap();
    let lane = handle.lane(karyos_sys::frame::Lane::ZERO).unwrap();
    let mut publication = a.publication(lane).unwrap();
    let mut reader = a
        .subscribe(lane, karyos_sys::log_buffer::Role::Required)
        .unwrap();
    // The readers that count for the connection: the local one, and the
    // sender's cell while a receiver's SMs are live.
    let attached = |driver: &EmbeddedDriver| {
        driver
            .streams
            .iter()
            .map(|stream| stream.buffer.attached_subscribers())
            .max()
            .unwrap_or(0)
    };
    // Both readers: the receiver's SMs connect the sender's cell too.
    let start = std::time::Instant::now();
    let mut both = false;
    while !both {
        assert!(start.elapsed() < Duration::from_secs(30), "no receiver");
        assert!(matches!(
            publication.offer(b"m").unwrap(),
            OfferOutcome::Accepted { .. } | OfferOutcome::BackPressured
        ));
        let _ = reader.poll(|_, _| {}, karyos_client::MessageLimit::new(64));
        let _ = a.do_work().unwrap();
        let _ = b.do_work().unwrap();
        both = attached(&a) == 2;
        std::thread::sleep(Duration::from_micros(200));
    }
    // The receiver goes: its SMs lapse, and the local reader alone keeps
    // the publication connected.
    drop(b);
    let start = std::time::Instant::now();
    while attached(&a) > 1 {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the receiver never lapsed"
        );
        let _ = reader.poll(|_, _| {}, karyos_client::MessageLimit::new(64));
        let _ = a.do_work().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = reader.poll(|_, _| {}, karyos_client::MessageLimit::new(64));
    assert!(matches!(
        publication.offer(b"m").unwrap(),
        OfferOutcome::Accepted { .. } | OfferOutcome::BackPressured
    ));
    // The local reader goes too: no eligible reader is left.
    drop(reader);
    let _ = a.do_work().unwrap();
    assert_eq!(publication.offer(b"m").unwrap(), OfferOutcome::NotConnected);
}

/// #313 review: a silent sender cell still bounds the publisher. With no
/// receiver the sender sends nothing, so its reader never advances; an
/// unconnected-allowed publication fills up to that bound and is then
/// back pressured, never unbounded.
#[test]
fn a_silent_sender_still_back_pressures_the_publisher() {
    let mut a = driver();
    let mut publisher = a.connect().unwrap();
    let silent = silent();
    let destination = silent.local_addr().unwrap();
    let published = publisher
        .add_network_publication(
            &format!("karyos:udp?endpoint={destination}|interface=127.0.0.1"),
            10,
            true,
        )
        .unwrap();
    let Outcome::Publication(mut publication) = complete(&mut a, &mut publisher, published) else {
        panic!("not a publication");
    };
    let payload = [7u8; 1024];
    let mut accepted = 0u64;
    let start = std::time::Instant::now();
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "accepted {accepted}"
        );
        match publication.offer(&payload).unwrap() {
            OfferOutcome::Accepted { .. } => accepted += 1,
            OfferOutcome::BackPressured => break,
            OfferOutcome::AdminAction => {}
            other => panic!("{other:?}"),
        }
        let _ = a.do_work().unwrap();
    }
    // The publisher stopped within the log's bound: the stream defaults'
    // 64 KiB terms and three spare slots hold far fewer than 1024 such
    // messages.
    assert!(accepted > 0 && accepted < 1024, "accepted {accepted}");
    // Still back pressured after more cycles: nothing moved the bound.
    for _ in 0..50 {
        let _ = a.do_work().unwrap();
    }
    assert!(matches!(
        publication.offer(&payload).unwrap(),
        OfferOutcome::BackPressured | OfferOutcome::AdminAction
    ));
}

/// Subscribes `uri` on a fresh driver through a client and returns the
/// grant's outcome.
fn subscribe_outcome(uri: &str) -> Outcome {
    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let sequence = client
        .add_network_subscription(uri, 10, SubscriberRole::Required)
        .unwrap();
    let mut outcomes = Vec::new();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == sequence),
    );
    take(&mut outcomes, sequence)
}

/// Decision row 26: `NetworkSubscriptionReady` carries the subscription's
/// bound address, here a unicast IPv4 endpoint: exactly the address and
/// port of the URI.
#[test]
fn a_network_subscription_reports_its_bound_ipv4_address() {
    let port = port();
    let outcome = subscribe_outcome(&format!("karyos:udp?endpoint=127.0.0.1:{port}"));
    let Outcome::NetworkSubscription { bound, .. } = outcome else {
        panic!("not a network subscription: {outcome:?}");
    };
    assert_eq!(bound, Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))));
}

/// karyos#656: a unicast subscription on port 0 binds before it is ready
/// and reports the port the kernel chose; two get distinct ports. A
/// publication on port 0 is refused on the client side.
#[test]
fn a_unicast_subscription_on_port_zero_reports_its_ephemeral_port() {
    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let uri = "karyos:udp?endpoint=127.0.0.1:0";
    let first = client
        .add_network_subscription(uri, 10, SubscriberRole::Required)
        .unwrap();
    let second = client
        .add_network_subscription(uri, 11, SubscriberRole::Required)
        .unwrap();
    let mut outcomes = Vec::new();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            [first, second]
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    let mut ports = Vec::new();
    for (sequence, stream_id) in [(first, 10), (second, 11)] {
        let outcome = take(&mut outcomes, sequence);
        let Outcome::NetworkSubscription { bound, .. } = outcome else {
            panic!("not a network subscription: {outcome:?}");
        };
        let Some(bound) = bound else {
            panic!("no bound address");
        };
        assert_eq!(bound.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(bound.port(), 0);
        // The ready reply's address is the bound socket's.
        assert_eq!(driver.network_subscription_address(stream_id), Some(bound));
        ports.push(bound.port());
    }
    assert_ne!(ports.first(), ports.get(1));
    let code = karyos_protocol::channel::ChannelConfig::parse(uri)
        .unwrap()
        .check_publication()
        .unwrap_err()
        .code();
    assert_eq!(
        client.add_network_publication(uri, 12, true),
        Err(karyos_client::ConductorError::InvalidChannel { code })
    );
}

/// Decision row 26 over IPv6 loopback, where the host has it: the bound
/// address is `[::1]` and the port of the URI, scope id 0.
#[test]
fn a_network_subscription_reports_its_bound_ipv6_address() {
    let loopback = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0));
    if let Err(error) = UdpSocket::bind(loopback) {
        crate::test_ports::skipped("host", format_args!("no IPv6 loopback: {error}"));
        return;
    }
    let port = loop {
        let port = port();
        if UdpSocket::bind(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))).is_ok() {
            break port;
        }
    };
    let outcome = subscribe_outcome(&format!("karyos:udp?endpoint=[::1]:{port}"));
    let Outcome::NetworkSubscription { bound, .. } = outcome else {
        panic!("not a network subscription: {outcome:?}");
    };
    let Some(SocketAddr::V6(bound)) = bound else {
        panic!("not an IPv6 address: {bound:?}");
    };
    assert_eq!(*bound.ip(), std::net::Ipv6Addr::LOCALHOST);
    assert_eq!(bound.port(), port);
    assert_eq!(bound.scope_id(), 0);
}

/// Decision row 26: a multicast subscription reports its group address
/// and the bound port, not the interface nor the wildcard it binds. Hosts
/// that cannot join a group on the loopback refuse the subscription, and
/// the test is skipped there.
#[test]
fn a_multicast_subscription_reports_its_group_and_port() {
    let port = port();
    let outcome = subscribe_outcome(&format!(
        "karyos:udp?group=239.255.0.26:{port}|interface=127.0.0.1"
    ));
    match outcome {
        Outcome::NetworkSubscription { bound, .. } => assert_eq!(
            bound,
            Some(SocketAddr::from((Ipv4Addr::new(239, 255, 0, 26), port)))
        ),
        // The host cannot join the group on the loopback, and the driver
        // refused the subscription.
        Outcome::Refused { .. } => crate::test_ports::skipped(
            "host",
            "the host cannot join a group on its loopback: the subscription was refused",
        ),
        other => panic!("not a network subscription: {other:?}"),
    }
}

/// karyos#809: a network publication whose lanes are above the driver's
/// `max_stream_bytes` reaches its client as `StreamTooLarge`, not as a
/// limit a retry could pass; one within it is granted.
#[test]
fn a_publication_above_the_stream_cap_is_refused_with_its_code() {
    let capped = |max_stream_bytes| {
        let mut network = NetworkConfig {
            threading: ThreadingMode::Shared,
            ..NetworkConfig::default()
        };
        network.stream_defaults.term_length = 64 * 1024;
        EmbeddedDriver::with_config(DriverConfig {
            network: Some(network),
            max_stream_bytes,
            ..DriverConfig::default()
        })
        .unwrap()
    };
    let sink = silent();
    let small = format!(
        "karyos:udp?endpoint=127.0.0.1:{}",
        sink.local_addr().unwrap().port()
    );
    let large = format!("{small}|term-length=131072");
    let publish = |driver: &mut EmbeddedDriver, uri: &str, stream_id| {
        let mut client = driver.connect().unwrap();
        let mut outcomes = Vec::new();
        let sequence = client
            .add_network_publication(uri, stream_id, true)
            .unwrap();
        run(
            &mut [driver],
            &mut [&mut client],
            &mut outcomes,
            |outcomes, _| outcomes.iter().any(|(_, found, _)| *found == sequence),
        );
        take_of(&mut outcomes, 0, sequence)
    };
    // The bytes of a lane at the defaults' 64 KiB terms, read from a
    // driver without the cap: the cap below admits it and nothing larger.
    let mut uncapped = capped(None);
    let Outcome::Publication(_) = publish(&mut uncapped, &small, 60) else {
        panic!("not granted");
    };
    let lane = *uncapped.streams[0].buffer.config();
    let mut driver = capped(Some(
        crate::embedded::stream_lane_bytes(&lane, None).unwrap(),
    ));
    assert!(matches!(
        publish(&mut driver, &small, 60),
        Outcome::Publication(_)
    ));
    // The detail is the lane's bytes (karyos#824): a 128 KiB-term lane.
    let mut wider = lane;
    wider.term_length = karyos_sys::sizing::TermLength::try_new(131_072).unwrap();
    let bytes = crate::embedded::stream_lane_bytes(&wider, None).unwrap();
    match publish(&mut driver, &large, 61) {
        Outcome::Refused {
            code: ErrorCode::StreamTooLarge,
            detail,
        } => assert_eq!(detail, bytes),
        other => panic!("not refused by the cap: {other:?}"),
    }
}

/// karyos#941 item 4: a client's publication or subscription by a
/// `control-mode=dynamic` URI is refused as `UnsupportedChannel`, a code no
/// retry clears, never as the retryable `ResourcesUnavailable`: the client
/// path carries no allowlist and no receiver identity.
#[test]
fn a_dynamic_uri_from_a_client_is_refused_as_an_unsupported_channel() {
    let mut driver = driver();
    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let uri = format!(
        "karyos:udp?control=127.0.0.1:{}|control-mode=dynamic",
        port()
    );
    let publication = client.add_network_publication(&uri, 30, true).unwrap();
    let subscription = client
        .add_network_subscription(&uri, 30, SubscriberRole::Optional)
        .unwrap();
    run(
        &mut [&mut driver],
        &mut [&mut client],
        &mut outcomes,
        |outcomes, _| {
            [publication, subscription]
                .iter()
                .all(|sequence| outcomes.iter().any(|(_, found, _)| found == sequence))
        },
    );
    for sequence in [publication, subscription] {
        let outcome = take(&mut outcomes, sequence);
        assert!(
            matches!(
                outcome,
                Outcome::Refused {
                    code: ErrorCode::UnsupportedChannel,
                    ..
                }
            ),
            "{outcome:?}"
        );
    }
}

/// Four-lane UDP publisher/subscriber rig for karyos#1479 retirement tests:
/// a `SubscriptionLanes::Every` client attached to a live 4-lane image,
/// plus a raw broadcast receiver on the reading driver to inspect exact
/// `ImageUnavailable`, `PublicationClosed`, and attach-refusal ordering.
struct FourLaneUdpRig {
    reading: EmbeddedDriver,
    writing: Option<EmbeddedDriver>,
    observer: karyos_sys::broadcast::BroadcastReceiver,
    reader: Option<karyos_client::Client<ClientConductor>>,
    publisher: Option<karyos_client::Client<ClientConductor>>,
    subscription: Option<karyos_client::Subscription<karyos_sys::term_bytes::HeapTerms>>,
    publication: Option<karyos_client::Publication<karyos_sys::term_bytes::HeapTerms>>,
    attached: karyos_client::ImageChange,
    image_handle: crate::embedded::AggregateHandle,
    port: u16,
}

fn setup_four_lane_udp_image(liveness_ms: u64) -> FourLaneUdpRig {
    use karyos_client::{Client, Context, StreamId, SubscriptionLanes, SubscriptionOptions};
    use karyos_sys::broadcast::Received;

    const MS: u64 = 1_000_000;
    let make_driver = || {
        driver_with(|config| {
            if let Some(network) = &mut config.network {
                network.agents.image_liveness_timeout = liveness_ms * MS;
                network.stream_defaults.publication_linger = 50 * MS;
            }
        })
    };
    let mut reading = make_driver();
    let mut writing = make_driver();
    let mut observer = reading.broadcast.receiver();
    let ours = reading.connect().unwrap();
    let theirs = writing.connect().unwrap();
    let mut reader = Client::with_conductor(ours, Context::builder().build().unwrap());
    let mut publisher = Client::with_conductor(theirs, Context::builder().build().unwrap());

    let port = port();
    let sub_uri = format!("karyos:udp?endpoint=127.0.0.1:{port}|lanes=4");
    let pub_uri = format!("karyos:udp?endpoint=127.0.0.1:{port}|interface=127.0.0.1|lanes=4");

    let mut subscription = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            reader.add_subscription_with(
                &sub_uri,
                StreamId::new(8),
                SubscriptionOptions::default().with_lanes(SubscriptionLanes::Every),
            )
        });
        while !handle.is_finished() {
            let _ = reading.do_work().unwrap();
            std::thread::yield_now();
        }
        handle.join().unwrap().unwrap()
    });

    let mut publication = std::thread::scope(|scope| {
        let handle =
            scope.spawn(|| publisher.add_exclusive_publication(&pub_uri, StreamId::new(8)));
        while !handle.is_finished() {
            let _ = writing.do_work().unwrap();
            std::thread::yield_now();
        }
        handle.join().unwrap().unwrap()
    });

    let mut delivered = 0u32;
    let start = std::time::Instant::now();
    while delivered == 0 {
        assert!(start.elapsed() < Duration::from_secs(30), "no delivery");
        let _ = reading.do_work().unwrap();
        let _ = writing.do_work().unwrap();
        let _ = (publisher.poll(), reader.poll());
        let _ = publication.offer(b"end");
        let summary = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        delivered += summary.delivered;
        std::thread::yield_now();
    }
    let attached = loop {
        assert!(start.elapsed() < Duration::from_secs(30), "no arrival");
        let _ = reading.do_work().unwrap();
        let _ = reader.poll();
        let _ = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        if let Some(change) = subscription.next_image_change() {
            break change;
        }
        std::thread::yield_now();
    };
    assert!(attached.available);
    assert_eq!(attached.end, None);
    assert_eq!(subscription.image_count(), 1);

    let Some((image_handle, _)) = reading.network_images(8).into_iter().next() else {
        panic!("live image aggregate");
    };

    // Drain setup and arrival messages from the broadcast receiver so only
    // retirement-phase records remain.
    while matches!(observer.receive(), Received::Message { .. }) {}

    FourLaneUdpRig {
        reading,
        writing: Some(writing),
        observer,
        reader: Some(reader),
        publisher: Some(publisher),
        subscription: Some(subscription),
        publication: Some(publication),
        attached,
        image_handle,
        port,
    }
}

/// Decoded broadcast record in exact wire order (responses and events).
#[derive(Debug)]
enum BroadcastRecord {
    Response(karyos_protocol::cnc::Response),
    Event(Event),
}

fn drain_broadcast(
    observer: &mut karyos_sys::broadcast::BroadcastReceiver,
    out: &mut Vec<BroadcastRecord>,
) {
    use karyos_protocol::cnc::Response;
    use karyos_sys::broadcast::Received;

    while let Received::Message {
        type_id, payload, ..
    } = observer.receive()
    {
        if let Ok(response) = Response::decode(type_id, payload) {
            out.push(BroadcastRecord::Response(response));
        } else if let Ok(event) = Event::decode(type_id, payload) {
            out.push(BroadcastRecord::Event(event));
        }
    }
}

fn write_cnc_command(
    producer: &mut karyos_sys::command_ring::RingProducer,
    cmd: karyos_protocol::cnc::Command,
) {
    let mut buf = [0u8; 256];
    let type_id = cmd.type_id();
    let len = cmd.encode(&mut buf).unwrap();
    producer.write(type_id, &buf[..len]).unwrap();
}

/// Asserts that `ImageUnavailable` for `image_reg` precedes every
/// `PublicationClosed` for `image_reg`, that the `PublicationClosed` events
/// match `expected_closed` in exact lane order and reason, and that no
/// command response interleaves between `ImageUnavailable` and the last
/// `PublicationClosed`. Returns `(unavailable_at, last_closed_at)`.
fn assert_retire_broadcast_order(
    records: &[BroadcastRecord],
    image_reg: u64,
    expected_closed: &[(u8, karyos_protocol::cnc::CloseReason)],
) -> (usize, usize) {
    let Some(unavailable_at) = records.iter().position(|r| {
        matches!(
            r,
            BroadcastRecord::Event(Event::ImageUnavailable { image, .. })
                if *image == image_reg
        )
    }) else {
        panic!("ImageUnavailable must be emitted for image {image_reg}: {records:?}");
    };
    let closed: Vec<_> = records
        .iter()
        .enumerate()
        .filter_map(|(idx, r)| match r {
            BroadcastRecord::Event(Event::PublicationClosed {
                lane,
                reason,
                image,
                ..
            }) if *image == image_reg => Some((idx, lane.get(), *reason)),
            _ => None,
        })
        .collect();
    let closed_lanes: Vec<_> = closed
        .iter()
        .map(|&(_, lane, reason)| (lane, reason))
        .collect();
    assert_eq!(
        closed_lanes, expected_closed,
        "unexpected PublicationClosed sequence: {closed:?}"
    );
    for &(idx, _, _) in &closed {
        assert!(
            unavailable_at < idx,
            "ImageUnavailable at {unavailable_at} must precede PublicationClosed at {idx}"
        );
    }
    let last_closed = closed.last().map_or(unavailable_at, |&(idx, _, _)| idx);
    assert!(
        records[unavailable_at..=last_closed]
            .iter()
            .all(|r| !matches!(r, BroadcastRecord::Response(_))),
        "command response interleaved during retirement broadcast: {:?}",
        &records[unavailable_at..=last_closed]
    );
    (unavailable_at, last_closed)
}

/// Observations captured synchronously inside `set_after_retire_announce`.
#[derive(Default)]
struct RetireProbeState {
    ran: bool,
    image_count_before: Option<usize>,
    image_count_after: Option<usize>,
    early_changes: Vec<karyos_client::ImageChange>,
}

/// Shared fixture for karyos#1479 after-announce retirement probes.
///
/// Inside `set_after_retire_announce` (right after `announce_image(..., false)`
/// and before retirement completion or `conductor.duty_cycle()`):
/// 1. Verifies the client observes and adopts `ImageUnavailable` immediately
///    (`image_count` drops from 1 to 0).
/// 2. Verifies the retirement stays pending seal positioning (`next_image_change`
///    returns `None`), which fails immediately on old code that announced
///    `ImageUnavailable` before sealing the lanes.
/// 3. After the retirement `do_work()` finishes (positioning the seals),
///    verifies the positioned `ImageChange` records, `ImageUnavailable` before
///    ordered `PublicationClosed`, and `StreamsRemoved` accounting.
fn run_after_announce_retirement_probe(
    liveness_ms: u64,
    before_retire: impl FnOnce(&mut FourLaneUdpRig),
    trigger_retire: impl FnOnce(&mut FourLaneUdpRig),
    expected_changes: &[(u8, karyos_sys::log_buffer::SealReason)],
    expected_closed: &[(u8, karyos_protocol::cnc::CloseReason)],
) {
    use std::sync::{Arc, Mutex};

    let mut rig = setup_four_lane_udp_image(liveness_ms);
    before_retire(&mut rig);
    let image_id = rig.attached.image_id;
    let image_reg = rig.image_handle.registration();
    let removed_before = rig
        .reading
        .counters
        .value(crate::counters::Event::StreamsRemoved);

    let client = Arc::new(Mutex::new((
        rig.reader.take().unwrap(),
        rig.subscription.take().unwrap(),
    )));
    let probe_state = Arc::new(Mutex::new(RetireProbeState::default()));

    let client_probe = Arc::clone(&client);
    let probe_state_hook = Arc::clone(&probe_state);
    rig.reading.set_after_retire_announce(move || {
        let mut guard = client_probe.lock().unwrap();
        let (reader, subscription) = &mut *guard;
        let before = subscription.image_count();
        let _ = reader.poll();
        let _ = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        let after = subscription.image_count();
        let mut early = Vec::new();
        while let Some(change) = subscription.next_image_change() {
            early.push(change);
        }
        let mut state = probe_state_hook.lock().unwrap();
        state.ran = true;
        state.image_count_before = Some(before);
        state.image_count_after = Some(after);
        state.early_changes.extend(early);
        // Explicitly verify client observed and adopted retirement inside the
        // probe, and that the retirement is held pending seal positioning
        // rather than emitted early (which triggers red on unsealed lanes).
        assert_eq!(
            before, 1,
            "image must be attached before after-announce probe polls"
        );
        assert_eq!(
            after, 0,
            "client must observe and adopt ImageUnavailable inside the after-announce probe"
        );
        assert!(
            state.early_changes.is_empty(),
            "retired image must stay pending seal positioning inside the probe, not emit early: {:?}",
            state.early_changes
        );
    });

    trigger_retire(&mut rig);

    let mut records = Vec::new();
    let start = std::time::Instant::now();
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "after-announce probe did not fire"
        );
        if let Some(writing) = rig.writing.as_mut() {
            let _ = writing.do_work().unwrap();
        }
        let _ = rig.reading.do_work().unwrap();
        if let Some(publisher) = rig.publisher.as_mut() {
            let _ = publisher.poll();
        }
        drain_broadcast(&mut rig.observer, &mut records);
        if probe_state.lock().unwrap().ran {
            break;
        }
        std::thread::yield_now();
    }

    // The retirement `do_work()` already ran `duty()` on every lane after
    // `serve_network()`, positioning the seals; drain until all expected
    // positioned changes arrive.
    let mut collected = Vec::new();
    let ready_start = std::time::Instant::now();
    loop {
        {
            let mut guard = client.lock().unwrap();
            let (reader, subscription) = &mut *guard;
            let _ = reader.poll();
            let _ = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
            while let Some(change) = subscription.next_image_change() {
                assert!(
                    change.end.is_some_and(|end| end.position.is_some()),
                    "retired change must carry a positioned terminal seal: {change:?}"
                );
                collected.push(change);
            }
        }
        if collected.len() >= expected_changes.len() {
            break;
        }
        assert!(
            ready_start.elapsed() < Duration::from_secs(30),
            "expected {} positioned changes, got {collected:?}",
            expected_changes.len()
        );
        let _ = rig.reading.do_work().unwrap();
        drain_broadcast(&mut rig.observer, &mut records);
        std::thread::yield_now();
    }

    // Step once more and drain to confirm no spurious extra changes or
    // `PublicationClosed` events arrive.
    let _ = rig.reading.do_work().unwrap();
    {
        let mut guard = client.lock().unwrap();
        let (reader, subscription) = &mut *guard;
        let _ = reader.poll();
        let _ = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        while let Some(change) = subscription.next_image_change() {
            collected.push(change);
        }
    }
    drain_broadcast(&mut rig.observer, &mut records);

    {
        let state = probe_state.lock().unwrap();
        assert!(state.ran, "after-announce probe did not fire");
        assert_eq!(state.image_count_before, Some(1));
        assert_eq!(state.image_count_after, Some(0));
        assert!(state.early_changes.is_empty());
    }

    let summary: Vec<_> = collected
        .iter()
        .map(|c| {
            (
                c.image_id,
                c.available,
                c.lane.get(),
                c.end.map(|e| (e.reason, e.position.is_some())),
            )
        })
        .collect();
    let expected_summary: Vec<_> = expected_changes
        .iter()
        .map(|&(lane, reason)| (image_id, false, lane, Some((reason, true))))
        .collect();
    assert_eq!(summary, expected_summary);

    let _ = assert_retire_broadcast_order(&records, image_reg, expected_closed);
    assert_eq!(
        rig.reading
            .counters
            .value(crate::counters::Event::StreamsRemoved),
        removed_before + 4
    );
}

/// karyos#1479: when a 4-lane UDP image retires cleanly (`remove_publication`),
/// a client that polls `ImageUnavailable` and adopts it in the exact window
/// right after `announce_image(..., false)` and before retirement completion
/// observes the retirement held pending seal positioning, then receives a
/// single collapsed clean lane-0 `EndOfStream` change with position once the
/// lanes position, and observes `ImageUnavailable` before the 4 ordered
/// `PublicationClosed` events in the broadcast.
#[test]
fn image_unavailable_is_not_announced_before_lanes_are_sealed_on_graceful_retirement() {
    use karyos_protocol::cnc::CloseReason;
    use karyos_sys::log_buffer::SealReason;

    run_after_announce_retirement_probe(
        1_000,
        |_| {},
        |rig| {
            let publication = rig.publication.take().unwrap();
            rig.publisher
                .as_mut()
                .unwrap()
                .remove_publication(publication);
        },
        &[(0, SealReason::EndOfStream)],
        &[
            (0, CloseReason::EndOfStream),
            (1, CloseReason::EndOfStream),
            (2, CloseReason::EndOfStream),
            (3, CloseReason::EndOfStream),
        ],
    );
}

/// karyos#1479: when a 4-lane UDP image retires abruptly (sender disappears
/// and liveness expires, `complete == false`), a client adopting
/// `ImageUnavailable` at the after-announce interleaving observes the
/// retirement held pending seal positioning, then receives all 4 lanes sealed
/// with positioned `ImageRetired` ends, and observes `ImageUnavailable`
/// before the 4 ordered `PublicationClosed` events.
#[test]
fn image_unavailable_is_not_announced_before_lanes_are_sealed_on_abrupt_retirement() {
    use karyos_protocol::cnc::CloseReason;
    use karyos_sys::log_buffer::SealReason;

    run_after_announce_retirement_probe(
        500,
        |_| {},
        |rig| {
            // Drop the publishing side without `remove_publication` so the
            // image retires abruptly on liveness expiry.
            rig.publication.take();
            rig.publisher.take();
            rig.writing.take();
        },
        &[
            (0, SealReason::ImageRetired),
            (1, SealReason::ImageRetired),
            (2, SealReason::ImageRetired),
            (3, SealReason::ImageRetired),
        ],
        &[
            (0, CloseReason::ImageRetired),
            (1, CloseReason::ImageRetired),
            (2, CloseReason::ImageRetired),
            (3, CloseReason::ImageRetired),
        ],
    );
}

/// karyos#1479: when some lanes of a 4-lane image were presealed before
/// retirement, those lanes keep their first-writer seal reason and do not
/// emit `PublicationClosed`, while the ordinary (previously active) lanes
/// seal before `ImageUnavailable` and emit `PublicationClosed` in lane order
/// after `ImageUnavailable`.
#[test]
fn presealed_lanes_keep_first_reason_and_skip_publication_closed_on_retirement() {
    use karyos_protocol::cnc::CloseReason;
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::SealReason;

    run_after_announce_retirement_probe(
        1_000,
        |rig| {
            // Pre-seal lanes 1 and 3 with distinct first-writer reasons,
            // leaving lanes 0 and 2 active.
            rig.reading
                .stream(rig.image_handle.lane(Lane::try_new(1).unwrap()).unwrap())
                .unwrap()
                .conductor
                .seal_with_reason(SealReason::ScheduleViolation)
                .unwrap();
            rig.reading
                .stream(rig.image_handle.lane(Lane::try_new(3).unwrap()).unwrap())
                .unwrap()
                .conductor
                .seal_with_reason(SealReason::GuardClosed)
                .unwrap();
        },
        |rig| {
            let publication = rig.publication.take().unwrap();
            rig.publisher
                .as_mut()
                .unwrap()
                .remove_publication(publication);
        },
        &[
            (0, SealReason::EndOfStream),
            (1, SealReason::ScheduleViolation),
            (2, SealReason::EndOfStream),
            (3, SealReason::GuardClosed),
        ],
        &[(0, CloseReason::EndOfStream), (2, CloseReason::EndOfStream)],
    );
}

/// karyos#1479 + karyos#1433: in a bounded deterministic schedule with no
/// linger-time attach churn, a pre-attach control succeeds on both lane 0
/// and a nonzero lane while the image is live; then in the single retirement
/// duty step, `ImageUnavailable` and all 4 ordered `PublicationClosed` events
/// are broadcast without response interleave, and both lane 0 and nonzero
/// lane attach attempts enqueued right after `ImageUnavailable` are refused
/// strictly after the last `PublicationClosed`.
#[test]
fn retired_image_unavailable_and_publication_closed_precede_attach_refusal() {
    use karyos_client::link::ClientLink;
    use karyos_protocol::cnc::{ChannelUri, CloseReason, Command, Response};
    use karyos_sys::frame::Lane;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };

    let mut rig = setup_four_lane_udp_image(1_000);
    let image_reg = rig.image_handle.registration();
    let port = rig.port;
    let nonzero_lane = Lane::try_new(2).unwrap();

    let (mut producer, consumer) = karyos_sys::command_ring::command_ring(1024).unwrap();
    let link = Arc::new(ClientLink::new());
    let _client = rig
        .reading
        .admit(consumer, Arc::clone(&link), None)
        .unwrap();

    write_cnc_command(
        &mut producer,
        Command::AddNetworkSubscription {
            sequence: 1,
            stream_id: 8,
            role: SubscriberRole::Optional,
            uri: ChannelUri::new(&format!("karyos:udp?endpoint=127.0.0.1:{port}|lanes=4")).unwrap(),
        },
    );
    let mut records = Vec::new();
    let mut parent = None;
    for _ in 0..64 {
        let _ = rig.reading.do_work().unwrap();
        drain_broadcast(&mut rig.observer, &mut records);
        parent = records.iter().find_map(|r| match r {
            BroadcastRecord::Response(Response::NetworkSubscriptionReady {
                request,
                registration,
                ..
            }) if request.sequence == 1 => Some(*registration),
            _ => None,
        });
        if parent.is_some() {
            break;
        }
    }
    let parent = parent.expect("parent network subscription must be ready");
    records.clear();

    // Pre-attach control: while the 4-lane image is live, attaching both
    // lane 0 and a nonzero lane succeeds.
    write_cnc_command(
        &mut producer,
        Command::AddImageSubscriptionOf {
            sequence: 2,
            image: image_reg,
            parent,
            lane: Lane::ZERO,
        },
    );
    write_cnc_command(
        &mut producer,
        Command::AddImageSubscriptionOf {
            sequence: 3,
            image: image_reg,
            parent,
            lane: nonzero_lane,
        },
    );
    let mut pre_granted = Vec::new();
    for _ in 0..64 {
        let _ = rig.reading.do_work().unwrap();
        let prev_len = records.len();
        drain_broadcast(&mut rig.observer, &mut records);
        for rec in &records[prev_len..] {
            if let BroadcastRecord::Response(Response::SubscriptionReady { request, key, .. }) = rec
            {
                drop(link.take(*key));
                pre_granted.push(request.sequence);
            }
        }
        if pre_granted.len() == 2 {
            break;
        }
    }
    assert_eq!(
        pre_granted,
        [2, 3],
        "pre-attach control must succeed on lane 0 and nonzero lane while image is live"
    );
    records.clear();

    // Deterministic retirement schedule: do not spam attaches during linger.
    // Instead, enqueue exactly one lane-0 attach and one nonzero-lane attach
    // right after `ImageUnavailable` in the retirement duty step so the very
    // next `serve_commands()` serves and refuses both.
    let producer = Arc::new(Mutex::new(producer));
    let probe_ran = Arc::new(AtomicBool::new(false));
    let producer_probe = Arc::clone(&producer);
    let probe_ran_hook = Arc::clone(&probe_ran);
    rig.reading.set_after_retire_announce(move || {
        probe_ran_hook.store(true, Ordering::Release);
        let mut prod = producer_probe.lock().unwrap();
        write_cnc_command(
            &mut prod,
            Command::AddImageSubscriptionOf {
                sequence: 4,
                image: image_reg,
                parent,
                lane: Lane::ZERO,
            },
        );
        write_cnc_command(
            &mut prod,
            Command::AddImageSubscriptionOf {
                sequence: 5,
                image: image_reg,
                parent,
                lane: nonzero_lane,
            },
        );
    });

    let publication = rig.publication.take().unwrap();
    rig.publisher
        .as_mut()
        .unwrap()
        .remove_publication(publication);

    let retire_start = std::time::Instant::now();
    loop {
        assert!(
            retire_start.elapsed() < Duration::from_secs(30),
            "image did not retire"
        );
        producer.lock().unwrap().beat().unwrap();
        let _ = rig.writing.as_mut().unwrap().do_work().unwrap();
        let _ = rig.reading.do_work().unwrap();
        let _ = rig.publisher.as_mut().unwrap().poll();
        drain_broadcast(&mut rig.observer, &mut records);
        if probe_ran.load(Ordering::Acquire) {
            break;
        }
        std::thread::yield_now();
    }

    // Two deterministic duty steps serve the two queued post-retirement
    // attaches (one command per client per `serve_commands` pass) and emit
    // their `UnknownRegistration` refusals after the retirement broadcast.
    for _ in 0..2 {
        let _ = rig.reading.do_work().unwrap();
        drain_broadcast(&mut rig.observer, &mut records);
    }

    assert!(probe_ran.load(Ordering::Acquire));
    assert!(
        !records.iter().any(|r| matches!(
            r,
            BroadcastRecord::Response(Response::SubscriptionReady { .. })
        )),
        "no attach may succeed once retirement starts: {records:?}"
    );
    let (_unavailable_at, last_closed) = assert_retire_broadcast_order(
        &records,
        image_reg,
        &[
            (0, CloseReason::EndOfStream),
            (1, CloseReason::EndOfStream),
            (2, CloseReason::EndOfStream),
            (3, CloseReason::EndOfStream),
        ],
    );
    let parent_unavailable_at = records
        .iter()
        .position(|r| {
            matches!(
                r,
                BroadcastRecord::Event(Event::ImageUnavailable {
                    registration,
                    image,
                    ..
                }) if *registration == parent && *image == image_reg
            )
        })
        .expect("parent ImageUnavailable must be emitted");
    let lane0_refusal_at = records
        .iter()
        .position(|r| {
            matches!(
                r,
                BroadcastRecord::Response(Response::Error {
                    request,
                    code: ErrorCode::UnknownRegistration,
                    detail,
                }) if request.sequence == 4 && *detail == parent
            )
        })
        .expect("lane 0 attach refusal must occur");
    let nonzero_refusal_at = records
        .iter()
        .position(|r| {
            matches!(
                r,
                BroadcastRecord::Response(Response::Error {
                    request,
                    code: ErrorCode::UnknownRegistration,
                    detail,
                }) if request.sequence == 5 && *detail == parent
            )
        })
        .expect("nonzero lane attach refusal must occur");
    assert!(
        parent_unavailable_at < last_closed
            && last_closed < lane0_refusal_at
            && lane0_refusal_at < nonzero_refusal_at,
        "expected parent ImageUnavailable ({parent_unavailable_at}) < last PublicationClosed ({last_closed}) < lane 0 refusal ({lane0_refusal_at}) < nonzero lane refusal ({nonzero_refusal_at})"
    );
}

/// karyos#1491: a mismatched `lanes` count on a concurrent `karyos:ipc`
/// publication request is refused with `LaneMismatch` and the configured
/// cardinality as detail, without advancing `next_registration`.
#[test]
fn concurrent_ipc_lane_mismatch_consumes_no_registration() {
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{
        DEFAULT_CLAIM_DEADLINE, LogBufferConfig, LossPolicy, PublicationMode,
    };
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    use crate::embedded::{AggregateConfig, StreamConfig};

    let mut driver = EmbeddedDriver::new().unwrap();
    let base = |stream_id: i32| StreamConfig {
        buffer: LogBufferConfig {
            term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
            spare_slots: 3,
            max_subscribers: 4,
            mtu: DEFAULT_MTU,
            max_reserved: MIN_TERM_LENGTH / 8,
            initial_term_id: TermId::new(0),
            lane: Lane::ZERO,
            session_id: stream_id,
            stream_id,
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            publication: PublicationMode::Concurrent {
                publishers: 2,
                allow_non_lse: true,
            },
            schedule_capacity: 0,
        },
        allow_unconnected: false,
        on_required_loss: LossPolicy::Hold,
        conflation: None,
    };
    let _ = driver.add_stream(base(10)).unwrap();
    let _ = driver
        .add_aggregate(AggregateConfig {
            stream: base(11),
            quanta: vec![u64::from(DEFAULT_MTU) * 4; 2],
        })
        .unwrap();

    let mut client = driver.connect().unwrap();
    let mut outcomes = Vec::new();
    let before = driver.next_registration;

    let cases = [
        (10, "karyos:ipc?lanes=2", 1u64),
        (11, "karyos:ipc?lanes=1", 2u64),
        (11, "karyos:ipc?lanes=4", 2u64),
    ];
    for (stream_id, uri, expected_detail) in cases {
        let sequence = client
            .add_network_concurrent_publication(uri, stream_id, false)
            .unwrap();
        run(
            &mut [&mut driver],
            &mut [&mut client],
            &mut outcomes,
            |seen, _| seen.iter().any(|(_, seq, _)| *seq == sequence),
        );
        assert!(
            matches!(
                take(&mut outcomes, sequence),
                Outcome::Refused {
                    code: ErrorCode::LaneMismatch,
                    detail,
                } if detail == expected_detail
            ),
            "{uri} on stream {stream_id}"
        );
        assert_eq!(
            driver.next_registration, before,
            "refusal for {uri} on stream {stream_id} must not consume a registration"
        );
    }
}

/// karyos#1578: a subscription refused while its endpoint address is still
/// closing after a remove carries `4 << 56 | stream_id` in the detail word so
/// the caller can tell that a retry can succeed a little later.  The subscriber binds to the fixed port in the URI, so a second add
/// on the same URI during linger is refused with `NetworkBusy`.
#[test]
fn network_busy_detail_marks_the_top_byte() {
    let stream_id = 10i32;
    let mut driver = driver();
    let _ = driver
        .add_stream(crate::net::e2e_config(stream_id))
        .unwrap();
    let mut client = driver.connect().unwrap();

    // Grant the subscription so its endpoint is live. A port that another program
    // took first is refused, and another one is tried.
    let (uri, registration) = (0..20)
        .find_map(|_| {
            let uri = format!("karyos:udp?endpoint=127.0.0.1:{}", port());
            let seq = client
                .add_network_subscription(&uri, stream_id, SubscriberRole::Optional)
                .unwrap();
            match complete(&mut driver, &mut client, seq) {
                Outcome::NetworkSubscription { registration, .. } => Some((uri, registration)),
                Outcome::Refused {
                    code: ErrorCode::ResourcesUnavailable,
                    ..
                } => None,
                other => panic!("unexpected outcome: {other:?}"),
            }
        })
        .expect("a free port");

    // Remove it; the endpoint's socket lingers at the bind address until the
    // retirement finishes.  During that window a new add on the same URI is
    // refused with `NetworkBusy`, which `refusal_detail` encodes with top byte 4
    // and `stream_id` in the low 32 bits (karyos#1578).
    let remove_seq = client.remove_network_subscription(registration).unwrap();
    complete(&mut driver, &mut client, remove_seq);

    let mut saw_busy = false;
    for _ in 0..50_000 {
        // Queue the next add before running work so remove and add sit
        // back-to-back; the driver processes them in order.
        let next_seq = client
            .add_network_subscription(&uri, stream_id, SubscriberRole::Optional)
            .unwrap();
        match complete(&mut driver, &mut client, next_seq) {
            // The endpoint has gone, and another program took its port.
            Outcome::Refused {
                code: ErrorCode::ResourcesUnavailable,
                detail,
            } if saw_busy && detail >> 56 == 0 => break,
            Outcome::Refused {
                code: ErrorCode::ResourcesUnavailable,
                detail,
            } => {
                // Top byte must be the NetworkBusy discriminant (4, karyos#1578).
                assert_eq!(detail >> 56, 4, "NetworkBusy top byte must be 4");
                // Low 32 bits carry the refused stream id.
                let low32 = u32::try_from(detail & u64::from(u32::MAX))
                    .unwrap_or_else(|_| unreachable!("low-32 fits u32"));
                assert_eq!(
                    low32,
                    u32::try_from(stream_id).expect("stream_id fits u32"),
                    "low 32 bits must be stream id"
                );
                // The ClientError helper must agree.
                assert!(
                    karyos_client::ClientError::Refused {
                        code: ErrorCode::ResourcesUnavailable,
                        detail,
                    }
                    .is_network_busy()
                );
                saw_busy = true;
            }
            Outcome::NetworkSubscription {
                registration: r, ..
            } => {
                // Endpoint retired; remove and stop.
                let _ = client.remove_network_subscription(r);
                break;
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert!(
        saw_busy,
        "never observed NetworkBusy during endpoint linger"
    );
}

/// karyos#1578: when another program holds the port, `add_network_subscription`
/// refuses with `ResourcesUnavailable` and no `NetworkBusy` mark (`detail >> 56 != 4`).
#[test]
fn other_program_port_has_no_network_busy_mark() {
    let stream_id = 10i32;
    let mut driver = driver();
    let _ = driver
        .add_stream(crate::net::e2e_config(stream_id))
        .unwrap();
    let mut client = driver.connect().unwrap();
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let p = held.local_addr().unwrap().port();
    let uri = format!("karyos:udp?endpoint=127.0.0.1:{p}");

    let seq = client
        .add_network_subscription(&uri, stream_id, SubscriberRole::Optional)
        .unwrap();
    match complete(&mut driver, &mut client, seq) {
        Outcome::Refused {
            code: ErrorCode::ResourcesUnavailable,
            detail,
        } => {
            assert_ne!(
                detail >> 56,
                4,
                "must not mark NetworkBusy for external port"
            );
            assert!(
                !karyos_client::ClientError::Refused {
                    code: ErrorCode::ResourcesUnavailable,
                    detail,
                }
                .is_network_busy()
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}
