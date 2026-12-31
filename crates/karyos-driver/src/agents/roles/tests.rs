// SPDX-License-Identifier: Apache-2.0

//! The establishment control path over real loopback sockets (phase 4b-1):
//! announce, challenge, answer, `CreateImage`; a spoofed SOLICIT flood
//! capped by `setup_answer_rate`; the receiver's filters, rates and drop
//! counters; and the sender's control routes across a reset.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use karyos_io::sockets::endpoint::SocketsConfig;
use karyos_protocol::network::{
    Alias, ChallengeBlock, Control, Identity, Lanes, MAX_CONTROL_LENGTH, RspSolicit, TermParams,
};

use super::super::endpoints::{EndpointEvent, Endpoints};
use super::super::{
    AgentCommand, AgentConfig, AgentEvent, AgentLinks, EndpointId, NetworkAgents, network_agents,
};
use crate::agents::test_backend::{Os, Scripted};
use crate::sessions::send::Publication;

type Agents = NetworkAgents<Os>;
type Links = AgentLinks<Os>;

fn loopback() -> SocketsConfig {
    SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)))
}

fn alias() -> Alias {
    Alias {
        session_id: 5,
        stream_id: 6,
    }
}

fn identity() -> Identity {
    Identity {
        driver_id: [1, 2],
        registration_id: 3,
        incarnation: 1,
    }
}

/// Two loopback endpoints, opened and attached: (agents, links, table, A,
/// B).
fn two_endpoints() -> (
    Agents,
    crate::agents::NetworkHalves<Os>,
    Links,
    Endpoints<Os>,
    EndpointId,
    EndpointId,
) {
    two_endpoints_with(AgentConfig::default())
}

fn two_endpoints_with(
    config: AgentConfig,
) -> (
    Agents,
    crate::agents::NetworkHalves<Os>,
    Links,
    Endpoints<Os>,
    EndpointId,
    EndpointId,
) {
    let (mut agents, links) = network_agents::<Os>(config).unwrap();
    let mut halves = crate::agents::NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&config, Os::default());
    // One at a time: a single event slot holds one answer.
    let open = |agents: &mut Agents,
                halves: &mut crate::agents::NetworkHalves<Os>,
                endpoints: &mut Endpoints<Os>| {
        let id = endpoints
            .open(
                &links,
                karyos_io::backend::driver::EndpointRequest::new(loopback().local),
            )
            .unwrap();
        for _ in 0..100 {
            agents.do_work(halves, 0).unwrap();
            let mut opened = false;
            endpoints.poll(
                &links,
                0,
                |event| opened |= event == EndpointEvent::Opened(id),
                |_| {},
            );
            if opened {
                return id;
            }
        }
        panic!("endpoint did not open");
    };
    let a = open(&mut agents, &mut halves, &mut endpoints);
    let b = open(&mut agents, &mut halves, &mut endpoints);
    (agents, halves, links, endpoints, a, b)
}

/// Drives the agents until `found` returns a value, with the clock moving
/// 1 ms per round.
fn drive<T>(
    agents: &mut Agents,
    halves: &mut crate::agents::NetworkHalves<Os>,
    links: &Links,
    endpoints: &mut Endpoints<Os>,
    mut found: impl FnMut(AgentEvent<Os>) -> Option<T>,
) -> T {
    let mut now = 0u64;
    for _ in 0..2000 {
        now += 1_000_000;
        agents.do_work(halves, now).unwrap();
        let mut hit = None;
        endpoints.poll(
            links,
            0,
            |_| {},
            |event| {
                if hit.is_none() {
                    hit = found(event);
                }
            },
        );
        if let Some(hit) = hit {
            return hit;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    panic!("not reached");
}

/// Drives the agents until the receiver posts `CreateImage` on the session
/// ring: (endpoint, identity, joins).
fn created(
    agents: &mut Agents,
    halves: &mut crate::agents::NetworkHalves<Os>,
    links: &Links,
    endpoints: &mut Endpoints<Os>,
) -> (EndpointId, Identity, Lanes<u64>) {
    let mut now = 0u64;
    for _ in 0..2000 {
        now += 1_000_000;
        agents.do_work(halves, now).unwrap();
        endpoints.poll(links, 0, |_| {}, |_| {});
        if let Some(super::super::chain::SessionEvent::CreateImage {
            endpoint,
            identity,
            joins,
            ..
        }) = links.sessions.take_event()
        {
            return (endpoint, identity, joins);
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    panic!("no CreateImage");
}

/// The publication on A announced to B: the sender's publication, A's
/// published alias and B's subscription.
#[must_use = "the publication's log lives as long as its handles"]
fn add_publication(
    links: &Links,
    a: EndpointId,
    b: EndpointId,
    destination: SocketAddr,
) -> super::super::data::testing::TestLog {
    links
        .receiver
        .post(|reply| AgentCommand::AddPublishedAlias {
            reply,
            endpoint: a,
            alias: alias(),
        })
        .unwrap();
    links
        .receiver
        .post(|reply| AgentCommand::AddSubscription {
            reply,
            endpoint: b,
            stream_id: alias().stream_id,
            max_term_length: super::super::images::DEFAULT_MAX_IMAGE_TERM_LENGTH,
            reliable: true,
            multicast: false,
            control_group: None,
            identity: None,
            conflated: None,
            solicit_from: None,
            declared_paths: false,
            register_at: None,
            path_skew: None,
        })
        .unwrap();
    let (outbound, log) = outbound(a, destination);
    links
        .sender
        .post(|reply| AgentCommand::AddPublication {
            reply,
            publication: publication(a),
            outbound,
            guard: None,
            roles: None,
        })
        .unwrap();
    log
}

/// The one-lane test publication's data path on `endpoint`.
fn outbound(
    endpoint: EndpointId,
    destination: SocketAddr,
) -> (
    Box<super::super::data::Outbound>,
    super::super::data::testing::TestLog,
) {
    super::super::data::testing::outbound(
        endpoint,
        alias(),
        destination,
        publication(endpoint).term,
        1,
        false,
    )
}

fn publication(endpoint: EndpointId) -> Publication {
    Publication {
        endpoint,
        alias: alias(),
        identity: identity(),
        term: TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        },
        lane_count: 1,
    }
}

/// The sender announces from A to B; B's receiver challenges A; A's
/// receiver hands the challenge to the sender, which answers toward B; B's
/// receiver accepts it and asks the conductor for the image.
#[test]
fn a_loopback_setup_reaches_create_image() {
    let (mut agents, mut halves, links, mut endpoints, a, b) = two_endpoints();
    let destination = endpoints.local_address(b).unwrap();
    let _log = add_publication(&links, a, b, destination);
    let created = created(&mut agents, &mut halves, &links, &mut endpoints);
    assert_eq!(created, (b, identity(), Lanes::new(&[0]).unwrap()));
    assert_eq!(agents.receiver.counters().create_image, 1);
    assert!(
        agents.sender.counters().sent >= 3,
        "announce, challenge, answer"
    );
}

/// A spoofed SOLICIT flood at A: the sender answers at most
/// `setup_answer_rate` (20) of them, toward the channel destination, and
/// counts the rest.
#[test]
fn a_solicit_flood_is_capped() {
    let (mut agents, mut halves, links, mut endpoints, a, b) = two_endpoints();
    let destination = endpoints.local_address(b).unwrap();
    let _log = add_publication(&links, a, b, destination);
    drive(
        &mut agents,
        &mut halves,
        &links,
        &mut endpoints,
        |event| match event {
            AgentEvent::PublicationAdded { .. } => Some(()),
            _ => None,
        },
    );
    let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = endpoints.local_address(a).unwrap();
    let mut bytes = [0u8; MAX_CONTROL_LENGTH];
    let solicit = Control::Solicit(RspSolicit {
        alias: alias(),
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
    });
    let length = solicit.encode(&mut bytes).unwrap();
    for _ in 0..100 {
        spoofer.send_to(&bytes[..length], target).unwrap();
    }
    // Long enough for every datagram to be read, short enough (the clock
    // moves 1 ms per round) to refill only a few tokens.
    for round in 1..=40u64 {
        agents.do_work(&mut halves, round * 1_000).unwrap();
        endpoints.poll(&links, 0, |_| {}, |_| {});
        std::thread::sleep(Duration::from_millis(1));
    }
    let refused = agents.sender.counters().refused;
    assert!(refused >= 79, "refused {refused} of 100");
    assert!(agents.receiver.counters().forwarded >= 99);
}

/// Condition (1), §7.3 and §6.2: an ANSWER to a CHALLENGE on a multicast
/// channel goes to the group (the channel's route), never to the spoofable
/// source of the CHALLENGE.
#[test]
fn a_multicast_answer_goes_to_the_group() {
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let group: SocketAddr = "239.1.1.1:40456".parse().unwrap();
    let publication = Publication {
        endpoint: EndpointId(1),
        alias: alias(),
        identity: identity(),
        term: TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        },
        lane_count: 1,
    };
    sender.sessions.add(publication).unwrap();
    let (path, _log) = outbound(EndpointId(1), group);
    sender.publications.push(path);
    let challenge = Control::Challenge(karyos_protocol::network::RspChallenge {
        alias: alias(),
        identity: identity(),
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
    });
    let spoofed: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let (destination, answer) = sender
        .answer_for(EndpointId(1), spoofed, 0, challenge)
        .unwrap();
    assert_eq!(destination, group);
    assert!(matches!(answer, Control::SetupAnswer(_)));
}

/// driver-network-agents.md §7: a publication being removed admits no new
/// receiver: a challenge gets no answer and is counted refused, while the
/// publication keeps its incarnation for the linger.
#[test]
fn a_removing_publication_admits_no_new_receiver() {
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let destination: SocketAddr = "10.0.0.2:4000".parse().unwrap();
    sender.sessions.add(publication(EndpointId(1))).unwrap();
    let (path, _log) = outbound(EndpointId(1), destination);
    sender.publications.push(path);
    let challenge = || {
        Control::Challenge(karyos_protocol::network::RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: [7, 8],
                nonce: [9, 9],
            },
        })
    };
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let draining = sender.begin_remove::<Os>(EndpointId(1), alias(), 1, 0);
    assert!(matches!(
        draining,
        AgentEvent::PublicationDraining { found: true, .. }
    ));
    let refused = sender.counters().refused;
    assert!(
        sender
            .answer_for(EndpointId(1), source, 0, challenge())
            .is_none()
    );
    assert_eq!(sender.counters().refused, refused + 1);
    assert!(sender.sessions.identity(EndpointId(1), alias()).is_some());
    assert!(sender.publications[0].removing());
}

/// Condition (1), §7.3: an RSP_SETUP answers only a unicast source with a
/// nonzero port.
#[test]
fn only_unicast_sources_are_answerable() {
    for (source, answerable) in [
        ("10.0.0.1:4000", true),
        ("[::1]:4000", true),
        ("10.0.0.1:0", false),
        ("239.1.1.1:4000", false),
        ("255.255.255.255:4000", false),
        ("0.0.0.0:4000", false),
        ("[ff02::1]:4000", false),
        ("[::]:4000", false),
        ("[::ffff:10.0.0.1]:4000", true),
        ("[::ffff:239.1.1.1]:4000", false),
        ("[::ffff:255.255.255.255]:4000", false),
        ("[::ffff:0.0.0.0]:4000", false),
    ] {
        assert_eq!(
            super::answerable(source.parse().unwrap()),
            answerable,
            "{source}"
        );
    }
}

/// Condition (3): the control path sends controls only; every datagram it
/// emits classifies as one control. (`ControlRoutes::send` takes a typed
/// `Control`, and the always-permit gate is private to it.)
#[test]
fn the_control_path_emits_only_controls() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{Datagram, classify};

    use super::super::control::ControlRoutes;

    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let mut routes = ControlRoutes::new(2);
    let controls = [
        Control::Solicit(RspSolicit {
            alias: alias(),
            challenge: ChallengeBlock {
                receiver_boot_id: [7, 8],
                nonce: [9, 9],
            },
        }),
        Control::SetupAnnounce(karyos_protocol::network::SetupAnnounce {
            alias: alias(),
            identity: identity(),
            term: TermParams {
                term_length: 65_536,
                initial_term_id: 9,
                mtu: 1408,
            },
            lane_count: 1,
        }),
    ];
    for (index, control) in controls.iter().enumerate() {
        let port = 41_000 + u16::try_from(index).unwrap();
        let _ = routes.send(&mut tx, SocketAddr::from(([127, 0, 0, 1], port)), control);
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), controls.len());
    for (bytes, control) in seen.iter().zip(&controls) {
        assert_eq!(classify(bytes), Ok(Datagram::Control(*control)));
    }
}

/// Condition (4) and S1: the whole command chain is reserved before the
/// ANSWER is consumed. With every unit of the session event ring held, an
/// answer leaves the challenge pending (`NoCommandCredit`); once there is
/// room, the next answer creates the image.
#[test]
fn an_answer_waits_for_its_chain_credit() {
    let (mut agents, mut halves, links, mut endpoints, a, b) = two_endpoints();
    let destination = endpoints.local_address(b).unwrap();
    let _log = add_publication(&links, a, b, destination);
    let held: Vec<_> = std::iter::from_fn(|| agents.receiver.sessions.events.reserve()).collect();
    assert_eq!(held.len(), AgentConfig::default().session_command_capacity);
    let mut now = 0u64;
    for _ in 0..300 {
        now += 1_000_000;
        agents.do_work(&mut halves, now).unwrap();
        endpoints.poll(&links, 0, |_| {}, |_| {});
        std::thread::sleep(Duration::from_micros(200));
    }
    assert_eq!(agents.receiver.counters().create_image, 0);
    assert!(agents.receiver.role.sessions.counters().dropped >= 1);
    assert!(links.sessions.take_event().is_none());
    // Room again: the challenge, still pending, is answered again.
    drop(held);
    let (endpoint, ..) = created(&mut agents, &mut halves, &links, &mut endpoints);
    assert_eq!(endpoint, b);
}

/// A receiver role with `config`.
fn receiver_with(config: AgentConfig) -> (super::SenderRole, super::ReceiverRole) {
    super::roles(&config).unwrap()
}

/// An intake on endpoint 1 at `now`.
fn intake<'a>(
    role: &'a mut super::ReceiverRole,
    sessions: &'a super::SessionEnd,
    now: u64,
) -> super::Intake<'a> {
    super::Intake {
        endpoint: EndpointId(1),
        now,
        role,
        sessions,
        work: 0,
    }
}

fn event_ring() -> (super::SessionEnd, super::super::chain::SessionLink) {
    super::super::chain::session_rings(std::num::NonZeroUsize::new(4).unwrap())
}

/// A CHALLENGE told apart by `nonce`.
fn challenge_with(nonce: u64) -> Control {
    Control::Challenge(karyos_protocol::network::RspChallenge {
        alias: alias(),
        identity: identity(),
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [nonce, nonce],
        },
    })
}

/// `control` as it goes on the wire.
fn encoded(control: &Control) -> Vec<u8> {
    let mut bytes = [0u8; karyos_protocol::network::MAX_CONTROL_LENGTH];
    let length = control.encode(&mut bytes).unwrap();
    bytes[..length].to_vec()
}

fn challenge_control() -> Control {
    Control::Challenge(karyos_protocol::network::RspChallenge {
        alias: alias(),
        identity: identity(),
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
    })
}

/// P1-3, §7.4: one destination gets at most `rsp_setup_rate_per_destination`
/// (20) challenges per second however many triggers it sends; the rest are
/// counted.
#[test]
fn rsp_setup_is_capped_per_destination() {
    let (_sender, mut role) = receiver_with(AgentConfig {
        control_capacity: 512,
        ..AgentConfig::default()
    });
    let (events, _keep) = event_ring();
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let mut intake = intake(&mut role, &events, 1);
    for _ in 0..200 {
        intake.challenge(source, challenge_control());
    }
    // The IPv4-mapped form is the same destination.
    let mapped: SocketAddr = "[::ffff:10.0.0.9]:5000".parse().unwrap();
    intake.challenge(mapped, challenge_control());
    let counters = role.counters();
    assert_eq!(counters.forwarded, 20);
    assert_eq!(counters.rsp_setup_rate_limited, 181);
}

/// P1-3, §7.4: across destinations, at most `rsp_setup_rate` (256) per
/// driver per second.
#[test]
fn rsp_setup_is_capped_per_driver() {
    let (_sender, mut role) = receiver_with(AgentConfig {
        control_capacity: 512,
        rsp_setup_destinations: 512,
        ..AgentConfig::default()
    });
    let (events, _keep) = event_ring();
    let mut intake = intake(&mut role, &events, 1);
    for port in 1..=300u16 {
        intake.challenge(SocketAddr::from(([10, 0, 0, 9], port)), challenge_control());
    }
    let counters = role.counters();
    assert_eq!(counters.forwarded, 256);
    assert_eq!(counters.rsp_setup_total_limited, 44);
}

/// P3, §7.3 wiring: a challenge toward an unanswerable source is neither
/// forwarded nor charged to a rate; it is counted.
#[test]
fn an_unanswerable_source_gets_no_challenge() {
    let (_sender, mut role) = receiver_with(AgentConfig::default());
    let (events, _keep) = event_ring();
    let mut intake = intake(&mut role, &events, 1);
    for source in ["239.1.1.1:4000", "[::ffff:239.1.1.1]:4000", "10.0.0.1:0"] {
        intake.challenge(source.parse().unwrap(), challenge_control());
    }
    let counters = role.counters();
    assert_eq!(counters.forwarded, 0);
    assert_eq!(counters.unanswerable_source, 3);
    assert_eq!(counters.rsp_setup_rate_limited, 0);
}

/// P2: a full control ring drops each kind under its own counter.
#[test]
fn a_full_ring_counts_each_kind() {
    let (_sender, mut role) = receiver_with(AgentConfig {
        control_capacity: 1,
        ..AgentConfig::default()
    });
    let (events, _keep) = event_ring();
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let solicit = Control::Solicit(RspSolicit {
        alias: alias(),
        challenge: ChallengeBlock::default(),
    });
    let outgoing = |control| super::ControlItem::Outgoing {
        endpoint: EndpointId(1),
        destination: source,
        control,
        guard: None,
        seal: None,
    };
    let incoming = |control| super::ControlItem::Incoming {
        endpoint: EndpointId(1),
        source,
        control,
        seen: 1,
    };
    let mut intake = intake(&mut role, &events, 1);
    // The only slot.
    intake.forward(outgoing(challenge_control()));
    intake.forward(outgoing(challenge_control()));
    intake.forward(incoming(challenge_control()));
    intake.forward(incoming(challenge_control()));
    intake.forward(incoming(solicit));
    intake.forward(incoming(solicit));
    intake.forward(incoming(solicit));
    let counters = role.counters();
    assert_eq!(counters.forwarded, 1);
    assert_eq!(counters.ring_full_rsp_setup, 1);
    assert_eq!(counters.ring_full_challenge, 2);
    assert_eq!(counters.ring_full_solicit, 3);
}

/// An ANNOUNCE for an unsubscribed stream is not challenged; an SM,
/// CHALLENGE or SOLICIT for an alias not published on the endpoint never
/// reaches the ring.
#[test]
fn the_receiver_filters_before_the_ring() {
    let (_sender, mut role) = receiver_with(AgentConfig::default());
    let (events, _keep) = event_ring();
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let status = Control::Status(karyos_protocol::network::StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: karyos_protocol::network::Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        group_tag: 0,
        lanes: Lanes::new(&[karyos_protocol::network::LaneStatus {
            consumption: 0,
            window: 65_536,
        }])
        .unwrap(),
    });
    let announce = Control::SetupAnnounce(karyos_protocol::network::SetupAnnounce {
        alias: alias(),
        identity: identity(),
        term: TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        },
        lane_count: 1,
    });
    let solicit = Control::Solicit(RspSolicit {
        alias: alias(),
        challenge: ChallengeBlock::default(),
    });
    let mut intake = intake(&mut role, &events, 1);
    intake.control(source, status);
    intake.control(source, announce);
    intake.control(source, challenge_control());
    intake.control(source, solicit);
    // A PATH_HB from no bound path creates nothing.
    intake.control(
        source,
        Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
            alias: alias(),
            identity: identity(),
        }),
    );
    let counters = role.counters();
    assert_eq!(counters.path_heartbeats_unbound, 1);
    assert_eq!(counters.unsubscribed, 1);
    assert_eq!(counters.not_published, 3);
    assert_eq!(counters.forwarded, 0);
}

/// P3: a full route cache evicts the least recently used destination.
#[test]
fn control_routes_evict_the_least_recently_used() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::ControlRoutes;

    let socket = ScriptedSocket::new();
    // The kernel takes each of the four sends.
    for _ in 0..4 {
        socket.push_send(karyos_io::sockets::ops::SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let mut routes = ControlRoutes::new(2);
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    for port in [41_001, 41_002, 41_001, 41_003] {
        routes
            .send(&mut tx, at(port), &challenge_control())
            .unwrap();
    }
    assert_eq!(routes.cached(), [at(41_001), at(41_003)]);
}

/// karyos#977 (#942 item 7): replies to REGISTERs take transient routes,
/// at most half the cache, and make room only among themselves, so new
/// registrants never evict a destination's control route.
#[test]
fn registration_replies_never_evict_a_destinations_route() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::ControlRoutes;

    let socket = ScriptedSocket::new();
    for _ in 0..16 {
        socket.push_send(karyos_io::sockets::ops::SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let mut routes = ControlRoutes::new(4);
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    for port in [41_001, 41_002] {
        routes
            .send(&mut tx, at(port), &challenge_control())
            .unwrap();
    }
    for port in 42_001..42_008 {
        routes
            .send_reply(&mut tx, at(port), &challenge_control())
            .unwrap();
    }
    let cached = routes.cached();
    assert!(
        cached.contains(&at(41_001)) && cached.contains(&at(41_002)),
        "{cached:?}"
    );
    assert_eq!(cached.len(), 4, "two routes and half the cache of replies");
    assert!(
        cached.contains(&at(42_007)),
        "the newest reply took the oldest one's place"
    );
}

/// karyos#977 review P2: a reply that reuses a destination's own route
/// and is not taken (the socket would block) is dropped without taking
/// the route: the destination keeps its cached entry, and its next control
/// goes out on it.
#[test]
fn an_unsent_reply_keeps_the_destinations_route() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::{ControlRoutes, ControlSendError};

    for (full, error) in [
        (Errno::AGAIN, ControlSendError::NoRoom),
        (Errno::NOBUFS, ControlSendError::NoBuffers),
    ] {
        let socket = ScriptedSocket::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        socket
            .observer()
            .set_send_hook(Box::new(move |_, datagrams| {
                for datagram in datagrams {
                    record.lock().unwrap().push(datagram.to_vec());
                }
            }));
        // The destination's control, then the reply that would block, then
        // the destination's next control.
        socket.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
        socket.push_send(SendResult::Error(full));
        socket.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
        let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
        let (mut tx, _rx) = endpoint.split().unwrap();
        let mut routes = ControlRoutes::new(4);
        let destination = SocketAddr::from(([127, 0, 0, 1], 41_001));
        routes
            .send(&mut tx, destination, &challenge_with(1))
            .unwrap();
        let before = routes.entries();
        let reply = routes.send_reply(&mut tx, destination, &challenge_with(2));
        assert_eq!(reply, Err(error));
        assert_eq!(routes.cached(), [destination]);
        assert_eq!(routes.entries(), before, "no entry evicted or added");
        assert_eq!(routes.lingering(), 0);
        routes
            .send(&mut tx, destination, &challenge_with(3))
            .unwrap();
        assert_eq!(routes.cached(), [destination]);
        // The cancelled reply is gone (karyos#1016): the last datagram
        // submitted is the destination's next control, not the stale reply.
        let last = seen.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last, encoded(&challenge_with(3)));
        assert_ne!(last, encoded(&challenge_with(2)));
    }
}

/// karyos#1016: a reply on a destination's own route whose send latches a
/// queue fault (`EMSGSIZE`) does not leave that fault in place: the queue
/// is evicted, and the destination's next control goes out on a fresh one
/// instead of stopping at the fault.
#[test]
fn a_faulted_reply_does_not_leave_the_destinations_queue_faulted() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::{ControlRoutes, ControlSendError};

    let socket = ScriptedSocket::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    socket
        .observer()
        .set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                record.lock().unwrap().push(datagram.to_vec());
            }
        }));
    socket.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    socket.push_send(SendResult::Error(Errno::MSGSIZE));
    socket.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let mut routes = ControlRoutes::new(4);
    let destination = SocketAddr::from(([127, 0, 0, 1], 41_001));
    routes
        .send(&mut tx, destination, &challenge_with(1))
        .unwrap();
    let reply = routes.send_reply(&mut tx, destination, &challenge_with(2));
    assert!(matches!(reply, Err(ControlSendError::Unsent)), "{reply:?}");
    routes
        .send(&mut tx, destination, &challenge_with(3))
        .unwrap();
    assert_eq!(routes.cached(), [destination]);
    let last = seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last, encoded(&challenge_with(3)));
}

/// karyos#1631: a control that its full queue refuses takes the queue with it,
/// so the next one leaves on a fresh one. A reply on the route of a destination
/// leaves the queue in place.
#[test]
fn a_control_that_a_full_queue_refuses_closes_it() {
    use karyos_io::backend::{Commit, InstanceId, SenderToken, TxBackend, TxFrame, TxOptions};
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::{CONTROL_QUEUE_DEPTH, ControlRoutes, ControlSendError};

    let socket = ScriptedSocket::new();
    for _ in 0..2 {
        socket.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let mut routes = ControlRoutes::new(4);
    let destination = SocketAddr::from(([127, 0, 0, 1], 41_001));
    routes
        .send(&mut tx, destination, &challenge_with(1))
        .unwrap();
    let queue = routes.queue_to(destination).unwrap();
    for _ in 0..CONTROL_QUEUE_DEPTH {
        let frame = tx.claim_tx(queue, 1).unwrap();
        let _ = frame
            .commit(Commit {
                len: 1,
                token: SenderToken::new(0),
                options: TxOptions::none(),
            })
            .unwrap();
    }
    let reply = routes.send_reply(&mut tx, destination, &challenge_with(2));
    assert_eq!(reply, Err(ControlSendError::Claim));
    assert_eq!(routes.queue_to(destination), Some(queue));
    let refused = routes.send(&mut tx, destination, &challenge_with(3));
    assert_eq!(refused, Err(ControlSendError::Claim));
    assert_eq!(routes.queue_to(destination), None);
    routes
        .send(&mut tx, destination, &challenge_with(4))
        .unwrap();
    assert_ne!(routes.queue_to(destination), Some(queue));
}

/// P1-2: after A is reset, the sender's controls on A go out on the new
/// epoch's routes; none fails on a stale cached id.
#[test]
fn control_routes_survive_a_reset() {
    let (mut agents, mut halves, links, mut endpoints, a, b) = two_endpoints();
    let destination = endpoints.local_address(b).unwrap();
    let _log = add_publication(&links, a, b, destination);
    created(&mut agents, &mut halves, &links, &mut endpoints);
    endpoints.reset(&links, a).unwrap();
    let mut now = 10_000_000_000u64;
    let mut reopened = false;
    for _ in 0..2000 {
        now += 1_000_000;
        agents.do_work(&mut halves, now).unwrap();
        endpoints.poll(
            &links,
            0,
            |event| {
                reopened |=
                    matches!(event, EndpointEvent::Reopened { endpoint, .. } if endpoint == a);
            },
            |_| {},
        );
        if reopened {
            break;
        }
    }
    assert!(reopened);
    let before = agents.sender.counters();
    // Announcements keep going every `setup_interval` (100 ms).
    for _ in 0..400 {
        now += 1_000_000;
        agents.do_work(&mut halves, now).unwrap();
        endpoints.poll(&links, 0, |_| {}, |_| {});
    }
    let after = agents.sender.counters();
    assert!(after.sent >= before.sent + 3, "{before:?} {after:?}");
    assert_eq!(after.send_failures, before.send_failures);
}

/// A removed publication's alias leaves the receiver's pre-filter, once
/// (wiring note W-d, ACS 15929).
#[test]
fn a_published_alias_is_removed() {
    let (_sender, mut role) = receiver_with(AgentConfig::default());
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let alias = Alias {
        session_id: 5,
        stream_id: 6,
    };
    let add = AgentCommand::<Os>::AddPublishedAlias {
        reply: replies.reserve().unwrap(),
        endpoint: EndpointId(1),
        alias,
    };
    assert!(matches!(
        role.command(add),
        Some((_, AgentEvent::Configured { accepted: true, .. }))
    ));
    assert_eq!(role.published, [(EndpointId(1), alias)]);
    for accepted in [true, false] {
        let remove = AgentCommand::<Os>::RemovePublishedAlias {
            reply: replies.reserve().unwrap(),
            endpoint: EndpointId(1),
            alias,
        };
        assert!(matches!(
            role.command(remove),
            Some((_, AgentEvent::Configured { accepted: found, .. })) if found == accepted
        ));
    }
    assert!(role.published.is_empty());
}

/// Two subscriptions of one stream on one endpoint: the stricter
/// `max_image_term_length` holds, whatever their order.
#[test]
fn a_duplicate_subscription_keeps_the_smaller_limit() {
    let (_sender, mut role) = receiver_with(AgentConfig::default());
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    for max_term_length in [1 << 20, 2 << 20, 512 << 10] {
        let command = AgentCommand::<Os>::AddSubscription {
            reply: replies.reserve().unwrap(),
            endpoint: EndpointId(1),
            stream_id: 6,
            max_term_length,
            // Reliable if any subscription of the stream is.
            reliable: max_term_length == 2 << 20,
            multicast: false,
            control_group: None,
            identity: None,
            conflated: None,
            solicit_from: None,
            declared_paths: false,
            register_at: None,
            path_skew: None,
        };
        assert!(matches!(
            role.command(command),
            Some((_, AgentEvent::Configured { accepted: true, .. }))
        ));
    }
    assert_eq!(
        role.subscriptions,
        [(EndpointId(1), 6, 512 << 10, true, false)]
    );
}

/// The sender accepts an SM only from a receiver it answered on that
/// endpoint (receiver boot id), with the answered identity, the
/// publication's lane count and, after the first, the same receiver id;
/// consumption never moves back; a new answer to the tuple starts the
/// binding over. An SM from another source with the bound boot id adopts
/// a binding of its own (plan 169).
#[test]
fn the_sender_validates_sms_against_its_bindings() {
    use karyos_protocol::network::{LaneStatus, Receiver, SetupAnswer, StatusMessage};

    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let endpoint = EndpointId(1);
    sender.sessions.add(publication(endpoint)).unwrap();
    let group: SocketAddr = "10.0.0.2:4000".parse().unwrap();
    let (path, _log) = outbound(endpoint, group);
    sender.publications.push(path);
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    // The answer to the receiver's challenge binds it.
    let answer = |boot_id| SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(endpoint).term,
        challenge: ChallengeBlock {
            receiver_boot_id: boot_id,
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    sender.bind(endpoint, receiver, &answer([7, 8]), None, 0);
    let status = |boot_id, receiver_id, identity, lanes: &[LaneStatus]| StatusMessage {
        alias: alias(),
        identity,
        receiver: Receiver {
            receiver_boot_id: boot_id,
            receiver_id,
        },
        group_tag: 0,
        lanes: Lanes::new(lanes).unwrap(),
    };
    let at = |consumption| {
        [LaneStatus {
            consumption,
            window: 32_768,
        }]
    };
    let other = Identity {
        incarnation: 2,
        ..identity()
    };
    let other_source: SocketAddr = "10.0.0.66:5000".parse().unwrap();
    // Another boot id, another endpoint: unbound.
    sender.status(
        endpoint,
        receiver,
        &status([9, 9], 1, identity(), &at(0)),
        1,
    );
    sender.status(
        EndpointId(2),
        receiver,
        &status([7, 8], 1, identity(), &at(0)),
        1,
    );
    // Another incarnation has no binding of its own: unbound. Bound, but
    // another lane count: mismatch.
    sender.status(endpoint, receiver, &status([7, 8], 1, other, &at(0)), 1);
    let two = [at(0)[0]; 2];
    sender.status(endpoint, receiver, &status([7, 8], 1, identity(), &two), 1);
    assert_eq!(sender.sessions.counters().established, 0);
    // The bound receiver, mapped or not: accepted, established.
    let mapped: SocketAddr = "[::ffff:10.0.0.9]:5000".parse().unwrap();
    sender.status(
        endpoint,
        mapped,
        &status([7, 8], 1, identity(), &at(4096)),
        2,
    );
    assert_eq!(sender.sessions.counters().established, 1);
    // A replayed older SM keeps the higher consumption, and is counted.
    sender.status(
        endpoint,
        receiver,
        &status([7, 8], 1, identity(), &at(1024)),
        3,
    );
    let held = sender.bindings[0].lanes.unwrap();
    assert_eq!(held.as_slice()[0].consumption, 4096);
    // Another source with the bound boot id: an adopted binding of its own.
    sender.status(
        endpoint,
        other_source,
        &status([7, 8], 1, identity(), &at(0)),
        3,
    );
    assert_eq!(sender.counters().bindings_adopted, 1);
    assert_eq!(
        sender.bindings[0].lanes.unwrap().as_slice()[0].consumption,
        4096
    );
    // Another receiver id: mismatch, until a new answer starts it over (a
    // reinstalled image).
    sender.status(
        endpoint,
        receiver,
        &status([7, 8], 2, identity(), &at(4096)),
        4,
    );
    sender.bind(endpoint, receiver, &answer([7, 8]), None, 5);
    sender.status(
        endpoint,
        receiver,
        &status([7, 8], 2, identity(), &at(4096)),
        6,
    );
    let counters = sender.counters();
    assert_eq!(
        (
            counters.sm_unbound,
            counters.sm_mismatch,
            counters.sm_accepted,
            counters.sm_stale
        ),
        (3, 2, 4, 1)
    );
}

/// A sender with one publication on `EndpointId(1)` and its receiver
/// answered from `solicited` with boot id `[7, 8]` (plan 169).
fn answered_from(
    solicited: SocketAddr,
) -> (
    super::SenderRole,
    impl Fn(u64, &[karyos_protocol::network::LaneStatus]) -> karyos_protocol::network::StatusMessage,
) {
    use karyos_protocol::network::{Receiver, SetupAnswer, StatusMessage};

    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let endpoint = EndpointId(1);
    sender.sessions.add(publication(endpoint)).unwrap();
    let group: SocketAddr = "10.0.0.2:4000".parse().unwrap();
    let (path, _log) = outbound(endpoint, group);
    sender.publications.push(path);
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(endpoint).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    sender.bind(endpoint, solicited, &answer, None, 0);
    let status = |receiver_id, lanes: &[karyos_protocol::network::LaneStatus]| StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id,
        },
        group_tag: 0,
        lanes: Lanes::new(lanes).unwrap(),
    };
    (sender, status)
}

fn lane(consumption: u64) -> [karyos_protocol::network::LaneStatus; 1] {
    [karyos_protocol::network::LaneStatus {
        consumption,
        window: 32_768,
    }]
}

/// Plan 169 (network-control-schemas.md §6.3): a receiver answered at its
/// SOLICIT's source (the driver's control endpoint) is bound by its first
/// SM's source (a path's receive endpoint), which then never changes; its
/// NAKs and RTTMs match on it. An SM of a boot id no binding has stays
/// unbound and creates nothing, and a mismatched SM neither sets a source
/// nor adopts.
#[test]
fn a_binding_learns_its_sm_source_from_its_first_sm() {
    let control: SocketAddr = "10.0.0.9:6000".parse().unwrap();
    let path: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let (mut sender, status) = answered_from(control);
    let endpoint = EndpointId(1);
    // A mismatched SM (two lanes) sets no source and adopts nothing.
    sender.status(endpoint, path, &status(1, &[lane(0)[0]; 2]), 1);
    assert_eq!(sender.bindings[0].sm_source, None);
    assert_eq!(sender.counters().sm_mismatch, 1);
    // The first SM from the path's endpoint binds it there.
    sender.status(endpoint, path, &status(1, &lane(4096)), 2);
    assert_eq!(sender.counters().sm_accepted, 1);
    assert_eq!(sender.bindings[0].sm_source, Some(path));
    assert_eq!(sender.bindings[0].source(), path);
    assert_eq!(sender.sessions.counters().established, 1);
    // An SM of another boot id: unbound, nothing created.
    let mut stranger = status(1, &lane(0));
    stranger.receiver.receiver_boot_id = [1, 1];
    sender.status(endpoint, path, &stranger, 3);
    assert_eq!(sender.counters().sm_unbound, 1);
    assert_eq!(sender.bindings.len(), 1);
    // The SM source stays: another source adopts a binding of its own.
    let second: SocketAddr = "10.0.0.9:5001".parse().unwrap();
    sender.status(endpoint, second, &status(2, &lane(0)), 4);
    assert_eq!(sender.bindings[0].sm_source, Some(path));
    assert_eq!(sender.bindings.len(), 2);
    assert_eq!(sender.bindings[1].sm_source, Some(second));
    assert_eq!(sender.bindings[1].parent, Some(sender.bindings[0].id));
    assert_eq!(sender.counters().bindings_adopted, 1);
}

/// Plan 169 (codex's finding on #876): a fresh ANSWER starts the
/// receiver's adoptions over too. An image reinstalled at an adopted
/// source has a new receiver id; its next SM is accepted, the binding
/// keeping its SM source and its consumption.
#[test]
fn a_fresh_answer_lets_an_adopted_image_bind_its_new_receiver_id() {
    use karyos_protocol::network::SetupAnswer;

    let control: SocketAddr = "10.0.0.9:6000".parse().unwrap();
    let a: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let b: SocketAddr = "10.0.0.9:5001".parse().unwrap();
    let (mut sender, status) = answered_from(control);
    let endpoint = EndpointId(1);
    sender.status(endpoint, a, &status(1, &lane(4096)), 1);
    sender.status(endpoint, b, &status(2, &lane(8192)), 2);
    assert_eq!(sender.counters().sm_accepted, 2);
    // A fresh ANSWER to the same receiver (a reinstall).
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(endpoint).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    sender.bind(endpoint, control, &answer, None, 3);
    sender.status(endpoint, a, &status(1, &lane(4096)), 4);
    // The image at B is reinstalled: a new receiver id.
    sender.status(endpoint, b, &status(3, &lane(8192)), 5);
    let counters = sender.counters();
    assert_eq!((counters.sm_accepted, counters.sm_mismatch), (4, 0));
    let adopted = sender
        .bindings
        .iter()
        .find(|binding| binding.parent.is_some())
        .unwrap();
    assert_eq!(adopted.sm_source, Some(b));
    assert_eq!(adopted.receiver_id, Some(3));
    // It was answered when its parent was (karyos#1594).
    assert_eq!(sender.last_answered(adopted), 3);
    assert_eq!(adopted.lanes.unwrap().as_slice()[0].consumption, 8192);
    assert_eq!(sender.bindings.len(), 2);
}

/// Plan 169: a binding an ANSWER created adopts at most `MAX_PATHS - 1`
/// further SM sources, so a receiver that sends SMs from more sources than
/// that holds `MAX_PATHS` bindings at most; the rest are refused, counted,
/// and leave no state. When the parent expires, its adoptions go with it.
#[test]
fn adoptions_are_bounded_and_go_with_their_parent() {
    use karyos_protocol::channel::MAX_PATHS;

    let control: SocketAddr = "10.0.0.9:6000".parse().unwrap();
    let (mut sender, status) = answered_from(control);
    let endpoint = EndpointId(1);
    let port = |n: usize| SocketAddr::new([10, 0, 0, 9].into(), 5000 + u16::try_from(n).unwrap());
    for n in 0..MAX_PATHS + 2 {
        sender.status(endpoint, port(n), &status(1, &lane(0)), 1);
    }
    let counters = sender.counters();
    assert_eq!(sender.bindings.len(), MAX_PATHS);
    assert_eq!(
        counters.bindings_adopted,
        u64::try_from(MAX_PATHS - 1).unwrap()
    );
    assert_eq!(counters.bindings_adoption_refused, 2);
    assert_eq!(counters.sm_accepted, u64::try_from(MAX_PATHS).unwrap());
    // The adoptions keep sending; the parent's source falls silent past
    // `image_liveness_timeout`: it expires, and its adoptions with it.
    let timeout = AgentConfig::default().image_liveness_timeout;
    for n in 1..MAX_PATHS {
        sender.status(endpoint, port(n), &status(1, &lane(0)), timeout);
    }
    sender.expire_bindings(timeout + 1);
    assert!(sender.bindings.is_empty(), "{:?}", sender.bindings);
    assert_eq!(
        sender.counters().bindings_expired,
        u64::try_from(MAX_PATHS).unwrap()
    );
}

/// The membership wiring (ACS 15648, 15707): an accepted SM reaches the
/// publication's membership under its binding key; a re-bind whose next SM
/// names another receiver id ends the former membership first; a binding's
/// expiry ends its member, synchronously.
#[test]
fn accepted_sms_and_gone_bindings_reach_the_membership() {
    use karyos_protocol::frame::Lane;
    use karyos_protocol::network::{LaneStatus, Receiver, SetupAnswer, StatusMessage};

    use crate::membership::{Membership, MembershipConfig, Roles};
    use crate::repair::admission::Requester;

    let config = AgentConfig::default();
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let endpoint = EndpointId(1);
    sender.sessions.add(publication(endpoint)).unwrap();
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let (mut path, _log) = outbound(endpoint, receiver);
    path.attach_membership(Box::new(
        Membership::new(
            MembershipConfig::new(1, 1408, 32_768),
            identity(),
            alias(),
            &Roles::default(),
            0,
        )
        .unwrap(),
    ));
    sender.publications.push(path);
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(endpoint).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    let status = |receiver_id, consumption| StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id,
        },
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption,
            window: 32_768,
        }])
        .unwrap(),
    };
    let member = |sender: &mut super::SenderRole, receiver_id, now| {
        sender.publications[0].membership_mut().unwrap().requester(
            Receiver {
                receiver_boot_id: [7, 8],
                receiver_id,
            },
            Lane::ZERO,
            now,
        )
    };
    sender.bind(endpoint, receiver, &answer, None, 0);
    sender.status(endpoint, receiver, &status(1, 0), 1);
    assert!(matches!(
        member(&mut sender, 1, 1),
        Requester::Member { .. }
    ));
    // A new answer (a reinstalled image), then an SM of receiver 2: 1 goes.
    sender.bind(endpoint, receiver, &answer, None, 2);
    sender.status(endpoint, receiver, &status(2, 0), 3);
    assert_eq!(member(&mut sender, 1, 3), Requester::Unknown);
    assert!(matches!(
        member(&mut sender, 2, 3),
        Requester::Member { .. }
    ));
    // A new answer resets the row; it expires before its next SM, and the
    // former receiver's membership goes with it.
    sender.bind(endpoint, receiver, &answer, None, 4);
    assert!(matches!(
        member(&mut sender, 2, 4),
        Requester::Member { .. }
    ));
    sender.expire_bindings(4 + config.sessions.setup_challenge_timeout);
    assert!(sender.bindings.is_empty());
    assert_eq!(member(&mut sender, 2, 5), Requester::Unknown);
    // Confirmed, then its SMs stop: the binding expires, and the member
    // with it, at once.
    sender.bind(endpoint, receiver, &answer, None, 6);
    sender.status(endpoint, receiver, &status(3, 0), 7);
    sender.expire_bindings(7 + config.image_liveness_timeout);
    assert!(sender.bindings.is_empty());
    assert_eq!(member(&mut sender, 3, 8), Requester::Unknown);
    // A reset row evicted for a newcomer ends its former receiver's too.
    let t = 8 + config.image_liveness_timeout;
    sender.bind(endpoint, receiver, &answer, None, t);
    sender.status(endpoint, receiver, &status(4, 0), t + 1);
    sender.bind(endpoint, receiver, &answer, None, t + 2);
    for boot in 1..u64::try_from(config.receiver_bindings).unwrap() {
        let mut stranger = answer;
        stranger.challenge.receiver_boot_id = [boot, 99];
        let port = 6000 + u16::try_from(boot).unwrap();
        sender.bind(
            endpoint,
            SocketAddr::from(([10, 0, 0, 8], port)),
            &stranger,
            None,
            t + 3,
        );
    }
    assert!(matches!(
        member(&mut sender, 4, t + 3),
        Requester::Member { .. }
    ));
    let mut newcomer = answer;
    newcomer.challenge.receiver_boot_id = [1, 1];
    sender.bind(
        endpoint,
        SocketAddr::from(([10, 0, 0, 7], 7000)),
        &newcomer,
        None,
        t + 4,
    );
    assert_eq!(sender.counters().bindings_evicted, 1);
    assert_eq!(member(&mut sender, 4, t + 4), Requester::Unknown);
}

/// karyos#1594: after the publisher moved to a new port, the reset row of a
/// listed destination lives until `receiver_timeout` after the last SM of
/// its member. A receiver not known before, a row reset without a move, one
/// whose member is gone and one that sent an SM since the move keep the time
/// of an unconfirmed row, whatever another destination or publication does.
#[test]
fn a_row_reset_after_a_move_lives_as_long_as_its_member() {
    use karyos_protocol::network::{LaneStatus, Receiver, SetupAnswer, StatusMessage};

    use crate::membership::{Membership, MembershipConfig, Roles};

    let config = AgentConfig::default();
    let endpoint = EndpointId(1);
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(endpoint).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    let status = StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption: 0,
            window: 32_768,
        }])
        .unwrap(),
    };
    let unconfirmed = config.sessions.setup_challenge_timeout;
    // Shorter than a confirmed row lives, so each time is seen apart.
    let timeout = 5 * unconfirmed;
    assert!(timeout < config.image_liveness_timeout);
    let gone = 1 + timeout;
    // Never answers after the move.
    let silent: SocketAddr = "10.0.0.8:5000".parse().unwrap();
    for (case, known, moved, answered, expires) in [
        ("after a move", true, true, 10, 1 + timeout),
        ("no move", true, false, 10, 10 + unconfirmed),
        ("not known", false, true, 10, 10 + unconfirmed),
        ("member gone", true, true, gone, gone + unconfirmed),
        ("back since the move", true, true, 10, 10 + unconfirmed),
    ] {
        let (mut sender, _receiver) = super::roles(&config).unwrap();
        sender.sessions.add(publication(endpoint)).unwrap();
        // Another publication on the endpoint, which awaits nobody.
        let (other, _other_log) = super::super::data::testing::outbound(
            endpoint,
            Alias {
                session_id: alias().session_id + 1,
                ..alias()
            },
            receiver,
            publication(endpoint).term,
            1,
            false,
        );
        sender.publications.push(other);
        let (mut path, _log) = outbound(endpoint, receiver);
        path.set_destinations(4, &[silent, receiver], &[], Some(true))
            .unwrap();
        let mut settings = MembershipConfig::new(1, 1408, 32_768);
        settings.receiver_timeout = timeout;
        settings.pause_timeout = timeout;
        path.attach_membership(Box::new(
            Membership::new(settings, identity(), alias(), &Roles::default(), 0).unwrap(),
        ));
        sender.publications.push(path);
        sender.bind(endpoint, receiver, &answer, None, 0);
        sender.status(endpoint, receiver, &status, 1);
        if !known {
            sender.bindings[0].receiver_id = None;
        }
        if moved {
            sender.publications[1].destinations_moved(2);
        }
        if case == "back since the move" {
            sender.bind(endpoint, receiver, &answer, None, 3);
            sender.status(endpoint, receiver, &status, 4);
        }
        sender.bind(endpoint, receiver, &answer, None, answered);
        sender.expire_bindings(expires - 1);
        assert_eq!(sender.bindings.len(), 1, "{case}");
        sender.expire_bindings(expires);
        assert!(sender.bindings.is_empty(), "{case}");
    }
}

/// A publication's membership follows the driver's SM cadence and image
/// liveness, and a configuration they cannot satisfy is refused.
#[test]
fn a_publication_membership_follows_the_driver_timing() {
    let config = AgentConfig {
        sm_interval: 20_000_000,
        image_liveness_timeout: 20_000_000_000,
        idle_image_timeout: 90_000_000_000,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let endpoint = EndpointId(1);
    let (path, _log) = outbound(endpoint, "10.0.0.9:5000".parse().unwrap());
    let command = AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(endpoint),
        outbound: path,
        guard: None,
        roles: None,
    };
    assert!(matches!(
        sender.command(command),
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let held = *sender.publications[0].membership_mut().unwrap().config();
    assert_eq!(
        (
            held.sm_interval,
            held.receiver_timeout,
            held.pause_timeout,
            held.join_timeout
        ),
        (20_000_000, 20_000_000_000, 90_000_000_000, 20_000_000_000)
    );
    let short = AgentConfig {
        image_liveness_timeout: 9 * config.sm_interval,
        ..config
    };
    assert!(matches!(
        short.validate(),
        Err(super::AgentError::InvalidConfig(_))
    ));
}

/// An SM skipped because the image's previous one still waits stays due;
/// only a posted SM is recorded as sent.
#[test]
fn a_skipped_sm_stays_due() {
    let (_sender, mut role) = receiver_with(AgentConfig::default());
    let (image, _) = installed_image();
    role.images.push(image);
    let due = role.images[0].schedule.due(0, &[0]).unwrap();
    let waiting = super::SmGuard::take(&role.images[0].sm);
    role.send_sm(0, &due, 0);
    assert_eq!(role.counters().sm_skipped, 1);
    assert!(role.images[0].schedule.due(1, &[0]).is_some(), "still due");
    drop(waiting);
    role.send_sm(0, &due, 1);
    assert_eq!(role.counters().sm_sent, 1);
    assert!(role.images[0].schedule.due(2, &[0]).is_none(), "sent");
}

/// P1: a flood of answered strangers cannot hold the binding table. An
/// unconfirmed binding expires after `setup_challenge_timeout` and is the
/// first evicted when the table is full; a confirmed one stays while its
/// SMs come, and goes once they stop for `image_liveness_timeout`.
#[test]
fn unconfirmed_bindings_never_hold_the_table() {
    use karyos_protocol::network::{LaneStatus, Receiver, SetupAnswer, StatusMessage};

    let config = AgentConfig::default();
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let endpoint = EndpointId(1);
    sender.sessions.add(publication(endpoint)).unwrap();
    let answer = |boot| SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(endpoint).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [boot, 1],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    let source = |port| SocketAddr::from(([10, 0, 0, 7], port));
    // A full table of strangers, answered at once.
    for boot in 1..=64u64 {
        let port = u16::try_from(boot).unwrap();
        sender.bind(endpoint, source(port), &answer(boot), None, 0);
    }
    assert_eq!(sender.bindings.len(), config.receiver_bindings);
    // The real receiver still binds (the oldest stranger goes) and is
    // confirmed by its SM.
    let receiver = SocketAddr::from(([10, 0, 0, 9], 5000));
    sender.bind(endpoint, receiver, &answer(99), None, 1);
    let status = StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [99, 1],
            receiver_id: 1,
        },
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption: 0,
            window: 32_768,
        }])
        .unwrap(),
    };
    let (path, _log) = outbound(endpoint, receiver);
    sender.publications.push(path);
    sender.status(endpoint, receiver, &status, 2);
    assert_eq!(sender.sessions.counters().established, 1);
    assert_eq!(sender.counters().bindings_evicted, 1);
    // Past the challenge timeout the strangers expire; the confirmed
    // binding stays while its SMs come.
    let later = config.sessions.setup_challenge_timeout + 10;
    sender.status(endpoint, receiver, &status, later);
    assert_eq!(sender.bindings.len(), 1);
    assert_eq!(sender.counters().bindings_expired, 63);
    // Its SMs stop: it goes after the image liveness timeout.
    sender.expire_bindings(later + config.image_liveness_timeout);
    assert!(sender.bindings.is_empty());
}

/// The heartbeat rule of the trusted profile (owner item 1): above
/// the lane's highest seen position is fresh, at it stationary, below it
/// stale, outside the image's window rejected.
/// An installed one-lane image (session 5, stream 6, initial term 9,
/// 64 KiB terms) for the liveness tests.
fn installed_image() -> (super::Installed, karyos_sys::receive::ImageParams) {
    installed_image_with(karyos_sys::log_buffer::SkipConfig::reliable())
}

/// [`installed_image`] with `skip` as its skip policy's configuration.
fn installed_image_with(
    skip: karyos_sys::log_buffer::SkipConfig,
) -> (super::Installed, karyos_sys::receive::ImageParams) {
    use std::sync::Arc;

    use karyos_protocol::frame::Lane;
    use karyos_sys::log_buffer::{
        DEFAULT_CLAIM_DEADLINE, LogBuffer, LogBufferConfig, PublicationMode, ReceiveOwner,
    };
    use karyos_sys::receive::ImageParams;
    use karyos_sys::sizing::TermLength;
    use karyos_sys::term::TermId;

    let term_length = TermLength::try_new(65_536).unwrap();
    let lane = Arc::new(
        LogBuffer::new(LogBufferConfig {
            term_length,
            spare_slots: 5,
            max_subscribers: 2,
            mtu: 1408,
            max_reserved: 8192,
            initial_term_id: TermId::new(9),
            lane: Lane::ZERO,
            session_id: 5,
            stream_id: 6,
            publication: PublicationMode::Image {
                join: 0,
                local_gaps: true,
            },
            claim_deadline: DEFAULT_CLAIM_DEADLINE,
            schedule_capacity: 0,
        })
        .unwrap(),
    );
    let params = ImageParams::new(5, 6, 1, term_length, 1408).unwrap();
    let owner = ReceiveOwner::new(params, vec![Arc::clone(&lane)]).unwrap();
    let image = super::Installed {
        slot: super::SlotRef {
            slot: 0,
            generation: 1,
        },
        owner: Box::new(owner),
        retire: None,
        key: super::BindingKey {
            endpoint: EndpointId(1),
            source: "10.0.0.9:5000".parse().unwrap(),
            alias: alias(),
        },
        identity: identity(),
        lane_count: 1,
        params,
        stats: crate::paths::stats::PathStats::new(&crate::paths::PathConfig::default(), 1, 8),
        initial_term_id: TermId::new(9),
        term_length: 65_536,
        heartbeat_marks: [None; 4],
        terminal: [None; 4],
        dropped_past_terminal: [false; 4],
        last_fresh: 0,
        window: 32_768,
        schedule: crate::sm_schedule::SmSchedule::new(10_000_000, &[32_768]).unwrap(),
        sm_slot: None,
        sm: Arc::new(super::SmSlot::default()),
        evidence: 0,
        rtt: crate::rtt::RttProbes::new(crate::rtt::RttConfig::default(), 4).unwrap(),
        probes: (0..4)
            .map(|_| super::PathProbe {
                slot: Arc::new(super::ReportSlot::default()),
                pending: None,
            })
            .collect(),
        reliable: true,
        loss: crate::repair::loss::ImageLoss::new(
            crate::repair::loss::LossConfig::default(),
            alias(),
            identity(),
            karyos_protocol::network::Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: 1,
            },
            1,
            0,
        )
        .unwrap(),
        skip: karyos_sys::log_buffer::SkipPolicy::new(skip, 1).unwrap(),
        naks: vec![super::PendingNak {
            slot: Arc::new(super::ReportSlot::default()),
            pending: None,
        }],
        closing: None,
        cells: None,
        gate: None,
        tail_since: [None; 4],
        reset_requested: None,
        next_clean: [0; 4],
        copies: Vec::new(),
        routes: Vec::new(),
        anchored: [None; 4],
        uncertain_at: [None; 4],
        founding_gone: false,
        control: None,
        source: super::control_source::Source::Up,
        own_route: Vec::new(),
        extra_lane: 0,
        control_group: None,
        path_groups: Vec::new(),
        receiver_id: super::receiver_id(super::SlotRef {
            slot: 0,
            generation: 1,
        }),
        group_tag: 0,
        boot_id: [0; 2],
        nonce: [0; 2],
        auth: None,
        enc_seal: None,
        aborted: None,
        abort_uncommitted: false,
        abort_scope: None,
    };
    (image, params)
}

#[test]
fn heartbeats_are_classified_against_the_window_and_the_mark() {
    use karyos_protocol::frame::{Flags, FrameType, Lane, Word0};
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let (mut image, params) = installed_image();
    let heartbeat = |term_id: u32, term_offset: i32| {
        let mut bytes = [0u8; 32];
        let word0 = Word0::new(
            32,
            Flags::new(true, true, false, false, Lane::ZERO),
            FrameType::Data,
        );
        bytes[..8].copy_from_slice(&word0.pack().to_le_bytes());
        bytes[8..12].copy_from_slice(&term_offset.to_le_bytes());
        bytes[12..16].copy_from_slice(&5i32.to_le_bytes());
        bytes[16..20].copy_from_slice(&6i32.to_le_bytes());
        bytes[20..24].copy_from_slice(&term_id.to_le_bytes());
        bytes
    };
    let mut classify = |bytes: [u8; 32]| {
        let datagram = ValidatedDatagram::parse(&bytes, &params).unwrap();
        let Some(Item::Heartbeat(heartbeat)) = datagram.items().next() else {
            panic!("not a heartbeat");
        };
        super::classify_heartbeat(&mut image, &heartbeat)
    };
    use super::HeartbeatClass::{Fresh, Rejected, Stale, Stationary};
    assert_eq!(classify(heartbeat(9, 64)), Fresh);
    assert_eq!(classify(heartbeat(9, 64)), Stationary);
    assert_eq!(classify(heartbeat(9, 32)), Stale);
    assert_eq!(classify(heartbeat(9, 128)), Fresh);
    // Three terms ahead: outside the window.
    assert_eq!(classify(heartbeat(12, 0)), Rejected);
}

#[test]
fn stationary_heartbeats_stop_refreshing_after_the_idle_timeout() {
    let (mut image, _) = installed_image();
    let idle = 60_000_000_000;
    super::apply_evidence(&mut image, true, false, 1_000, idle);
    assert_eq!((image.evidence, image.last_fresh), (1_000, 1_000));
    // Stationary within the idle timeout: alive, the idle clock kept.
    super::apply_evidence(&mut image, false, true, 1_000 + idle - 1, idle);
    assert_eq!(
        (image.evidence, image.last_fresh),
        (1_000 + idle - 1, 1_000)
    );
    // At the idle timeout: no longer evidence, so the image ages out.
    super::apply_evidence(&mut image, false, true, 1_000 + idle, idle);
    assert_eq!(
        (image.evidence, image.last_fresh),
        (1_000 + idle - 1, 1_000)
    );
    super::apply_evidence(&mut image, false, true, 1_000 + 2 * idle, idle);
    assert_eq!(image.evidence, 1_000 + idle - 1);
    // Fresh evidence restarts both.
    super::apply_evidence(&mut image, true, false, 1_000 + 2 * idle, idle);
    assert_eq!(
        (image.evidence, image.last_fresh),
        (1_000 + 2 * idle, 1_000 + 2 * idle)
    );
}

#[test]
fn a_stale_heartbeat_leaves_the_evidence_unchanged() {
    let (mut image, _) = installed_image();
    super::apply_evidence(&mut image, true, false, 5_000, 60_000_000_000);
    super::apply_evidence(&mut image, false, false, 9_000, 60_000_000_000);
    assert_eq!((image.evidence, image.last_fresh), (5_000, 5_000));
}

/// A sender with one publication on `EndpointId(1)`.
fn sm_sender() -> super::SenderRole {
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    sender.sessions.add(publication(EndpointId(1))).unwrap();
    let (path, _log) = outbound(EndpointId(1), "10.0.0.2:4000".parse().unwrap());
    sender.publications.push(path);
    sender
}

/// The answer binding a receiver with `boot_id` at `join`.
fn sm_answer(boot_id: [u64; 2], join: u64) -> karyos_protocol::network::SetupAnswer {
    karyos_protocol::network::SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(EndpointId(1)).term,
        challenge: ChallengeBlock {
            receiver_boot_id: boot_id,
            nonce: [9, 9],
        },
        joins: Lanes::new(&[join]).unwrap(),
    }
}

/// An SM from the receiver with `boot_id` at `consumption`.
fn sm_status(boot_id: [u64; 2], consumption: u64) -> karyos_protocol::network::StatusMessage {
    use karyos_protocol::network::{LaneStatus, Receiver, StatusMessage};

    StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: boot_id,
            receiver_id: 1,
        },
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption,
            window: 32_768,
        }])
        .unwrap(),
    }
}

/// karyos#1605: `sm_boot_changed` counts the SMs of a restarted required
/// receiver, not those that the membership refuses for another reason.
#[test]
fn an_sm_refused_for_another_reason_is_no_restart() {
    use crate::membership::{Membership, MembershipConfig, Roles};

    let mut sender = sm_sender();
    sender.publications[0].attach_membership(Box::new(
        Membership::new(
            MembershipConfig::new(1, 1408, 32_768),
            identity(),
            alias(),
            &Roles::default(),
            0,
        )
        .unwrap(),
    ));
    let endpoint = EndpointId(1);
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(endpoint, receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(endpoint, receiver, &sm_status([7, 8], 0), 1);
    // Nothing was sent, so this consumption is beyond it.
    sender.status(endpoint, receiver, &sm_status([7, 8], 8192), 2);
    let membership = *sender.publications[0].membership_mut().unwrap().counters();
    assert_eq!((membership.joins, membership.beyond), (1, 1));
    assert_eq!(membership.boot_changed, 0);
    assert_eq!(sender.counters().sm_boot_changed, 0);
}

#[test]
fn a_rebind_never_moves_a_reliable_position_back() {
    let mut sender = sm_sender();
    let endpoint = EndpointId(1);
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(endpoint, receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(endpoint, receiver, &sm_status([7, 8], 8192), 1);
    assert_eq!(sender.consumption_at(endpoint, alias()).unwrap()[0], 8192);
    // A new answer to the same receiver, at an older join: held.
    sender.bind(endpoint, receiver, &sm_answer([7, 8], 0), None, 2);
    assert_eq!(sender.consumption_at(endpoint, alias()).unwrap()[0], 8192);
    // Its next SM, older still: held, counted stale.
    sender.status(endpoint, receiver, &sm_status([7, 8], 4096), 3);
    assert_eq!(sender.consumption_at(endpoint, alias()).unwrap()[0], 8192);
    assert_eq!(sender.counters().sm_stale, 1);
}

#[test]
fn an_unconfirmed_receiver_bounds_at_its_joins() {
    let mut sender = sm_sender();
    let endpoint = EndpointId(1);
    let first: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let second: SocketAddr = "10.0.0.10:5000".parse().unwrap();
    assert_eq!(sender.consumption_at(endpoint, alias()), None);
    sender.bind(endpoint, first, &sm_answer([7, 8], 0), None, 0);
    sender.status(endpoint, first, &sm_status([7, 8], 8192), 1);
    sender.bind(endpoint, second, &sm_answer([3, 4], 1024), None, 2);
    // The second is answered but silent: it bounds at its join.
    assert_eq!(sender.consumption_at(endpoint, alias()).unwrap()[0], 1024);
    // Once heard from, at its consumption.
    sender.status(endpoint, second, &sm_status([3, 4], 16_384), 3);
    assert_eq!(sender.consumption_at(endpoint, alias()).unwrap()[0], 8192);
    // Another alias has no bound receiver.
    let other = Alias {
        session_id: 99,
        ..alias()
    };
    assert_eq!(sender.consumption_at(endpoint, other), None);
}

/// A publication that needs a reset asks for it once, then again only after
/// `RESET_REQUEST_CYCLES`; a request the ring could not take is counted and
/// asked again on the next cycle.
#[test]
fn a_reset_request_is_repeated_at_its_cadence() {
    use super::super::data::RESET_REQUEST_CYCLES;

    let mut sender = sm_sender();
    let mut asked = Vec::new();
    sender.cycle = 10;
    sender.request_resets(|endpoint, _| {
        asked.push(endpoint);
        true
    });
    assert!(asked.is_empty(), "nothing needs a reset");
    sender.publications[0].force_needs_reset();
    // The ring is full: counted, not recorded.
    sender.request_resets(|_, _| false);
    sender.cycle = 11;
    sender.request_resets(|endpoint, _| {
        asked.push(endpoint);
        true
    });
    assert_eq!(asked, [EndpointId(1)]);
    sender.cycle = 11 + RESET_REQUEST_CYCLES - 1;
    sender.request_resets(|endpoint, _| {
        asked.push(endpoint);
        true
    });
    assert_eq!(asked.len(), 1);
    sender.cycle = 11 + RESET_REQUEST_CYCLES;
    sender.request_resets(|endpoint, _| {
        asked.push(endpoint);
        true
    });
    assert_eq!(asked.len(), 2);
    let counters = sender.counters();
    assert_eq!(
        (counters.reset_requests, counters.reset_requests_full),
        (2, 1)
    );
}

/// The receiver's clock in the RTT tests.
static RTT_CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn rtt_clock() -> u64 {
    RTT_CLOCK.load(std::sync::atomic::Ordering::Relaxed)
}

/// RC-1, receiver side: a bound path gets one REQUEST per interval, at most
/// one in the ring; a REPLY to a submitted probe from that path, naming the
/// image and this receiver, gives a sample from the start the sender
/// reported to the clock read at validation; anything else gives none, and
/// a probe of a lost binding is not applied to the next.
#[test]
fn rttm_probes_measure_bound_paths() {
    use karyos_protocol::network::{Receiver, Rttm, RttmKind};

    use super::super::control::{ControlItem, ItemGuard};

    let config = AgentConfig::default();
    let (mut sender, mut role) = receiver_with(config);
    role.clock = rtt_clock;
    let (mut image, _) = installed_image();
    image.boot_id = role.sessions.boot_id();
    let (slot, key, identity) = (image.slot, image.key, image.identity);
    role.images.push(image);
    role.sessions
        .paths_mut()
        .bind_first(
            slot,
            identity,
            TermParams {
                term_length: 65_536,
                initial_term_id: 9,
                mtu: 1408,
            },
            key,
            Lanes::new(&[0]).unwrap(),
            0,
        )
        .unwrap();
    let take = |sender: &mut super::SenderRole| match sender.from_receiver.try_take() {
        Ok(Some(ControlItem::Outgoing {
            endpoint,
            destination,
            control: Control::Rttm(request),
            guard: Some(ItemGuard::Report(guard)),
            seal: None,
        })) => {
            assert_eq!((endpoint, destination), (key.endpoint, key.source));
            (request, guard)
        }
        other => panic!("{other:?}"),
    };
    // One REQUEST on the bound path, naming the image and this receiver.
    assert_eq!(role.probe_paths(0, 0).unwrap(), 1);
    let (request, guard) = take(&mut sender);
    let receiver = Receiver {
        receiver_boot_id: role.sessions.boot_id(),
        receiver_id: super::receiver_id(slot),
    };
    assert_eq!((request.alias, request.identity), (key.alias, identity));
    assert_eq!(
        (request.receiver, request.kind),
        (receiver, RttmKind::Request)
    );
    assert_ne!(request.probe_id, 0);
    // In the ring: none more, even past the interval.
    assert_eq!(role.probe_paths(0, 2_000_000_000).unwrap(), 0);
    // The sender is in its backend call, started at 1000.
    let mut guard = guard;
    guard.sending(1_000);
    assert_eq!(role.probe_paths(0, 2_000_000_000).unwrap(), 0, "still busy");
    let reply = |probe_id| {
        Control::Rttm(Rttm {
            probe_id,
            kind: RttmKind::Reply {
                service_delay_ns: 1,
            },
            ..request
        })
    };
    let (events, _link) = event_ring();
    // A REPLY from another source, or naming another receiver: dropped.
    RTT_CLOCK.store(3_001_000, std::sync::atomic::Ordering::Relaxed);
    let mut other = intake(&mut role, &events, 0);
    other.control("10.0.0.10:5000".parse().unwrap(), reply(request.probe_id));
    let mut stranger = request;
    stranger.receiver.receiver_id += 1;
    other.control(
        key.source,
        Control::Rttm(Rttm {
            kind: RttmKind::Reply {
                service_delay_ns: 1,
            },
            ..stranger
        }),
    );
    let mut other_identity = request;
    other_identity.identity.incarnation += 1;
    other.control(
        key.source,
        Control::Rttm(Rttm {
            kind: RttmKind::Reply {
                service_delay_ns: 1,
            },
            ..other_identity
        }),
    );
    assert_eq!(role.counters().rttm_replies_unbound, 3);
    // A REPLY that overtakes the sender's final report proves the send:
    // 3 ms from the start it published.
    intake(&mut role, &events, 0).control(key.source, reply(request.probe_id));
    assert_eq!(role.counters().rttm_samples, 1);
    assert_eq!(role.images[0].rtt.estimate(0), 3_000_000);
    // The final report comes after; a later collection clears it.
    guard.submitted();
    assert!(!role.images[0].probes[0].slot.busy());
    // A duplicate gives none.
    intake(&mut role, &events, 0).control(key.source, reply(request.probe_id));
    assert_eq!(role.counters().rttm_replies_ignored, 1);
    // A REQUEST the sender drops yields no sample; the next waits an
    // interval.
    assert_eq!(role.probe_paths(0, 4_000_000_000).unwrap(), 1);
    let (_, guard) = take(&mut sender);
    drop(guard);
    assert_eq!(role.probe_paths(0, 4_500_000_000).unwrap(), 0);
    assert_eq!(role.images[0].rtt.counts().unsubmitted, 1);
    // An uncertain REQUEST yields no sample either.
    assert_eq!(role.probe_paths(0, 5_000_000_000).unwrap(), 1);
    let (_, mut guard) = take(&mut sender);
    guard.sending(5_000_000_000);
    guard.uncertain();
    assert_eq!(role.probe_paths(0, 5_500_000_000).unwrap(), 0);
    assert_eq!(role.images[0].rtt.counts().unsubmitted, 2);
    // A probe whose path is lost and bound again is not applied to the
    // new binding.
    assert_eq!(role.probe_paths(0, 6_000_000_000).unwrap(), 1);
    let (request, guard) = take(&mut sender);
    role.images[0].evidence = 20_000_000_000;
    let _ = role
        .duty::<Os>(&mut [], &[], &events, 20_000_000_000)
        .unwrap();
    assert_eq!(role.sessions.paths().live(slot), 0, "the path is lost");
    let mut guard = guard;
    guard.sending(6_000_000_000);
    guard.submitted();
    let rebound = role.sessions.paths_mut().offer_later(
        slot,
        key,
        identity,
        TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        },
        Lanes::new(&[0]).unwrap(),
        20_000_000_000,
    );
    assert_eq!(rebound, Ok(0), "bound again at the same index");
    RTT_CLOCK.store(20_000_000_001, std::sync::atomic::Ordering::Relaxed);
    intake(&mut role, &events, 0).control(key.source, reply(request.probe_id));
    assert_eq!(
        role.counters().rttm_samples,
        1,
        "no sample from a lost path"
    );
    assert_eq!(
        role.images[0].rtt.counts().submitted,
        1,
        "stale report ignored"
    );
}

/// karyos#1639: a SETUP from a silent path is challenged and its answer renews
/// the path, on unicast and, from the control endpoint, on multicast. A SETUP
/// that verified under a channel key, of an authenticated or an encrypted
/// channel, asks for no challenge.
#[test]
fn only_a_trusted_silent_path_is_challenged_again() {
    use karyos_protocol::network::{ChallengeBlock, SetupAnnounce, SetupAnswer};

    use crate::sessions::NonceSource;
    use crate::sessions::receive::{AnnounceOutcome, AnswerOutcome, ReadyOutcome};

    struct One;
    impl NonceSource for One {
        fn nonce(&mut self) -> Option<[u64; 2]> {
            Some([1, 1])
        }
    }

    for multicast in [false, true] {
        let (_sender, mut role) = receiver_with(AgentConfig::default());
        let (mut image, _) = installed_image();
        let (key, identity) = (image.key, image.identity);
        let term = TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        };
        let announce = SetupAnnounce {
            alias: key.alias,
            identity,
            term,
            lane_count: 1,
        };
        let receiver_boot_id = role.sessions.boot_id();
        let answer_for = |nonce| SetupAnswer {
            alias: key.alias,
            identity,
            term,
            challenge: ChallengeBlock {
                receiver_boot_id,
                nonce,
            },
            joins: Lanes::new(&[0]).unwrap(),
        };
        let AnnounceOutcome::Challenge(_) = role.sessions.announce(key, &announce, 0, &mut One)
        else {
            panic!("expected a challenge");
        };
        let AnswerOutcome::CreateImage { slot, .. } =
            role.sessions.answer(key, &answer_for([1, 1]), 1, || true)
        else {
            panic!("expected an image");
        };
        let ReadyOutcome::Installed(slot) = role.sessions.image_ready(slot, 2) else {
            panic!("expected an installed image");
        };
        image.slot = slot;
        role.images.push(image);
        role.subscriptions
            .push((key.endpoint, key.alias.stream_id, 65_536, true, multicast));
        let control = EndpointId(key.endpoint.0 + 1);
        if multicast {
            role.solicit_from
                .push((key.endpoint, key.alias.stream_id, control));
        }
        let (events, _link) = event_ring();
        let setup = Control::SetupAnnounce(announce);

        intake(&mut role, &events, 900_000_000).control(key.source, setup);
        assert!(role.posted_challenges.is_empty(), "not silent yet");
        role.verified_setup = true;
        intake(&mut role, &events, 1_500_000_000).control(key.source, setup);
        assert!(role.posted_challenges.is_empty(), "not trusted");
        role.verified_setup = false;
        intake(&mut role, &events, 1_500_000_000).control(key.source, setup);
        let (from, Control::Challenge(challenge)) = role.posted_challenges.pop().unwrap() else {
            panic!("expected a challenge");
        };
        assert_eq!(from, if multicast { control } else { key.endpoint });
        intake(&mut role, &events, 1_500_000_001).control(
            key.source,
            Control::SetupAnswer(answer_for(challenge.challenge.nonce)),
        );
        let paths = role.sessions.paths();
        assert_eq!(paths.last_fresh(key), Some(1_500_000_001));
        assert_eq!((paths.live(slot), paths.counters().renewed), (1, 1));
        assert_eq!(role.counters().paths_bound, 0, "no new path");
    }
}

/// karyos#1610: evicting a silent path when `max_paths` are full (both via
/// ANNOUNCE and via SOLICIT) reports the loss to `ReceiverRole::mark_path_lost`
/// so the path's RTT state is rebound.
#[test]
fn evicting_a_silent_path_by_announce_or_solicit_reports_loss_to_receiver() {
    use std::sync::atomic::Ordering;

    use karyos_protocol::network::{ChallengeBlock, SetupAnnounce, SetupAnswer};

    use crate::sessions::NonceSource;
    use crate::sessions::receive::{AnnounceOutcome, AnswerOutcome, BindingKey, ReadyOutcome};

    struct SeqNonce(u64);
    impl NonceSource for SeqNonce {
        fn nonce(&mut self) -> Option<[u64; 2]> {
            self.0 += 1;
            Some([self.0, 1])
        }
    }

    RTT_CLOCK.store(0, Ordering::Relaxed);
    let config = AgentConfig::default();
    let (_sender, mut role) = receiver_with(config);
    role.clock = rtt_clock;
    let (mut image, _) = installed_image();
    let (key, identity) = (image.key, image.identity);
    let term = TermParams {
        term_length: 65_536,
        initial_term_id: 9,
        mtu: 1408,
    };
    let announce = SetupAnnounce {
        alias: key.alias,
        identity,
        term,
        lane_count: 1,
    };
    let mut nonces = SeqNonce(0);
    let AnnounceOutcome::Challenge(challenge) =
        role.sessions.announce(key, &announce, 0, &mut nonces)
    else {
        panic!("expected challenge");
    };
    let boot_id = role.sessions.boot_id();
    let answer_for = |nonce| SetupAnswer {
        alias: key.alias,
        identity,
        term,
        challenge: ChallengeBlock {
            receiver_boot_id: boot_id,
            nonce,
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    let AnswerOutcome::CreateImage { slot, .. } =
        role.sessions
            .answer(key, &answer_for(challenge.challenge.nonce), 1, || true)
    else {
        panic!("expected CreateImage");
    };
    let ReadyOutcome::Installed(slot) = role.sessions.image_ready(slot, 2) else {
        panic!("expected Installed");
    };
    image.slot = slot;
    role.images.push(image);
    role.subscriptions
        .push((key.endpoint, key.alias.stream_id, 65_536, true, false));

    let (events, _link) = event_ring();
    let src = |port: u16| SocketAddr::from((std::net::Ipv4Addr::new(10, 0, 0, 1), port));

    // Bind paths 1..=3 via intake ANNOUNCE + ANSWER.
    for (idx, port) in [4001u16, 4002, 4003].into_iter().enumerate() {
        let at = 10_000_000 * (u64::try_from(idx).unwrap() + 1);
        intake(&mut role, &events, at).control(src(port), Control::SetupAnnounce(announce));
        let (_, Control::Challenge(ch)) = role.posted_challenges.pop().unwrap() else {
            panic!("expected RspChallenge");
        };
        intake(&mut role, &events, at + 1).control(
            src(port),
            Control::SetupAnswer(answer_for(ch.challenge.nonce)),
        );
    }
    assert_eq!(role.sessions.paths().live(slot), 4);

    // Give path 0 and path 1 non-initial RTT samples so `mark_path_lost` is observable.
    for path in [0usize, 1] {
        let probe = role.images[0].rtt.due(path, 1_000).unwrap();
        role.images[0].rtt.submitted(probe, 1_000);
        let _ = role.images[0]
            .rtt
            .reply(path, probe.generation, probe.probe_id, 4_001_000);
        assert_ne!(role.images[0].rtt.estimate(path), config.rtt.rtt_initial);
    }

    // Keep paths 1..=3 fresh at 900 ms so path 0 (silent since 1 ns) is evicted by ANNOUNCE at 1.5 s.
    for port in [4001u16, 4002, 4003] {
        let k = BindingKey {
            endpoint: key.endpoint,
            source: src(port),
            alias: key.alias,
        };
        assert!(role.sessions.paths_mut().path_hb(k, 900_000_000).is_some());
    }
    intake(&mut role, &events, 1_500_000_000).control(src(4004), Control::SetupAnnounce(announce));
    let (_, Control::Challenge(ch)) = role.posted_challenges.pop().unwrap() else {
        panic!("expected RspChallenge");
    };
    intake(&mut role, &events, 1_500_000_001).control(
        src(4004),
        Control::SetupAnswer(answer_for(ch.challenge.nonce)),
    );
    assert_eq!(
        role.images[0].rtt.estimate(0),
        config.rtt.rtt_initial,
        "ANNOUNCE eviction must call mark_path_lost and rebind RTT"
    );
    assert_eq!(role.images[0].stats.inconsistent(), 0);

    // Now keep paths 0 (4004), 2 (4002), 3 (4003) fresh at 2.4 s so path 1 (4001) is silent longest,
    // and evict path 1 via SOLICIT + ANSWER at 3.0 s.
    for port in [4004u16, 4002, 4003] {
        let k = BindingKey {
            endpoint: key.endpoint,
            source: src(port),
            alias: key.alias,
        };
        assert!(
            role.sessions
                .paths_mut()
                .path_hb(k, 2_400_000_000)
                .is_some()
        );
    }
    let solicit_key = BindingKey {
        endpoint: key.endpoint,
        source: src(4005),
        alias: key.alias,
    };
    let crate::sessions::receive::SolicitOutcome::Solicit(sol) =
        role.sessions
            .solicit(solicit_key, 3_000_000_000, &mut nonces)
    else {
        panic!("expected Solicit");
    };
    intake(&mut role, &events, 3_000_000_001).control(
        src(4005),
        Control::SetupAnswer(answer_for(sol.challenge.nonce)),
    );
    assert_eq!(
        role.images[0].rtt.estimate(1),
        config.rtt.rtt_initial,
        "SOLICIT eviction must call mark_path_lost and rebind RTT"
    );
    assert_eq!(role.images[0].stats.inconsistent(), 0);
}

/// The sender's clock in the RTT tests.
static SENDER_CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn sender_clock() -> u64 {
    SENDER_CLOCK.load(std::sync::atomic::Ordering::Relaxed)
}

/// RC-1, sender side: a REQUEST's start is read before its backend call and
/// reported only when it submitted; a valid REQUEST from a bound receiver
/// is answered once with its probe id and the service delay, within the
/// reply rate; anything else is not.
#[test]
fn rttm_requests_are_reported_and_answered() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{
        Datagram, LaneStatus, Receiver, Rttm, RttmKind, SetupAnswer, StatusMessage, classify,
    };

    use super::super::Half;
    use super::super::control::{ControlItem, ItemGuard, ReportGuard, ReportSlot, SendReport};

    let config = AgentConfig {
        rtt: crate::rtt::RttConfig {
            rttm_reply_rate: 1,
            ..crate::rtt::RttConfig::default()
        },
        ..AgentConfig::default()
    };
    let (mut sender, role) = receiver_with(config);
    sender.clock = sender_clock;
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    // Each backend call takes 400 ns on the sender's clock: a start read
    // after the call would show it.
    observer.set_send_hook(Box::new(move |_, datagrams| {
        SENDER_CLOCK.fetch_add(400, std::sync::atomic::Ordering::Relaxed);
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    let mut halves = vec![(EndpointId(1), Half::tx(tx))];
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    // A REQUEST submitted: its start is the clock before the call.
    let slot = Arc::new(ReportSlot::default());
    let request = Rttm {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        probe_id: 77,
        kind: RttmKind::Request,
    };
    let outgoing = |slot: &Arc<ReportSlot>| ControlItem::Outgoing {
        endpoint: EndpointId(1),
        destination: source,
        control: Control::Rttm(request),
        guard: Some(ItemGuard::Report(ReportGuard::take(slot))),
        seal: None,
    };
    observer.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    SENDER_CLOCK.store(500, std::sync::atomic::Ordering::Relaxed);
    role.to_sender.try_post(outgoing(&slot)).unwrap();
    let _ = sender.duty(&mut halves, 600).unwrap();
    assert_eq!(slot.collect(false), Some(SendReport::Submitted(500)));
    assert_eq!(slot.collect(false), None, "collected once");
    // One the kernel refused: not submitted.
    observer.push_send(SendResult::Error(
        karyos_io::sockets::ops::Errno::NETUNREACH,
    ));
    role.to_sender.try_post(outgoing(&slot)).unwrap();
    let _ = sender.duty(&mut halves, 700).unwrap();
    assert_eq!(slot.collect(false), Some(SendReport::NotSubmitted));
    // A result outside the backend's ABI: exposure unknown, reported
    // uncertain at the start read before the call (RC-6).
    observer.push_send(SendResult::OutOfAbi { proven: 0 });
    SENDER_CLOCK.store(750, std::sync::atomic::Ordering::Relaxed);
    role.to_sender.try_post(outgoing(&slot)).unwrap();
    let _ = sender.duty(&mut halves, 760).unwrap();
    assert_eq!(slot.collect(false), Some(SendReport::Uncertain(750)));
    // A REQUEST from no bound receiver is not answered.
    let incoming = |request: Rttm, seen| ControlItem::Incoming {
        endpoint: EndpointId(1),
        source,
        control: Control::Rttm(request),
        seen,
    };
    role.to_sender.try_post(incoming(request, 800)).unwrap();
    let _ = sender.duty(&mut halves, 800).unwrap();
    assert_eq!(sender.counters().rttm_unbound, 1);
    // Bound and confirmed: answered with its probe id and service delay.
    sender.sessions.add(publication(EndpointId(1))).unwrap();
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(EndpointId(1)).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    };
    // An earlier incarnation's binding from the same receiver, found first.
    let mut old = answer;
    old.identity.incarnation -= 1;
    sender.bind(EndpointId(1), source, &old, None, 899);
    sender.bind(EndpointId(1), source, &answer, None, 900);
    let (path, _log) = outbound(EndpointId(1), source);
    sender.publications.push(path);
    let status = StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: request.receiver,
        group_tag: 0,
        lanes: Lanes::new(&[LaneStatus {
            consumption: 0,
            window: 32_768,
        }])
        .unwrap(),
    };
    sender.status(EndpointId(1), source, &status, 901);
    let sent_before = seen.lock().unwrap().len();
    observer.push_send(SendResult::Sent {
        sent: 1,
        error: None,
    });
    SENDER_CLOCK.store(1_250, std::sync::atomic::Ordering::Relaxed);
    role.to_sender.try_post(incoming(request, 1_000)).unwrap();
    let _ = sender.duty(&mut halves, 1_200).unwrap();
    assert_eq!(sender.counters().rttm_replied, 1);
    let replies: Vec<_> = seen.lock().unwrap()[sent_before..]
        .iter()
        .filter_map(|bytes| match classify(bytes) {
            Ok(Datagram::Control(Control::Rttm(reply))) => Some(reply),
            _ => None,
        })
        .collect();
    assert_eq!(
        replies,
        [Rttm {
            kind: RttmKind::Reply {
                service_delay_ns: 250
            },
            ..request
        }]
    );
    // Another receiver id: a mismatch. Another incarnation or receiver
    // boot: no binding. None is answered.
    let mut stranger = request;
    stranger.receiver.receiver_id = 2;
    role.to_sender.try_post(incoming(stranger, 1_300)).unwrap();
    let mut other = request;
    other.identity.incarnation += 1;
    role.to_sender.try_post(incoming(other, 1_300)).unwrap();
    let mut rebooted = request;
    rebooted.receiver.receiver_boot_id = [7, 9];
    role.to_sender.try_post(incoming(rebooted, 1_300)).unwrap();
    let _ = sender.duty(&mut halves, 1_300).unwrap();
    assert_eq!(sender.counters().rttm_mismatch, 1);
    assert_eq!(sender.counters().rttm_unbound, 3);
    // Over the reply rate (1 per second here): dropped.
    role.to_sender.try_post(incoming(request, 1_400)).unwrap();
    let _ = sender.duty(&mut halves, 1_400).unwrap();
    assert_eq!(sender.counters().rttm_refused, 1);
    assert_eq!(sender.rttm_reply_drops(), (1, 0));
    assert_eq!(sender.counters().rttm_replied, 1);
}

/// The probe ids are restocked on the timer step: a long-lived path keeps
/// probing past its first pool, and each draw is counted.
#[test]
fn rttm_probe_ids_are_restocked() {
    let (sender, mut role) = receiver_with(AgentConfig::default());
    let (image, _) = installed_image();
    let (slot, key, identity) = (image.slot, image.key, image.identity);
    role.images.push(image);
    role.sessions
        .paths_mut()
        .bind_first(
            slot,
            identity,
            TermParams {
                term_length: 65_536,
                initial_term_id: 9,
                mtu: 1408,
            },
            key,
            Lanes::new(&[0]).unwrap(),
            0,
        )
        .unwrap();
    let interval = crate::rtt::RttConfig::default().rtt_probe_interval;
    let mut sent = 0;
    for cycle in 0..40u64 {
        sent += role.probe_paths(0, cycle * interval).unwrap();
        // The sender drops each: not submitted.
        while let Ok(Some(item)) = sender.from_receiver.try_take() {
            drop(item);
        }
    }
    assert_eq!(sent, 40);
    assert!(role.counters().rttm_id_draws >= 1);
    assert_eq!(role.images[0].rtt.counts().id_failures, 0);
}

/// An RTTM REQUEST reaches the sender only for an alias published on the
/// endpoint, stamped with when it was taken from the backend.
#[test]
fn rttm_requests_reach_the_sender_for_published_aliases() {
    use karyos_protocol::network::{Receiver, Rttm, RttmKind};

    use super::super::control::ControlItem;

    let (sender, mut role) = receiver_with(AgentConfig::default());
    let (events, _link) = event_ring();
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let request = Control::Rttm(Rttm {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        probe_id: 5,
        kind: RttmKind::Request,
    });
    intake(&mut role, &events, 3).control(source, request);
    assert_eq!(role.counters().not_published, 1);
    role.published.push((EndpointId(1), alias()));
    intake(&mut role, &events, 4).control(source, request);
    match sender.from_receiver.try_take() {
        Ok(Some(ControlItem::Incoming {
            endpoint,
            source: from,
            control,
            seen,
        })) => assert_eq!(
            (endpoint, from, control, seen),
            (EndpointId(1), source, request, 4)
        ),
        other => panic!("{other:?}"),
    }
    // A NAK for the published alias goes to the sender too.
    let nak = Control::Nak(karyos_protocol::network::Nak {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        range: karyos_protocol::network::NakRange {
            lane: karyos_protocol::frame::Lane::ZERO,
            length: 1056,
            start: 0,
        },
    });
    intake(&mut role, &events, 5).control(source, nak);
    assert!(matches!(
        sender.from_receiver.try_take(),
        Ok(Some(ControlItem::Incoming { control, .. })) if control == nak
    ));
}

/// The wired SM path never lowers a lane's reported consumption: after a
/// real SM, a lower sample (a required reader joining during a sample,
/// here a lowered published head) is clamped by the image's SM schedule
/// to the earlier report, which the sender would otherwise take for a
/// replay; a higher sample is reported as it is.
#[test]
fn an_sm_never_lowers_its_consumption() {
    use karyos_protocol::network::StatusMessage;

    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (sessions, _link) = event_ring();
    let (image, _) = installed_image();
    receiver.images.push(image);
    let sent = |receiver: &mut super::ReceiverRole, head, now| {
        let image = &mut receiver.images[0];
        assert!(
            image
                .owner
                .set_published_head(karyos_protocol::frame::Lane::ZERO, head)
        );
        image.evidence = now;
        receiver.image_timers(&sessions, now).unwrap();
        let Ok(Some(super::ControlItem::Outgoing {
            control: Control::Status(StatusMessage { lanes, .. }),
            ..
        })) = sender.from_receiver.try_take()
        else {
            panic!("no SM at {now}");
        };
        lanes.as_slice()[0].consumption
    };
    assert_eq!(sent(&mut receiver, 4096, 20_000_000), 4096);
    assert_eq!(sent(&mut receiver, 1024, 40_000_000), 4096);
    assert_eq!(sent(&mut receiver, 8192, 60_000_000), 8192);
}

/// A sender with reliable publications on endpoint 1 for `aliases`, each
/// answered and confirmed by receiver 1 at 10.0.0.9:5000 and holding
/// `frames` 1000-byte messages already sent, over a scripted socket that
/// records every datagram.
struct RepairRig {
    sender: super::SenderRole,
    role: super::ReceiverRole,
    halves: Vec<(EndpointId, super::super::Half<Scripted>)>,
    observer: karyos_io::sockets::scripted::ScriptedSocket,
    sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    /// The publishing sides, kept alive with the rig.
    _logs: Vec<super::super::data::testing::TestLog>,
}

const RECEIVER_SOURCE: ([u8; 4], u16) = ([10, 0, 0, 9], 5000);

impl RepairRig {
    fn new(config: AgentConfig, aliases: &[Alias], frames: u8) -> Self {
        use std::sync::{Arc, Mutex};

        use karyos_io::backend::InstanceId;
        use karyos_io::sockets::endpoint::SocketsEndpoint;
        use karyos_io::sockets::scripted::ScriptedSocket;
        use karyos_protocol::network::{LaneStatus, Receiver, SetupAnswer, StatusMessage};
        use karyos_sys::log_buffer::AppendOptions;

        let (mut sender, role) = super::roles(&config).unwrap();
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let sent = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&sent);
        observer.set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                record.lock().unwrap().push(datagram.to_vec());
            }
        }));
        let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
        let (tx, _rx) = endpoint.split().unwrap();
        let halves = vec![(EndpointId(1), super::super::Half::tx(tx))];
        let source = SocketAddr::from(RECEIVER_SOURCE);
        let (replies, _keep) =
            super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(8).unwrap());
        let mut logs = Vec::new();
        for alias in aliases {
            let publication = Publication {
                alias: *alias,
                ..publication(EndpointId(1))
            };
            let (path, mut log) = super::super::data::testing::outbound(
                EndpointId(1),
                *alias,
                source,
                publication.term,
                1,
                true,
            );
            let command = AgentCommand::<Os>::AddPublication {
                reply: replies.reserve().unwrap(),
                publication,
                outbound: path,
                guard: None,
                roles: None,
            };
            assert!(matches!(
                sender.command(command),
                Some((_, AgentEvent::PublicationAdded { .. }))
            ));
            let answer = SetupAnswer {
                alias: *alias,
                identity: identity(),
                term: publication.term,
                challenge: ChallengeBlock {
                    receiver_boot_id: [7, 8],
                    nonce: [9, 9],
                },
                joins: Lanes::new(&[0]).unwrap(),
            };
            sender.bind(EndpointId(1), source, &answer, None, 0);
            let status = StatusMessage {
                alias: *alias,
                identity: identity(),
                receiver: Receiver {
                    receiver_boot_id: [7, 8],
                    receiver_id: 1,
                },
                group_tag: 0,
                lanes: Lanes::new(&[LaneStatus {
                    consumption: 0,
                    window: 32_768,
                }])
                .unwrap(),
            };
            sender.status(EndpointId(1), source, &status, 1);
            assert!(sender.sessions.is_established(EndpointId(1), *alias));
            for i in 0..frames {
                let _ = log.publications[0]
                    .append(&[i; 1000], AppendOptions::default())
                    .unwrap();
            }
            logs.push(log);
        }
        let rig = Self {
            sender,
            role,
            halves,
            observer,
            sent,
            _logs: logs,
        };
        rig.script(usize::from(frames) * aliases.len());
        let mut rig = rig;
        rig.cycle(2);
        assert_eq!(
            rig.datagrams().len(),
            usize::from(frames) * aliases.len(),
            "first sends"
        );
        rig
    }

    fn script(&self, count: usize) {
        for _ in 0..count {
            self.observer
                .push_send(karyos_io::sockets::ops::SendResult::Sent {
                    sent: 1,
                    error: None,
                });
        }
    }

    fn cycle(&mut self, now: u64) {
        let _ = self.sender.duty(&mut self.halves, now).unwrap();
    }

    fn datagrams(&self) -> Vec<Vec<u8>> {
        self.sent.lock().unwrap().clone()
    }

    /// A NAK of receiver 1 for `alias` from `source`, handed over by the
    /// receiver.
    fn nak(&self, alias: Alias, source: SocketAddr, start: u64, length: u32) {
        use karyos_protocol::frame::Lane;
        use karyos_protocol::network::{Nak, NakRange, Receiver};

        let nak = Nak {
            alias,
            identity: identity(),
            receiver: Receiver {
                receiver_boot_id: [7, 8],
                receiver_id: 1,
            },
            range: NakRange {
                lane: Lane::ZERO,
                length,
                start,
            },
        };
        self.role
            .to_sender
            .try_post(super::ControlItem::Incoming {
                endpoint: EndpointId(1),
                source,
                control: Control::Nak(nak),
                seen: 0,
            })
            .unwrap();
    }
}

/// The aligned length of one 1000-byte message's frame.
const FRAME: u64 = 1056;

/// A bound receiver's NAK is admitted in the control step and repaired in
/// the same cycle, before first sends; a NAK from another source naming
/// that receiver is dropped; admission's and step 8's ERRs go to the
/// receiver's bound source.
#[test]
fn naks_are_repaired_and_answered() {
    use karyos_protocol::network::{Datagram, NakReplyReason, classify};

    let mut rig = RepairRig::new(AgentConfig::default(), &[alias()], 4);
    let first = rig.datagrams();
    let source = SocketAddr::from(RECEIVER_SOURCE);
    rig.nak(alias(), source, FRAME, 1056);
    rig.nak(alias(), "10.0.0.66:5000".parse().unwrap(), 0, 1056);
    rig.script(1);
    rig.cycle(3);
    let counters = rig.sender.counters();
    assert_eq!(
        (counters.naks, counters.nak_unbound, counters.repairs),
        (1, 1, 1)
    );
    assert_eq!(rig.datagrams().last(), first.get(1));
    // Beyond what was sent: admission's RANGE_INVALID, to the source.
    rig.nak(alias(), source, 4 * FRAME, 1056);
    // Not a frame boundary: step 8's RANGE_INVALID, to the bound source.
    rig.nak(alias(), source, 2 * FRAME + 32, 1024);
    rig.script(2);
    rig.cycle(4);
    let replies: Vec<_> = rig
        .datagrams()
        .iter()
        .filter_map(|bytes| match classify(bytes) {
            Ok(Datagram::Control(Control::NakReply(reply))) => Some(reply),
            _ => None,
        })
        .collect();
    assert_eq!(replies.len(), 2, "{replies:?}");
    assert!(
        replies
            .iter()
            .all(|reply| reply.reason == NakReplyReason::RangeInvalid)
    );
    assert_eq!(
        (replies[0].range.start, replies[1].range.start),
        (4 * FRAME, 2 * FRAME + 32)
    );
    assert_eq!(rig.sender.counters().nak_replies, 2);
}

/// Step 8 ERRs go to the requester's binding as it is when they are sent:
/// a binding that moved to another receiver id, or expired, since the
/// NAK's admission gets none, and the ERR counts `nak_replies_unbound`.
#[test]
fn a_step_8_err_needs_its_binding_at_the_send() {
    use karyos_protocol::network::{Datagram, classify};

    let replies = |rig: &RepairRig| {
        rig.datagrams()
            .iter()
            .filter(|bytes| matches!(classify(bytes), Ok(Datagram::Control(Control::NakReply(_)))))
            .count()
    };
    for change in ["receiver id", "expiry"] {
        let mut rig = RepairRig::new(AgentConfig::default(), &[alias()], 4);
        let source = SocketAddr::from(RECEIVER_SOURCE);
        // Admitted with no repair budget: the job waits for step 8.
        let budget = rig.sender.repair.budget;
        rig.sender.repair.budget.loads = 0;
        rig.nak(alias(), source, 2 * FRAME + 32, 1024);
        rig.cycle(3);
        assert_eq!(rig.sender.counters().naks, 1, "{change}");
        match change {
            "receiver id" => rig.sender.bindings[0].receiver_id = Some(2),
            _ => {
                let _ = rig.sender.bindings.swap_remove(0);
            }
        }
        rig.sender.repair.budget = budget;
        rig.script(1);
        rig.cycle(4);
        let counters = rig.sender.counters();
        assert_eq!(
            (counters.nak_replies, counters.nak_replies_unbound),
            (0, 1),
            "{change}"
        );
        assert_eq!(replies(&rig), 0, "{change}");
    }
}

/// #301 review P2: an established guarded publication whose endpoint has
/// no TX half this cycle (it is being reset) still applies a guard close,
/// so the close acknowledgement does not wait for the reset.
#[test]
fn a_guard_close_applies_without_a_tx_half() {
    use std::sync::Arc;

    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let mut rig = RepairRig::new(AgentConfig::default(), &[alias()], 2);
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let cell = Arc::new(AppliedEpoch::new());
    rig.sender.publications[0]
        .guard(
            super::super::data::GuardSpec {
                lease: None,
                handoff_bound: 0,
                word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
                cell: Arc::clone(&cell),
                epoch: 2,
                empty_since: None,
                rate: None,
                reserve: None,
                policy: None,
                frontier: Default::default(),
            },
            0,
        )
        .unwrap();
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let mut halves = std::mem::take(&mut rig.halves);
    halves.retain(|(_, half)| !matches!(half, super::super::Half::Tx(_)));
    let _ = rig.sender.duty(&mut halves, 3).unwrap();
    assert_eq!(cell.try_read().unwrap().epoch, 3);
}

/// At most `naks_per_cycle` NAKs reach admission in a cycle; the rest are
/// dropped and counted.
#[test]
fn naks_per_cycle_are_bounded() {
    let mut config = AgentConfig::default();
    config.repair.naks_per_cycle = 2;
    let mut rig = RepairRig::new(config, &[alias()], 4);
    let source = SocketAddr::from(RECEIVER_SOURCE);
    for at in 0..3 {
        rig.nak(alias(), source, at * FRAME, 1056);
    }
    rig.script(3);
    rig.cycle(3);
    let counters = rig.sender.counters();
    assert_eq!((counters.naks, counters.nak_cycle_budget), (2, 1));
    // A new cycle admits again.
    rig.nak(alias(), source, 3 * FRAME, 1056);
    rig.script(1);
    rig.cycle(4);
    assert_eq!(rig.sender.counters().naks, 3);
}

/// RP-11's admission order (rp-w6): the binding check comes before the
/// cycle's NAK budget, so a NAK from no bound receiver is counted unbound
/// even once the budget is spent, and spends none of it.
#[test]
fn an_unbound_nak_is_counted_before_the_budget() {
    let mut config = AgentConfig::default();
    config.repair.naks_per_cycle = 1;
    let mut rig = RepairRig::new(config, &[alias()], 4);
    let source = SocketAddr::from(RECEIVER_SOURCE);
    let stranger = SocketAddr::from(([127, 0, 0, 9], 4_999));
    rig.nak(alias(), source, 0, 1056);
    rig.nak(alias(), stranger, FRAME, 1056);
    rig.nak(alias(), source, FRAME, 1056);
    rig.script(2);
    rig.cycle(3);
    let counters = rig.sender.counters();
    assert_eq!(
        (
            counters.naks,
            counters.nak_unbound,
            counters.nak_cycle_budget
        ),
        (1, 1, 1),
        "{counters:?}"
    );
}

/// Repair runs the publications in turn from a cursor that moves every
/// cycle, within one budget per cycle: with room for one frame a cycle,
/// two publications with two-frame jobs alternate.
#[test]
fn repairs_take_turns_across_publications() {
    use karyos_protocol::network::{Datagram, classify};

    let mut config = AgentConfig::default();
    config.repair.budget.bytes = FRAME;
    let other = Alias {
        session_id: 7,
        stream_id: 6,
    };
    let mut rig = RepairRig::new(config, &[alias(), other], 2);
    let before = rig.datagrams().len();
    let source = SocketAddr::from(RECEIVER_SOURCE);
    rig.nak(alias(), source, 0, 2 * 1056);
    rig.nak(other, source, 0, 2 * 1056);
    for now in 3..7 {
        rig.script(1);
        rig.cycle(now);
    }
    let sessions: Vec<i32> = rig.datagrams()[before..]
        .iter()
        .filter_map(|bytes| match classify(bytes) {
            Ok(Datagram::DataBatch(data)) => Some(data.alias().session_id),
            _ => None,
        })
        .collect();
    assert_eq!(sessions.len(), 4);
    assert_ne!(sessions[0], sessions[1], "{sessions:?}");
    assert_ne!(sessions[1], sessions[2], "{sessions:?}");
    assert_eq!(rig.sender.counters().repairs, 4);
}

/// #275 review P2: a SOLICIT the RSP_SETUP limits refuse leaves no entry,
/// so the next DATA for the key asks again once the rate refills, instead
/// of waiting out an entry that was never sent and its holdoff.
#[test]
fn a_rate_limited_solicit_leaves_no_entry() {
    let config = AgentConfig {
        rsp_setup_per_destination: 1,
        ..AgentConfig::default()
    };
    let (sender, mut receiver) = super::roles(&config).unwrap();
    let (sessions, _link) = event_ring();
    receiver
        .subscriptions
        .push((EndpointId(1), 6, 1 << 20, true, false));
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let other = Alias {
        session_id: 50,
        stream_id: 6,
    };
    let sent = || {
        let mut count = 0;
        while let Ok(Some(_)) = sender.from_receiver.try_take() {
            count += 1;
        }
        count
    };
    let bytes = [0u8; 32];
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 1);
    assert_eq!(sent(), 1);
    // The destination's rate is spent: refused, and withdrawn.
    for at in 2..5 {
        receiver.inject_data(&sessions, EndpointId(1), source, other, &bytes, at);
    }
    assert_eq!(sent(), 0);
    // The rates are checked before any entry: nothing was created, so
    // nothing was withdrawn (ACS 15956).
    let counters = receiver.session_counters();
    assert_eq!((counters.solicits, counters.solicits_withdrawn), (1, 0));
    assert_eq!(receiver.counters().rsp_setup_rate_limited, 3);
    // A second later the rate has refilled: the key is solicited.
    receiver.inject_data(
        &sessions,
        EndpointId(1),
        source,
        other,
        &bytes,
        1_000_000_002,
    );
    assert_eq!(sent(), 1);
    let counters = receiver.session_counters();
    assert_eq!((counters.solicits, counters.solicits_withdrawn), (2, 0));
}

/// The open SOLICIT of a removed subscription ends with it (karyos#1776):
/// nothing is retried. A new subscription asks at once.
#[test]
fn a_removed_subscription_ends_its_solicit() {
    use super::super::AgentCommand;

    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (sessions, _link) = event_ring();
    let subscription = (EndpointId(1), 6, 1 << 20, true, false);
    receiver.subscriptions.push(subscription);
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let sent = || {
        let mut count = 0;
        while let Ok(Some(_)) = sender.from_receiver.try_take() {
            count += 1;
        }
        count
    };
    let bytes = [0u8; 32];
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 1);
    assert_eq!(sent(), 1);
    let (replies, _keep) =
        super::super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let _ = receiver.command(AgentCommand::<Os>::RemoveSubscription {
        reply: replies.reserve().unwrap(),
        endpoint: EndpointId(1),
        stream_id: 6,
    });
    for at in 1..8 {
        assert_eq!(receiver.retry_solicits(&sessions, at * 500_000_000), 0);
    }
    assert_eq!(sent(), 0);
    receiver.subscriptions.push(subscription);
    receiver.inject_data(
        &sessions,
        EndpointId(1),
        source,
        alias(),
        &bytes,
        4_000_000_000,
    );
    assert_eq!(sent(), 1);
}

/// Mutants of the #275 review: DATA solicits only on a subscribed stream
/// and from an answerable source (no entry at all otherwise), and a
/// solicited answer cannot size an image above the subscription's term
/// bound.
#[test]
fn solicits_need_a_subscription_an_answerable_source_and_a_term_bound() {
    use karyos_protocol::network::SetupAnswer;

    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (sessions, _link) = event_ring();
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let bytes = [0u8; 32];
    // Not subscribed: nothing.
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 1);
    assert!(sender.from_receiver.try_take().unwrap().is_none());
    receiver
        .subscriptions
        .push((EndpointId(1), 6, 65_536, true, false));
    // A group source cannot be answered: no entry is created.
    let group: SocketAddr = "239.1.1.1:5000".parse().unwrap();
    receiver.inject_data(&sessions, EndpointId(1), group, alias(), &bytes, 2);
    let counters = receiver.session_counters();
    assert_eq!((counters.solicits, counters.solicits_withdrawn), (0, 0));
    assert_eq!(receiver.counters().unanswerable_source, 1);
    // Subscribed and answerable: one SOLICIT.
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 3);
    let Ok(Some(super::ControlItem::Outgoing {
        control: Control::Solicit(solicit),
        ..
    })) = sender.from_receiver.try_take()
    else {
        panic!("no SOLICIT");
    };
    assert_eq!(receiver.session_counters().solicits, 1);
    // Its answer names a term above the subscription's bound: dropped,
    // no image.
    let answer = SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: TermParams {
            term_length: 1 << 20,
            initial_term_id: 9,
            mtu: 1408,
        },
        challenge: solicit.challenge,
        joins: Lanes::new(&[0]).unwrap(),
    };
    receiver.inject_control(
        &sessions,
        EndpointId(1),
        source,
        Control::SetupAnswer(answer),
        4,
    );
    assert_eq!(receiver.counters().term_too_large, 1);
    assert_eq!(receiver.counters().create_image, 0);
}

/// ACS 15956: the per-driver total is checked before any entry too: a
/// second source over `rsp_setup_rate` creates nothing.
#[test]
fn the_total_rsp_rate_is_checked_before_any_entry() {
    let config = AgentConfig {
        rsp_setup_rate: 1,
        ..AgentConfig::default()
    };
    let (sender, mut receiver) = super::roles(&config).unwrap();
    let (sessions, _link) = event_ring();
    receiver
        .subscriptions
        .push((EndpointId(1), 6, 1 << 20, true, false));
    let bytes = [0u8; 32];
    let first: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let second: SocketAddr = "10.0.0.10:5000".parse().unwrap();
    receiver.inject_data(&sessions, EndpointId(1), first, alias(), &bytes, 1);
    receiver.inject_data(&sessions, EndpointId(1), second, alias(), &bytes, 2);
    let mut sent = 0;
    while let Ok(Some(_)) = sender.from_receiver.try_take() {
        sent += 1;
    }
    assert_eq!(sent, 1);
    let counters = receiver.session_counters();
    assert_eq!((counters.solicits, counters.solicits_withdrawn), (1, 0));
    assert_eq!(receiver.counters().rsp_setup_total_limited, 1);
}

/// ACS 15933: a confirmed binding keeps a publication established even
/// with no membership attached; once the binding expires, the publication
/// is disconnected and announces again.
#[test]
fn a_confirmed_binding_keeps_the_publication_established() {
    let mut sender = sm_sender();
    let endpoint = EndpointId(1);
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(endpoint, receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(endpoint, receiver, &sm_status([7, 8], 0), 1);
    assert!(sender.sessions.is_established(endpoint, alias()));
    let mut halves: [(EndpointId, super::Half<Os>); 0] = [];
    sender.duty(&mut halves, 2).unwrap();
    assert!(sender.sessions.is_established(endpoint, alias()));
    assert_eq!(sender.session_counters().reannounced, 0);
    // Past `image_liveness_timeout` with no SM: the binding expires.
    sender
        .duty(
            &mut halves,
            1 + AgentConfig::default().image_liveness_timeout,
        )
        .unwrap();
    assert!(!sender.sessions.is_established(endpoint, alias()));
    assert_eq!(sender.session_counters().reannounced, 1);
}

/// Commits a DATA frame of `payload` bytes at `offset` of the first term
/// into `image`'s lane 0.
fn commit_frame(
    image: &mut super::Installed,
    params: &karyos_sys::receive::ImageParams,
    offset: u32,
    payload: usize,
) {
    use karyos_protocol::frame::{Flags, FrameType, Lane, Word0};
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let length = 32 + payload;
    let mut bytes = vec![0u8; length];
    let word0 = Word0::new(
        i32::try_from(length).unwrap(),
        Flags::new(true, true, false, false, Lane::ZERO),
        FrameType::Data,
    );
    bytes[..8].copy_from_slice(&word0.pack().to_le_bytes());
    bytes[8..12].copy_from_slice(&offset.to_le_bytes());
    bytes[12..16].copy_from_slice(&5i32.to_le_bytes());
    bytes[16..20].copy_from_slice(&6i32.to_le_bytes());
    bytes[20..24].copy_from_slice(&9u32.to_le_bytes());
    let datagram = ValidatedDatagram::parse(&bytes, params).unwrap();
    for item in datagram.items() {
        let Item::Frame(frame) = item else {
            panic!("not a frame");
        };
        assert!(matches!(
            image.owner.receive(&frame),
            Ok(karyos_sys::log_buffer::Received::Committed { .. })
        ));
    }
}

/// The receiver with `image` installed alone, and the sender whose ring
/// its NAKs reach.
fn repairing(image: super::Installed) -> (super::SenderRole, super::ReceiverRole) {
    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    receiver.images.push(image);
    (sender, receiver)
}

/// Takes the sender's next NAK and reports it submitted at `start`, as
/// the sender's control path does.
fn submit_nak(sender: &super::SenderRole, start: u64) -> karyos_protocol::network::Nak {
    let Ok(Some(super::ControlItem::Outgoing {
        control: Control::Nak(nak),
        guard: Some(super::ItemGuard::Report(mut guard)),
        ..
    })) = sender.from_receiver.try_take()
    else {
        panic!("no NAK");
    };
    guard.sending(start);
    guard.submitted();
    nak
}

/// Phase 6 wiring, RC-9 with `on_unrecoverable = skip`: RANGE_UNAVAILABLE
/// with a floor inside a NAKed hole that late data split makes the whole
/// NAKed range unrecoverable. The first part is sealed at the reply; the
/// part past the floor, found by the next observation inside the span, is
/// sealed then. No hole remains.
#[test]
fn a_split_hole_past_the_floor_is_sealed_whole() {
    use karyos_protocol::frame::Lane;
    use karyos_protocol::network::{NakReply, NakReplyReason};
    use karyos_sys::log_buffer::{SkipConfig, Unrecoverable};

    let (mut image, params) = installed_image_with(SkipConfig {
        on_unrecoverable: Unrecoverable::Skip,
        ..SkipConfig::reliable()
    });
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (sender, mut receiver) = repairing(image);
    receiver.repair(0, 1).unwrap();
    let nak = submit_nak(&sender, 1);
    assert_eq!((nak.range.start, nak.range.length), (64, 1024));
    receiver.repair(0, 2).unwrap();
    // Late original data splits the hole: [64, 320) and [576, 1088).
    commit_frame(&mut receiver.images[0], &params, 320, 224);
    receiver.repair(0, 3).unwrap();
    let reply = NakReply::answering(
        &nak,
        NakReplyReason::RangeUnavailable {
            lowest_retained: 400,
        },
    );
    let image = &mut receiver.images[0];
    let crate::repair::loss::ReplyOutcome::Unrecoverable {
        hole,
        lowest_retained,
        ..
    } = image.loss.reply(&reply, 1 << 20)
    else {
        panic!("not unrecoverable");
    };
    super::unrecoverable(
        image,
        &mut receiver.counters,
        &mut receiver.trace,
        Lane::ZERO,
        hole,
        lowest_retained,
        4,
    );
    receiver.repair(0, 5).unwrap();
    assert_eq!(
        receiver.images[0].owner.first_hole(Lane::ZERO).unwrap(),
        None
    );
    assert_eq!(receiver.counters().gaps_sealed, 2);
    assert!(receiver.images[0].closing.is_none());
}

/// Phase 6 wiring: a lane's NAK stays one in the ring: while its report
/// is not settled (the sender has not taken it), no other is posted.
#[test]
fn one_nak_per_lane_waits_in_the_ring() {
    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (_sender, mut receiver) = repairing(image);
    for now in [1, 10_000_000, 20_000_000, 2_000_000_000] {
        receiver.repair(0, now).unwrap();
    }
    assert_eq!(receiver.counters().naks, 1);
}

/// Phase 6 wiring: with the control ring full, a due NAK is counted and
/// reported not submitted; it stays due.
#[test]
fn a_full_ring_reports_the_nak_not_submitted() {
    use karyos_protocol::frame::Lane;

    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (_sender, mut receiver) = repairing(image);
    let filler = || super::ControlItem::Outgoing {
        endpoint: EndpointId(1),
        destination: "10.0.0.9:5000".parse().unwrap(),
        control: Control::SetupAnnounce(karyos_protocol::network::SetupAnnounce {
            alias: alias(),
            identity: identity(),
            term: publication(EndpointId(1)).term,
            lane_count: 1,
        }),
        guard: None,
        seal: None,
    };
    while receiver.to_sender.try_post(filler()).is_ok() {}
    receiver.repair(0, 1).unwrap();
    let counters = receiver.counters();
    assert_eq!((counters.naks, counters.ring_full_nak), (0, 1));
    let loss = receiver.images[0].loss.counters();
    assert_eq!(loss.not_submitted, 1);
    assert!(receiver.images[0].loss.due(Lane::ZERO, 2).is_some());
}

/// Phase 6 wiring, RC-6: an uncertain NAK counts as submitted at its
/// start (its retry waits one RTT); a second while it is unresolved is a
/// route fault, and the image's NAKs stop.
#[test]
fn uncertain_naks_are_bounded_per_image() {
    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (sender, mut receiver) = repairing(image);
    let take = |sender: &super::SenderRole| {
        let Ok(Some(super::ControlItem::Outgoing {
            guard: Some(super::ItemGuard::Report(mut guard)),
            ..
        })) = sender.from_receiver.try_take()
        else {
            panic!("no NAK");
        };
        guard.sending(1);
        guard.uncertain();
    };
    receiver.repair(0, 1).unwrap();
    take(&sender);
    receiver.repair(0, 2).unwrap();
    let loss = receiver.images[0].loss.counters();
    assert_eq!((loss.uncertain, loss.submitted), (1, 1));
    // Its retry, one RTT later, is uncertain too: a route fault.
    let rtt = crate::rtt::RttConfig::default().rtt_initial;
    receiver.repair(0, 2 + rtt).unwrap();
    take(&sender);
    receiver.repair(0, 3 + rtt).unwrap();
    assert_eq!(receiver.counters().nak_route_faults, 1);
    let naks = receiver.counters().naks;
    receiver.repair(0, 10 * rtt).unwrap();
    assert_eq!(receiver.counters().naks, naks);
}

/// #284 review P3: a NAK the sender did not submit is due again at once.
#[test]
fn a_nak_not_submitted_is_due_again() {
    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (sender, mut receiver) = repairing(image);
    receiver.repair(0, 1).unwrap();
    // The sender drops it unsubmitted: its guard reports NotSubmitted.
    drop(sender.from_receiver.try_take().unwrap());
    receiver.repair(0, 2).unwrap();
    assert_eq!(receiver.counters().naks, 2);
    assert_eq!(receiver.images[0].loss.counters().not_submitted, 1);
}

/// #284 review P3: on a reliable image under `skip`, the skip policy's
/// duty seals the holes left below an unrecoverable range that its reply
/// could not seal in one call (at most a few per call).
#[test]
fn the_skip_duty_seals_what_one_reply_could_not() {
    use karyos_protocol::frame::Lane;
    use karyos_sys::log_buffer::{SkipConfig, Unrecoverable};

    let (mut image, params) = installed_image_with(SkipConfig {
        on_unrecoverable: Unrecoverable::Skip,
        ..SkipConfig::reliable()
    });
    // Ten 64-byte holes, each after a 64-byte frame.
    for k in 0..11u32 {
        commit_frame(&mut image, &params, 128 * k, 32);
    }
    let (_sender, mut receiver) = repairing(image);
    let hole = crate::repair::loss::Hole {
        start: 64,
        length: 64,
    };
    super::unrecoverable(
        &mut receiver.images[0],
        &mut receiver.counters,
        &mut receiver.trace,
        Lane::ZERO,
        hole,
        2048,
        1,
    );
    let sealed = receiver.counters().gaps_sealed;
    assert!(sealed < 10, "one call sealed {sealed}");
    receiver.repair(0, 2).unwrap();
    assert_eq!(receiver.counters().gaps_sealed, 10);
    assert_eq!(
        receiver.images[0].owner.first_hole(Lane::ZERO).unwrap(),
        None
    );
}

/// #284 review P3: a covered hole ends a tail wait, so a later tail waits
/// its RTT afresh instead of NAKing at once.
#[test]
fn a_covered_hole_restarts_the_tail_wait() {
    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    image.heartbeat_marks[0] = Some(4096);
    let (sender, mut receiver) = repairing(image);
    let rtt = crate::rtt::RttConfig::default().rtt_initial;
    // The tail is seen at 1: it waits one RTT.
    receiver.repair(0, 1).unwrap();
    assert_eq!(receiver.counters().naks, 0);
    // A frame further on leaves a covered hole [64, 1024): it is NAKed.
    commit_frame(&mut receiver.images[0], &params, 1024, 32);
    receiver.repair(0, 2).unwrap();
    assert_eq!(receiver.counters().naks, 1);
    drop(sender.from_receiver.try_take().unwrap());
    // The hole fills; the tail is back, and waits one RTT from now.
    commit_frame(&mut receiver.images[0], &params, 64, 928);
    receiver.repair(0, 1 + rtt).unwrap();
    assert_eq!(receiver.counters().naks, 1);
    receiver.repair(0, 1 + 2 * rtt).unwrap();
    assert_eq!(receiver.counters().naks, 2);
}

/// #284 review P3: NAK retries reach the receiver's counters, where a
/// reliable image whose sender never repairs is visible.
#[test]
fn nak_retries_are_counted_by_the_receiver() {
    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (sender, mut receiver) = repairing(image);
    let rtt = crate::rtt::RttConfig::default().rtt_initial;
    receiver.repair(0, 1).unwrap();
    submit_nak(&sender, 1);
    receiver.repair(0, 2).unwrap();
    assert_eq!(receiver.counters().nak_retries, 0);
    receiver.repair(0, 1 + rtt).unwrap();
    submit_nak(&sender, 1 + rtt);
    receiver.repair(0, 2 + rtt).unwrap();
    assert_eq!(receiver.counters().nak_retries, 1);
}

/// #284 review P2-2: a route fault asks for the endpoint's reset at once,
/// then once per `RESET_REQUEST_CYCLES` while it holds; the reset's new
/// epoch resolves it, and a later fault asks again at once.
#[test]
fn a_route_fault_asks_for_a_reset_at_its_cadence() {
    use super::super::data::RESET_REQUEST_CYCLES;
    use karyos_io::backend::BackendEpoch;

    let (mut image, params) = installed_image();
    commit_frame(&mut image, &params, 0, 32);
    commit_frame(&mut image, &params, 1088, 32);
    let (_sender, mut receiver) = repairing(image);
    receiver.repair(0, 1).unwrap();
    let nak = receiver.posted_naks()[0];
    let slot = receiver.images[0].slot;
    let local = "127.0.0.1:5000".parse().unwrap();
    receiver.rx_epoch(EndpointId(1), BackendEpoch::FIRST, local);
    receiver.fault_naks(slot, &nak);
    let mut asked = Vec::new();
    let mut ask = |receiver: &mut super::ReceiverRole, cycle| {
        receiver.cycle = cycle;
        receiver.request_resets(|endpoint, _| {
            asked.push((cycle, endpoint));
            true
        });
    };
    ask(&mut receiver, 10);
    ask(&mut receiver, 10 + RESET_REQUEST_CYCLES - 1);
    ask(&mut receiver, 10 + RESET_REQUEST_CYCLES);
    assert_eq!(
        asked,
        [
            (10, EndpointId(1)),
            (10 + RESET_REQUEST_CYCLES, EndpointId(1))
        ]
    );
    // The reset: a new epoch of the endpoint's RX half resolves the fault.
    receiver.rx_epoch(EndpointId(1), BackendEpoch::FIRST, local);
    assert!(receiver.images[0].loss.is_faulted());
    let epoch = |number| BackendEpoch::new(std::num::NonZeroU32::new(number).unwrap());
    receiver.rx_epoch(EndpointId(1), epoch(2), local);
    assert!(!receiver.images[0].loss.is_faulted());
    // So does the next one when the endpoint lost its entry meanwhile.
    receiver.fault_naks(slot, &nak);
    receiver.rx_epochs.clear();
    receiver.rx_epoch(EndpointId(1), epoch(3), local);
    assert!(!receiver.images[0].loss.is_faulted());
    // A later fault asks again at once.
    receiver.fault_naks(slot, &nak);
    let mut later = Vec::new();
    receiver.cycle = 11 + RESET_REQUEST_CYCLES;
    receiver.request_resets(|endpoint, _| {
        later.push(endpoint);
        true
    });
    assert_eq!(later, [EndpointId(1)]);
    assert_eq!(receiver.counters().reset_requests, 3);
}

/// rp-w3, RP-7 helpers: `image` with two path routes and a copy slot per
/// path on its one lane, its lane 0 hole observed and its NAK due.
fn two_route_image() -> (super::Installed, karyos_protocol::network::Nak) {
    use std::sync::Arc;

    use karyos_protocol::frame::Lane;

    let (mut image, _) = installed_image();
    image.routes = vec![super::CopyRoute::default(); 2];
    image.copies = (0..2)
        .map(|_| super::PendingNak {
            slot: Arc::new(super::ReportSlot::default()),
            pending: None,
        })
        .collect();
    let hole = crate::repair::loss::Hole {
        start: 0,
        length: 64,
    };
    let _ = image.loss.observe(Lane::ZERO, Some(hole), 0);
    let nak = image.loss.due(Lane::ZERO, 0).unwrap();
    (image, nak)
}

/// Reports `outcome` for the copy of lane 0 on `path`, started at `start`.
fn report_copy(
    image: &mut super::Installed,
    path: usize,
    nak: karyos_protocol::network::Nak,
    start: u64,
    submitted: bool,
) {
    let copy = &mut image.copies[path];
    let mut guard = super::ReportGuard::take(&copy.slot);
    guard.sending(start);
    if submitted {
        guard.submitted();
    } else {
        guard.uncertain();
    }
    copy.pending = Some(nak);
}

/// rp-w3, RP-7: a NAK's copies on several paths anchor it once, at the
/// first copy submitted; a later copy's report records nothing more.
#[test]
fn nak_copies_anchor_their_nak_once() {
    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    report_copy(&mut image, 1, nak, 10, true);
    super::settle_copies(&mut image, &mut counters, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    report_copy(&mut image, 0, nak, 20, true);
    super::settle_copies(&mut image, &mut counters, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    assert_eq!(image.loss.counters().retries, 0);
}

/// rp-w3, RC-6 per route: an uncertain copy on one route anchors the NAK
/// (counted as submitted at its start) and faults nothing; a second
/// uncertain copy on the same route while the first is unresolved faults
/// that route only, never the image's own.
#[test]
fn an_uncertain_copy_faults_only_its_route() {
    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    report_copy(&mut image, 1, nak, 10, false);
    super::settle_copies(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    assert!(!image.routes[1].faulted);
    report_copy(&mut image, 1, nak, 20, false);
    super::settle_copies(&mut image, &mut counters, 0);
    assert!(image.routes[1].faulted);
    assert!(!image.routes[0].faulted);
    assert_eq!(counters.nak_route_faults, 1);
    assert!(!image.loss.is_faulted());
}

/// A guarded publication with no receiver yet is not served, but its
/// sender still applies a guard close each cycle, so the close
/// acknowledgement does not wait on it.
#[test]
fn an_unestablished_guarded_publication_applies_a_close() {
    use std::sync::Arc;

    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let (mut sender, _role) = receiver_with(AgentConfig::default());
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let cell = Arc::new(AppliedEpoch::new());
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let (path, _log) = outbound(EndpointId(1), "10.0.0.9:5000".parse().unwrap());
    let command = AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: Some(super::super::data::GuardSpec {
            lease: None,
            handoff_bound: 0,
            word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
            cell: Arc::clone(&cell),
            epoch: 2,
            empty_since: None,
            rate: None,
            reserve: None,
            policy: None,
            frontier: Default::default(),
        }),
        roles: None,
    };
    assert!(matches!(
        sender.command(command),
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    let _ = sender.duty::<Os>(&mut [], 1).unwrap();
    assert_eq!(cell.try_read().unwrap().epoch, 3);
}

/// MC-1: a publication's configured roles reach its membership: its
/// strategy, and a required receiver that has not joined holds admission
/// (NotJoined) where the same publication without roles is open; roles the
/// membership cannot hold (a zero id) refuse the publication.
#[test]
fn a_publication_takes_its_configured_roles() {
    use crate::membership::{Admission, PublicationRoles, Strategy};

    let add = |roles: Option<PublicationRoles>| {
        let (mut sender, _role) = receiver_with(AgentConfig::default());
        let (replies, _keep) =
            super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
        let (path, _log) = outbound(EndpointId(1), "10.0.0.9:5000".parse().unwrap());
        let event = sender
            .command(AgentCommand::<Os>::AddPublication {
                reply: replies.reserve().unwrap(),
                publication: publication(EndpointId(1)),
                outbound: path,
                guard: None,
                roles: roles.map(Box::new),
            })
            .map(|(_, event)| event);
        let membership = sender
            .membership_of(alias())
            .map(|membership| (membership.config().strategy, membership.admission(1)));
        (event, membership)
    };
    let (event, membership) = add(Some(PublicationRoles {
        strategy: Strategy::Max,
        required: vec![7],
        tags: vec![(9, 3)],
    }));
    assert!(
        matches!(event, Some(AgentEvent::PublicationAdded { .. })),
        "{event:?}"
    );
    assert_eq!(membership, Some((Strategy::Max, Admission::NotJoined)));
    let (_, membership) = add(None);
    assert_eq!(membership, Some((Strategy::Min, Admission::Open)));
    let (event, membership) = add(Some(PublicationRoles {
        strategy: Strategy::Min,
        required: vec![0],
        tags: Vec::new(),
    }));
    assert!(
        matches!(event, Some(AgentEvent::PublicationRefused { .. })),
        "{event:?}"
    );
    assert_eq!(membership, None);
    // The table bounds the roles: 64 entries (its default size) fit, 65
    // do not, for the required set and for the tags alike.
    for (count, added) in [(64u64, true), (65, false)] {
        for tagged in [false, true] {
            let ids: Vec<u64> = (1..=count).collect();
            let roles = if tagged {
                PublicationRoles {
                    strategy: Strategy::Min,
                    required: Vec::new(),
                    tags: ids.iter().map(|id| (*id, 1)).collect(),
                }
            } else {
                PublicationRoles {
                    strategy: Strategy::Min,
                    required: ids,
                    tags: Vec::new(),
                }
            };
            let (event, _) = add(Some(roles));
            assert_eq!(
                matches!(event, Some(AgentEvent::PublicationAdded { .. })),
                added,
                "{count} {}: {event:?}",
                if tagged { "tags" } else { "required" }
            );
        }
    }
}

/// #310 review: the anchor is the first copy submitted. An uncertain copy
/// reported first, in an earlier settle or in the same one, never
/// anchors when another copy of the round is submitted: the retry runs
/// from the submitted copy's start.
#[test]
fn a_submitted_copy_anchors_over_an_uncertain_one() {
    use karyos_protocol::frame::Lane;

    // Uncertain on path 0 first, submitted on path 1 later.
    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    report_copy(&mut image, 0, nak, 10, false);
    super::settle_copies(&mut image, &mut counters, 0);
    report_copy(&mut image, 1, nak, 20, true);
    super::settle_copies(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    // The retry is due one RTT after 20, not after 10: at 10 + RTT + 5
    // nothing is due yet.
    let rtt = crate::repair::loss::RttSource::rtt_snapshot(&image.rtt, 0);
    assert_eq!(image.loss.due(Lane::ZERO, 15 + rtt), None);
    // The same settle: both reports in before one call.
    let (mut image, nak) = two_route_image();
    report_copy(&mut image, 0, nak, 10, false);
    report_copy(&mut image, 1, nak, 20, true);
    super::settle_copies(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    assert_eq!(image.loss.due(Lane::ZERO, 15 + rtt), None);
    assert!(image.uncertain_at[0].is_none());
}

/// #310 review: with no copy submitted once every copy reported, the
/// earliest uncertain copy anchors the NAK.
#[test]
fn the_earliest_uncertain_copy_anchors_when_none_is_submitted() {
    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    report_copy(&mut image, 1, nak, 30, false);
    report_copy(&mut image, 0, nak, 10, false);
    super::settle_copies(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    assert_eq!(counters.nak_copies_uncertain, 2);
    // Anchored at 10, the earliest start (#315 review): its retry is due
    // before an anchor at 30 would allow.
    let rtt = crate::repair::loss::RttSource::rtt_snapshot(&image.rtt, 0);
    assert!(
        image
            .loss
            .due(karyos_protocol::frame::Lane::ZERO, 25 + rtt)
            .is_some()
    );
}

/// Reports `outcome` for lane 0's NAK on the founding path.
fn report_founding(
    image: &mut super::Installed,
    nak: karyos_protocol::network::Nak,
    start: u64,
    submitted: bool,
) {
    let report = &mut image.naks[0];
    let mut guard = super::ReportGuard::take(&report.slot);
    guard.sending(start);
    if submitted {
        guard.submitted();
    } else {
        guard.uncertain();
    }
    report.pending = Some(nak);
}

/// #315 review P3: an uncertain founding copy is only a candidate, through
/// the founding report path: a later path's submitted copy anchors the
/// NAK at its own start. The founding route still counts its uncertainty.
#[test]
fn a_founding_uncertain_copy_yields_to_a_later_submitted_one() {
    use karyos_protocol::frame::Lane;

    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    // The later copy is still in flight when the founding one reports.
    let mut copy = super::ReportGuard::take(&image.copies[1].slot);
    image.copies[1].pending = Some(nak);
    report_founding(&mut image, nak, 10, false);
    super::settle_founding(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert_eq!(image.loss.counters().submitted, 0);
    assert_eq!(image.loss.counters().uncertain, 1);
    copy.sending(20);
    copy.submitted();
    super::settle_copies(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert_eq!(image.loss.counters().submitted, 1);
    let rtt = crate::repair::loss::RttSource::rtt_snapshot(&image.rtt, 0);
    assert_eq!(image.loss.due(Lane::ZERO, 15 + rtt), None);
    assert!(image.uncertain_at[0].is_none());
}

/// #315 review P3: an uncertain copy that faults its route is no anchor
/// candidate; with no other copy the NAK stays unanchored.
#[test]
fn an_uncertain_copy_that_faults_its_route_is_no_candidate() {
    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    image.routes[1].uncertain = true;
    report_copy(&mut image, 1, nak, 10, false);
    super::settle_copies(&mut image, &mut counters, 0);
    super::anchor_uncertain(&mut image, 0);
    assert!(image.routes[1].faulted);
    assert!(image.uncertain_at[0].is_none());
    assert_eq!(image.loss.counters().submitted, 0);
}

/// #310 review (M2): a NAK copy the control ring cannot take is skipped
/// and counted, its report slot left free: it never holds the lane's
/// next NAK back.
#[test]
fn a_skipped_copy_leaves_its_slot_free() {
    use std::num::NonZeroUsize;

    let (mut image, nak) = two_route_image();
    let mut counters = super::ReceiverCounters::default();
    let later = crate::sessions::receive::BindingKey {
        source: std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
        ..image.key
    };
    let (mut to_sender, _from) = super::super::ring::ring(NonZeroUsize::new(1).unwrap());
    let filler = super::ControlItem::Outgoing {
        endpoint: image.key.endpoint,
        destination: image.key.source,
        control: karyos_protocol::network::Control::Nak(nak),
        guard: None,
        seal: None,
    };
    assert!(to_sender.try_post(filler).is_ok());
    let _ = super::post_copies(
        &mut image,
        |path| (path == 1).then_some(later),
        &mut to_sender,
        &mut counters,
        0,
        nak,
    );
    assert_eq!(counters.nak_copies_skipped, 1);
    assert_eq!(counters.nak_copies, 0);
    assert!(image.copies[1].pending.is_none());
    assert!(!super::copies_busy(&image, 0));
}

/// #321 review P3: the sender role serves a routed publication over every
/// path's TX half, once it is established: each committed message goes out
/// on both paths.
#[test]
fn the_sender_serves_a_routed_publication_on_every_path() {
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{Datagram, classify};
    use karyos_sys::log_buffer::AppendOptions;

    use super::super::Half;

    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    sender.sessions.add(publication(EndpointId(1))).unwrap();
    let routes = [
        (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
        (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
    ];
    let (path, mut log) = super::super::data::testing::outbound_routed(
        &routes,
        alias(),
        publication(EndpointId(1)).term,
        1,
        false,
    );
    sender.publications.push(path);
    let mut halves = Vec::new();
    let mut counts = Vec::new();
    for id in 1..=2u32 {
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let data = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&data);
        observer.set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                if matches!(classify(datagram), Ok(Datagram::DataBatch(_))) {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
        for _ in 0..16 {
            observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let instance = InstanceId::new(NonZeroU32::new(id).unwrap());
        let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
        let (tx, _rx) = endpoint.split().unwrap();
        halves.push((EndpointId(id), Half::tx(tx)));
        counts.push(data);
    }
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 1 << 20), 1);
    assert!(sender.sessions.is_established(EndpointId(1), alias()));
    for i in 0..2u8 {
        let _ = log.publications[0]
            .append(&[i; 1000], AppendOptions::default())
            .unwrap();
    }
    for now in 2..6 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    assert_eq!(counts[0].load(Ordering::Relaxed), 2);
    assert_eq!(counts[1].load(Ordering::Relaxed), 2);
}

/// rp-w4b2b: a routed publication added to the sender has a SETUP side on
/// each path's endpoint: it is established once a receiver's SM arrives on
/// a later path, and its removal ends every path's side.
#[test]
fn a_routed_publication_has_a_setup_side_per_path() {
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let routes = [
        (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
        (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
    ];
    let (path, _log) = super::super::data::testing::outbound_routed(
        &routes,
        alias(),
        publication(EndpointId(1)).term,
        1,
        false,
    );
    let event = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    assert!(matches!(
        event,
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    assert!(!sender.sessions.is_established(EndpointId(2), alias()));
    // The receiver of the later path answers and its SM arrives there.
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(2), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(2), receiver, &sm_status([7, 8], 0), 1);
    assert!(sender.sessions.is_established(EndpointId(2), alias()));
    assert!(super::established(
        &sender.sessions,
        &sender.publications[0]
    ));
    // Removing it (its drained session) ends both paths' SETUP sides.
    let removed = sender.command(AgentCommand::<Os>::RemoveSenderSession {
        reply: replies.reserve().unwrap(),
        endpoint: EndpointId(1),
        alias: alias(),
        registration: 1,
    });
    assert!(matches!(
        removed,
        Some((_, AgentEvent::PublicationRemoved { .. }))
    ));
    assert!(!sender.sessions.remove(EndpointId(1), alias()));
    assert!(!sender.sessions.remove(EndpointId(2), alias()));
}

/// RP-3: an idle path of an established routed publication sends a PATH_HB
/// once per `path_heartbeat_interval`; a path that just submitted DATA does
/// not.
#[test]
fn an_idle_path_sends_a_path_heartbeat() {
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{Datagram, classify};
    use karyos_sys::log_buffer::AppendOptions;

    use super::super::Half;

    let interval = AgentConfig::default().path_heartbeat_interval;
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let routes = [
        (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
        (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
    ];
    let (path, mut log) = super::super::data::testing::outbound_routed(
        &routes,
        alias(),
        publication(EndpointId(1)).term,
        1,
        false,
    );
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let event = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    assert!(matches!(
        event,
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let mut halves = Vec::new();
    let mut beats = Vec::new();
    for id in 1..=2u32 {
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        observer.set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                match classify(datagram) {
                    Ok(Datagram::Control(Control::PathHeartbeat(_))) => {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Datagram::DataBatch(_)) => {
                        seen.fetch_add(1000, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }));
        for _ in 0..32 {
            observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let instance = InstanceId::new(NonZeroU32::new(id).unwrap());
        let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
        let (tx, _rx) = endpoint.split().unwrap();
        halves.push((EndpointId(id), Half::tx(tx)));
        beats.push(count);
    }
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    let _ = log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    // Each count holds PATH_HBs in its units and DATA in its thousands.
    let beat = |at: usize| beats[at].load(Ordering::Relaxed) % 1000;
    let data = |at: usize| beats[at].load(Ordering::Relaxed) / 1000;
    for now in 2..6 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    let base = (beat(0), beat(1));
    // An interval with no DATA: one PATH_HB on each path, then none until
    // the next interval.
    let t = 6 + interval;
    let _ = sender.duty(&mut halves, t).unwrap();
    let _ = sender.duty(&mut halves, t + 1).unwrap();
    assert_eq!((beat(0), beat(1)), (base.0 + 1, base.1 + 1));
    let sent = sender.counters().path_heartbeats_sent;
    // A path that submits DATA in the cycle is not idle: no PATH_HB.
    let _ = log.publications[0]
        .append(&[2; 1000], AppendOptions::default())
        .unwrap();
    let _ = sender.duty(&mut halves, t + interval).unwrap();
    assert_eq!((data(0), data(1)), (2, 2));
    assert_eq!((beat(0), beat(1)), (base.0 + 1, base.1 + 1));
    assert_eq!(sender.counters().path_heartbeats_sent, sent);
    let _ = sender.duty(&mut halves, t + 2 * interval).unwrap();
    assert_eq!((beat(0), beat(1)), (base.0 + 2, base.1 + 2));
}

/// A routed publication over `routes` (A on endpoint 1, B on endpoint 2)
/// posted to `sender`; returns the event and the log.
fn add_routed(
    sender: &mut super::SenderRole,
) -> (Option<AgentEvent<Os>>, super::super::data::testing::TestLog) {
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let routes = [
        (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
        (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
    ];
    let (path, log) = super::super::data::testing::outbound_routed(
        &routes,
        alias(),
        publication(EndpointId(1)).term,
        1,
        true,
    );
    let event = sender
        .command(AgentCommand::<Os>::AddPublication {
            reply: replies.reserve().unwrap(),
            publication: publication(EndpointId(1)),
            outbound: path,
            guard: None,
            roles: None,
        })
        .map(|(_, event)| event);
    (event, log)
}

/// #336 review P2 (M3): a routed publication's SETUP sides are added all
/// or nothing. With room for one session, or with path B's alias already
/// taken, it is refused and leaves no session on path A.
#[test]
fn a_refused_routed_publication_leaves_no_setup_side() {
    let config = AgentConfig {
        publications: 1,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let (event, _log) = add_routed(&mut sender);
    assert!(matches!(event, Some(AgentEvent::PublicationRefused { .. })));
    assert!(!sender.sessions.remove(EndpointId(1), alias()));

    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    sender.sessions.add(publication(EndpointId(2))).unwrap();
    let (event, _log) = add_routed(&mut sender);
    assert!(matches!(event, Some(AgentEvent::PublicationRefused { .. })));
    assert!(!sender.sessions.remove(EndpointId(1), alias()));
    assert!(
        sender.sessions.remove(EndpointId(2), alias()),
        "the other's"
    );
}

/// #336 review P2: a reliable routed publication is bounded by a receiver
/// bound on any path. With only path B bound (path A lost), its consumption
/// still holds the publication.
#[test]
fn a_receiver_on_a_later_path_bounds_the_publication() {
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (event, _log) = add_routed(&mut sender);
    assert!(matches!(event, Some(AgentEvent::PublicationAdded { .. })));
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(2), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(2), receiver, &sm_status([7, 8], 0), 1);
    let bound = sender.consumption(&sender.publications[0]);
    assert_eq!(bound.map(|positions| positions[0]), Some(0));
}

/// #343 review P3: a PATH_HB the kernel refuses does not mark its path: it
/// is tried again the next cycle, not an interval later.
#[test]
fn a_refused_path_heartbeat_is_tried_next_cycle() {
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{Datagram, classify};
    use karyos_sys::log_buffer::AppendOptions;

    use super::super::Half;

    let interval = AgentConfig::default().path_heartbeat_interval;
    // The lane's idle DATA heartbeat (karyos#834) is kept out of the way:
    // the refusal is meant for the PATH_HB.
    let config = AgentConfig {
        sender_heartbeat_interval: interval.saturating_mul(1000),
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let routes = [
        (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
        (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
    ];
    let (path, mut log) = super::super::data::testing::outbound_routed(
        &routes,
        alias(),
        publication(EndpointId(1)).term,
        1,
        false,
    );
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let event = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    assert!(matches!(
        event,
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let mut halves = Vec::new();
    let mut beats = Vec::new();
    for id in 1..=2u32 {
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        observer.set_send_hook(Box::new(move |_, datagrams| {
            for datagram in datagrams {
                match classify(datagram) {
                    Ok(Datagram::Control(Control::PathHeartbeat(_))) => {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Datagram::DataBatch(_)) => {
                        seen.fetch_add(1000, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        }));
        if id == 1 {
            // Its DATA, then the first PATH_HB refused.
            observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
            observer.push_send(SendResult::Error(
                karyos_io::sockets::ops::Errno::NETUNREACH,
            ));
        }
        for _ in 0..32 {
            observer.push_send(SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let instance = InstanceId::new(NonZeroU32::new(id).unwrap());
        let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
        let (tx, _rx) = endpoint.split().unwrap();
        halves.push((EndpointId(id), Half::tx(tx)));
        beats.push(count);
    }
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    let _ = log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    // Each count holds PATH_HBs in its units and DATA in its thousands.
    // Each count holds PATH_HBs in its units and DATA in its thousands.
    let beat = |at: usize| beats[at].load(Ordering::Relaxed) % 1000;
    for now in 2..6 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    let t = 6 + interval;
    // Path A's PATH_HB is refused at t (the hook still sees the attempt);
    // path B's goes. At t + 1, A is tried again and goes.
    let _ = sender.duty(&mut halves, t).unwrap();
    let sent = sender.counters().path_heartbeats_sent;
    let _ = sender.duty(&mut halves, t + 1).unwrap();
    assert_eq!(
        sender.counters().path_heartbeats_sent,
        sent + 1,
        "A retried"
    );
    assert_eq!(beat(1), 1, "B sent once");
    assert_eq!(beat(0), 2, "A: the refused try and the retry");
}

/// A DATA frame of `payload` bytes at `term_offset` of term 9 on lane 0 of
/// [`installed_image`], with EOS on it when `eos` (a header-only frame is
/// a heartbeat).
fn data_frame(term_offset: i32, payload: usize, eos: bool) -> Vec<u8> {
    use karyos_protocol::frame::{Flags, FrameType, Lane, Word0};

    let length = 32 + payload;
    let word0 = Word0::new(
        i32::try_from(length).unwrap(),
        Flags::new(true, true, eos, false, Lane::ZERO),
        FrameType::Data,
    );
    let mut bytes = vec![0u8; length.next_multiple_of(32)];
    bytes[..8].copy_from_slice(&word0.pack().to_le_bytes());
    bytes[8..12].copy_from_slice(&term_offset.to_le_bytes());
    bytes[12..16].copy_from_slice(&5i32.to_le_bytes());
    bytes[16..20].copy_from_slice(&6i32.to_le_bytes());
    bytes[20..24].copy_from_slice(&9u32.to_le_bytes());
    bytes.truncate(length);
    bytes
}

/// Commits `bytes`, one DATA frame, into `image`.
fn commit_bytes(
    image: &mut super::Installed,
    params: &karyos_sys::receive::ImageParams,
    bytes: &[u8],
) {
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let datagram = ValidatedDatagram::parse(bytes, params).unwrap();
    let Some(Item::Frame(frame)) = datagram.items().next() else {
        panic!("not a frame");
    };
    assert!(matches!(
        image.owner.receive(&frame),
        Ok(karyos_sys::log_buffer::Received::Committed { .. })
    ));
}

/// EOS records a lane's terminal bound once: a repeat is idempotent,
/// another bound, one below the complete prefix or one under covered data
/// is refused; the image reaches its bound only through a complete prefix,
/// so EOS ahead of a hole waits for the repair.
#[test]
fn eos_records_one_terminal_bound_reached_through_a_complete_prefix() {
    use super::Terminal::{Recorded, Refused, Repeated};
    use karyos_protocol::frame::Lane;

    let (mut image, params) = installed_image();
    // Two frames of 96 bytes (aligned): 0..96 and 96..192; the second
    // arrives first, so 0..96 is a hole.
    commit_bytes(&mut image, &params, &data_frame(96, 64, false));
    assert_eq!(super::record_terminal(&mut image, Lane::ZERO, 64), Refused);
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 192),
        Recorded
    );
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 192),
        Repeated
    );
    assert_eq!(super::record_terminal(&mut image, Lane::ZERO, 224), Refused);
    assert_eq!(image.terminal[0], Some(192));
    assert!(!super::terminal_reached(&image), "ahead of a hole");
    commit_bytes(&mut image, &params, &data_frame(0, 64, false));
    assert!(super::terminal_reached(&image), "the hole repaired");
}

/// No bound below the complete prefix: EOS at a position the image already
/// passed is refused.
#[test]
fn eos_below_the_complete_prefix_is_refused() {
    use karyos_protocol::frame::Lane;

    let (mut image, params) = installed_image();
    commit_bytes(&mut image, &params, &data_frame(0, 64, false));
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 32),
        super::Terminal::Refused
    );
    assert_eq!(image.terminal[0], None);
}

/// Once the bound is known, a frame that ends past it is past the
/// terminal; frames up to it are not.
#[test]
fn a_frame_past_the_terminal_bound_is_recognised() {
    use karyos_protocol::frame::Lane;
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let (mut image, params) = installed_image();
    let past = |image: &super::Installed, bytes: &[u8]| {
        let datagram = ValidatedDatagram::parse(bytes, &params).unwrap();
        let Some(Item::Frame(frame)) = datagram.items().next() else {
            panic!("not a frame");
        };
        super::past_terminal(image, &frame)
    };
    let second = data_frame(96, 64, false);
    assert!(!past(&image, &second), "no bound yet");
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 96),
        super::Terminal::Recorded
    );
    assert!(!past(&image, &data_frame(0, 64, false)));
    assert!(past(&image, &second));
}

/// Once a lane's bound is recorded, nothing past it is marked or NAKed: a
/// heartbeat beyond the bound raises the mark only to the bound, and the
/// tail hole ends there.
#[test]
fn the_heartbeat_mark_and_a_tail_nak_stop_at_the_terminal_bound() {
    use karyos_protocol::frame::Lane;
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let (mut image, params) = installed_image();
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 96),
        super::Terminal::Recorded
    );
    let bytes = data_frame(4096, 0, false);
    let datagram = ValidatedDatagram::parse(&bytes, &params).unwrap();
    let Some(Item::Heartbeat(heartbeat)) = datagram.items().next() else {
        panic!("not a heartbeat");
    };
    assert_eq!(
        super::classify_heartbeat(&mut image, &heartbeat),
        super::HeartbeatClass::Fresh
    );
    assert_eq!(image.heartbeat_marks[0], Some(96));
    assert_eq!(
        super::classify_heartbeat(&mut image, &heartbeat),
        super::HeartbeatClass::Stationary,
        "capped at the bound"
    );
    assert!(
        super::tail_hole(
            &mut image,
            Lane::ZERO,
            0,
            1,
            &mut super::ReceiverCounters::default()
        )
        .is_none()
    );
    let hole = super::tail_hole(
        &mut image,
        Lane::ZERO,
        0,
        10_000_000_000,
        &mut super::ReceiverCounters::default(),
    )
    .unwrap();
    assert_eq!((hole.start, hole.length), (0, 96));
}

/// The routed publication's view of the receiver with boot id `[7, 8]`.
fn member_on(sender: &mut super::SenderRole, now: u64) -> crate::repair::admission::Requester {
    sender.publications[0].membership_mut().unwrap().requester(
        karyos_protocol::network::Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 1,
        },
        karyos_protocol::frame::Lane::ZERO,
        now,
    )
}

/// rp-w7b, §8 "Control on several paths": one SM delivered on both paths
/// of a routed publication changes the sender's state once: one member,
/// joined once at 0, at the consumption it reported (0: nothing is sent
/// here, and an SM past the sent position is not accepted).
#[test]
fn an_sm_on_two_paths_changes_the_sender_once() {
    use crate::repair::admission::Requester;

    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (event, _log) = add_routed(&mut sender);
    assert!(matches!(event, Some(AgentEvent::PublicationAdded { .. })));
    let on_a: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let on_b: SocketAddr = "10.0.0.10:5000".parse().unwrap();
    sender.bind(EndpointId(1), on_a, &sm_answer([7, 8], 0), None, 0);
    sender.bind(EndpointId(2), on_b, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), on_a, &sm_status([7, 8], 0), 1);
    let once = member_on(&mut sender, 1);
    sender.status(EndpointId(2), on_b, &sm_status([7, 8], 0), 2);
    let bound = sender.consumption(&sender.publications[0]);
    assert_eq!(bound.map(|positions| positions[0]), Some(0));
    let twice = member_on(&mut sender, 2);
    assert!(
        matches!(
            twice,
            Requester::Member {
                join: 0,
                consumption: 0,
                ..
            }
        ),
        "{twice:?}"
    );
    assert_eq!(once, twice, "the copy on B changed nothing");
    let counters = *sender.publications[0].membership_mut().unwrap().counters();
    assert_eq!(counters.joins, 1, "one join over two paths: {counters:?}");
}

/// rp-w7b, §8 "Control on several paths": a path that lost its return
/// direction (its binding expires, no SM on it for longer than the image
/// liveness timeout) does not cost the receiver its membership while the
/// other path keeps its SMs coming.
#[test]
fn a_path_that_lost_its_return_direction_keeps_the_member() {
    use crate::repair::admission::Requester;

    let config = AgentConfig::default();
    let timeout = config.image_liveness_timeout;
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let (_event, _log) = add_routed(&mut sender);
    let on_a: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let on_b: SocketAddr = "10.0.0.10:5000".parse().unwrap();
    sender.bind(EndpointId(1), on_a, &sm_answer([7, 8], 0), None, 0);
    sender.bind(EndpointId(2), on_b, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), on_a, &sm_status([7, 8], 0), 1);
    sender.status(EndpointId(2), on_b, &sm_status([7, 8], 0), 1);
    // Only B's SMs come back, every tenth of the timeout, for three
    // timeouts: A's binding expires.
    let step = timeout / 10;
    for k in 1..=30u64 {
        sender.status(EndpointId(2), on_b, &sm_status([7, 8], 0), 1 + k * step);
    }
    let now = 1 + 30 * step;
    assert!(
        !sender
            .bindings
            .iter()
            .any(|binding| binding.endpoint == EndpointId(1)),
        "A's binding expired"
    );
    assert!(
        sender
            .bindings
            .iter()
            .any(|binding| binding.endpoint == EndpointId(2)),
        "B's binding stays"
    );
    let member = member_on(&mut sender, now);
    assert!(matches!(member, Requester::Member { .. }), "{member:?}");
    // The same member throughout: joined once, A's binding gone while B's
    // remained, never unbound.
    let counters = *sender.publications[0].membership_mut().unwrap().counters();
    assert_eq!(counters.joins, 1, "{counters:?}");
    assert_eq!(counters.bindings_gone, 1, "{counters:?}");
    assert_eq!(counters.unbound, 0, "{counters:?}");
}

/// A plain heartbeat raises the mark first; a lower EOS bound recorded
/// afterwards still caps the tail hole: nothing past the bound is NAKed.
#[test]
fn a_bound_below_the_heartbeat_mark_caps_the_tail_nak() {
    use karyos_protocol::frame::Lane;
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let (mut image, params) = installed_image();
    let bytes = data_frame(4096, 0, false);
    let datagram = ValidatedDatagram::parse(&bytes, &params).unwrap();
    let Some(Item::Heartbeat(heartbeat)) = datagram.items().next() else {
        panic!("not a heartbeat");
    };
    assert_eq!(
        super::classify_heartbeat(&mut image, &heartbeat),
        super::HeartbeatClass::Fresh
    );
    assert_eq!(image.heartbeat_marks[0], Some(4096));
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 96),
        super::Terminal::Recorded
    );
    assert!(
        super::tail_hole(
            &mut image,
            Lane::ZERO,
            0,
            1,
            &mut super::ReceiverCounters::default()
        )
        .is_none()
    );
    let hole = super::tail_hole(
        &mut image,
        Lane::ZERO,
        0,
        10_000_000_000,
        &mut super::ReceiverCounters::default(),
    )
    .unwrap();
    assert_eq!((hole.start, hole.length), (0, 96));
}

/// rp-w7c, §8 "Sender join", at the sender role: a later path's ANSWER
/// with a higher join leaves the membership's join unchanged, and the
/// receiver's SMs below it on that path are still accepted.
#[test]
fn a_later_paths_higher_join_leaves_the_members_join() {
    use crate::repair::admission::Requester;

    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (_event, _log) = add_routed(&mut sender);
    let on_a: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let on_b: SocketAddr = "10.0.0.10:5000".parse().unwrap();
    sender.bind(EndpointId(1), on_a, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), on_a, &sm_status([7, 8], 0), 1);
    // B's ANSWER names a join two frames on: the path lags.
    sender.bind(EndpointId(2), on_b, &sm_answer([7, 8], 2112), None, 2);
    sender.status(EndpointId(2), on_b, &sm_status([7, 8], 0), 3);
    let member = member_on(&mut sender, 3);
    assert!(
        matches!(member, Requester::Member { join: 0, .. }),
        "{member:?}"
    );
    let counters = *sender.publications[0].membership_mut().unwrap().counters();
    assert_eq!(counters.joins, 1, "{counters:?}");
    assert_eq!(counters.accepted, 2, "B's SM below its join: {counters:?}");
}

/// rp-w7c, §8 "Sender join", the NAK half: the receiver answers again from
/// a second source on the publication's endpoint with a join two frames
/// on, as a lagging later path would. The membership's join stays, and a
/// NAK from that source below its join is still admitted and repaired.
#[test]
fn a_nak_below_a_later_bindings_join_is_admitted() {
    let mut rig = RepairRig::new(AgentConfig::default(), &[alias()], 4);
    let later: SocketAddr = "10.0.0.10:5001".parse().unwrap();
    rig.sender
        .bind(EndpointId(1), later, &sm_answer([7, 8], 2 * FRAME), None, 1);
    rig.sender
        .status(EndpointId(1), later, &sm_status([7, 8], 0), 1);
    let joins = rig.sender.publications[0]
        .membership_mut()
        .unwrap()
        .counters()
        .joins;
    assert_eq!(joins, 1, "the member's join stays");
    rig.nak(alias(), later, 0, 1056);
    rig.script(1);
    rig.cycle(2);
    let counters = rig.sender.counters();
    assert_eq!(
        (counters.naks, counters.nak_unbound),
        (1, 0),
        "{counters:?}"
    );
    assert!(counters.repairs >= 1, "{counters:?}");
}

/// Each header-only frame's term id, term offset and flags byte.
type Headers = std::sync::Arc<std::sync::Mutex<Vec<(u32, i32, u8)>>>;

/// The header-only DATA frames a scripted endpoint sent, in order, and a
/// count of its DATA datagrams. Every send is accepted.
fn header_only_frames() -> (
    super::super::Half<Scripted>,
    Headers,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let (half, frames, data, _rx) = header_only_endpoint();
    (half, frames, data)
}

/// [`header_only_frames`], with the endpoint's RX half, to reset it.
fn header_only_endpoint() -> (
    super::super::Half<Scripted>,
    Headers,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    karyos_io::sockets::endpoint::SocketsRx<karyos_io::sockets::scripted::ScriptedSocket>,
) {
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;

    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let data = Arc::new(AtomicUsize::new(0));
    let (seen, sent) = (Arc::clone(&frames), Arc::clone(&data));
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            let length = i32::from_le_bytes(datagram[..4].try_into().unwrap());
            if datagram.len() == 32 && length == 32 {
                seen.lock().unwrap().push((
                    u32::from_le_bytes(datagram[20..24].try_into().unwrap()),
                    i32::from_le_bytes(datagram[8..12].try_into().unwrap()),
                    datagram[5],
                ));
            } else if length > 32 {
                sent.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    for _ in 0..256 {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let instance = InstanceId::new(NonZeroU32::new(1).unwrap());
    let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    (super::super::Half::tx(tx), frames, data, rx)
}

/// SPEC §6: an established single-path lane that sent no DATA for
/// `sender_heartbeat_interval` sends a header-only DATA frame at its next
/// position (BEGIN and END, no EOS), not before; DATA restarts the wait.
#[test]
fn an_idle_lane_sends_a_data_heartbeat_at_its_position() {
    use std::sync::atomic::Ordering;

    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    // Its PATH_HB (karyos#859) waits past the test: only DATA heartbeats
    // are counted here.
    let config = AgentConfig {
        path_heartbeat_interval: 100 * interval,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let (path, mut log) = outbound(EndpointId(1), "10.0.0.9:5000".parse().unwrap());
    let event = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    assert!(matches!(
        event,
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let (half, frames, data) = header_only_frames();
    let mut halves = vec![(EndpointId(1), half)];
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    let _ = log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    for now in 2..6 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    assert_eq!(data.load(Ordering::Relaxed), 1);
    assert!(frames.lock().unwrap().is_empty());
    // The DATA left at 2. Just before an interval after it: nothing; at
    // it: one heartbeat at the lane's next position, term 9, offset 1056
    // (one aligned frame).
    let _ = sender.duty(&mut halves, 2 + interval - 1).unwrap();
    assert!(frames.lock().unwrap().is_empty());
    let _ = sender.duty(&mut halves, 2 + interval).unwrap();
    let flags = karyos_protocol::frame::Flags::new(
        true,
        true,
        false,
        false,
        karyos_protocol::frame::Lane::ZERO,
    );
    assert_eq!(*frames.lock().unwrap(), [(9, 1056, flags.get())]);
    assert_eq!(sender.counters().heartbeats_sent, 1);
    // DATA restarts the wait: a message half an interval later, then no
    // heartbeat until a whole interval after it.
    let t = 2 + interval + interval / 2;
    let _ = log.publications[0]
        .append(&[2; 1000], AppendOptions::default())
        .unwrap();
    let _ = sender.duty(&mut halves, t).unwrap();
    assert_eq!(data.load(Ordering::Relaxed), 2);
    let _ = sender.duty(&mut halves, 2 + 2 * interval).unwrap();
    assert_eq!(
        frames.lock().unwrap().len(),
        1,
        "the DATA restarted the wait"
    );
    let _ = sender.duty(&mut halves, t + interval).unwrap();
    assert_eq!(frames.lock().unwrap().len(), 2);
    assert_eq!(frames.lock().unwrap()[1].1, 2112);
}

/// A guarded lane whose guard closed sends no idle heartbeat (GC-6).
#[test]
fn a_guard_closed_lane_sends_no_heartbeat() {
    use std::sync::Arc;

    use karyos_sys::applied_epoch::AppliedEpoch;
    use karyos_sys::sync::Ordering;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let word = Arc::new(karyos_client::HeapWords::zeroed(1));
    word.words()[0].store(karyos_sys::guard::created(), Ordering::Release);
    assert_eq!(karyos_sys::guard::reopen(&word.words()[0], 1), Ok(2));
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let (path, _log) = outbound(EndpointId(1), "10.0.0.9:5000".parse().unwrap());
    let event = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: Some(super::super::data::GuardSpec {
            lease: None,
            handoff_bound: 0,
            word: Arc::clone(&word) as Arc<dyn karyos_client::SharedWords>,
            cell: Arc::new(AppliedEpoch::new()),
            epoch: 2,
            empty_since: None,
            rate: None,
            reserve: None,
            policy: None,
            frontier: Default::default(),
        }),
        roles: None,
    });
    assert!(matches!(
        event,
        Some((_, AgentEvent::PublicationAdded { .. }))
    ));
    let (half, frames, _data) = header_only_frames();
    let mut halves = vec![(EndpointId(1), half)];
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    let _ = karyos_sys::guard::close(&word.words()[0]).unwrap();
    for now in [2, 3, 3 + interval, 3 + 3 * interval] {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    assert!(frames.lock().unwrap().is_empty());
    assert_eq!(sender.counters().heartbeats_sent, 0);
}

/// `sender_heartbeat_interval` is at least 1 and at most half of the
/// driver's own `image_liveness_timeout`.
#[test]
fn the_sender_heartbeat_interval_is_bounded() {
    let liveness = AgentConfig::default().image_liveness_timeout;
    for (interval, valid) in [
        (0, false),
        (1, true),
        (liveness / 2, true),
        (liveness / 2 + 1, false),
    ] {
        let config = AgentConfig {
            sender_heartbeat_interval: interval,
            ..AgentConfig::default()
        };
        assert_eq!(config.validate().is_ok(), valid, "{interval}");
    }
}

/// A scripted half per path, its sends accepted.
type Halves = Vec<(EndpointId, super::super::Half<Scripted>)>;

/// The sender of a removed single-path publication added and established
/// on endpoint 1, its queues opened by a few cycles; the halves.
fn removed_after_opening() -> (super::SenderRole, Halves, super::super::data::Opened, Rxs) {
    let (sender, halves, mut opened, rxs) =
        removed_after_opening_on(&[(EndpointId(1), "10.0.0.9:5000".parse().unwrap())], false);
    (sender, halves, opened.remove(0), rxs)
}

/// Each path's RX half, in path order.
type Rxs =
    Vec<karyos_io::sockets::endpoint::SocketsRx<karyos_io::sockets::scripted::ScriptedSocket>>;

/// The sender of a removed publication on `routes` (routed with more than
/// one), reliable or not, added and established on every path, its routes
/// and queues opened by a few cycles; the halves and what it opened on
/// each path.
fn removed_after_opening_on(
    routes: &[(EndpointId, SocketAddr)],
    reliable: bool,
) -> (
    super::SenderRole,
    Halves,
    Vec<super::super::data::Opened>,
    Rxs,
) {
    removed_after_opening_full(routes, reliable, false)
}

/// [`removed_after_opening_on`], with the sender's close list full at the
/// removal when `full`.
fn removed_after_opening_full(
    routes: &[(EndpointId, SocketAddr)],
    reliable: bool,
    full: bool,
) -> (
    super::SenderRole,
    Halves,
    Vec<super::super::data::Opened>,
    Rxs,
) {
    let (mut sender, _receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let term = publication(EndpointId(1)).term;
    let (path, _log) = match routes {
        [(endpoint, destination)] => super::super::data::testing::outbound(
            *endpoint,
            alias(),
            *destination,
            term,
            1,
            reliable,
        ),
        _ => super::super::data::testing::outbound_routed(routes, alias(), term, 1, reliable),
    };
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    let (mut halves, mut rxs) = (Vec::new(), Vec::new());
    for (endpoint, _) in routes {
        let (half, _frames, _data, rx) = header_only_endpoint();
        halves.push((*endpoint, half));
        rxs.push(rx);
    }
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    for (endpoint, _) in routes {
        sender.bind(*endpoint, receiver, &sm_answer([7, 8], 0), None, 0);
        sender.status(*endpoint, receiver, &sm_status([7, 8], 0), 1);
    }
    for now in 2..4 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    let mut opened = Vec::new();
    sender.publications[0].opened_resources(|held| opened.push(held));
    assert_eq!(opened.len(), routes.len(), "a route on every path");
    if full {
        while sender.closing.len() < sender.closing.capacity() {
            sender.closing.push(opened[0]);
        }
    }
    let removed = sender.command(AgentCommand::<Os>::RemoveSenderSession {
        reply: replies.reserve().unwrap(),
        endpoint: EndpointId(1),
        alias: alias(),
        registration: 1,
    });
    assert!(matches!(
        removed,
        Some((_, AgentEvent::PublicationRemoved { .. }))
    ));
    (sender, halves, opened, rxs)
}

/// Every queue and the route of `opened` are open (`open`) or closed on
/// its path's half.
fn assert_opened(halves: &mut Halves, opened: &[super::super::data::Opened], open: bool) {
    use karyos_io::backend::TxBackend;

    for held in opened {
        let Some((_, super::super::Half::Tx(tx))) = halves
            .iter_mut()
            .find(|(endpoint, _)| *endpoint == held.endpoint)
        else {
            panic!("a TX half for {:?}", held.endpoint);
        };
        for queue in held.queues.into_iter().flatten() {
            assert_eq!(tx.claim_tx(queue, 32).is_ok(), open, "{queue:?}");
        }
        assert_eq!(tx.route_info(held.route).is_ok(), open, "{:?}", held.route);
    }
}

/// #393 review P2: a reliable publication's repair queue is closed with
/// its lane queues and route, on a single path and on each path of a
/// routed one, through `RemoveSenderSession` and the next duty.
#[test]
fn a_removed_reliable_publication_closes_its_repair_queue_on_every_path() {
    let single = [(EndpointId(1), "10.0.0.9:5000".parse().unwrap())];
    let routed = [
        (EndpointId(1), "10.0.0.2:4000".parse().unwrap()),
        (EndpointId(2), "10.0.0.3:4000".parse().unwrap()),
    ];
    for routes in [&single[..], &routed[..]] {
        let (mut sender, mut halves, opened, _rxs) = removed_after_opening_on(routes, true);
        // A lane queue and the repair queue on every path.
        for held in &opened {
            assert_eq!(held.queues.iter().flatten().count(), 2, "{held:?}");
        }
        assert_opened(&mut halves, &opened, true);
        let _ = sender.duty(&mut halves, 4).unwrap();
        assert_opened(&mut halves, &opened, false);
        let closed: usize = opened
            .iter()
            .map(|held| held.queues.iter().flatten().count() + 1)
            .sum();
        assert_eq!(
            sender.counters().removed_closed,
            u64::try_from(closed).unwrap(),
            "{routes:?}"
        );
    }
}

/// #354 review P3-6 (driver-network-agents.md §7: the sender drops its
/// queues): a removed publication's lane queues and route are closed at
/// the sender's next duty; none stays open.
#[test]
fn a_removed_publication_closes_its_queues_and_route() {
    use karyos_io::backend::TxBackend;

    let (mut sender, mut halves, opened, _rxs) = removed_after_opening();
    let queues: Vec<_> = opened.queues.into_iter().flatten().collect();
    assert!(!queues.is_empty());
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    for queue in &queues {
        assert!(tx.claim_tx(*queue, 32).is_ok(), "open before the duty");
    }
    assert!(tx.route_info(opened.route).is_ok());
    let _ = sender.duty(&mut halves, 4).unwrap();
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    for queue in &queues {
        assert!(tx.claim_tx(*queue, 32).is_err(), "{queue:?} still open");
    }
    assert!(
        tx.route_info(opened.route).is_err(),
        "the route is still open"
    );
    let closed = u64::try_from(queues.len() + 1).unwrap();
    assert_eq!(sender.counters().removed_closed, closed);
    // Nothing is left to close.
    let _ = sender.duty(&mut halves, 5).unwrap();
    assert_eq!(sender.counters().removed_closed, closed);
}

/// P3-6: with no TX half when the duty comes (its endpoint is being reset
/// or retired), the removed publication's queues are dropped by that
/// reset, so nothing is closed and nothing waits: the half that comes
/// back is the endpoint's next epoch, where they no longer exist.
#[test]
fn a_removed_publication_with_no_half_closes_nothing() {
    use karyos_io::backend::{TxBackend, TxReport};
    use karyos_io::sockets::endpoint::SocketsEndpoint;

    let (mut sender, mut halves, opened, mut rxs) = removed_after_opening();
    let (endpoint, super::super::Half::Tx(tx)) = halves.pop().unwrap() else {
        panic!("a TX half");
    };
    let _ = sender.duty(&mut halves, 4).unwrap();
    assert_eq!(sender.counters().removed_closed, 0);
    // The endpoint's reset and reopen, as the endpoint table does.
    let mut joined = SocketsEndpoint::join(*tx, rxs.remove(0)).ok().unwrap();
    let mut report = TxReport::new();
    while joined.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    while report.pop_front().is_some() {}
    let _ = joined.reopen(&loopback()).unwrap();
    let (mut tx, _rx) = joined.split().unwrap();
    assert_ne!(tx.capabilities().epoch, opened.epoch, "a new epoch");
    for queue in opened.queues.into_iter().flatten() {
        assert!(tx.claim_tx(queue, 32).is_err(), "gone with the reset");
    }
    halves.push((endpoint, super::super::Half::tx(tx)));
    let _ = sender.duty(&mut halves, 5).unwrap();
    assert_eq!(sender.counters().removed_closed, 0, "nothing waited");
}

/// Plan 157, QS-COORDINATOR's option A on #829: a removed destination is
/// retired as a removed publication is, through the close list. An item
/// still pending in its queue (committed, never flushed) comes back as
/// `QueueClosed` and is counted in `removed_returned`, and the queue and
/// route close.
#[test]
fn a_retired_destinations_pending_items_return_queue_closed() {
    use karyos_io::backend::{
        Authority, Commit, SenderToken, TxBackend, TxFrame, TxOptions, TxQueueConfig,
    };

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.9:5000".parse().unwrap()).unwrap();
    let queue = tx
        .open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            std::num::NonZeroU16::new(4).unwrap(),
        ))
        .unwrap();
    let frame = tx.claim_tx(queue, 32).unwrap();
    let _ticket = frame
        .commit(Commit {
            len: 32,
            token: SenderToken::new(1),
            options: TxOptions::none(),
        })
        .unwrap();
    let mut queues = [None; super::super::data::OPENED_QUEUES];
    queues[0] = Some(queue);
    sender.closing.push(super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch: tx.capabilities().epoch,
        route,
        queues,
        sender: None,
        since: None,
    });
    sender.close_removed(&mut halves, 0);
    let counters = sender.counters();
    assert_eq!(counters.removed_returned, 1, "{counters:?}");
    assert_eq!(counters.removed_closed, 2, "the queue and the route");
}

/// Review H1 of #829: in the sender's cycle order (commands, then the
/// duty, then the reports), a removal reported at the end of a cycle
/// frees its slot for the next cycle's commands, which run before that
/// cycle's duty: a move at capacity right after the report is `Added`.
#[test]
fn a_move_right_after_the_report_is_added_in_the_cycle_order() {
    use crate::agents::data::{DEFAULT_MAX_DESTINATIONS, DestinationChange};

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(64).unwrap());
    let address = |port: u16| SocketAddr::from(([10, 0, 0, 9], port));
    let destinations: Vec<SocketAddr> = (0..u16::try_from(DEFAULT_MAX_DESTINATIONS).unwrap())
        .map(|index| address(5000 + index))
        .collect();
    let term = publication(EndpointId(1)).term;
    let (mut outbound, _log) = super::super::data::testing::outbound(
        EndpointId(1),
        alias(),
        destinations[0],
        term,
        1,
        false,
    );
    outbound
        .set_destinations(
            crate::agents::data::DEFAULT_MAX_DESTINATIONS,
            &destinations,
            &[],
            Some(true),
        )
        .unwrap();
    // Every destination opened: its removal leaves a route and queues to
    // close.
    let mut tx = {
        use karyos_io::backend::InstanceId;
        use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
        use karyos_io::sockets::scripted::ScriptedSocket;

        let mut config = SocketsConfig::new("10.0.0.1:7000".parse().unwrap());
        config.max_routes = std::num::NonZeroU16::new(64).unwrap();
        config.max_queues = std::num::NonZeroU16::new(256).unwrap();
        config.tx_slots = std::num::NonZeroU16::new(4096).unwrap();
        SocketsEndpoint::open(&config, InstanceId::FIRST, ScriptedSocket::new())
            .unwrap()
            .split()
            .unwrap()
            .0
    };
    outbound.open_destinations(&mut tx, 0);
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound,
        guard: None,
        roles: None,
    });
    let change = |sender: &mut super::SenderRole, destination, add| {
        let answered = sender.command(AgentCommand::<Os>::ChangeDestination {
            reply: replies.reserve().unwrap(),
            endpoint: EndpointId(1),
            alias: alias(),
            registration: 1,
            destination,
            add,
        });
        match answered {
            Some((_, AgentEvent::DestinationChanged { outcome, .. })) => outcome,
            other => panic!("{other:?}"),
        }
    };
    // Cycle 1: the removal (a command), then its report.
    assert_eq!(
        change(&mut sender, address(5003), false),
        DestinationChange::Removed
    );
    let mut reported = 0;
    sender.report_removals(|_: AgentEvent<Os>| {
        reported += 1;
        true
    });
    assert_eq!(reported, 1);
    assert_eq!(
        sender.closing.len(),
        1,
        "its route and queues wait to close"
    );
    // Cycle 2: the move's command comes before any duty.
    assert_eq!(
        change(&mut sender, address(6000), true),
        DestinationChange::Added
    );
}

/// Review J1 of #829: an entry of the close list whose endpoint's TX half
/// is not held at its duty is dropped and counted once: that half is in a
/// reset, which drops the handles, or retired.
#[test]
fn a_close_without_its_tx_half_is_dropped_once() {
    use karyos_io::backend::{Authority, TxQueueConfig};

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.9:5000".parse().unwrap()).unwrap();
    let queue = tx
        .open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            std::num::NonZeroU16::MIN,
        ))
        .unwrap();
    let mut queues = [None; super::super::data::OPENED_QUEUES];
    queues[0] = Some(queue);
    sender.closing.push(super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch: tx.capabilities().epoch,
        route,
        queues,
        sender: None,
        since: None,
    });
    // A duty that does not hold endpoint 1's half.
    let mut none: Halves = Vec::new();
    sender.close_removed(&mut none, 0);
    assert!(sender.closing.is_empty(), "dropped");
    assert_eq!(sender.counters().removed_dropped, 1);
    // The next duty, holding the half, has nothing of it left.
    sender.close_removed(&mut halves, 0);
    assert_eq!(sender.counters().removed_dropped, 1, "once");
    assert_eq!(sender.counters().removed_closed, 0);
}

/// Review H2 of #829 (karyos#630): with the conductor's event ring full,
/// a removed destination's report cannot be posted, yet its member stops
/// counting for the strategy edge at once, so a slow member never keeps
/// holding the publisher while the ring stays full.
#[test]
fn a_removed_destinations_member_is_released_with_the_ring_full() {
    use crate::agents::data::DestinationChange;

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(64).unwrap());
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let other: SocketAddr = "10.0.0.9:5001".parse().unwrap();
    let term = publication(EndpointId(1)).term;
    let (mut outbound, _log) =
        super::super::data::testing::outbound(EndpointId(1), alias(), receiver, term, 1, false);
    outbound
        .set_destinations(
            crate::agents::data::DEFAULT_MAX_DESTINATIONS,
            &[receiver, other],
            &[],
            Some(true),
        )
        .unwrap();
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound,
        guard: None,
        roles: None,
    });
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    let live = |sender: &mut super::SenderRole| {
        sender.publications[0]
            .membership_mut()
            .is_some_and(|membership| membership.live_at(receiver, 2))
    };
    assert!(live(&mut sender), "a member bound to the destination");
    let removed = sender.command(AgentCommand::<Os>::ChangeDestination {
        reply: replies.reserve().unwrap(),
        endpoint: EndpointId(1),
        alias: alias(),
        registration: 1,
        destination: receiver,
        add: false,
    });
    assert!(matches!(
        removed,
        Some((
            _,
            AgentEvent::DestinationChanged {
                outcome: DestinationChange::Removed,
                ..
            }
        ))
    ));
    // The ring is full: nothing is posted.
    sender.report_removals(|_: AgentEvent<Os>| false);
    assert!(!live(&mut sender), "released though not reported");
    assert!(sender.publications[0].removal_unreported().is_some());
}

/// Review H1 of #829, in real cycles (commands, duty, reports) on an
/// endpoint whose route table holds exactly `DEFAULT_MAX_DESTINATIONS` routes: a
/// destination removed and reported frees its slot for the next cycle's
/// move, and that cycle's duty closes the old route before it opens the
/// new one, which could not open otherwise.
#[test]
fn a_move_closes_the_old_route_before_opening_the_new_one() {
    use crate::agents::data::{DEFAULT_MAX_DESTINATIONS, DestinationChange};
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
    use karyos_io::sockets::scripted::ScriptedSocket;

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(64).unwrap());
    let address = |port: u16| SocketAddr::from(([10, 0, 0, 9], port));
    let destinations: Vec<SocketAddr> = (0..u16::try_from(DEFAULT_MAX_DESTINATIONS).unwrap())
        .map(|index| address(5000 + index))
        .collect();
    let term = publication(EndpointId(1)).term;
    let (mut outbound, _log) = super::super::data::testing::outbound(
        EndpointId(1),
        alias(),
        destinations[0],
        term,
        1,
        false,
    );
    outbound
        .set_destinations(
            crate::agents::data::DEFAULT_MAX_DESTINATIONS,
            &destinations,
            &[],
            Some(true),
        )
        .unwrap();
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound,
        guard: None,
        roles: None,
    });
    let mut config = SocketsConfig::new("10.0.0.1:7000".parse().unwrap());
    config.max_routes =
        std::num::NonZeroU16::new(u16::try_from(DEFAULT_MAX_DESTINATIONS).unwrap()).unwrap();
    config.max_queues = std::num::NonZeroU16::new(256).unwrap();
    config.tx_slots = std::num::NonZeroU16::new(4096).unwrap();
    let (tx, _rx) = SocketsEndpoint::open(&config, InstanceId::FIRST, ScriptedSocket::new())
        .unwrap()
        .split()
        .unwrap();
    let mut halves: Halves = vec![(EndpointId(1), super::super::Half::tx(tx))];
    sender.bind(
        EndpointId(1),
        destinations[0],
        &sm_answer([7, 8], 0),
        None,
        0,
    );
    sender.status(EndpointId(1), destinations[0], &sm_status([7, 8], 0), 1);
    for now in 2..4 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    let opened = sender.publications[0].counters();
    assert_eq!(opened.route_failures, 0, "every route opened: {opened:?}");
    let change = |sender: &mut super::SenderRole, destination, add| match sender.command(
        AgentCommand::<Os>::ChangeDestination {
            reply: replies.reserve().unwrap(),
            endpoint: EndpointId(1),
            alias: alias(),
            registration: 1,
            destination,
            add,
        },
    ) {
        Some((_, AgentEvent::DestinationChanged { outcome, .. })) => outcome,
        other => panic!("{other:?}"),
    };
    // A cycle: the removal, the duty, the report.
    assert_eq!(
        change(&mut sender, address(5003), false),
        DestinationChange::Removed
    );
    let _ = sender.duty(&mut halves, 4).unwrap();
    sender.report_removals(|_: AgentEvent<Os>| true);
    // The next cycle: the move, then the duty that closes and opens.
    assert_eq!(
        change(&mut sender, address(6000), true),
        DestinationChange::Added
    );
    let _ = sender.duty(&mut halves, 5).unwrap();
    let counters = sender.publications[0].counters();
    assert_eq!(
        counters.route_failures, 0,
        "the new route opened: {counters:?}"
    );
    assert_eq!(counters.endpoint_limits, 0);
    assert_eq!(
        sender.counters().removed_closed,
        2,
        "the old queue and route"
    );
}

/// #821 point 3: an unreliable image's duty feeds the skip policy each
/// lane's heartbeat mark clamped to the terminal bound, so a tail no
/// frame revealed is sealed at its deadline up to the bound and no
/// further.
#[test]
fn an_unreliable_tail_is_sealed_up_to_the_terminal_bound() {
    use karyos_protocol::frame::Lane;
    use karyos_sys::log_buffer::SkipConfig;
    use karyos_sys::receive::{Item, ValidatedDatagram};

    let (mut image, params) = installed_image_with(SkipConfig::unreliable());
    image.reliable = false;
    commit_frame(&mut image, &params, 0, 32);
    let bytes = data_frame(4096, 0, false);
    let datagram = ValidatedDatagram::parse(&bytes, &params).unwrap();
    let Some(Item::Heartbeat(heartbeat)) = datagram.items().next() else {
        panic!("not a heartbeat");
    };
    assert_eq!(
        super::classify_heartbeat(&mut image, &heartbeat),
        super::HeartbeatClass::Fresh
    );
    assert_eq!(
        super::record_terminal(&mut image, Lane::ZERO, 1024),
        super::Terminal::Recorded
    );
    let (_sender, mut receiver) = repairing(image);
    receiver.repair(0, 1).unwrap();
    assert_eq!(receiver.counters().gaps_sealed, 0, "before its deadline");
    for now in [10_000_000_000u64, 20_000_000_000, 30_000_000_000] {
        receiver.repair(0, now).unwrap();
    }
    assert_eq!(receiver.counters().gaps_sealed, 1, "one seal, the tail");
    let owner = &receiver.images[0].owner;
    assert_eq!(owner.first_hole(Lane::ZERO).unwrap(), None);
    assert_eq!(
        owner.high_water(Lane::ZERO),
        Some(1024),
        "not past the bound"
    );
}

/// #821 point 5: a reliable image's tail query the receive owner rejects
/// (here a mark off a frame boundary) is counted in `hole_query_errors`,
/// not dropped silently; no hole is NAKed for it.
#[test]
fn a_rejected_tail_query_is_counted() {
    use karyos_protocol::frame::Lane;

    let (mut image, _params) = installed_image();
    image.heartbeat_marks[0] = Some(100);
    let mut counters = super::ReceiverCounters::default();
    assert!(super::tail_hole(&mut image, Lane::ZERO, 0, 10_000_000_000, &mut counters).is_none());
    assert_eq!(counters.hole_query_errors, 1);
    image.heartbeat_marks[0] = Some(4096);
    let _ = super::tail_hole(&mut image, Lane::ZERO, 0, 10_000_000_000, &mut counters);
    assert_eq!(counters.hole_query_errors, 1, "an aligned mark is no error");
}

/// The sends endpoint 2 makes in [`routed_lane`]'s setup.
const ROUTED_SETUP_SENDS: usize = 1;

/// An endpoint `id` whose socket takes its first `oks` sends, answers the
/// next ones with `first`, then takes every later one; its header-only DATA frames and its DATA sends are
/// recorded as [`header_only_endpoint`]'s.
fn scripted_endpoint(
    id: u32,
    first: &[karyos_io::sockets::ops::SendResult],
    oks: usize,
) -> (
    super::super::Half<Scripted>,
    Headers,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    karyos_io::sockets::scripted::ScriptedSocket,
    karyos_io::sockets::endpoint::SocketsRx<karyos_io::sockets::scripted::ScriptedSocket>,
) {
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;

    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let data = Arc::new(AtomicUsize::new(0));
    let (seen, sent) = (Arc::clone(&frames), Arc::clone(&data));
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            let length = i32::from_le_bytes(datagram[..4].try_into().unwrap());
            if datagram.len() == 32 && length == 32 {
                seen.lock().unwrap().push((
                    u32::from_le_bytes(datagram[20..24].try_into().unwrap()),
                    i32::from_le_bytes(datagram[8..12].try_into().unwrap()),
                    datagram[5],
                ));
            } else if length > 32 {
                sent.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    for _ in 0..oks {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    for result in first {
        observer.push_send(*result);
    }
    for _ in 0..512 {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let instance = InstanceId::new(NonZeroU32::new(id).unwrap());
    let endpoint = SocketsEndpoint::open(&loopback(), instance, socket).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    (super::super::Half::tx(tx), frames, data, observer, rx)
}

/// A routed publication on endpoints 1 and 2, bound on both, its first
/// message sent at 2..6: the sender, the log, the halves, and each
/// endpoint's header-only frames and DATA sends.
#[allow(clippy::type_complexity)]
fn routed_lane(
    second: &[karyos_io::sockets::ops::SendResult],
) -> (
    super::SenderRole,
    super::super::data::testing::TestLog,
    Vec<(EndpointId, super::super::Half<Scripted>)>,
    [Headers; 2],
    [std::sync::Arc<std::sync::atomic::AtomicUsize>; 2],
    karyos_io::sockets::endpoint::SocketsRx<karyos_io::sockets::scripted::ScriptedSocket>,
) {
    use karyos_sys::log_buffer::AppendOptions;

    let config = AgentConfig {
        path_heartbeat_interval: AgentConfig::default()
            .sender_heartbeat_interval
            .saturating_mul(1000),
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) = super::roles(&config).unwrap();
    let (event, mut log) = add_routed(&mut sender);
    assert!(matches!(event, Some(AgentEvent::PublicationAdded { .. })));
    let (one, frames_one, data_one, _, _) = scripted_endpoint(1, &[], 0);
    // Route 2's script starts after the sends of this setup.
    let (two, frames_two, data_two, observer, rx_two) =
        scripted_endpoint(2, second, ROUTED_SETUP_SENDS);
    let mut halves = vec![(EndpointId(1), one), (EndpointId(2), two)];
    for (endpoint, at) in [(1, "10.0.0.2:4000"), (2, "10.0.0.3:4000")] {
        let _ = at;
        let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
        sender.bind(
            EndpointId(endpoint),
            receiver,
            &sm_answer([7, 8], 0),
            None,
            0,
        );
        sender.status(EndpointId(endpoint), receiver, &sm_status([7, 8], 0), 1);
    }
    let _ = log.publications[0]
        .append(&[1; 1000], AppendOptions::default())
        .unwrap();
    for now in 2..6 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    assert_eq!(
        observer.send_calls(),
        ROUTED_SETUP_SENDS as u64,
        "route 2's script lines up"
    );
    (
        sender,
        log,
        halves,
        [frames_one, frames_two],
        [data_one, data_two],
        rx_two,
    )
}

/// G1 (#842): a routed lane with DATA flowing on its routes sends no idle
/// heartbeat, however long it runs; once the DATA stops, one interval on,
/// each route gets one.
#[test]
fn a_routed_lane_with_data_flowing_sends_no_heartbeat() {
    use std::sync::atomic::Ordering;

    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, mut log, mut halves, frames, data, _rx_two) = routed_lane(&[]);
    let mut now = 6;
    for _ in 0..8 {
        now += interval / 2;
        let _ = log.publications[0]
            .append(&[2; 1000], AppendOptions::default())
            .unwrap();
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    assert_eq!(
        (
            data[0].load(Ordering::Relaxed),
            data[1].load(Ordering::Relaxed)
        ),
        (9, 9),
        "DATA on both routes"
    );
    assert_eq!(sender.counters().heartbeats_sent, 0, "busy routes");
    assert!(frames[0].lock().unwrap().is_empty() && frames[1].lock().unwrap().is_empty());
    let _ = sender.duty(&mut halves, now + interval).unwrap();
    assert_eq!(sender.counters().heartbeats_sent, 2, "one per route");
}

/// G2 (#842): route 2 is slow (its socket would block) and holds copies
/// route 1 sent long ago: route 1's heartbeats stop at route 2's frontier,
/// so none announces a position a held copy would still bring. When route
/// 2 then faults, its copies are returned in that serve (it waits for its
/// endpoint's reset holding none, and an unreliable lane does not send
/// them again): route 1's heartbeat then announces what route 1 sent.
#[test]
fn held_copies_on_a_route_hold_back_every_heartbeat() {
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let blocked = SendResult::Error(Errno::AGAIN);
    let (mut sender, mut log, mut halves, frames, data, _rx_two) =
        routed_lane(&[blocked, blocked, blocked, SendResult::Error(Errno::BADF)]);
    for byte in [2, 3] {
        let _ = log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }
    for step in 0..=2 {
        let _ = sender.duty(&mut halves, 6 + step * interval).unwrap();
        let held = sender.publications[0].routed_pending(0, 1);
        assert!(held > 0, "route 2 holds its copies at step {step}");
        let held_from = sender.publications[0].first_held(0, 1).unwrap();
        assert!(
            frames[0]
                .lock()
                .unwrap()
                .iter()
                .all(|(_, offset, _)| u64::try_from(*offset).unwrap() == held_from),
            "route 1 stops at route 2's first held copy {held_from} at step {step}"
        );
    }
    assert!(
        !frames[0].lock().unwrap().is_empty(),
        "route 1 heartbeats while route 2 holds"
    );
    assert_eq!(
        data[0].load(std::sync::atomic::Ordering::Relaxed),
        3,
        "route 1 sent all three"
    );
    // The fault: route 2's copies are returned, none is held.
    let _ = sender.duty(&mut halves, 6 + 3 * interval).unwrap();
    assert!(sender.publications[0].needs_reset(), "route 2 faulted");
    assert_eq!(sender.publications[0].routed_pending(0, 1), 0);
    let _ = sender.duty(&mut halves, 6 + 4 * interval).unwrap();
    let beats = frames[0].lock().unwrap().clone();
    assert_eq!(
        beats.last().map(|(_, offset, _)| *offset),
        Some(3 * 1056),
        "then at what route 1 sent: {beats:?}"
    );
    assert!(frames[1].lock().unwrap().is_empty(), "none on route 2");
}

/// H1/K1 (#842 review): route 2's socket would block, so it holds its
/// copies, its half still held; the next messages find no room on it and
/// it skips them (RP-8), so its frontier passes its held copies. Route 1
/// still heartbeats each interval, at route 2's first held copy: it never
/// announces a position that copy would still bring, and still reveals
/// what lies below it.
#[test]
fn a_route_holding_copies_bounds_the_others_heartbeats() {
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, mut log, mut halves, frames, _data, _rx_two) =
        routed_lane(&[SendResult::Error(Errno::AGAIN); 8]);
    for byte in [2, 3] {
        let _ = log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }
    let _ = sender.duty(&mut halves, 6).unwrap();
    let held_from = sender.publications[0].first_held(0, 1).expect("blocked");
    sender.publications[0].withhold_route(1, 2);
    for byte in [4, 5] {
        let _ = log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }
    let _ = sender.duty(&mut halves, 7).unwrap();
    for step in 1..=4 {
        let _ = sender.duty(&mut halves, 7 + step * interval).unwrap();
        assert_eq!(
            sender.publications[0].first_held(0, 1),
            Some(held_from),
            "route 2 holds its copies at step {step}"
        );
    }
    let frontier = sender.publications[0].route_frontier(0, 1).unwrap();
    assert!(frontier > held_from, "route 2 skipped past its held copies");
    let beats = frames[0].lock().unwrap().clone();
    assert!(
        beats.len() >= 2,
        "route 1 heartbeats each interval: {beats:?}"
    );
    assert!(
        beats
            .iter()
            .all(|(_, offset, _)| u64::try_from(*offset).unwrap() == held_from),
        "at route 2's first held copy {held_from}, not past it: {beats:?}"
    );
    // Its socket takes again: the copies go, and the halves drop clean.
    let mut now = 7 + 5 * interval;
    while sender.publications[0].first_held(0, 1).is_some() && now < 7 + 64 * interval {
        let _ = sender.duty(&mut halves, now).unwrap();
        now += interval;
    }
    assert_eq!(sender.publications[0].first_held(0, 1), None, "sent");
}

/// K3 (#842 review): route 2 leaves, comes back (returning, RP-9), stages
/// the next copy and is refused (its socket full) before its first submit:
/// route 1's heartbeat stops at that copy, which route 2 still brings.
#[test]
fn a_returning_route_holding_a_copy_bounds_the_heartbeat() {
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, mut log, mut halves, frames, _data, _rx_two) =
        routed_lane(&[SendResult::Error(Errno::AGAIN); 8]);
    sender.publications[0].leave_before_serve(1);
    let _ = sender.duty(&mut halves, 6).unwrap();
    assert_eq!(
        sender.publications[0].route_state(1),
        Some((true, false)),
        "left"
    );
    // Past any backoff, a message's serve brings route 2 back, returning;
    // the next one it stages and its socket refuses.
    let back = 6 + 50_000_000;
    let _ = log.publications[0]
        .append(&[2; 1000], AppendOptions::default())
        .unwrap();
    let _ = sender.duty(&mut halves, back).unwrap();
    assert_eq!(
        sender.publications[0].route_state(1),
        Some((false, true)),
        "returning"
    );
    let _ = log.publications[0]
        .append(&[3; 1000], AppendOptions::default())
        .unwrap();
    let _ = sender.duty(&mut halves, back + 1).unwrap();
    let held = sender.publications[0]
        .first_held(0, 1)
        .expect("route 2 holds its copy");
    assert_eq!(
        sender.publications[0].route_state(1),
        Some((false, true)),
        "still returning"
    );
    frames[0].lock().unwrap().clear();
    for step in 1..=3 {
        let _ = sender
            .duty(&mut halves, back + 1 + step * interval)
            .unwrap();
    }
    let beats = frames[0].lock().unwrap().clone();
    assert!(!beats.is_empty(), "route 1 heartbeats");
    assert!(
        beats
            .iter()
            .all(|(_, offset, _)| u64::try_from(*offset).unwrap() == held),
        "at route 2's held copy {held}: {beats:?}"
    );
    // Its socket takes again: the copy goes, and the halves drop clean.
    let mut now = back + 4 * interval;
    while sender.publications[0].first_held(0, 1).is_some() && now < back + 64 * interval {
        now += interval;
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    assert_eq!(sender.publications[0].first_held(0, 1), None, "sent");
}

/// L1 (#842, QS-COORDINATOR): route 2 holds a copy, its half goes away
/// in a reset that does not complete, and it leaves the live set: it can
/// send nothing, so it bounds nothing, and route 1's heartbeat moves on to
/// its own next position. Back in a new epoch, route 2 holds nothing of it.
#[test]
fn a_left_route_with_its_half_away_bounds_nothing() {
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, mut log, mut halves, frames, _data, rx_two) =
        routed_lane(&[SendResult::Error(Errno::AGAIN); 2]);
    for byte in [2, 3] {
        let _ = log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }
    let _ = sender.duty(&mut halves, 6).unwrap();
    assert!(
        sender.publications[0].first_held(0, 1).is_some(),
        "route 2 holds"
    );
    let away = halves.pop().unwrap();
    // Out for a second, past the heartbeats below.
    let backoff = 1_000_000_000;
    sender.publications[0].set_path_backoff(backoff);
    sender.publications[0].leave_before_serve(1);
    let _ = sender.duty(&mut halves, 7).unwrap();
    assert_eq!(
        sender.publications[0].route_state(1).map(|(left, _)| left),
        Some(true),
        "left"
    );
    for step in 1..=3 {
        let _ = sender.duty(&mut halves, 7 + step * interval).unwrap();
    }
    let beats = frames[0].lock().unwrap().clone();
    assert!(!beats.is_empty(), "route 1 heartbeats");
    assert!(
        beats.iter().all(|(_, offset, _)| *offset == 3 * 1056),
        "at route 1's own position: {beats:?}"
    );
    assert_eq!(
        sender.publications[0].first_held(0, 1),
        None,
        "given up for a repair (karyos#1663)"
    );
    // Its endpoint's reset completes: back in a new epoch, the copy is
    // dropped, and the halves drop clean.
    let super::super::Half::Tx(tx) = away.1 else {
        panic!("a TX half");
    };
    let mut endpoint = karyos_io::sockets::endpoint::SocketsEndpoint::join(*tx, rx_two).unwrap();
    let mut report = karyos_io::backend::TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    while report.pop_front().is_some() {}
    let _ = endpoint.reopen(&loopback()).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    halves.push((EndpointId(2), super::super::Half::tx(tx)));
    let back = 7 + 4 * interval;
    let _ = sender.duty(&mut halves, back).unwrap();
    assert_eq!(
        sender.publications[0].first_held(0, 1),
        None,
        "dropped with the old epoch"
    );
    // What the new epoch staged goes out before the halves drop.
    let mut now = back;
    while (0..2).any(|route| sender.publications[0].routed_pending(0, route) > 0)
        && now < back + 64 * interval
    {
        now += interval;
        let _ = sender.duty(&mut halves, now).unwrap();
    }
}

/// L2 (#842 review): route 2 holds a copy and its half goes away, as in a
/// reset of its shared endpoint for another publication, while it stays
/// in the live set: it can send nothing, so it bounds nothing, and route
/// 1's heartbeat moves on to its own next position.
#[test]
fn a_route_whose_half_is_away_bounds_nothing() {
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, mut log, mut halves, frames, _data, _rx_two) =
        routed_lane(&[SendResult::Error(Errno::AGAIN); 2]);
    for byte in [2, 3] {
        let _ = log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }
    let _ = sender.duty(&mut halves, 6).unwrap();
    assert!(
        sender.publications[0].first_held(0, 1).is_some(),
        "route 2 holds"
    );
    let away = halves.pop().unwrap();
    for step in 1..=3 {
        let _ = sender.duty(&mut halves, 6 + step * interval).unwrap();
    }
    assert_eq!(
        sender.publications[0].route_state(1).map(|(left, _)| left),
        Some(false),
        "not left"
    );
    assert_eq!(
        sender.publications[0].first_held(0, 1),
        None,
        "given up for a repair (karyos#1663)"
    );
    let beats = frames[0].lock().unwrap().clone();
    assert!(!beats.is_empty(), "route 1 heartbeats");
    assert!(
        beats.iter().all(|(_, offset, _)| *offset == 3 * 1056),
        "at route 1's own position: {beats:?}"
    );
    // Back in the same epoch (this test's shortcut): its copy was given up,
    // and it holds nothing more.
    halves.push(away);
    let mut now = 6 + 4 * interval;
    while sender.publications[0].first_held(0, 1).is_some() && now < 6 + 64 * interval {
        let _ = sender.duty(&mut halves, now).unwrap();
        now += interval;
    }
    assert_eq!(sender.publications[0].first_held(0, 1), None, "sent");
}

/// L2 pin 3 (#842 review): route 2 holds a copy, its endpoint is reset
/// into a new epoch, and its half comes back, but its reopen in that epoch
/// fails: the copy it still lists is of the old epoch, never sent, so it
/// bounds nothing, and route 1's heartbeat moves on to its own position.
#[test]
fn a_route_back_in_a_new_epoch_but_not_reopened_bounds_nothing() {
    use karyos_io::sockets::ops::{Errno, SendResult};
    use karyos_sys::log_buffer::AppendOptions;

    let interval = AgentConfig::default().sender_heartbeat_interval;
    let (mut sender, mut log, mut halves, frames, _data, rx_two) =
        routed_lane(&[SendResult::Error(Errno::AGAIN); 2]);
    for byte in [2, 3] {
        let _ = log.publications[0]
            .append(&[byte; 1000], AppendOptions::default())
            .unwrap();
    }
    let _ = sender.duty(&mut halves, 6).unwrap();
    assert!(
        sender.publications[0].first_held(0, 1).is_some(),
        "route 2 holds"
    );
    // Its endpoint's reset: a new epoch, in which its open fails.
    let (_, half) = halves.pop().unwrap();
    let super::super::Half::Tx(tx) = half else {
        panic!("a TX half");
    };
    let mut endpoint = karyos_io::sockets::endpoint::SocketsEndpoint::join(*tx, rx_two).unwrap();
    let mut report = karyos_io::backend::TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    while report.pop_front().is_some() {}
    let _ = endpoint.reopen(&loopback()).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    sender.publications[0].fail_route_open(1, true);
    halves.push((EndpointId(2), super::super::Half::tx(tx)));
    frames[0].lock().unwrap().clear();
    for step in 1..=3 {
        let _ = sender.duty(&mut halves, 6 + step * interval).unwrap();
    }
    assert_eq!(
        sender.publications[0].first_held(0, 1),
        None,
        "its old epoch's copy is given up for a repair (karyos#1663)"
    );
    let beats = frames[0].lock().unwrap().clone();
    assert!(!beats.is_empty(), "route 1 heartbeats");
    assert!(
        beats.iter().all(|(_, offset, _)| *offset == 3 * 1056),
        "at route 1's own position: {beats:?}"
    );
    // Its open succeeds: the old copies go with the reopen.
    sender.publications[0].fail_route_open(1, false);
    let mut now = 6 + 4 * interval;
    while (0..2).any(|route| sender.publications[0].routed_pending(0, route) > 0)
        && now < 6 + 64 * interval
    {
        let _ = sender.duty(&mut halves, now).unwrap();
        now += interval;
    }
    assert_eq!(sender.publications[0].first_held(0, 1), None, "gone");
}

/// Plan 164: the receiver's duty retries an unanswered SOLICIT with a
/// the entry's nonce after 50 ms, then 100 ms later, to the same source; DATA
/// in between sends none.
#[test]
fn the_receiver_duty_retries_an_unanswered_solicit() {
    const MS: u64 = 1_000_000;

    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (sessions, _link) = event_ring();
    receiver
        .subscriptions
        .push((EndpointId(1), 6, 1 << 20, true, false));
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let bytes = [0u8; 32];
    let take = || {
        let mut nonces = Vec::new();
        while let Ok(Some(item)) = sender.from_receiver.try_take() {
            if let super::ControlItem::Outgoing {
                destination,
                control: Control::Solicit(solicit),
                ..
            } = item
            {
                assert_eq!(destination, source);
                nonces.push(solicit.challenge.nonce);
            }
        }
        nonces
    };
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 1);
    let first = take();
    assert_eq!(first.len(), 1);
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 10 * MS);
    let _ = receiver
        .duty::<Os>(&mut [], &[], &sessions, 49 * MS)
        .unwrap();
    assert!(take().is_empty(), "not before 50 ms, DATA sends none");
    let _ = receiver
        .duty::<Os>(&mut [], &[], &sessions, 50 * MS + 1)
        .unwrap();
    let second = take();
    assert_eq!(second.len(), 1, "the first retry");
    assert_eq!(second, first, "the entry's nonce");
    let _ = receiver
        .duty::<Os>(&mut [], &[], &sessions, 149 * MS)
        .unwrap();
    assert!(take().is_empty());
    let _ = receiver
        .duty::<Os>(&mut [], &[], &sessions, 151 * MS)
        .unwrap();
    assert_eq!(take().len(), 1, "the second, 100 ms on");
    assert_eq!(receiver.session_counters().solicit_retries, 2);
}

/// The follow-up of #829's review, point 2, and QS-COORDINATOR's T1 rule
/// on #838: an entry whose live route stays in use (a queue on it would not
/// close) is counted failed once per entry, and a single route's failure
/// never resets the shared endpoint.
#[test]
fn a_route_in_use_counts_once_and_resets_nothing() {
    use karyos_io::backend::{Authority, TxQueueConfig};

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.9:5000".parse().unwrap()).unwrap();
    let open = |tx: &mut Box<karyos_io::sockets::endpoint::SocketsTx<_>>| {
        tx.open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            std::num::NonZeroU16::MIN,
        ))
        .unwrap()
    };
    // A queue that stays open on the route, and a stale one in the entry.
    let _held = open(tx);
    let stale = open(tx);
    let mut report = karyos_io::backend::TxReport::new();
    let _ = tx.close_queue(stale, &mut report);
    let mut queues = [None; super::super::data::OPENED_QUEUES];
    queues[0] = Some(stale);
    let entry = super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch: tx.capabilities().epoch,
        route,
        queues,
        sender: None,
        since: None,
    };
    sender.closing.push(entry);
    sender.closing.push(entry);
    sender.close_removed(&mut halves, 0);
    let counters = sender.counters();
    assert_eq!(
        counters.removed_close_failed, 2,
        "once per entry: {counters:?}"
    );
    let mut asked = 0;
    sender.request_resets(|_, _| {
        asked += 1;
        true
    });
    assert_eq!(asked, 0, "a route's failure resets nothing");
}

/// Review T1 of #838 (QS-COORDINATOR's rule): an entry whose handles are
/// already gone (its queue and route unknown to a healthy shared
/// endpoint) counts as closed, and no reset is asked for.
#[test]
fn a_close_of_handles_already_gone_asks_no_reset() {
    use karyos_io::backend::{Authority, TxQueueConfig, TxReport};

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.9:5000".parse().unwrap()).unwrap();
    let queue = tx
        .open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            std::num::NonZeroU16::MIN,
        ))
        .unwrap();
    let _ = tx.close_queue(queue, &mut TxReport::new());
    let _ = tx.remove_route(route);
    let mut queues = [None; super::super::data::OPENED_QUEUES];
    queues[0] = Some(queue);
    sender.closing.push(super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch: tx.capabilities().epoch,
        route,
        queues,
        sender: None,
        since: None,
    });
    sender.close_removed(&mut halves, 0);
    let counters = sender.counters();
    assert_eq!(counters.removed_close_failed, 0, "{counters:?}");
    assert_eq!(
        counters.removed_closed, 2,
        "a queue and a route already gone"
    );
    let mut asked = 0;
    sender.request_resets(|_, _| {
        asked += 1;
        true
    });
    assert_eq!(asked, 0, "nothing held, nothing to reset");
}

/// The follow-up of #829's review, point 3: an entry of an older epoch
/// than its endpoint's half (the endpoint was reset since) is dropped and
/// counted.
#[test]
fn an_entry_of_another_epoch_is_dropped_and_counted() {
    use karyos_io::backend::{InstanceId, TxReport};
    use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
    use karyos_io::sockets::scripted::ScriptedSocket;

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let config = SocketsConfig::new("10.0.0.1:7000".parse().unwrap());
    let endpoint =
        SocketsEndpoint::open(&config, InstanceId::FIRST, ScriptedSocket::new()).unwrap();
    let (mut tx, rx) = endpoint.split().unwrap();
    let route = tx.add_route("10.0.0.9:5000".parse().unwrap()).unwrap();
    let older = tx.capabilities().epoch;
    let mut endpoint = SocketsEndpoint::join(tx, rx).unwrap();
    let mut report = TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    let _ = endpoint.reopen(&config).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    assert!(tx.capabilities().epoch > older);
    let mut halves: Halves = vec![(EndpointId(1), super::super::Half::tx(tx))];
    sender.closing.push(super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch: older,
        route,
        queues: [None; super::super::data::OPENED_QUEUES],
        sender: None,
        since: None,
    });
    sender.close_removed(&mut halves, 0);
    let counters = sender.counters();
    assert_eq!(counters.removed_dropped, 1, "{counters:?}");
    assert_eq!(
        (counters.removed_closed, counters.removed_close_failed),
        (0, 0)
    );
}

fn route_limit_after(failed_close: bool, routed: bool) -> (usize, bool) {
    limit_after(LimitCase {
        failed_close,
        routed,
        cycles: 10,
        ..LimitCase::default()
    })
}

/// Runs `case` against an endpoint whose one route (or one queue) a keeper
/// holds: how many resets of endpoint 1 were asked for, and whether the
/// publication opens once the reset is served.
fn limit_after(case: LimitCase) -> (usize, bool) {
    let LimitCase {
        failed_close,
        routed,
        fanout,
        queue_limit,
        cycles,
    } = case;
    use karyos_io::backend::{Authority, InstanceId, TxQueueConfig, TxReport};
    use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
    use karyos_io::sockets::scripted::ScriptedSocket;

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(64).unwrap());
    let mut config = SocketsConfig::new("10.0.0.1:7000".parse().unwrap());
    if queue_limit {
        config.max_routes = std::num::NonZeroU16::new(2).unwrap();
        config.max_queues = std::num::NonZeroU16::MIN;
    } else {
        config.max_routes = std::num::NonZeroU16::MIN;
    }
    let (mut tx, rx) = SocketsEndpoint::open(&config, InstanceId::FIRST, ScriptedSocket::new())
        .unwrap()
        .split()
        .unwrap();
    // The endpoint's one route, kept in use.
    let route = tx.add_route("10.0.0.8:5000".parse().unwrap()).unwrap();
    let _keeper = tx
        .open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            std::num::NonZeroU16::MIN,
        ))
        .unwrap();
    let epoch = tx.capabilities().epoch;
    let mut halves: Halves = vec![(EndpointId(1), super::super::Half::tx(tx))];
    if routed {
        let (half, _frames, _data, _rx) = header_only_endpoint();
        halves.push((EndpointId(2), half));
    }
    if failed_close {
        sender.closing.push(super::super::data::Opened {
            endpoint: EndpointId(1),
            epoch,
            route,
            queues: [None; super::super::data::OPENED_QUEUES],
            sender: None,
            since: None,
        });
    }
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let term = publication(EndpointId(1)).term;
    let (path, _log) = if routed {
        super::super::data::testing::outbound_routed(
            &[(EndpointId(1), receiver), (EndpointId(2), receiver)],
            alias(),
            term,
            1,
            false,
        )
    } else {
        let (mut path, log) =
            super::super::data::testing::outbound(EndpointId(1), alias(), receiver, term, 1, false);
        if fanout {
            path.set_destinations(
                crate::agents::data::DEFAULT_MAX_DESTINATIONS,
                &[receiver],
                &[],
                Some(true),
            )
            .unwrap();
        }
        (path, log)
    };
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    for (endpoint, _) in &halves {
        sender.bind(*endpoint, receiver, &sm_answer([7, 8], 0), None, 0);
        sender.status(*endpoint, receiver, &sm_status([7, 8], 0), 1);
    }
    let mut asked = 0usize;
    let end = 2 + cycles;
    for now in 2..end {
        let _ = sender.duty(&mut halves, now).unwrap();
        sender.request_resets(|endpoint, standing| {
            if endpoint == EndpointId(1) {
                asked += 1;
            }
            assert_eq!(standing, Some(epoch), "tagged with its epoch");
            true
        });
    }
    let failures = |sender: &super::SenderRole<karyos_sys::term_bytes::HeapTerms>| {
        let counters = sender.publications[0].counters();
        if queue_limit {
            counters.queue_failures
        } else {
            counters.route_failures
        }
    };
    let refused = failures(&sender);
    assert!(refused >= 1, "refused: {refused}");
    if failed_close {
        assert_eq!(sender.counters().removed_close_failed, 1, "counted once");
    }
    if asked == 0 {
        return (asked, false);
    }
    // The reset, served: endpoint 1 comes back in a new epoch, its route
    // table empty.
    let at = halves
        .iter()
        .position(|(endpoint, _)| *endpoint == EndpointId(1))
        .unwrap();
    let super::super::Half::Tx(tx) = halves.remove(at).1 else {
        panic!("a TX half");
    };
    let mut endpoint = SocketsEndpoint::join(*tx, rx).unwrap();
    let mut report = TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    let _ = endpoint.reopen(&config).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    halves.insert(at, (EndpointId(1), super::super::Half::tx(tx)));
    let before = failures(&sender);
    // Past any open spacing of a multi-destination target.
    for now in [
        end,
        end + 1,
        end + 1_000_000_000_000,
        end + 1_000_000_000_001,
    ] {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    let opened = failures(&sender) == before;
    (asked, opened)
}

/// (a), (c), (d): a failed close, then a single-destination publication
/// refused for the route limit on every serve: one reset of the epoch is
/// asked for, the failed close counted once, and the route opens after it.
#[test]
fn a_route_limit_after_a_failed_close_asks_one_reset() {
    let (asked, opened) = route_limit_after(true, false);
    assert_eq!(asked, 1, "once per epoch");
    assert!(opened, "the route opens after the reset");
}

/// (a) over redundant paths: the routed publication's refused route asks
/// for its endpoint's one reset, and opens after it.
#[test]
fn a_routed_route_limit_after_a_failed_close_asks_one_reset() {
    let (asked, opened) = route_limit_after(true, true);
    assert_eq!(asked, 1, "once per epoch");
    assert!(opened, "the route opens after the reset");
}

/// (b): the route limit with no failed close in the epoch is an ordinary
/// refusal and resets nothing.
#[test]
fn a_route_limit_without_a_failed_close_resets_nothing() {
    assert_eq!(route_limit_after(false, false).0, 0);
    assert_eq!(route_limit_after(false, true).0, 0);
}

/// #838: however long the limit holds, the sender asks for the epoch's
/// reset once; a deferral is the endpoint table's to serve
/// (`a_deferred_request_is_served_when_its_interval_ends`).
#[test]
fn the_sender_asks_one_reset_per_epoch() {
    let cycles = 2 * super::super::data::RESET_REQUEST_CYCLES + 4;
    let (asked, opened) = limit_after(LimitCase {
        failed_close: true,
        cycles,
        ..LimitCase::default()
    });
    assert_eq!(asked, 1, "once per epoch");
    assert!(opened, "the route opens after the reset");
}

/// Y2 (#838): a queue refused for the endpoint's queue limit after a
/// failed close asks for the reset, as a refused route does.
#[test]
fn a_queue_limit_after_a_failed_close_asks_one_reset() {
    let (asked, opened) = limit_after(LimitCase {
        failed_close: true,
        queue_limit: true,
        cycles: 10,
        ..LimitCase::default()
    });
    assert_eq!(asked, 1);
    assert!(opened, "the queues open after the reset");
    let (asked, _) = limit_after(LimitCase {
        queue_limit: true,
        cycles: 10,
        ..LimitCase::default()
    });
    assert_eq!(asked, 0, "an ordinary queue limit resets nothing");
}

/// (a) on a multi-destination path: its refused route asks for the reset.
#[test]
fn a_fanout_route_limit_after_a_failed_close_asks_one_reset() {
    let (asked, opened) = limit_after(LimitCase {
        failed_close: true,
        fanout: true,
        cycles: 10,
        ..LimitCase::default()
    });
    assert_eq!(asked, 1);
    assert!(opened, "the target opens after the reset");
}

/// Y3 (#838; QS-COORDINATOR 34443): a removed entry whose queue still has
/// frames in flight is closed again at each duty and is not counted as
/// failed while it is within `CLOSE_IN_FLIGHT_TIMEOUT`; closed then, no
/// reset follows. Still in flight past the bound, it counts once.
#[test]
fn a_close_in_flight_fails_only_past_the_bound() {
    use super::super::CLOSE_IN_FLIGHT_TIMEOUT;

    for (in_flight, failed) in [(3u32, 0u64), (u32::MAX, 1)] {
        let (mut sender, _receiver) =
            super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
        let (half, _frames, _data, _rx) = header_only_endpoint();
        let mut halves: Halves = vec![(EndpointId(1), half)];
        let super::super::Half::Tx(tx) = &mut halves[0].1 else {
            panic!("a TX half");
        };
        let route = tx.add_route("10.0.0.8:5000".parse().unwrap()).unwrap();
        let epoch = tx.capabilities().epoch;
        sender.closing.push(super::super::data::Opened {
            endpoint: EndpointId(1),
            epoch,
            route,
            queues: [None; super::super::data::OPENED_QUEUES],
            sender: None,
            since: None,
        });
        sender.close_in_flight = in_flight;
        // Duties within the bound: in flight, never failed.
        for now in [0, 1, 2, CLOSE_IN_FLIGHT_TIMEOUT / 2] {
            let _ = sender.duty(&mut halves, now).unwrap();
            assert_eq!(
                sender.counters().removed_close_failed,
                0,
                "within the bound at {now}"
            );
        }
        let _ = sender.duty(&mut halves, CLOSE_IN_FLIGHT_TIMEOUT).unwrap();
        let counters = sender.counters();
        assert_eq!(counters.removed_close_deferred, 1, "deferred once");
        assert_eq!(
            counters.removed_close_failed, failed,
            "in flight {in_flight}"
        );
        assert_eq!(counters.removed_close_timeouts, failed, "past the bound");
        assert_eq!(counters.removed_closed, 1 - failed, "the route closed");
    }
}

/// #838 (QS-COORDINATOR): more removed entries in flight than
/// `closing_again` holds are never failed for want of room: the ones past
/// its capacity stay in the close list for the next duty, counted.
#[test]
fn a_full_closing_again_fails_nothing() {
    let config = AgentConfig {
        publications: 1,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.8:5000".parse().unwrap()).unwrap();
    let epoch = tx.capabilities().epoch;
    let entry = super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch,
        route,
        queues: [None; super::super::data::OPENED_QUEUES],
        sender: None,
        since: None,
    };
    let room = sender.closing_again.capacity();
    sender.close_in_flight = u32::MAX;
    // One duty fills `closing_again` with entries still in flight.
    for _ in 0..room {
        sender.closing.push(entry);
    }
    let _ = sender.duty(&mut halves, 0).unwrap();
    assert_eq!(sender.closing_again.len(), room, "full");
    // A later removal finds no room: kept in the close list, not failed.
    sender.closing.push(entry);
    let _ = sender.duty(&mut halves, 1).unwrap();
    let counters = sender.counters();
    assert_eq!(counters.removed_close_deferred as usize, room);
    assert_eq!(
        counters.removed_close_failed, 0,
        "no failure for want of room"
    );
    assert_eq!(
        counters.removed_close_overflow, 1,
        "the overflow is counted"
    );
    assert_eq!(sender.closing.len(), 1, "kept for the next duty");
    sender.close_in_flight = 0;
    sender.closing.clear();
    sender.closing_again.clear();
}

/// #838 review: an entry in flight whose re-close then fails with a real
/// close error (its route still in use) counts as failed at once, not at
/// the time bound.
#[test]
fn a_real_error_at_the_re_close_fails_at_once() {
    use karyos_io::backend::{Authority, TxQueueConfig};

    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.8:5000".parse().unwrap()).unwrap();
    // A queue the entry does not list keeps the route in use.
    let _keeper = tx
        .open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            std::num::NonZeroU16::MIN,
        ))
        .unwrap();
    let epoch = tx.capabilities().epoch;
    sender.closing.push(super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch,
        route,
        queues: [None; super::super::data::OPENED_QUEUES],
        sender: None,
        since: None,
    });
    sender.close_in_flight = 1;
    let _ = sender.duty(&mut halves, 0).unwrap();
    assert_eq!(
        sender.counters().removed_close_deferred,
        1,
        "in flight first"
    );
    assert_eq!(sender.counters().removed_close_failed, 0);
    let _ = sender.duty(&mut halves, 1).unwrap();
    let counters = sender.counters();
    assert_eq!(counters.removed_close_failed, 1, "failed at the next duty");
    assert_eq!(counters.removed_close_timeouts, 0, "not by the bound");
}

/// Y2 (#838): a control route refused for the endpoint's route limit, or a
/// control queue for its queue limit, is reported with its epoch; an
/// evicted entry in flight is closed at the next use, and counts as a
/// failed close only when it is still in flight then.
#[test]
fn control_routes_report_limits_and_failed_closes() {
    use karyos_io::backend::{Authority, InstanceId, TxQueueConfig};
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::{ControlRefusal, ControlRoutes};

    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let open = |routes: u16, queues: u16| {
        let socket = ScriptedSocket::new();
        for _ in 0..8 {
            socket.push_send(karyos_io::sockets::ops::SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let mut config = loopback();
        config.max_routes = std::num::NonZeroU16::new(routes).unwrap();
        config.max_queues = std::num::NonZeroU16::new(queues).unwrap();
        let endpoint = SocketsEndpoint::open(&config, InstanceId::FIRST, socket).unwrap();
        endpoint.split().unwrap().0
    };
    // The route table full.
    for queue_limit in [false, true] {
        let mut tx = if queue_limit { open(2, 1) } else { open(1, 1) };
        let route = tx.add_route(at(41_009)).unwrap();
        let _keeper = tx
            .open_queue(TxQueueConfig::new(
                Authority::FIRST,
                route,
                std::num::NonZeroU16::MIN,
            ))
            .unwrap();
        let mut routes = ControlRoutes::new(2);
        assert!(
            routes
                .send(&mut tx, at(41_001), &challenge_control())
                .is_err()
        );
        let epoch = tx.capabilities().epoch;
        assert_eq!(
            routes.take_refusal(),
            Some((
                epoch,
                ControlRefusal {
                    limited: true,
                    close_failed: 0,
                    in_doubt: false,
                }
            )),
            "queue limit {queue_limit}"
        );
        assert_eq!(routes.take_refusal(), None, "taken");
    }
    // An eviction in flight, then a burst of sends: none of them marks it
    // failed. The duty closes it again, with no further send: closed, or
    // still in flight and kept in its place, not failed.
    for (in_flight, lingering) in [(1u32, 0usize), (3, 1)] {
        let mut tx = open(4, 4);
        let mut routes = ControlRoutes::new(1);
        routes
            .send(&mut tx, at(41_001), &challenge_control())
            .unwrap();
        routes.close_in_flight = in_flight;
        routes
            .send(&mut tx, at(41_002), &challenge_control())
            .unwrap();
        for _ in 0..3 {
            routes
                .send(&mut tx, at(41_002), &challenge_control())
                .unwrap();
        }
        assert_eq!(routes.take_refusal(), None, "not failed before the duty");
        routes.close_lingering(&mut tx, 0);
        assert_eq!(
            routes.lingering(),
            lingering,
            "still in flight keeps its place"
        );
        assert_eq!(routes.take_refusal(), None, "not failed: {in_flight}");
        // Its socket clears: the next duty closes it, and nothing leaks.
        routes.close_in_flight = 0;
        routes.close_lingering(&mut tx, 1);
        assert_eq!(routes.lingering(), 0, "closed");
    }
}

/// Y2 (#838) on the sender: a control route that would not close in the
/// epoch, then a control refused for the endpoint's limit, asks for its
/// reset; the limit alone, or a failed close of another epoch, does not.
#[test]
fn a_control_close_failure_counts_for_the_limit() {
    use super::super::control::ControlRefusal;

    for (close_failed, same_epoch, expected) in
        [(true, true, 1usize), (false, true, 0), (true, false, 0)]
    {
        let (mut sender, _receiver) =
            super::roles::<karyos_sys::term_bytes::HeapTerms>(&AgentConfig::default()).unwrap();
        let (half, _frames, _data, _rx) = header_only_endpoint();
        let mut halves: Halves = vec![(EndpointId(1), half)];
        let super::super::Half::Tx(tx) = &halves[0].1 else {
            panic!("a TX half");
        };
        let epoch = tx.capabilities().epoch;
        let slot = &mut sender.routes[0];
        slot.endpoint = Some(EndpointId(1));
        if close_failed {
            slot.routes.refuse(
                epoch,
                ControlRefusal {
                    limited: false,
                    close_failed: 1,
                    in_doubt: false,
                },
            );
        }
        let _ = sender.duty(&mut halves, 0).unwrap();
        let limited_in = if same_epoch {
            epoch
        } else {
            karyos_io::backend::BackendEpoch::new(epoch.get().checked_add(1).unwrap())
        };
        sender.routes[0].routes.refuse(
            limited_in,
            ControlRefusal {
                limited: true,
                close_failed: 0,
                in_doubt: false,
            },
        );
        let mut asked = 0usize;
        for now in 1..4 {
            let _ = sender.duty(&mut halves, now).unwrap();
            sender.request_resets(|endpoint, _| {
                asked += usize::from(endpoint == EndpointId(1));
                true
            });
        }
        assert_eq!(
            asked, expected,
            "close failed {close_failed}, same epoch {same_epoch}"
        );
        assert_eq!(
            sender.counters().removed_close_failed,
            u64::from(close_failed)
        );
    }
}

/// D3 (#849 review): a control route evicted with frames in flight keeps
/// its place across the sender's duties, not counted as failed, while it
/// is still in flight within `CONTROL_CLOSE_TIMEOUT`; past it, it counts
/// as a failed close, once, and leaves the cache. One that closes in time
/// is never failed.
#[test]
fn the_duty_closes_an_evicted_control_route_in_flight() {
    use super::super::control::CONTROL_CLOSE_TIMEOUT;

    for clears in [true, false] {
        let config = AgentConfig {
            control_routes: 1,
            ..AgentConfig::default()
        };
        let (mut sender, _receiver) =
            super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
        let (half, _frames, _data, _rx) = header_only_endpoint();
        let mut halves: Halves = vec![(EndpointId(1), half)];
        let control = challenge_control();
        let first: SocketAddr = "10.0.0.8:5000".parse().unwrap();
        let second: SocketAddr = "10.0.0.9:5000".parse().unwrap();
        let _ = sender.send(&mut halves, EndpointId(1), first, &control);
        let slot = sender
            .routes
            .iter()
            .position(|slot| slot.endpoint == Some(EndpointId(1)))
            .unwrap();
        sender.routes[slot].routes.hold_closes = true;
        // Evicts the first destination's route, in flight.
        let _ = sender.send(&mut halves, EndpointId(1), second, &control);
        for now in [0, 1, CONTROL_CLOSE_TIMEOUT / 2] {
            let _ = sender.duty(&mut halves, now).unwrap();
            assert_eq!(sender.routes[slot].routes.lingering(), 1, "kept at {now}");
            assert_eq!(
                sender.counters().removed_close_failed,
                0,
                "not failed at {now}"
            );
        }
        if clears {
            sender.routes[slot].routes.hold_closes = false;
        }
        let _ = sender.duty(&mut halves, CONTROL_CLOSE_TIMEOUT).unwrap();
        assert_eq!(sender.routes[slot].routes.lingering(), 0, "gone");
        assert_eq!(
            sender.counters().removed_close_failed,
            u64::from(!clears),
            "failed only past the bound"
        );
        assert_eq!(
            sender.routes[slot].routes.close_timeouts,
            u64::from(!clears)
        );
        sender.routes[slot].routes.hold_closes = false;
    }
}

/// #838 review: a burst to more distinct destinations than the cache and
/// its in-flight list hold marks no close failed: with the list full of
/// entries still in flight, a further destination's send is refused until
/// the duty closes them, and then goes out.
#[test]
fn a_burst_to_many_destinations_fails_no_close_in_flight() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::ControlRoutes;

    let socket = ScriptedSocket::new();
    for _ in 0..8 {
        socket.push_send(karyos_io::sockets::ops::SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let mut routes = ControlRoutes::new(1);
    routes
        .send(&mut tx, at(41_001), &challenge_control())
        .unwrap();
    // A's eviction, then its reclose at C: both in flight.
    routes.close_in_flight = 8;
    routes
        .send(&mut tx, at(41_002), &challenge_control())
        .unwrap();
    assert!(
        routes
            .send(&mut tx, at(41_003), &challenge_control())
            .is_err(),
        "C waits"
    );
    assert_eq!(routes.take_refusal(), None, "nothing failed, no limit");
    // The duty closes what has closed since; C goes out.
    routes.close_in_flight = 0;
    routes.close_lingering(&mut tx, 0);
    assert_eq!(routes.take_refusal(), None);
    routes
        .send(&mut tx, at(41_003), &challenge_control())
        .unwrap();
    assert_eq!(routes.cached(), [at(41_003)]);
}

/// An endpoint on a scripted socket that takes every send, recording each
/// datagram's destination in order.
fn recording_tx() -> (
    karyos_io::sockets::endpoint::SocketsTx<karyos_io::sockets::scripted::ScriptedSocket>,
    std::sync::Arc<std::sync::Mutex<Vec<SocketAddr>>>,
) {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;

    let socket = ScriptedSocket::new();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&seen);
    socket
        .observer()
        .set_send_hook(Box::new(move |route, datagrams| {
            for _ in datagrams {
                log.lock().unwrap().push(route.address());
            }
        }));
    for _ in 0..256 {
        socket.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    (endpoint.split().unwrap().0, seen)
}

/// C1 (#838 review): entries evicted with frames in flight, by the cache
/// or by a failed claim or send, never grow the cache past the capacity
/// allocated at creation: once it is full of entries still closing, a
/// further destination is blocked, not added.
#[test]
fn closing_control_routes_stay_within_their_capacity() {
    use super::super::control::{ControlRoutes, ControlSendError};

    let (mut tx, _seen) = recording_tx();
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let mut routes = ControlRoutes::new(1);
    let (_, capacity) = routes.entries();
    routes
        .send(&mut tx, at(41_001), &challenge_control())
        .unwrap();
    routes.hold_closes = true;
    let mut blocked = 0;
    for port in 41_002..41_010 {
        if routes.send(&mut tx, at(port), &challenge_control()) == Err(ControlSendError::Blocked) {
            blocked += 1;
        }
        let (len, now) = routes.entries();
        assert!(len <= capacity, "{len} entries in {capacity}");
        assert_eq!(now, capacity, "no reallocation");
    }
    assert!(blocked > 0, "full of closing entries: blocked");
    assert_eq!(routes.take_refusal(), None, "nothing failed, no limit");
}

/// C2 (#838 review): ANNOUNCEs to sixteen destinations through a cache of
/// one, every eviction still in flight: those refused wait in order, and
/// at the following duties every destination gets its ANNOUNCE, in order,
/// none twice.
#[test]
fn refused_announces_wait_in_order_and_all_go() {
    use super::super::control::ControlRoutes;

    let (mut tx, seen) = recording_tx();
    let at = |index: u16| SocketAddr::from(([127, 0, 0, 1], 42_000 + index));
    let mut routes = ControlRoutes::new(1);
    routes.hold_closes = true;
    let mut waited = 0;
    for index in 1..=16 {
        if !routes
            .send_or_wait(&mut tx, at(index), &challenge_control())
            .unwrap()
        {
            waited += 1;
        }
    }
    assert!(waited > 0, "some waited");
    assert_eq!(routes.waiting(), waited);
    routes.hold_closes = false;
    for _ in 0..4 {
        routes.close_lingering(&mut tx, 0);
    }
    assert_eq!(routes.waiting(), 0, "all sent");
    let sent = seen.lock().unwrap().clone();
    assert_eq!(
        sent,
        (1..=16).map(at).collect::<Vec<_>>(),
        "in order, once each"
    );
}

/// C2 (#838, QS-COORDINATOR): ANNOUNCE rounds to sixteen destinations
/// refused cycle after cycle never overflow the waiting room: one waits
/// per destination, the latest replacing the earlier, nothing is dropped,
/// and once the routes close every destination gets its ANNOUNCE.
#[test]
fn repeated_refused_announces_wait_once_per_destination() {
    use std::collections::BTreeMap;

    use super::super::control::ControlRoutes;

    let (mut tx, seen) = recording_tx();
    let at = |index: u16| SocketAddr::from(([127, 0, 0, 1], 43_000 + index));
    let mut routes = ControlRoutes::new(1);
    routes.hold_closes = true;
    for _round in 0..5 {
        for index in 1..=16 {
            let _ = routes
                .send_or_wait(&mut tx, at(index), &challenge_control())
                .unwrap();
        }
        assert!(
            routes.waiting() <= 16,
            "one per destination: {}",
            routes.waiting()
        );
    }
    assert_eq!(routes.waits_dropped, 0, "nothing dropped");
    routes.hold_closes = false;
    for _ in 0..4 {
        routes.close_lingering(&mut tx, 0);
    }
    assert_eq!(routes.waiting(), 0, "all sent");
    let mut per: BTreeMap<SocketAddr, usize> = BTreeMap::new();
    for address in seen.lock().unwrap().iter() {
        *per.entry(*address).or_default() += 1;
    }
    assert!(
        (1..=16).all(|index| per.get(&at(index)).is_some_and(|count| *count >= 1)),
        "every destination got its ANNOUNCE: {per:?}"
    );
}

/// An endpoint on a scripted socket whose every send would block, split.
fn blocking_endpoint() -> (
    karyos_io::sockets::endpoint::SocketsTx<karyos_io::sockets::scripted::ScriptedSocket>,
    karyos_io::sockets::endpoint::SocketsRx<karyos_io::sockets::scripted::ScriptedSocket>,
) {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;

    let endpoint =
        SocketsEndpoint::open(&loopback(), InstanceId::FIRST, ScriptedSocket::new()).unwrap();
    endpoint.split().unwrap()
}

/// #849 (QS-COORDINATOR): with a cache of one, controls that are claimed
/// but not sent (the socket would block) never grow the cache past the
/// capacity allocated at creation, and no route is given up as failed to
/// make room: a further destination is refused `Blocked` instead.
#[test]
fn unsent_controls_stay_within_the_capacity() {
    use super::super::control::{ControlRoutes, ControlSendError};

    let (mut tx, rx) = blocking_endpoint();
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let mut routes = ControlRoutes::new(1);
    let (_, capacity) = routes.entries();
    routes.hold_closes = true;
    let mut blocked = 0;
    for port in 44_001..44_006 {
        if routes.send(&mut tx, at(port), &challenge_control()) == Err(ControlSendError::Blocked) {
            blocked += 1;
        }
        let (len, now) = routes.entries();
        assert!(len <= capacity, "{len} entries in {capacity}");
        assert_eq!(now, capacity, "no reallocation");
    }
    assert!(blocked > 0, "full: blocked");
    assert_eq!(routes.take_refusal(), None, "no close failed, no limit");
    // The endpoint's reset drops what would not close.
    let mut endpoint = karyos_io::sockets::endpoint::SocketsEndpoint::join(tx, rx).unwrap();
    let mut report = karyos_io::backend::TxReport::new();
    while endpoint.reset(&mut report).more {
        while report.pop_front().is_some() {}
    }
    while report.pop_front().is_some() {}
}

/// #849 (QS-COORDINATOR): ANNOUNCEs waiting for a destination that is
/// removed, or of a publication that is removed, are purged.
#[test]
fn waiting_announces_are_purged_on_removal() {
    use karyos_protocol::network::Control;

    use super::super::control::ControlRoutes;

    let (mut tx, _seen) = recording_tx();
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let announce = Control::SetupAnnounce(karyos_protocol::network::SetupAnnounce {
        alias: alias(),
        identity: identity(),
        term: TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        },
        lane_count: 1,
    });
    let mut routes = ControlRoutes::new(1);
    routes.hold_closes = true;
    for port in 45_001..45_006 {
        let _ = routes.send_or_wait(&mut tx, at(port), &announce).unwrap();
    }
    let waiting = routes.waiting();
    assert!(waiting >= 2, "some wait: {waiting}");
    let Control::SetupAnnounce(setup) = announce else {
        unreachable!()
    };
    routes.purge_announces(setup.alias, Some(at(45_005)));
    assert_eq!(routes.waiting(), waiting - 1, "the removed destination's");
    routes.purge_announces(setup.alias, None);
    assert_eq!(routes.waiting(), 0, "the removed publication's");
}

/// #849 (QS-COORDINATOR): a control other than an ANNOUNCE refused while
/// every cached route is closing is dropped and counted by kind, never
/// silently.
#[test]
fn a_blocked_control_is_counted_by_kind() {
    let config = AgentConfig {
        control_routes: 1,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let control = challenge_control();
    let at = |port| SocketAddr::from(([10, 0, 0, 8], port));
    let _ = sender.send(&mut halves, EndpointId(1), at(5000), &control);
    sender
        .routes
        .iter_mut()
        .find(|slot| slot.endpoint == Some(EndpointId(1)))
        .unwrap()
        .routes
        .hold_closes = true;
    for port in 5001..5005 {
        let _ = sender.send(&mut halves, EndpointId(1), at(port), &control);
    }
    assert!(
        sender.counters().blocked_other >= 1,
        "{:?}",
        sender.counters()
    );
}

/// D2 (#849 review): through the sender, ANNOUNCEs waiting for a
/// publication's endpoint are purged once the publication starts draining:
/// it announces nothing more.
#[test]
fn a_draining_publication_purges_its_waiting_announces() {
    use karyos_protocol::network::Control;

    let config = AgentConfig {
        control_routes: 1,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(4).unwrap());
    let (path, _log) = outbound(EndpointId(1), "10.0.0.9:5000".parse().unwrap());
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound: path,
        guard: None,
        roles: None,
    });
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let announce = Control::SetupAnnounce(karyos_protocol::network::SetupAnnounce {
        alias: alias(),
        identity: identity(),
        term: TermParams {
            term_length: 65_536,
            initial_term_id: 9,
            mtu: 1408,
        },
        lane_count: 1,
    });
    let at = |port| SocketAddr::from(([10, 0, 0, 9], port));
    let _ = sender.send_or_wait(&mut halves, EndpointId(1), at(5000), &announce);
    let slot = sender
        .routes
        .iter_mut()
        .position(|slot| slot.endpoint == Some(EndpointId(1)))
        .unwrap();
    sender.routes[slot].routes.hold_closes = true;
    for port in 5001..5006 {
        let _ = sender.send_or_wait(&mut halves, EndpointId(1), at(port), &announce);
    }
    assert!(sender.routes[slot].routes.waiting() > 0, "some wait");
    let _ = sender.begin_remove::<Os>(EndpointId(1), alias(), 1, 0);
    assert_eq!(sender.routes[slot].routes.waiting(), 0, "purged");
    sender.routes[slot].routes.hold_closes = false;
}

/// #838 review (E1): with `closing_again` full and the overflow waiting in
/// the close list, another full share of removals still finds room in it,
/// so nothing goes unrecorded.
#[test]
fn the_close_list_has_room_past_a_full_wait_list() {
    let config = AgentConfig {
        publications: 1,
        ..AgentConfig::default()
    };
    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
    let (half, _frames, _data, _rx) = header_only_endpoint();
    let mut halves: Halves = vec![(EndpointId(1), half)];
    let super::super::Half::Tx(tx) = &mut halves[0].1 else {
        panic!("a TX half");
    };
    let route = tx.add_route("10.0.0.8:5000".parse().unwrap()).unwrap();
    let epoch = tx.capabilities().epoch;
    let entry = super::super::data::Opened {
        endpoint: EndpointId(1),
        epoch,
        route,
        queues: [None; super::super::data::OPENED_QUEUES],
        sender: None,
        since: None,
    };
    let share = sender.closing_again.capacity();
    sender.close_in_flight = u32::MAX;
    // A share fills `closing_again`, a second waits in the close list.
    for _ in 0..share {
        sender.closing.push(entry);
    }
    let _ = sender.duty(&mut halves, 0).unwrap();
    for _ in 0..share {
        sender.closing.push(entry);
    }
    let _ = sender.duty(&mut halves, 1).unwrap();
    assert_eq!(sender.closing.len(), share, "the overflow waits");
    // A third share of removals still fits.
    assert!(
        sender.closing.capacity() - sender.closing.len() >= share,
        "room for another share: {} of {}",
        sender.closing.len(),
        sender.closing.capacity()
    );
    assert_eq!(sender.counters().removed_unrecorded, 0);
    sender.close_in_flight = 0;
    sender.closing.clear();
    sender.closing_again.clear();
}

/// QS-COORDINATOR on #838 (ACS 34198): an endpoint of one route, holding
/// it with a route of its own (a queue on it stays open); with
/// `failed_close`, that route's close was tried and failed. A publication
/// (single-destination, or `routed` over that endpoint and another) is
/// then refused its route for the limit on every serve. Returns the resets
/// asked for over several cycles, and whether the publication's route
/// opened after the reset was served (or `false` without one).
/// A [`limit_after`] case.
#[derive(Clone, Copy, Default)]
struct LimitCase {
    /// A removed entry fails to close first.
    failed_close: bool,
    /// The publication is routed over two endpoints.
    routed: bool,
    /// The publication sends to its receiver as a multi-destination one.
    fanout: bool,
    /// The endpoint's queue table is full instead of its route table.
    queue_limit: bool,
    /// Cycles run before the reset is served.
    cycles: u64,
}

/// karyos#859: a publication whose endpoint has no room for its queues
/// (here 4 TX slots, its lane queue takes 8) counts the failed open once
/// as an endpoint limit and tries again `setup_interval` later, not every
/// cycle.
#[test]
fn a_refused_open_counts_an_endpoint_limit_and_waits_its_spacing() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
    use karyos_io::sockets::scripted::ScriptedSocket;

    let config = AgentConfig::default();
    let spacing = config.setup_interval;
    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(8).unwrap());
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let term = publication(EndpointId(1)).term;
    let (outbound, _log) =
        super::super::data::testing::outbound(EndpointId(1), alias(), receiver, term, 1, false);
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound,
        guard: None,
        roles: None,
    });
    let mut endpoint = SocketsConfig::new("10.0.0.1:7000".parse().unwrap());
    endpoint.tx_slots = std::num::NonZeroU16::new(4).unwrap();
    let (tx, _rx) = SocketsEndpoint::open(&endpoint, InstanceId::FIRST, ScriptedSocket::new())
        .unwrap()
        .split()
        .unwrap();
    let mut halves: Halves = vec![(EndpointId(1), super::super::Half::tx(tx))];
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    // Many cycles within one spacing: one try.
    for now in 2..2 + 100 {
        let _ = sender.duty(&mut halves, now).unwrap();
    }
    let counters = sender.publications[0].counters();
    assert_eq!(counters.queue_failures, 1, "{counters:?}");
    assert_eq!(counters.endpoint_limits, 1, "{counters:?}");
    // A spacing later: the next try.
    let _ = sender.duty(&mut halves, 2 + spacing).unwrap();
    let counters = sender.publications[0].counters();
    assert_eq!(counters.queue_failures, 2, "{counters:?}");
    assert_eq!(counters.endpoint_limits, 2, "{counters:?}");
}

/// karyos#859: the limit is reported once per epoch, at the first refused
/// open (`PublicationLimit` with the limit), and its end once, at the open
/// (`None`); repeated refusals in the epoch post nothing more.
#[test]
fn a_limited_open_is_reported_once_and_ends_at_the_open() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::{SocketsConfig, SocketsEndpoint};
    use karyos_io::sockets::scripted::ScriptedSocket;

    use crate::error::EndpointLimit;

    let config = AgentConfig::default();
    let spacing = config.setup_interval;
    let (mut sender, _receiver) =
        super::roles::<karyos_sys::term_bytes::HeapTerms>(&config).unwrap();
    let (replies, _keep) =
        super::ring::ring::<AgentEvent<Os>>(std::num::NonZeroUsize::new(8).unwrap());
    let receiver: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let term = publication(EndpointId(1)).term;
    let (outbound, _log) =
        super::super::data::testing::outbound(EndpointId(1), alias(), receiver, term, 1, false);
    let _ = sender.command(AgentCommand::<Os>::AddPublication {
        reply: replies.reserve().unwrap(),
        publication: publication(EndpointId(1)),
        outbound,
        guard: None,
        roles: None,
    });
    let half = |slots: u16, instance: u32| {
        let mut endpoint = SocketsConfig::new("10.0.0.1:7000".parse().unwrap());
        endpoint.tx_slots = std::num::NonZeroU16::new(slots).unwrap();
        let instance = InstanceId::new(std::num::NonZeroU32::new(instance).unwrap());
        let (tx, _rx) = SocketsEndpoint::open(&endpoint, instance, ScriptedSocket::new())
            .unwrap()
            .split()
            .unwrap();
        super::super::Half::tx(tx)
    };
    let mut halves: Halves = vec![(EndpointId(1), half(4, 1))];
    sender.bind(EndpointId(1), receiver, &sm_answer([7, 8], 0), None, 0);
    sender.status(EndpointId(1), receiver, &sm_status([7, 8], 0), 1);
    let mut reported = Vec::new();
    let mut run = |sender: &mut super::SenderRole, halves: &mut Halves, now: u64| {
        let _ = sender.duty(halves, now).unwrap();
        sender.report_limits(|event: AgentEvent<Os>| {
            if let AgentEvent::PublicationLimit { limit, .. } = event {
                reported.push(limit);
            }
            true
        });
    };
    // Refused at 2 and again a spacing later, in one epoch: one report.
    run(&mut sender, &mut halves, 2);
    run(&mut sender, &mut halves, 2 + spacing);
    run(&mut sender, &mut halves, 2 + 2 * spacing);
    assert_eq!(sender.publications[0].counters().endpoint_limits, 3);
    // Room on its endpoint (a larger one in its place) at the next try: it
    // opens, and that is reported once.
    halves[0].1 = half(256, 2);
    run(&mut sender, &mut halves, 2 + 3 * spacing);
    run(&mut sender, &mut halves, 3 + 3 * spacing);
    assert_eq!(reported, vec![Some(EndpointLimit::TxSlots), None]);
}

/// Plan 164 (X): a subscription mapped to the driver's unicast control
/// endpoint sends its SOLICITs, the first and the retries, from there, to
/// the DATA's source; unmapped, from the DATA's own endpoint.
#[test]
fn solicits_leave_from_the_control_endpoint() {
    const MS: u64 = 1_000_000;

    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (sessions, _link) = event_ring();
    receiver
        .subscriptions
        .push((EndpointId(1), 6, 1 << 20, true, true));
    receiver
        .solicit_from
        .push((EndpointId(1), 6, EndpointId(9)));
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let bytes = [0u8; 32];
    let from = || {
        let mut endpoints = Vec::new();
        while let Ok(Some(item)) = sender.from_receiver.try_take() {
            if let super::ControlItem::Outgoing {
                endpoint,
                destination,
                control: Control::Solicit(_),
                ..
            } = item
            {
                assert_eq!(destination, source);
                endpoints.push(endpoint);
            }
        }
        endpoints
    };
    receiver.inject_data(&sessions, EndpointId(1), source, alias(), &bytes, 1);
    assert_eq!(from(), [EndpointId(9)], "the first");
    let _ = receiver
        .duty::<Os>(&mut [], &[], &sessions, 50 * MS + 1)
        .unwrap();
    assert_eq!(from(), [EndpointId(9)], "the retry");
    // Unmapped: from the DATA's endpoint, as before.
    receiver.solicit_from.clear();
    receiver.inject_data(
        &sessions,
        EndpointId(1),
        source,
        Alias {
            session_id: 51,
            stream_id: 6,
        },
        &bytes,
        60 * MS,
    );
    assert_eq!(from(), [EndpointId(1)]);
}

/// ADR-0154 decision 2: a declared path whose SOLICIT left from the control
/// endpoint before the image was there starts again from its receive endpoint,
/// without a holdoff. The exchanges of other keys go on.
#[test]
fn a_declared_path_starts_again_once_the_image_has_a_control_endpoint() {
    const MS: u64 = 1_000_000;
    const CONTROL: EndpointId = EndpointId(9);

    let (sender, mut receiver) = super::roles(&AgentConfig::default()).unwrap();
    let (sessions, _link) = event_ring();
    for endpoint in [EndpointId(1), EndpointId(2), EndpointId(3)] {
        let entry = (endpoint, alias().stream_id, 1 << 20, true, true);
        receiver.subscriptions.push(entry);
        let from = (endpoint, alias().stream_id, CONTROL);
        receiver.solicit_from.push(from);
    }
    receiver.declared.push((EndpointId(2), alias().stream_id));
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let from = || {
        let mut endpoints = Vec::new();
        while let Ok(Some(item)) = sender.from_receiver.try_take() {
            if let super::ControlItem::Outgoing {
                endpoint,
                control: Control::Solicit(_),
                ..
            } = item
            {
                endpoints.push(endpoint);
            }
        }
        endpoints
    };
    let data = |receiver: &mut super::ReceiverRole, endpoint, now| {
        receiver.inject_data(&sessions, endpoint, source, alias(), &[0; 32], now);
    };
    data(&mut receiver, EndpointId(2), 1);
    data(&mut receiver, EndpointId(3), 1);
    assert_eq!(from(), [CONTROL, CONTROL]);
    let (mut image, _) = installed_image();
    image.control = Some(CONTROL);
    let founding = image.key;
    receiver.cancel_declared(&founding, &identity());
    receiver.images.push(image);
    assert_eq!(receiver.session_counters().exchanges_cancelled, 1);
    data(&mut receiver, EndpointId(2), 2);
    data(&mut receiver, EndpointId(3), 2);
    assert_eq!(from(), [EndpointId(2)], "at once, and only this one");
    receiver.images.clear();
    let _ = receiver.duty::<Os>(&mut [], &[], &sessions, 50 * MS + 2);
    assert_eq!(from(), [EndpointId(2), CONTROL], "each retry from its own");
}

/// #847: every failed control close of an epoch is counted, not one flag
/// per endpoint: two routes past the bound are two failed closes.
#[test]
fn each_failed_control_close_is_counted() {
    use super::super::control::{CONTROL_CLOSE_TIMEOUT, ControlRoutes};

    let (mut tx, _seen) = recording_tx();
    let at = |index: u16| SocketAddr::from(([127, 0, 0, 1], 44_000 + index));
    let mut routes = ControlRoutes::new(1);
    routes.hold_closes = true;
    // Two evictions in flight: the first and second destinations.
    for index in 1..=3 {
        let _ = routes.send(&mut tx, at(index), &challenge_control());
    }
    assert_eq!(routes.lingering(), 2);
    routes.close_lingering(&mut tx, 0);
    routes.close_lingering(&mut tx, CONTROL_CLOSE_TIMEOUT);
    assert_eq!(routes.lingering(), 0);
    assert_eq!(routes.close_timeouts, 2);
    let (_, refusal) = routes.take_refusal().unwrap();
    assert_eq!(refusal.close_failed, 2, "each counted");
    routes.hold_closes = false;
}

/// #847 (#849 review): a clock that steps back while a control route is
/// in flight is no time elapsed, as for the data paths: the route keeps
/// its place, not failed.
#[test]
fn a_control_close_in_flight_survives_a_clock_step_back() {
    use super::super::control::{CONTROL_CLOSE_TIMEOUT, ControlRoutes};

    let (mut tx, _seen) = recording_tx();
    let at = |index: u16| SocketAddr::from(([127, 0, 0, 1], 45_000 + index));
    let mut routes = ControlRoutes::new(1);
    routes.hold_closes = true;
    for index in 1..=2 {
        let _ = routes.send(&mut tx, at(index), &challenge_control());
    }
    routes.close_lingering(&mut tx, 10 * CONTROL_CLOSE_TIMEOUT);
    routes.close_lingering(&mut tx, 5 * CONTROL_CLOSE_TIMEOUT);
    assert_eq!(routes.lingering(), 1, "kept");
    assert_eq!(routes.close_timeouts, 0);
    assert_eq!(routes.take_refusal(), None);
    routes.hold_closes = false;
}

/// #847 (#849 review): the controls waiting when the endpoint moves to a
/// new epoch are dropped, and counted.
#[test]
fn controls_waiting_across_an_epoch_change_are_counted_dropped() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::control::ControlRoutes;

    // Through the duty, a plain send and a send that may wait (#910 review).
    for entry in 0..3 {
        let socket = ScriptedSocket::new();
        for _ in 0..64 {
            socket.push_send(karyos_io::sockets::ops::SendResult::Sent {
                sent: 1,
                error: None,
            });
        }
        let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
        let (mut tx, rx) = endpoint.split().unwrap();
        let at = |index: u16| SocketAddr::from(([127, 0, 0, 1], 46_000 + index));
        let mut routes = ControlRoutes::new(1);
        routes.hold_closes = true;
        for index in 1..=8 {
            let _ = routes.send_or_wait(&mut tx, at(index), &challenge_control());
        }
        let waiting = routes.waiting();
        assert!(waiting > 0, "some wait");
        // The endpoint's reset and reopen, as the endpoint table does.
        let mut joined = SocketsEndpoint::join(tx, rx).ok().unwrap();
        let mut report = karyos_io::backend::TxReport::new();
        while joined.reset(&mut report).more {
            while report.pop_front().is_some() {}
        }
        let _ = joined.reopen(&loopback()).unwrap();
        let (mut tx, _rx) = joined.split().unwrap();
        routes.hold_closes = false;
        match entry {
            0 => routes.close_lingering(&mut tx, 0),
            1 => {
                let _ = routes.send(&mut tx, at(9), &challenge_control());
            }
            _ => {
                let _ = routes.send_or_wait(&mut tx, at(9), &challenge_control());
            }
        }
        assert_eq!(routes.waiting(), 0, "entry {entry}");
        assert_eq!(
            routes.waits_dropped,
            u64::try_from(waiting).unwrap(),
            "entry {entry}: every waiting control dropped, none sent on the new epoch"
        );
    }
}

/// #847 (#838 review): a removed publication's route the close list has
/// no room for, under sustained churn, is counted and recorded as its
/// endpoint's close failure, so that endpoint's standing reset drops it.
#[test]
fn a_removal_the_close_list_cannot_hold_records_a_close_failure() {
    let (sender, _halves, opened, _rxs) = removed_after_opening_full(
        &[(EndpointId(1), "10.0.0.9:5000".parse().unwrap())],
        false,
        true,
    );
    assert_eq!(sender.counters().removed_unrecorded, 1);
    assert!(
        sender
            .close_failures
            .iter()
            .any(|record| record.endpoint == EndpointId(1) && record.epoch == opened[0].epoch),
        "recorded for its endpoint and epoch"
    );
}

/// #847 (QS-COORDINATOR): a plain send never overtakes a control waiting
/// for the same destination: the waiting ones go first, in order, then it.
#[test]
fn a_plain_send_never_overtakes_a_waiting_control() {
    use super::super::control::ControlRoutes;

    let (mut tx, seen) = recording_tx();
    let at = |index: u16| SocketAddr::from(([127, 0, 0, 1], 47_000 + index));
    let mut routes = ControlRoutes::new(1);
    routes.hold_closes = true;
    for index in 1..=4 {
        let _ = routes
            .send_or_wait(&mut tx, at(index), &challenge_control())
            .unwrap();
    }
    assert!(routes.waiting() > 0, "some wait");
    let last = at(4);
    // The routes close; no duty has run yet.
    routes.hold_closes = false;
    let sent_before = seen.lock().unwrap().len();
    let _ = routes.send(&mut tx, last, &challenge_control());
    let sent = seen.lock().unwrap().clone();
    let after = &sent[sent_before..];
    let first_to_last = after.iter().position(|address| *address == last);
    assert_eq!(routes.waiting(), 0, "drained first");
    assert!(
        after.len() >= 2 && first_to_last.is_some_and(|first| first < after.len() - 1),
        "the waiting control to {last} went before the plain one: {after:?}"
    );
}

mod member_bindings;
mod registration;
mod send_order;

/// On an authenticated channel a control goes sealed: it opens under its
/// domain's key, holds the bare control's bytes, and a control that cannot
/// be sealed sends nothing.
#[test]
fn a_sealed_control_opens_under_its_key_and_an_unsealable_one_is_not_sent() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{Datagram, classify};

    use super::super::control::{ControlRoutes, ControlSendError};
    use crate::wire_auth::{Party, Proof, ProofKind, Sealer, Verifier};

    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    for _ in 0..4 {
        observer.push_send(karyos_io::sockets::ops::SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (mut tx, _rx) = endpoint.split().unwrap();
    let mut routes = ControlRoutes::new(2);
    let pair = crate::wire_keys::parse(
        "9-1.key",
        b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
    )
    .unwrap();
    let party = Party::Receiver {
        identity: identity(),
        receiver_boot_id: [7, 8],
        receiver_id: 66,
    };
    let control = Control::Solicit(RspSolicit {
        alias: alias(),
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
    });
    let to = SocketAddr::from(([127, 0, 0, 1], 41_000));
    // Domain 6, under the pair's RSP_SETUP proof.
    let kind = ProofKind::RspSetup { receiver_id: 66 };
    let mut proof = Proof::new(kind, alias(), Some(&pair), [&pair], 1).unwrap();
    routes
        .send_sealed(&mut tx, to, &control, &mut proof)
        .unwrap();
    // Domain 4, under the receiver's session key: a NAK, never an
    // RSP_SETUP, which is domain 6's.
    let mut sealer = Sealer::new(&pair, party, alias()).unwrap();
    assert_eq!(
        routes.send_sealed(&mut tx, to, &control, &mut sealer),
        Err(ControlSendError::Encode)
    );
    let nak = Control::Nak(karyos_protocol::network::Nak {
        alias: alias(),
        identity: identity(),
        receiver: karyos_protocol::network::Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 66,
        },
        range: karyos_protocol::network::NakRange {
            lane: karyos_protocol::frame::Lane::ZERO,
            length: 32,
            start: 0,
        },
    });
    routes.send_sealed(&mut tx, to, &nak, &mut sealer).unwrap();
    // A verify-only proof cannot seal: nothing goes.
    let mut verify_only = Proof::new(kind, alias(), None, [&pair], 1).unwrap();
    assert_eq!(
        routes.send_sealed(&mut tx, to, &control, &mut verify_only),
        Err(ControlSendError::Encode)
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let proved = proof.verify(&seen[0]).unwrap();
    let inner = &seen[0][proved.opened.start..][..proved.opened.frames];
    assert_eq!(classify(inner), Ok(Datagram::Control(control)));
    let mut verifier = Verifier::new([&pair], party, alias()).unwrap();
    let opened = verifier.open(&seen[1], 0).unwrap();
    let inner = &seen[1][opened.start..][..opened.frames];
    assert_eq!(classify(inner), Ok(Datagram::Control(nak)));
    // Neither is a bare control on the wire.
    for bytes in seen.iter() {
        assert!(!matches!(classify(bytes), Ok(Datagram::Control(_))));
    }
}

/// ADR-0086 section 2: the sender agent sends a receiver's control that
/// carries its image's sealer only sealed, opening under the receiver's
/// party; one it cannot seal is never sent bare, and is counted. A control
/// without a sealer goes bare, as before.
#[test]
fn the_sender_sends_a_sealed_receiver_control_only_sealed() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;
    use karyos_protocol::network::{Datagram, classify};

    use super::super::Half;
    use super::super::control::{ControlItem, SharedSealer};
    use crate::wire_auth::{Party, Sealer, Verifier};
    use karyos_protocol::network::Receiver;

    let (mut sender, role) = receiver_with(AgentConfig::default());
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    for _ in 0..4 {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    let mut halves = vec![(EndpointId(1), Half::tx(tx))];
    let pair = crate::wire_keys::parse(
        "9-1.key",
        b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
    )
    .unwrap();
    let party = Party::Receiver {
        identity: identity(),
        receiver_boot_id: [7, 8],
        receiver_id: 66,
    };
    let seal = SharedSealer::new(Sealer::new(&pair, party, alias()).unwrap());
    let destination: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let nak = Control::Nak(karyos_protocol::network::Nak {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 66,
        },
        range: karyos_protocol::network::NakRange {
            lane: karyos_protocol::frame::Lane::ZERO,
            length: 32,
            start: 0,
        },
    });
    let item = |control, seal| ControlItem::Outgoing {
        endpoint: EndpointId(1),
        destination,
        control,
        guard: None,
        seal,
    };
    // Sealed; an RSP_SETUP is not domain 4's, so it is not sent; bare.
    role.to_sender
        .try_post(item(nak, Some(seal.clone())))
        .unwrap();
    role.to_sender
        .try_post(item(challenge_control(), Some(seal)))
        .unwrap();
    role.to_sender.try_post(item(nak, None)).unwrap();
    let _ = sender.duty(&mut halves, 10).unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "the unsealable control is not sent");
    assert_eq!(sender.counters().seal_failures, 1);
    let mut verifier = Verifier::new([&pair], party, alias()).unwrap();
    let opened = verifier.open(&seen[0], 1_795_000_000).unwrap();
    let inner = &seen[0][opened.start..][..opened.frames];
    assert_eq!(inner, encoded(&nak).as_slice());
    assert!(classify(&seen[0]).is_err(), "never bare");
    assert_eq!(
        seen[1],
        encoded(&nak),
        "a trusted control is byte-identical"
    );
    assert!(matches!(classify(&seen[1]), Ok(Datagram::Control(_))));
}

/// ADR-0086 section 7a: an authenticated publication's sender controls
/// (PATH_HB here) leave sealed in domain 1 under its session sealer and
/// open under the receiver's verifier as the bare control's bytes; with no
/// sealer installed nothing leaves; a trusted publication's go bare, byte
/// for byte.
#[test]
fn sender_controls_of_an_authenticated_publication_go_sealed_in_domain_1() {
    use std::sync::{Arc, Mutex};

    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::Half;
    use super::publish_auth::PublicationAuth;
    use crate::wire_auth::{Party, Verifier};

    let (mut sender, _role) = receiver_with(AgentConfig::default());
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    observer.set_send_hook(Box::new(move |_, datagrams| {
        for datagram in datagrams {
            record.lock().unwrap().push(datagram.to_vec());
        }
    }));
    for _ in 0..4 {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    let mut halves = vec![(EndpointId(1), Half::tx(tx))];
    let channel = crate::wire_keys::parse(
        "3-1.key",
        b"format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n",
    )
    .unwrap();
    let pair = crate::wire_keys::parse(
        "9-1.key",
        b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n",
    )
    .unwrap();
    let destination: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let (mut path, _log) = outbound(EndpointId(1), destination);
    path.require_auth().unwrap();
    sender.publications.push(path);
    let auth =
        PublicationAuth::new(EndpointId(1), alias(), identity(), 1, &channel, &[&[&pair]]).unwrap();
    let party = Party::Sender {
        identity: identity(),
        lane_count: 1,
        receiver_boot_id: [7, 8],
        nonce: [9, 9],
    };
    let sealer = auth.sealer(party).unwrap();
    sender.authenticate_publication(auth);
    let heartbeat = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
        alias: alias(),
        identity: identity(),
    });
    // No sealer yet: nothing leaves.
    assert!(!sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &heartbeat));
    assert_eq!(sender.counters().seal_failures, 1);
    sender.publications[0].install_sealer(sealer).unwrap();
    assert!(sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &heartbeat));
    // A trusted publication's: bare.
    let trusted = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
        alias: Alias {
            session_id: 99,
            ..alias()
        },
        identity: identity(),
    });
    assert!(sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &trusted));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let mut verifier = Verifier::new([&channel], party, alias()).unwrap();
    let opened = verifier.open(&seen[0], 1_795_000_000).unwrap();
    assert_eq!(
        &seen[0][opened.start..][..opened.frames],
        encoded(&heartbeat).as_slice()
    );
    assert_eq!(
        seen[1],
        encoded(&trusted),
        "a trusted control is byte-identical"
    );
}

/// H8 finding 4: a key reload that leaves the channel file no longer
/// signing withdraws the publication's installed session sealer and its
/// prototype, so it sends nothing (fail closed); once the key is back, a
/// new establishment keys it again.
#[test]
fn a_reload_without_the_channel_key_stops_an_authenticated_publication() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::SendResult;
    use karyos_io::sockets::scripted::ScriptedSocket;

    use super::super::Half;
    use super::publish_auth::PublicationAuth;
    use crate::wire_auth::{FixedKeys, Party};

    let (mut sender, _role) = receiver_with(AgentConfig::default());
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    for _ in 0..4 {
        observer.push_send(SendResult::Sent {
            sent: 1,
            error: None,
        });
    }
    let endpoint = SocketsEndpoint::open(&loopback(), InstanceId::FIRST, socket).unwrap();
    let (tx, _rx) = endpoint.split().unwrap();
    let mut halves = vec![(EndpointId(1), Half::tx(tx))];
    let channel_text = b"format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n";
    let pair_text = b"format=karyos-wire-key-v1\nkey_id=9\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=2222222222222222222222222222222222222222222222222222222222222222\nreceiver_id=66\npublisher_id=5\n";
    let parse = |name: &str, text: &[u8]| crate::wire_keys::parse(name, text).unwrap();
    let both = || FixedKeys {
        files: vec![parse("3-1.key", channel_text), parse("9-1.key", pair_text)],
    };
    let destination: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let (mut path, _log) = outbound(EndpointId(1), destination);
    path.require_auth().unwrap();
    sender.publications.push(path);
    let auth = PublicationAuth::new(
        EndpointId(1),
        alias(),
        identity(),
        1,
        &parse("3-1.key", channel_text),
        &[&[&parse("9-1.key", pair_text)]],
    )
    .unwrap();
    let party = Party::Sender {
        identity: identity(),
        lane_count: 1,
        receiver_boot_id: [7, 8],
        nonce: [9, 9],
    };
    let sealer = auth.sealer(party).unwrap();
    sender.authenticate_publication(auth);
    sender.publications[0].install_sealer(sealer).unwrap();
    let heartbeat = Control::PathHeartbeat(karyos_protocol::network::PathHeartbeat {
        alias: alias(),
        identity: identity(),
    });
    // The same key set changes nothing.
    sender.apply_keys(&both());
    assert!(sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &heartbeat));
    // The channel file revoked (only the pairwise key left): withdrawn.
    sender.apply_keys(&FixedKeys {
        files: vec![parse("9-1.key", pair_text)],
    });
    // Withdrawn, and kept as a tombstone (H8 N1): it seals nothing.
    assert_eq!(sender.publications[0].sealer_party(), Some(party));
    assert!(!sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &heartbeat));
    assert_eq!(sender.counters().seal_failures, 1);
    assert!(sender.publication_auth[0].sealer(party).is_err());
    // The key back: the same establishment stays withdrawn, its sealer
    // never reinstalled (H8 N1); a new establishment installs one and it
    // sends.
    sender.apply_keys(&both());
    assert!(!sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &heartbeat));
    let same = sender.publication_auth[0].sealer(party).unwrap();
    assert!(sender.publications[0].install_sealer(same).is_err());
    let fresh = Party::Sender {
        identity: identity(),
        lane_count: 1,
        receiver_boot_id: [7, 8],
        nonce: [5, 5],
    };
    let sealer = sender.publication_auth[0].sealer(fresh).unwrap();
    sender.publications[0].install_sealer(sealer).unwrap();
    assert!(sender.send_sender_control_for(&mut halves, EndpointId(1), destination, &heartbeat));
}

/// ADR-0086 section 2: a bare SM for a local authenticated publication is
/// dropped at the intake and never reaches the sender; an envelope for it
/// goes to the sender undecoded.
#[test]
fn a_bare_sm_for_an_authenticated_publication_never_reaches_the_sender() {
    use karyos_protocol::network::Receiver;

    use super::super::control::ControlItem;

    let (mut sender, mut role) = receiver_with(AgentConfig::default());
    role.authenticate_published(EndpointId(1), alias());
    let (events, _keep) = event_ring();
    let source: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let status = Control::Status(karyos_protocol::network::StatusMessage {
        alias: alias(),
        identity: identity(),
        receiver: Receiver {
            receiver_boot_id: [7, 8],
            receiver_id: 66,
        },
        group_tag: 0,
        lanes: Lanes::new(&[karyos_protocol::network::LaneStatus {
            consumption: 0,
            window: 65_536,
        }])
        .unwrap(),
    });
    let mut envelope = vec![0u8; 80];
    envelope[6..8].copy_from_slice(&0x20u16.to_le_bytes());
    envelope[12..16].copy_from_slice(&alias().session_id.to_le_bytes());
    envelope[16..20].copy_from_slice(&alias().stream_id.to_le_bytes());
    {
        let mut intake = intake(&mut role, &events, 1);
        intake.bytes_in(source, &encoded(&status));
        intake.bytes_in(source, &envelope);
    }
    let counters = role.counters();
    assert_eq!(counters.auth_bare, 1);
    assert_eq!(counters.forwarded, 1, "only the envelope");
    assert!(matches!(
        sender.take_control(),
        Some(ControlItem::Sealed { .. })
    ));
    assert!(sender.take_control().is_none());
}

/// ADR-0086 section 7: the binding is committed when the RSP_SETUP
/// verifies, before the answer. When that answer cannot be sent, the
/// receiver's retry of the same boot id and nonce installs the session
/// sealer; another receiver's RSP_SETUP is refused with its own reason and
/// counted, and replaces nothing.
#[test]
fn an_unsent_answer_is_recovered_by_the_receivers_retry() {
    use karyos_protocol::network::{RspChallenge, SetupAnswer};

    use super::publish_auth::PublicationAuth;
    use crate::wire_auth::{ENVELOPE_LEN, Proof, ProofKind};

    let (mut sender, _role) = receiver_with(AgentConfig::default());
    let key = |name: &str, text: String| crate::wire_keys::parse(name, text.as_bytes()).unwrap();
    let channel = key(
        "3-1.key",
        "format=karyos-wire-key-v1\nkey_id=3\nfile_epoch=1\npurpose=channel\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret=1111111111111111111111111111111111111111111111111111111111111111\nchannel_id=7\nstream_id=6\n".to_owned(),
    );
    let pairwise = |id: u32, receiver: u64, fill: char| {
        let secret: String = core::iter::repeat_n(fill, 64).collect();
        key(
            &format!("{id}-1.key"),
            format!(
                "format=karyos-wire-key-v1\nkey_id={id}\nfile_epoch=1\npurpose=pairwise\nprofile_id=1\nnot_before=2026-11-01T00:00:00Z\nnot_after=2027-01-30T00:00:00Z\nsecret={secret}\nreceiver_id={receiver}\npublisher_id=5\n"
            ),
        )
    };
    let ours = pairwise(9, 66, '2');
    let theirs = pairwise(8, 67, '5');
    let destination: SocketAddr = "10.0.0.9:5000".parse().unwrap();
    let (mut path, _log) = outbound(EndpointId(1), destination);
    path.require_auth().unwrap();
    sender.publications.push(path);
    sender.sessions.add(publication(EndpointId(1))).unwrap();
    sender.authenticate_publication(
        PublicationAuth::new(EndpointId(1), alias(), identity(), 1, &channel, &[&[&ours]]).unwrap(),
    );
    let challenge = |file: &crate::wire_keys::KeyFile, receiver_id: u64| {
        let proof = Proof::new(
            ProofKind::RspSetup { receiver_id },
            alias(),
            Some(file),
            [file],
            1,
        )
        .unwrap();
        let control = Control::Challenge(RspChallenge {
            alias: alias(),
            identity: identity(),
            challenge: ChallengeBlock {
                receiver_boot_id: [7, 8],
                nonce: [9, 9],
            },
        });
        let mut bytes = vec![0u8; karyos_protocol::network::MAX_CONTROL_LENGTH + ENVELOPE_LEN];
        let length = control.encode(&mut bytes).unwrap();
        let length = proof.seal(&mut bytes, length).unwrap();
        bytes.truncate(length);
        bytes
    };
    let first = challenge(&ours, 66);
    let (_, Some(binding)) = sender.open_sealed_for(EndpointId(1), &first).unwrap() else {
        panic!("an establishment");
    };
    assert!(binding.bind);
    // Its answer is never sent: no sealer.
    assert_eq!(sender.publications[0].sealer_party(), None);
    // Another receiver meanwhile: refused, counted, nothing replaced.
    assert!(
        sender
            .open_sealed_for(EndpointId(1), &challenge(&theirs, 67))
            .is_none()
    );
    assert_eq!(sender.counters().auth_other_receiver, 1);
    // The receiver retries: the same establishment, now installed.
    let (_, Some(retry)) = sender.open_sealed_for(EndpointId(1), &first).unwrap() else {
        panic!("an establishment");
    };
    assert_eq!((retry.party, retry.bind), (binding.party, false));
    let answer = Control::SetupAnswer(SetupAnswer {
        alias: alias(),
        identity: identity(),
        term: publication(EndpointId(1)).term,
        challenge: ChallengeBlock {
            receiver_boot_id: [7, 8],
            nonce: [9, 9],
        },
        joins: Lanes::new(&[0]).unwrap(),
    });
    sender.establish_for(EndpointId(1), &answer, retry);
    assert_eq!(sender.publications[0].sealer_party(), Some(binding.party));
    assert_eq!(sender.counters().auth_sealers_installed, 1);
}

/// The H8 invariants of the authenticated class (karyos#648).
mod invariants;

/// Trusted guarded publications emit no control frames after effective guard
/// close (karyos#1483).
mod trusted_guard_close;

/// One gate for everything that leaves a guarded publication over several
/// destinations (karyos#1702).
mod guarded_destinations;

/// A reset that comes once a publication lost its session (karyos#1731).
mod reset_after_session;

/// The completions come before everything that closes or sends (karyos#1588).
mod completion_order;

/// Sockets complete a datagram in its flush, so an idle sender finds no work.
#[test]
fn idle_sender_poll_completions_reports_zero_work_on_sockets() {
    let (mut agents, mut halves, _links, _endpoints, _a, _b) = two_endpoints();
    let work = agents.sender.do_work(&mut halves.sender, 0).unwrap();
    assert_eq!(work, 0, "idle sender with no completion work returns 0");
}
