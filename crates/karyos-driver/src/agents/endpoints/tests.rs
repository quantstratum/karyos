// SPDX-License-Identifier: Apache-2.0

//! The endpoint table over the scripted socket and the host's loopback
//! (`quantstratum-docs: karyos/design/driver-network-agents.md` §9, tests 8
//! and 9): open, reset, retire, refusals, failure and reclaiming after a
//! stop, with the cases of the #228 review.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::net::SocketAddr;
use std::num::NonZeroU16;

use karyos_io::backend::{
    Authority, Commit, SenderToken, TxBackend, TxFrame, TxOptions, TxQueueConfig,
};
use karyos_io::sockets::endpoint::CapabilitySet;
use karyos_io::sockets::scripted::ScriptedSocket;

use super::super::{AgentRunner, NetworkHalves, ThreadingMode, YieldThenSleep, network_agents};
use super::*;

type S = ScriptedSocket;

fn config() -> SocketsConfig {
    SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)))
}

fn table(agent_config: &AgentConfig) -> (NetworkAgents<S>, AgentLinks<S>, Endpoints<S>) {
    let (agents, links) = network_agents::<S>(*agent_config).unwrap();
    (agents, links, Endpoints::new(agent_config))
}

/// Drives the agents and the table until `want` events arrived (`Returned`
/// items included).
fn settle<O: SocketOps>(
    agents: &mut NetworkAgents<O>,
    halves: &mut NetworkHalves<O>,
    links: &AgentLinks<O>,
    endpoints: &mut Endpoints<O>,
    want: usize,
) -> Vec<EndpointEvent> {
    let mut events = Vec::new();
    for _ in 0..1000 {
        agents.do_work(halves, 0).unwrap();
        endpoints.poll(links, 0, |event| events.push(event), |_| {});
        if events.len() >= want {
            return events;
        }
    }
    panic!("only {events:?}");
}

/// Open attaches both halves; reset reopens at the next epoch and reports
/// one `Reopened` once both agents hold the new halves; retire closes the
/// socket and empties the table.
#[test]
fn open_reset_and_retire() {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();

    let id = endpoints.open(&links, config(), socket).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    assert!(endpoints.is_active(id));
    assert_eq!(observer.live_descriptors(), 2, "a TX and an RX descriptor");

    endpoints.reset(&links, id).unwrap();
    assert_eq!(endpoints.reset(&links, id), Err(EndpointError::Busy(id)));
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Reopened {
            endpoint: id,
            returned: 0
        }]
    );
    assert!(endpoints.is_active(id));
    assert_eq!(observer.open_calls(), 2, "reopened");
    assert_eq!(observer.live_descriptors(), 2);

    endpoints.retire(&links, id).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Retired {
            endpoint: id,
            returned: 0
        }]
    );
    assert!(endpoints.is_empty());
    assert_eq!(observer.live_descriptors(), 0, "every descriptor closed");
    assert_eq!(
        endpoints.retire(&links, id),
        Err(EndpointError::Unknown(id))
    );
}

/// Review M1: `Opened` needs both answers, not the first.
#[test]
fn opened_needs_both_answers() {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints.open(&links, config(), S::new()).unwrap();
    let mut events = Vec::new();
    agents.sender.do_work(&mut halves.sender, 0).unwrap();
    endpoints.poll(&links, 0, |event| events.push(event), |_| {});
    assert!(events.is_empty() && !endpoints.is_active(id));
    agents.receiver.do_work(&mut halves.receiver, 0).unwrap();
    endpoints.poll(&links, 0, |event| events.push(event), |_| {});
    assert_eq!(events, [EndpointEvent::Opened(id)]);
}

/// A failed open, busy rings (sender or receiver: review M6, the slots are
/// reserved before the socket opens) and a full table leave nothing open
/// or posted.
#[test]
fn a_refused_open_leaves_nothing_behind() {
    let agent_config = AgentConfig {
        max_endpoints: 1,
        event_capacity: 2,
        ..AgentConfig::default()
    };
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);

    let failing = S::new();
    let observer = failing.observer();
    failing.push_open(Err(OpenError::Retired));
    assert_eq!(
        endpoints.open(&links, config(), failing),
        Err(EndpointError::Open(OpenError::Retired))
    );
    assert_eq!(observer.live_descriptors(), 0);
    assert!(endpoints.is_empty());

    for link in [&links.sender, &links.receiver] {
        // Both reply slots of one agent taken by unread pongs.
        link.ping(1).unwrap();
        link.ping(2).unwrap();
        agents.do_work(&mut halves, 0).unwrap();
        let busy = S::new();
        let observer = busy.observer();
        assert_eq!(
            endpoints.open(&links, config(), busy),
            Err(EndpointError::Agent(AgentError::Busy(link.kind())))
        );
        assert_eq!(observer.open_calls(), 0, "{:?}", link.kind());
        while link.take_event().is_some() {}
    }

    let first = endpoints.open(&links, config(), S::new()).unwrap();
    let full = S::new();
    let observer = full.observer();
    assert_eq!(
        endpoints.open(&links, config(), full),
        Err(EndpointError::TableFull)
    );
    assert_eq!(observer.open_calls(), 0);
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(first)]
    );
}

/// Review P2-1: when the agents refuse the halves (here a table larger
/// than the agents, a broken invariant), the entry is never active, both
/// halves close and one `Failed` is reported, after which the entry is
/// gone.
#[test]
fn refused_halves_fail_the_endpoint_once() {
    let small = AgentConfig {
        max_endpoints: 1,
        ..AgentConfig::default()
    };
    let (mut agents, links) = network_agents::<S>(small).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&AgentConfig::default());
    let first = endpoints.open(&links, config(), S::new()).unwrap();
    let socket = S::new();
    let observer = socket.observer();
    let second = endpoints.open(&links, config(), socket).unwrap();
    // Events of different endpoints come in no particular order.
    let events = settle(&mut agents, &mut halves, &links, &mut endpoints, 2);
    assert_eq!(events.len(), 2);
    assert!(events.contains(&EndpointEvent::Opened(first)));
    assert!(events.contains(&EndpointEvent::Failed {
        endpoint: second,
        error: EndpointError::Refused(AgentKind::Sender),
    }));
    assert!(!endpoints.is_active(second));
    assert_eq!(endpoints.len(), 1);
    assert_eq!(observer.live_descriptors(), 0);
    // Nothing more about it later.
    assert!(settle(&mut agents, &mut halves, &links, &mut endpoints, 0).is_empty());
}

/// Review M4: an agent refuses the other agent's half.
#[test]
fn an_agent_refuses_the_wrong_half() {
    let (mut agents, links) = network_agents::<S>(AgentConfig::default()).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let endpoint = SocketsEndpoint::open(&config(), InstanceId::FIRST, S::new()).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    links
        .sender
        .post(|reply| AgentCommand::Attach {
            reply,
            endpoint: EndpointId(9),
            half: Half::Rx(Box::new(rx)),
        })
        .unwrap();
    links
        .receiver
        .post(|reply| AgentCommand::Attach {
            reply,
            endpoint: EndpointId(9),
            half: Half::Tx(Box::new(tx)),
        })
        .unwrap();
    agents.do_work(&mut halves, 0).unwrap();
    for link in [&links.sender, &links.receiver] {
        assert!(matches!(
            link.take_event(),
            Some(AgentEvent::Refused { agent, .. }) if agent == link.kind()
        ));
    }
}

/// Review M5: a reset that returns more items than one report holds is
/// drained over several calls, every item reported.
#[test]
fn a_reset_drains_every_returned_item() {
    let endpoint = SocketsEndpoint::open(&config(), InstanceId::FIRST, S::new()).unwrap();
    let (mut tx, rx) = endpoint.split().unwrap();
    let route = tx
        .add_route(SocketAddr::from(([127, 0, 0, 1], 40_000)))
        .unwrap();
    let queue = tx
        .open_queue(TxQueueConfig {
            authority: Authority::FIRST,
            route,
            max_pending: NonZeroU16::new(200).unwrap(),
            etf: None,
        })
        .unwrap();
    for token in 0..150u64 {
        let mut frame = tx.claim_tx(queue, 10).unwrap();
        frame.bytes_mut().fill(1);
        frame
            .commit(Commit {
                len: 10,
                token: SenderToken::new(token),
                options: TxOptions::none(),
            })
            .unwrap();
    }
    let mut endpoint = SocketsEndpoint::join(tx, rx).unwrap();
    let mut report = TxReport::new();
    let mut events = Vec::new();
    let returned =
        Endpoints::<S>::drain_reset(&mut endpoint, &mut report, EndpointId(1), &mut |event| {
            events.push(event);
        })
        .unwrap();
    assert_eq!(returned, 150);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, EndpointEvent::Returned { .. }))
            .count(),
        150
    );
}

/// After a stop (test 9) the runner hands the agents back; reclaiming their
/// halves joins and retires every endpoint, closing every descriptor.
#[test]
fn a_stop_reclaims_every_endpoint() {
    let agent_config = AgentConfig::default();
    let (agents, links, mut endpoints) = table(&agent_config);
    let runner = AgentRunner::start(
        ThreadingMode::Dedicated,
        agents,
        agent_config,
        YieldThenSleep::default,
    )
    .unwrap();
    let sockets: Vec<S> = (0..3).map(|_| S::new()).collect();
    let observers: Vec<S> = sockets.iter().map(S::observer).collect();
    for socket in sockets {
        endpoints.open(&links, config(), socket).unwrap();
    }
    let mut opened = 0usize;
    for _ in 0..10_000 {
        endpoints.poll(
            &links,
            0,
            |event| opened += usize::from(matches!(event, EndpointEvent::Opened(_))),
            |_| {},
        );
        if opened == 3 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(opened, 3);
    let mut stopped = runner.stop();
    let stopped_halves = core::mem::take(&mut stopped.halves);
    let mut agents = stopped.into_agents().unwrap();
    assert_eq!(
        endpoints.reclaim(&links, &mut agents, stopped_halves, |_| {}),
        3
    );
    assert!(endpoints.is_empty());
    for observer in observers {
        assert_eq!(observer.live_descriptors(), 0);
    }
}

/// Review P2-2 and M3: halves in flight at the stop are reclaimed by join
/// and retire too: an `Attach` the agent never read, a `Detached` answer
/// never polled, and halves the table holds after a reset waiting for ring
/// room.
#[test]
fn a_stop_reclaims_work_in_flight() {
    let agent_config = AgentConfig {
        command_capacity: 2,
        event_capacity: 4,
        ..AgentConfig::default()
    };
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let sockets: Vec<S> = (0..3).map(|_| S::new()).collect();
    let observers: Vec<S> = sockets.iter().map(S::observer).collect();
    let mut sockets = sockets.into_iter();
    let held = endpoints
        .open(&links, config(), sockets.next().unwrap())
        .unwrap();
    let detached = endpoints
        .open(&links, config(), sockets.next().unwrap())
        .unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 2).len(),
        2
    );

    // `held`: reset; the agents hand the halves back and the table joins,
    // reopens and splits it, but the sender's command ring is then full
    // (pings), so the new halves stay in the table.
    endpoints.reset(&links, held).unwrap();
    agents.do_work(&mut halves, 0).unwrap();
    links.sender.ping(1).unwrap();
    links.sender.ping(2).unwrap();
    endpoints.poll(&links, 0, |_| {}, |_| {});
    assert!(!endpoints.is_active(held));
    // `detached`: retire; the agents answer, nobody polls.
    endpoints.retire(&links, detached).unwrap_err();
    // (The sender's command ring is full: the retire is refused.) Free it.
    agents.sender.do_work(&mut halves.sender, 0).unwrap();
    while links.sender.take_event().is_some() {}
    endpoints.retire(&links, detached).unwrap();
    agents.do_work(&mut halves, 0).unwrap();
    // A third endpoint whose `Attach` commands are never read.
    endpoints
        .open(&links, config(), sockets.next().unwrap())
        .unwrap();

    agents
        .sender
        .core
        .stop
        .store(true, std::sync::atomic::Ordering::Release);
    agents
        .receiver
        .core
        .stop
        .store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(
        endpoints.reclaim(&links, &mut agents, halves.take_halves(), |_| {}),
        3
    );
    assert!(endpoints.is_empty());
    for observer in observers {
        assert_eq!(observer.live_descriptors(), 0);
    }
}

/// Open, reset and retire over a real socket on the loopback interface
/// (design test 8), with the agents on the test thread and on their own
/// threads.
#[test]
fn a_loopback_endpoint_opens_resets_and_retires() {
    use karyos_io::sockets::OsSocket;
    let agent_config = AgentConfig::default();

    let (mut agents, links) = network_agents::<OsSocket>(agent_config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&agent_config);
    let id = endpoints.open(&links, config(), OsSocket::new()).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    // Port 0 resolved by the kernel: a reset keeps that port (ACS 15721).
    let bound = endpoints.local_address(id).unwrap();
    assert_ne!(bound.port(), 0);
    // The table keeps each epoch's capabilities (M3).
    let epoch = |endpoints: &Endpoints<OsSocket>| {
        let all: Vec<_> = endpoints.capabilities().collect();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, id);
        assert_eq!(all[0].1.local, bound);
        all[0].1.epoch.get().get()
    };
    assert_eq!(epoch(&endpoints), 1);
    for reset in 0..3 {
        endpoints.reset(&links, id).unwrap();
        assert_eq!(
            settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
            [EndpointEvent::Reopened {
                endpoint: id,
                returned: 0
            }]
        );
        assert_eq!(endpoints.local_address(id), Some(bound));
        assert_eq!(epoch(&endpoints), reset + 2);
    }
    assert_eq!(endpoints.missing(), 0);
    endpoints.retire(&links, id).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Retired {
            endpoint: id,
            returned: 0
        }]
    );

    for mode in [ThreadingMode::Dedicated, ThreadingMode::SharedNetwork] {
        let (agents, links) = network_agents::<OsSocket>(agent_config).unwrap();
        let mut endpoints = Endpoints::new(&agent_config);
        let runner =
            AgentRunner::start(mode, agents, agent_config, YieldThenSleep::default).unwrap();
        let wait = |endpoints: &mut Endpoints<OsSocket>, want: usize| {
            let mut events = Vec::new();
            for _ in 0..10_000 {
                endpoints.poll(&links, 0, |event| events.push(event), |_| {});
                if events.len() >= want {
                    return events;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            panic!("{mode:?}: only {events:?}");
        };
        let id = endpoints.open(&links, config(), OsSocket::new()).unwrap();
        assert_eq!(wait(&mut endpoints, 1), [EndpointEvent::Opened(id)]);
        endpoints.reset(&links, id).unwrap();
        assert!(matches!(
            wait(&mut endpoints, 1).as_slice(),
            [EndpointEvent::Reopened { .. }]
        ));
        endpoints.retire(&links, id).unwrap();
        assert!(matches!(
            wait(&mut endpoints, 1).as_slice(),
            [EndpointEvent::Retired { .. }]
        ));
        let mut stopped = runner.stop();
        let stopped_halves = core::mem::take(&mut stopped.halves);
        let mut agents = stopped.into_agents().unwrap();
        assert_eq!(
            endpoints.reclaim(&links, &mut agents, stopped_halves, |_| {}),
            0
        );
    }
}

/// A reset that reopens at another local address (a rebind the kernel did
/// not honour) fails the endpoint, reported, rather than move silently.
#[test]
fn a_reset_at_another_address_fails() {
    use karyos_io::sockets::scripted::default_probes;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let id = endpoints.open(&links, config(), socket).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    let bound = endpoints.local_address(id).unwrap();
    let mut moved = default_probes(&config());
    moved.local = std::net::SocketAddr::from(([127, 0, 0, 1], 49_999));
    observer.push_open(Ok(moved));
    endpoints.reset(&links, id).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::AddressChanged {
                expected: bound,
                found: moved.local,
            },
        }]
    );
    assert!(endpoints.is_empty());
}

/// A reset whose reopen finds the address in use fails the endpoint with
/// the open error, reported and counted (#265 P3).
#[test]
fn a_reset_into_a_used_address_fails() {
    use karyos_io::sockets::ops::Errno;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let id = endpoints.open(&links, config(), socket).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    let in_use = OpenError::Os {
        operation: "bind",
        errno: Errno::ADDRINUSE.raw(),
    };
    // A single transient EADDRINUSE recovers on the next duty cycle (#1573).
    observer.push_open(Err(in_use));
    endpoints.reset(&links, id).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Reopened {
            endpoint: id,
            returned: 0,
        }]
    );
    assert!(endpoints.is_active(id));

    // A persistent EADDRINUSE gives up once the retry bound expires.
    endpoints.reset(&links, id).unwrap();
    let mut now = 0u64;
    let mut failed = None;
    for _ in 0..30 {
        observer.push_open(Err(in_use));
        agents.do_work(&mut halves, now).unwrap();
        endpoints.poll(
            &links,
            now,
            |event| {
                if let EndpointEvent::Failed { endpoint, error } = event {
                    failed = Some((endpoint, error));
                }
            },
            |_| {},
        );
        if failed.is_some() {
            break;
        }
        now += 50_000_000;
    }
    assert!(matches!(
        failed,
        Some((failed_id, EndpointError::ReopenTimedOut { error, .. }))
            if failed_id == id && error == in_use
    ));
    assert!(endpoints.is_empty());
    assert_eq!(endpoints.counters().failed, 1);
}

/// Requested resets are bounded: a request within the endpoint's interval
/// is deferred, the reset after a deferral doubles the interval (to at
/// most 60 s), and one after a clean interval starts over at 1 s. Requests
/// for an endpoint that is not active are ignored.
#[test]
fn requested_resets_back_off_while_the_fault_recurs() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    let reset_at = |endpoints: &mut Endpoints<S>,
                    agents: &mut NetworkAgents<S>,
                    halves: &mut NetworkHalves<S>,
                    now| {
        let resets = endpoints.counters().resets;
        endpoints.requested(&links, id, None, now);
        let started = endpoints.counters().resets > resets;
        if started {
            // A duplicate while the reset is in flight is ignored.
            let ignored = endpoints.counters().requests_ignored;
            endpoints.requested(&links, id, None, now);
            assert_eq!(endpoints.counters().requests_ignored, ignored + 1);
            let events = settle(agents, halves, &links, endpoints, 1);
            assert!(
                matches!(events.as_slice(), [EndpointEvent::Reopened { endpoint, .. }] if *endpoint == id),
                "{events:?}"
            );
        }
        started
    };
    assert!(reset_at(&mut endpoints, &mut agents, &mut halves, 0));
    // The fault recurs at once: deferred until 1 s, then the interval
    // doubles: 2 s, 4 s, ... up to 60 s.
    let mut last = 0;
    let mut interval = SEC;
    for _ in 0..8 {
        assert!(!reset_at(
            &mut endpoints,
            &mut agents,
            &mut halves,
            last + interval / 2
        ));
        assert!(reset_at(
            &mut endpoints,
            &mut agents,
            &mut halves,
            last + interval
        ));
        last += interval;
        interval = (interval * 2).min(60 * SEC);
    }
    assert_eq!(interval, 60 * SEC);
    let counters = endpoints.counters();
    assert_eq!((counters.resets, counters.resets_deferred), (9, 8));
    // A clean interval: the next fault resets at once and starts over.
    let clean = last + 2 * interval;
    assert!(reset_at(&mut endpoints, &mut agents, &mut halves, clean));
    assert!(!reset_at(
        &mut endpoints,
        &mut agents,
        &mut halves,
        clean + SEC - 1
    ));
    assert!(reset_at(
        &mut endpoints,
        &mut agents,
        &mut halves,
        clean + SEC
    ));
    // An unknown endpoint is ignored.
    let ignored = endpoints.counters().requests_ignored;
    endpoints.requested(&links, EndpointId(u32::MAX - 1), None, clean);
    assert_eq!(endpoints.counters().requests_ignored, ignored + 1);
}

/// A clock stepped back behind the last requested reset does not defer
/// requests until it catches up: the interval counts as elapsed.
#[test]
fn a_clock_stepped_back_does_not_defer_resets() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    endpoints.requested(&links, id, None, 100 * SEC);
    assert_eq!(endpoints.counters().resets, 1);
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    // The clock steps back 50 s: the next request resets at once.
    endpoints.requested(&links, id, None, 50 * SEC);
    assert_eq!(endpoints.counters().resets, 2);
    assert_eq!(endpoints.counters().resets_deferred, 0);
}

/// An open refused because a required capability is not active counts in
/// `missing` (`capability missing`, SPEC §16.8, M3); another refusal does
/// not.
#[test]
fn a_required_capability_refusal_counts_as_missing() {
    use karyos_io::backend::Capability;
    use karyos_io::sockets::OsSocket;
    let agent_config = AgentConfig::default();
    let (_agents, links) = network_agents::<OsSocket>(agent_config).unwrap();
    let mut endpoints = Endpoints::new(&agent_config);
    let config = SocketsConfig {
        // The baseline has no UDP segmentation offload.
        require: CapabilitySet::EMPTY.with(Capability::Gso),
        ..config()
    };
    assert!(matches!(
        endpoints.open(&links, config, OsSocket::new()),
        Err(EndpointError::Open(OpenError::RequiredCapability {
            capability: Capability::Gso,
            ..
        }))
    ));
    assert_eq!(endpoints.missing(), 1);
    assert_eq!(endpoints.capabilities().count(), 0);
    let used = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let taken = SocketsConfig::new(used.local_addr().unwrap());
    assert!(endpoints.open(&links, taken, OsSocket::new()).is_err());
    assert_eq!(endpoints.missing(), 1);
}

/// A reopen refused for a required capability fails the endpoint and counts
/// in `missing` (`capability missing`, M3), as an open's refusal does.
#[test]
fn a_reopen_refused_for_a_required_capability_counts_as_missing() {
    use karyos_io::backend::{Capability, CapabilityState, Reason};
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    // The open's probes, then a reopen whose required TX batching is gone.
    let _ = socket
        .push_open(Ok(karyos_io::sockets::scripted::default_probes(&config())))
        .push_open(Err(OpenError::RequiredCapability {
            capability: Capability::TxBatch,
            state: CapabilityState::Fallback(Reason::Platform),
        }));
    let id = endpoints.open(&links, config(), socket).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    assert_eq!(endpoints.missing(), 0);
    endpoints.reset(&links, id).unwrap();
    let events = settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    assert!(
        matches!(
            events.as_slice(),
            [EndpointEvent::Failed {
                endpoint,
                error: EndpointError::Open(OpenError::RequiredCapability { .. }),
            }] if *endpoint == id
        ),
        "{events:?}"
    );
    assert_eq!(endpoints.missing(), 1);
    assert_eq!(endpoints.capabilities().count(), 0);
}

/// The current epoch of endpoint `id` in `endpoints`.
fn epoch_of(endpoints: &Endpoints<S>, id: EndpointId) -> karyos_io::backend::BackendEpoch {
    endpoints
        .capabilities()
        .find(|(endpoint, _)| *endpoint == id)
        .map(|(_, capabilities)| capabilities.epoch)
        .unwrap()
}

/// Polls `endpoints` at `now` until the agents settle: the events.
fn poll_at(
    endpoints: &mut Endpoints<S>,
    agents: &mut NetworkAgents<S>,
    halves: &mut NetworkHalves<S>,
    links: &AgentLinks<S>,
    now: u64,
) -> Vec<EndpointEvent> {
    let mut events = Vec::new();
    for _ in 0..1000 {
        agents.do_work(halves, now).unwrap();
        endpoints.poll(links, now, |event| events.push(event), |_| {});
    }
    events
}

/// #838: a standing request within the endpoint's interval is kept and
/// served by the table itself when the interval ends, with no new request;
/// an ordinary one is dropped as before, so a need that went meanwhile
/// resets nothing.
#[test]
fn a_standing_request_is_served_when_its_interval_ends() {
    const SEC: u64 = 1_000_000_000;

    for standing in [true, false] {
        let agent_config = AgentConfig::default();
        let (mut agents, links, mut endpoints) = table(&agent_config);
        let mut halves = NetworkHalves::for_agents(&agents);
        let id = endpoints
            .open(&links, config(), ScriptedSocket::new())
            .unwrap();
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
        endpoints.requested(&links, id, None, 10 * SEC);
        assert_eq!(endpoints.counters().resets, 1);
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 10 * SEC);
        assert!(
            matches!(events.as_slice(), [EndpointEvent::Reopened { .. }]),
            "{events:?}"
        );
        // The fault recurs half an interval later: deferred.
        let epoch = epoch_of(&endpoints, id);
        endpoints.requested(&links, id, standing.then_some(epoch), 10 * SEC + SEC / 2);
        let counters = endpoints.counters();
        assert_eq!((counters.resets, counters.resets_deferred), (1, 1));
        assert!(
            poll_at(
                &mut endpoints,
                &mut agents,
                &mut halves,
                &links,
                10 * SEC + SEC - 1
            )
            .is_empty()
        );
        // The interval ends: only the standing one is served, unasked.
        let requests = endpoints.counters().reset_requests;
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 11 * SEC);
        assert_eq!(
            endpoints.counters().reset_requests,
            requests,
            "no new request"
        );
        if standing {
            assert!(
                matches!(events.as_slice(), [EndpointEvent::Reopened { endpoint, .. }] if *endpoint == id),
                "{events:?}"
            );
            assert_eq!(endpoints.counters().resets, 2);
        } else {
            assert!(events.is_empty(), "the need went: {events:?}");
            assert_eq!(endpoints.counters().resets, 1);
        }
        // Once at most: nothing later.
        assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, 20 * SEC).is_empty());
    }
}

/// #838: a standing request while the endpoint is not active (attaching)
/// is kept and served once it is active, in that epoch; an ordinary one is
/// ignored.
#[test]
fn a_standing_request_while_attaching_is_served_when_active() {
    for standing in [true, false] {
        let agent_config = AgentConfig::default();
        let (mut agents, links, mut endpoints) = table(&agent_config);
        let mut halves = NetworkHalves::for_agents(&agents);
        let id = endpoints
            .open(&links, config(), ScriptedSocket::new())
            .unwrap();
        // Still attaching: the agents have not answered.
        let epoch = epoch_of(&endpoints, id);
        endpoints.requested(&links, id, standing.then_some(epoch), 0);
        assert_eq!(endpoints.counters().resets, 0);
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
        assert!(matches!(events.first(), Some(EndpointEvent::Opened(opened)) if *opened == id));
        if standing {
            assert_eq!(endpoints.counters().resets, 1, "served once active");
            assert!(
                matches!(events.as_slice(), [_, EndpointEvent::Reopened { endpoint, .. }] if *endpoint == id),
                "{events:?}"
            );
        } else {
            assert_eq!(endpoints.counters().resets, 0, "ignored");
            assert_eq!(endpoints.counters().requests_ignored, 1);
        }
    }
}

/// #838: a standing request kept for its epoch is dropped when the epoch
/// changes (another reset served the need), and one of an older epoch is
/// ignored: the endpoint is reset once.
#[test]
fn a_standing_request_is_dropped_when_its_epoch_changes() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    endpoints.requested(&links, id, None, 10 * SEC);
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 10 * SEC);
    // Kept within the interval for epoch E.
    let old = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(old), 10 * SEC + SEC / 2);
    // Another reset moves the endpoint to the next epoch.
    endpoints.reset(&links, id).unwrap();
    poll_at(
        &mut endpoints,
        &mut agents,
        &mut halves,
        &links,
        10 * SEC + SEC / 2,
    );
    assert_ne!(epoch_of(&endpoints, id), old);
    let resets = endpoints.counters().resets;
    // The interval ends: E's request is gone.
    assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, 20 * SEC).is_empty());
    // A late request of E is ignored.
    endpoints.requested(&links, id, Some(old), 30 * SEC);
    assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, 30 * SEC).is_empty());
    assert_eq!(endpoints.counters().resets, resets);
}

/// #838 (E1): a standing request the command ring is too full for is kept,
/// counted refused once, and tried again at most once per endpoint
/// interval, never on every poll; once the ring has room, it is served.
#[test]
fn a_standing_request_the_ring_refuses_is_retried_paced() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    // The sender's ring full: every slot reserved and held.
    let mut held = Vec::new();
    while let Ok(prepared) = links.sender.prepare() {
        held.push(prepared);
    }
    let epoch = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(epoch), 10 * SEC);
    assert_eq!(endpoints.counters().resets, 0);
    // Polled often over three intervals: at most three tries.
    for step in 0..300 {
        endpoints.poll(&links, 10 * SEC + step * SEC / 100, |_| {}, |_| {});
    }
    let counters = endpoints.counters();
    assert_eq!(counters.resets_refused, 1, "refused once");
    assert_eq!(
        counters.standing_retries, 2,
        "once per interval, at 11 s and 12 s"
    );
    // Room again: served at the next try, once.
    drop(held);
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 20 * SEC);
    assert!(
        matches!(events.as_slice(), [EndpointEvent::Reopened { endpoint, .. }] if *endpoint == id),
        "{events:?}"
    );
    assert_eq!(endpoints.counters().resets, 1);
}

/// #838 (E2): a standing request refused because the agent is gone is
/// not kept: nothing is tried again.
#[test]
fn a_standing_request_refused_for_good_is_dropped() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    let epoch = epoch_of(&endpoints, id);
    drop(agents);
    endpoints.requested(&links, id, Some(epoch), 10 * SEC);
    for step in 0..10 {
        endpoints.poll(&links, 10 * SEC + step * 10 * SEC, |_| {}, |_| {});
    }
    let counters = endpoints.counters();
    assert_eq!(counters.resets, 0);
    assert_eq!(counters.resets_refused, 1);
    assert_eq!(counters.standing_retries, 0, "dropped");
    assert_eq!(counters.standing_dropped, 1, "counted");
}

/// #838 (S1): an ordinary request the command ring refuses leaves a kept
/// standing request as it is: counted, and the standing one is still
/// served once the ring has room.
#[test]
fn a_refused_ordinary_request_keeps_the_standing_one() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    let mut held = Vec::new();
    while let Ok(prepared) = links.sender.prepare() {
        held.push(prepared);
    }
    let epoch = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(epoch), 10 * SEC);
    endpoints.requested(&links, id, None, 10 * SEC);
    assert_eq!(endpoints.counters().resets_refused, 2, "each counted");
    drop(held);
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 11 * SEC);
    assert!(
        matches!(events.as_slice(), [EndpointEvent::Reopened { endpoint, .. }] if *endpoint == id),
        "the standing one is served: {events:?}"
    );
}

/// #838: a standing request kept while its endpoint's reset is in flight
/// is of the old epoch; the reopen moves the endpoint on, and the next
/// poll drops it uncounted, so it never reaches the table's checks.
#[test]
fn a_standing_request_kept_through_a_reset_is_dropped_at_the_reopen() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    let old = epoch_of(&endpoints, id);
    endpoints.reset(&links, id).unwrap();
    // Not active: kept for the old epoch.
    endpoints.requested(&links, id, Some(old), 10 * SEC);
    let ignored = endpoints.counters().requests_ignored;
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 10 * SEC);
    assert!(
        matches!(events.as_slice(), [EndpointEvent::Reopened { .. }]),
        "{events:?}"
    );
    assert_ne!(epoch_of(&endpoints, id), old);
    assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, 20 * SEC).is_empty());
    let counters = endpoints.counters();
    assert_eq!(counters.resets, 0, "no requested reset");
    assert_eq!(
        counters.requests_ignored, ignored,
        "dropped by the poll, uncounted"
    );
}

/// #847: a standing request the ring refused (counted once), then refused
/// for good, is counted refused once, not twice, and dropped.
#[test]
fn a_standing_request_refused_then_dropped_is_counted_once() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    let mut held = Vec::new();
    while let Ok(prepared) = links.sender.prepare() {
        held.push(prepared);
    }
    let epoch = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(epoch), 10 * SEC);
    assert_eq!(endpoints.counters().resets_refused, 1);
    drop(held);
    drop(agents);
    endpoints.poll(&links, 12 * SEC, |_| {}, |_| {});
    let counters = endpoints.counters();
    assert_eq!(counters.standing_dropped, 1, "dropped");
    assert_eq!(counters.resets_refused, 1, "counted once");
}

/// #847: a fault while the endpoint is not active, long after its last
/// reset's interval ended, does not double the next interval: the reset
/// it gets starts over at 1 s.
#[test]
fn a_fault_after_the_interval_while_inactive_does_not_double_it() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open(&links, config(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    endpoints.requested(&links, id, None, 10 * SEC);
    assert_eq!(endpoints.counters().resets, 1);
    // Its reset still in flight (nothing polled) long after the interval:
    // a standing request waits for it to be active again.
    let epoch = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(epoch), 100 * SEC);
    // The reopen drops that request (its epoch is gone).
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 100 * SEC);
    // The next fault resets, and its interval starts over at 1 s.
    endpoints.requested(&links, id, None, 101 * SEC);
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 101 * SEC);
    let resets = endpoints.counters().resets;
    assert_eq!(resets, 2);
    // A fault 1.5 s after that reset is past a 1 s interval.
    endpoints.requested(&links, id, None, 102 * SEC + SEC / 2);
    let counters = endpoints.counters();
    assert_eq!(counters.resets_deferred, 0, "the interval is 1 s, not 2 s");
    assert_eq!(counters.resets, resets + 1);
}

/// #1573: a reopen that hits `EADDRINUSE` on its own pinned port while a
/// child process holds the closed fd between fork and exec retries across
/// duty cycles and survives many resets without losing the endpoint.
#[test]
fn reset_survives_concurrent_child_spawns() {
    use karyos_io::sockets::OsSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let agent_config = AgentConfig::default();
    let (mut agents, links) = network_agents::<OsSocket>(agent_config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&agent_config);
    let id = endpoints.open(&links, config(), OsSocket::new()).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    endpoints.pin(id);

    let done = Arc::new(AtomicBool::new(false));
    let done_child = Arc::clone(&done);
    let spawner = std::thread::spawn(move || {
        while !done_child.load(Ordering::Acquire) {
            let _ = std::process::Command::new("true").output();
        }
    });

    for _ in 0..80 {
        endpoints.reset(&links, id).unwrap();
        let mut reopened = false;
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(2) {
            let now = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            agents.do_work(&mut halves, now).unwrap();
            let mut events = Vec::new();
            endpoints.poll(&links, now, |event| events.push(event), |_| {});
            for event in events {
                match event {
                    EndpointEvent::Reopened { endpoint, .. } if endpoint == id => {
                        reopened = true;
                    }
                    EndpointEvent::Failed { error, .. } => {
                        done.store(true, Ordering::Release);
                        let _ = spawner.join();
                        panic!("endpoint failed during concurrent child spawns: {error}");
                    }
                    _ => {}
                }
            }
            if reopened {
                break;
            }
        }
        assert!(reopened, "endpoint did not reopen within 2s");
    }

    done.store(true, Ordering::Release);
    spawner.join().unwrap();
}

/// #1573: when another socket permanently holds the endpoint's bound port,
/// reopen retries across duty cycles until the bound expires and then fails
/// for good with `ReopenTimedOut` (while a first open fails at once).
#[test]
fn reopen_gives_up_within_bound_when_port_is_held() {
    use karyos_io::sockets::OsSocket;

    let agent_config = AgentConfig::default();
    let (mut agents, links) = network_agents::<OsSocket>(agent_config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&agent_config);
    let id = endpoints.open(&links, config(), OsSocket::new()).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    endpoints.pin(id);
    let bound = endpoints.local_address(id).unwrap();

    // First open of an already-taken address fails at once.
    let holder = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let taken_addr = holder.local_addr().unwrap();
    assert!(matches!(
        endpoints.open(&links, SocketsConfig::new(taken_addr), OsSocket::new()),
        Err(EndpointError::Open(OpenError::Os { .. }))
    ));
    drop(holder);

    // Hold `bound` permanently across the reset.
    endpoints.occupy_on_reset();
    endpoints.reset(&links, id).unwrap();
    let mut now = 0u64;
    let mut failed = None;
    for _ in 0..200 {
        agents.do_work(&mut halves, now).unwrap();
        endpoints.poll(
            &links,
            now,
            |event| {
                if let EndpointEvent::Failed { endpoint, error } = event {
                    failed = Some((endpoint, error));
                }
            },
            |_| {},
        );
        if failed.is_some() {
            break;
        }
        now += 25_000_000; // 25 ms per duty cycle
    }
    let (failed_id, error) = failed.expect("reopen must give up within the bound");
    assert_eq!(failed_id, id);
    assert!(
        matches!(error, EndpointError::ReopenTimedOut { attempts, .. } if attempts > 1),
        "expected ReopenTimedOut with retries, got {error:?}"
    );
    assert!(error.to_string().contains("reopen retried"));
    assert!(error.to_string().contains("gave up"));
    assert!(!endpoints.recently_retired_at(bound, now));
}
