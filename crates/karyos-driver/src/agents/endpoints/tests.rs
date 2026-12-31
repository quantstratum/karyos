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
use karyos_io::sockets::endpoint::{CapabilitySet, SocketsConfig, SocketsEndpoint};
use karyos_io::sockets::scripted::{ScriptedSocket, default_probes};

use super::super::{
    AgentRunner, Half, NetworkHalves, ThreadingMode, YieldThenSleep, network_agents,
};
use super::*;
use crate::agents::test_backend::{Os, Scripted, scripted};

type S = ScriptedSocket;

fn config() -> SocketsConfig {
    SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)))
}

fn request() -> EndpointRequest {
    EndpointRequest::new(config().local)
}

fn table(
    agent_config: &AgentConfig,
) -> (
    NetworkAgents<Scripted>,
    AgentLinks<Scripted>,
    Endpoints<Scripted>,
) {
    let (agents, links) = network_agents::<Scripted>(*agent_config).unwrap();
    (agents, links, Endpoints::new(agent_config, scripted()))
}

/// Drives the agents and the table until `want` events arrived (`Returned`
/// items included).
fn settle<B: Backend>(
    agents: &mut NetworkAgents<B>,
    halves: &mut NetworkHalves<B>,
    links: &AgentLinks<B>,
    endpoints: &mut Endpoints<B>,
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

    let id = endpoints.open_over(&links, request(), socket).unwrap();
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
            returned: 0,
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
    let id = endpoints.open_over(&links, request(), S::new()).unwrap();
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
        endpoints.open_over(&links, request(), failing),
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
            endpoints.open_over(&links, request(), busy),
            Err(EndpointError::Agent(AgentError::Busy(link.kind())))
        );
        assert_eq!(observer.open_calls(), 0, "{:?}", link.kind());
        while link.take_event().is_some() {}
    }

    let first = endpoints.open_over(&links, request(), S::new()).unwrap();
    let full = S::new();
    let observer = full.observer();
    assert_eq!(
        endpoints.open_over(&links, request(), full),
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
    let (mut agents, links) = network_agents::<Scripted>(small).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&AgentConfig::default(), scripted());
    let first = endpoints.open_over(&links, request(), S::new()).unwrap();
    let socket = S::new();
    let observer = socket.observer();
    let second = endpoints.open_over(&links, request(), socket).unwrap();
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
    let (mut agents, links) = network_agents::<Scripted>(AgentConfig::default()).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let endpoint = SocketsEndpoint::open(&config(), InstanceId::FIRST, S::new()).unwrap();
    let (tx, rx) = endpoint.split().unwrap();
    links
        .sender
        .post(|reply| AgentCommand::Attach {
            reply,
            endpoint: EndpointId(9),
            seat: HalfSeat::Rx(Box::new(rx)),
            control_group: false,
        })
        .unwrap();
    links
        .receiver
        .post(|reply| AgentCommand::Attach {
            reply,
            endpoint: EndpointId(9),
            seat: HalfSeat::Tx(Box::new(tx)),
            control_group: false,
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
    let mut backend = scripted();
    let (mut endpoint, seats) = backend.open(&request(), InstanceId::FIRST).unwrap();
    let (mut tx, rx) = (seats.tx, seats.rx);
    let route = tx
        .add_route(SocketAddr::from(([127, 0, 0, 1], 40_000)))
        .unwrap();
    let queue = tx
        .open_queue(TxQueueConfig::new(
            Authority::FIRST,
            route,
            NonZeroU16::new(200).unwrap(),
        ))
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
    backend.join(&mut endpoint, tx, rx).unwrap();
    let mut report = TxReport::new();
    let mut events = Vec::new();
    let mut returned = 0;
    let done = drain(
        &mut report,
        EndpointId(1),
        &mut returned,
        &mut |event| events.push(event),
        |report| backend.reset(&mut endpoint, report),
    );
    assert_eq!((done, returned), (Ok(true), 150));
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
        endpoints.open_over(&links, request(), socket).unwrap();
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
    let agents = stopped.into_agents().unwrap();
    assert_eq!(
        endpoints.reclaim(&links, agents, stopped_halves, || 0, |_| {}),
        3
    );
    assert!(endpoints.is_empty());
    for observer in observers {
        assert_eq!(observer.live_descriptors(), 0);
    }
}

/// Review P2-2 and M3: no descriptor of work in flight at the stop stays
/// open. An endpoint whose `Detached` answers were never polled retires. Two
/// others are dropped with seats that no agent opened (ADR-0145 rule 10): one
/// whose `Attach` was never read, one reopened and waiting for ring room.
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
        .open_over(&links, request(), sockets.next().unwrap())
        .unwrap();
    let detached = endpoints
        .open_over(&links, request(), sockets.next().unwrap())
        .unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 2).len(),
        2
    );

    // `held`: reset; the agents hand the halves back and the table joins,
    // reopens it, but the sender's command ring is then full
    // (pings), so the new seats stay in the table.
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
        .open_over(&links, request(), sockets.next().unwrap())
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
        endpoints.reclaim(&links, agents, halves.take_halves(), || 0, |_| {}),
        1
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
    let agent_config = AgentConfig::default();

    let (mut agents, links) = network_agents::<Os>(agent_config).unwrap();
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut endpoints = Endpoints::new(&agent_config, Os::default());
    let id = endpoints.open(&links, request()).unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    // Port 0 resolved by the kernel: a reset keeps that port (ACS 15721).
    let bound = endpoints.local_address(id).unwrap();
    assert_ne!(bound.port(), 0);
    // The table keeps each epoch's capabilities (M3).
    let epoch = |endpoints: &Endpoints<Os>| {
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
                returned: 0,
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
        let (agents, links) = network_agents::<Os>(agent_config).unwrap();
        let mut endpoints = Endpoints::new(&agent_config, Os::default());
        let runner =
            AgentRunner::start(mode, agents, agent_config, YieldThenSleep::default).unwrap();
        let wait = |endpoints: &mut Endpoints<Os>, want: usize| {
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
        let id = endpoints.open(&links, request()).unwrap();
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
        let agents = stopped.into_agents().unwrap();
        assert_eq!(
            endpoints.reclaim(&links, agents, stopped_halves, || 0, |_| {}),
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
    let id = endpoints.open_over(&links, request(), socket).unwrap();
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

/// Paths of one channel to a group are told apart by the interface that each endpoint
/// reports. One on a given address has to report it if the backend isolates paths.
#[test]
fn paths_are_told_apart_by_the_interface_they_report() {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let [first, second, beside_first, silent] = [Some(3), Some(4), Some(3), None].map(|at| {
        let socket = ScriptedSocket::new();
        let mut probes = karyos_io::sockets::scripted::default_probes(&config());
        probes.interface = at;
        socket.observer().push_open(Ok(probes));
        let id = endpoints.open_over(&links, request(), socket).unwrap();
        assert_eq!(
            settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
            [EndpointEvent::Opened(id)]
        );
        id
    });
    assert!(endpoints.isolates_paths());
    let apart = |paths: &[EndpointId]| {
        let paths: Vec<_> = paths.iter().map(|path| (*path, true)).collect();
        endpoints.paths_apart(paths)
    };
    assert!(apart(&[first, second]));
    assert!(apart(&[first, first]), "one endpoint is one path");
    assert!(!apart(&[first, beside_first]));
    assert!(!apart(&[second, first, beside_first]));
    assert!(!apart(&[first, silent]) && !apart(&[silent, first]));
    // On the unspecified address a missing interface is allowed, a shared one not.
    assert!(endpoints.paths_apart([(first, true), (silent, false)]));
    assert!(!endpoints.paths_apart([(first, true), (beside_first, false)]));

    // A new path is compared with each held one. Two held ones that share an
    // interface do not refuse it, one that says nothing of its interface does.
    let joins = |new: EndpointId, held: &[EndpointId]| {
        endpoints.path_apart((new, true), held.iter().map(|path| (*path, true)))
    };
    assert!(joins(second, &[first]) && joins(second, &[first, beside_first]));
    assert!(!joins(beside_first, &[first]) && !joins(beside_first, &[second, first]));
    assert!(!joins(silent, &[first]) && !joins(first, &[silent]));
    assert!(endpoints.path_apart((silent, false), [(first, true)]));
}

/// The table tells once that an endpoint became active, stopped being so, was reset
/// or is gone, also if it was opened and went between two calls.
#[test]
fn a_change_of_what_is_active_is_told_once() {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let told = |endpoints: &mut Endpoints<Scripted>| {
        let first = endpoints.activity_changed();
        assert!(!endpoints.activity_changed(), "told twice");
        first
    };
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let id = endpoints.open_over(&links, request(), socket).unwrap();
    assert!(!told(&mut endpoints), "not attached yet");
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    assert!(told(&mut endpoints), "opened");
    endpoints.reset(&links, id).unwrap();
    assert!(told(&mut endpoints), "away");
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    assert!(told(&mut endpoints), "back");
    endpoints.reset(&links, id).unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    assert!(told(&mut endpoints), "away and back");
    observer.push_open(Err(OpenError::BoundExpired));
    endpoints.reset(&links, id).unwrap();
    let events = settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    assert!(matches!(events[..], [EndpointEvent::Failed { .. }]));
    assert!(endpoints.is_empty() && told(&mut endpoints), "gone");
}

/// The bind error of an address in use.
const IN_USE: OpenError = OpenError::Os {
    operation: "bind",
    errno: karyos_io::sockets::ops::Errno::ADDRINUSE.raw(),
};

/// An active endpoint whose reset, requested at `now`, found its address in
/// use at the first of `taken` tries.
fn waiting_to_reopen(
    taken: usize,
    now: u64,
) -> (
    NetworkAgents<Scripted>,
    NetworkHalves<Scripted>,
    AgentLinks<Scripted>,
    Endpoints<Scripted>,
    EndpointId,
    S,
) {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let fixed = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 41)));
    let id = endpoints.open_over(&links, fixed, socket).unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    for _ in 0..taken {
        observer.push_open(Err(IN_USE));
    }
    endpoints.requested(&links, id, None, now);
    assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, now).is_empty());
    assert_eq!(observer.open_calls(), 2, "one try at one time");
    assert_eq!(observer.live_descriptors(), 0, "nothing open meanwhile");
    assert!(!endpoints.is_active(id));
    assert_eq!(endpoints.len(), 1);
    (agents, halves, links, endpoints, id, observer)
}

/// karyos#1636: a publisher's endpoint on port 0 whose port is taken moves:
/// one `Moved` with both addresses, then `Reopened`. If the new port does not
/// open either, it has not moved: only `Failed`, and nothing is counted.
#[test]
fn a_move_is_told_only_when_the_new_port_opened() {
    for opens in [true, false] {
        let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
        let mut halves = NetworkHalves::for_agents(&agents);
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let any = EndpointRequest::new(SocketAddr::from(([127, 0, 0, 1], 0)));
        let id = endpoints.open_over(&links, any, socket).unwrap();
        endpoints.allow_move(id);
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
        let from = endpoints.local_address(id).unwrap();
        let mut probes = default_probes(&SocketsConfig::new(from));
        probes.local.set_port(49_999);
        observer.push_open(Err(IN_USE));
        observer.push_open(if opens { Ok(probes) } else { Err(IN_USE) });
        endpoints.requested(&links, id, None, 0);
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
        assert_eq!(observer.open_calls(), 3);
        let expected = if opens {
            vec![
                EndpointEvent::Moved {
                    endpoint: id,
                    from,
                    to: probes.local,
                },
                EndpointEvent::Reopened {
                    endpoint: id,
                    returned: 0,
                },
            ]
        } else {
            vec![EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::Open(IN_USE),
            }]
        };
        assert_eq!(events, expected);
        assert_eq!(endpoints.counters().ports_moved, u64::from(opens));
    }
}

/// A reset whose address stays in use tries it again with a doubling pause,
/// 1 ms to 10 ms, and a last time at the bound. Then it fails the endpoint,
/// reported and counted once, with the last error and the time (#265 P3,
/// karyos#1573).
#[test]
fn a_reset_into_a_used_address_fails_after_the_bound() {
    const MS: u64 = 1_000_000;

    let (mut agents, mut halves, links, mut endpoints, id, observer) = waiting_to_reopen(200, 0);
    let mut tries = observer.open_calls();
    // 1, 3, 7, 15, and then every 10 ms.
    let due = [1, 3, 7].into_iter().chain((15..1000).step_by(10));
    for ms in due {
        assert!(
            poll_at_once(
                &mut endpoints,
                &mut agents,
                &mut halves,
                &links,
                ms * MS - 1
            )
            .is_empty()
        );
        assert_eq!(observer.open_calls(), tries, "not before {ms} ms");
        assert!(poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, ms * MS).is_empty());
        tries += 1;
        assert_eq!(observer.open_calls(), tries, "at {ms} ms");
    }
    let error = EndpointError::StillInUse {
        error: IN_USE,
        waited_ns: REOPEN_BOUND,
    };
    assert!(error.to_string().ends_with("tried for 1000 ms"), "{error}");
    assert_eq!(
        poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, 1000 * MS),
        [EndpointEvent::Failed {
            endpoint: id,
            error,
        }]
    );
    assert!(endpoints.is_empty());
    let counters = endpoints.counters();
    assert_eq!((counters.failed, counters.reopens_waited), (1, 1));
}

/// One duty of the agents and one poll at `now`.
fn poll_at_once(
    endpoints: &mut Endpoints<Scripted>,
    agents: &mut NetworkAgents<Scripted>,
    halves: &mut NetworkHalves<Scripted>,
    links: &AgentLinks<Scripted>,
    now: u64,
) -> Vec<EndpointEvent> {
    let mut events = Vec::new();
    agents.do_work(halves, now).unwrap();
    endpoints.poll(links, now, |event| events.push(event), |_| {});
    events
}

/// A driver that is not polled for longer than the bound tries once more
/// before it gives up: a port that is free by then is bound.
#[test]
fn a_late_poll_tries_again_before_it_gives_up() {
    for free in [true, false] {
        let (mut agents, mut halves, links, mut endpoints, id, observer) =
            waiting_to_reopen(if free { 1 } else { 2 }, 0);
        let events = poll_at(
            &mut endpoints,
            &mut agents,
            &mut halves,
            &links,
            5 * REOPEN_BOUND,
        );
        assert_eq!(observer.open_calls(), 3);
        let expected = if free {
            EndpointEvent::Reopened {
                endpoint: id,
                returned: 0,
            }
        } else {
            EndpointEvent::Failed {
                endpoint: id,
                error: EndpointError::StillInUse {
                    error: IN_USE,
                    waited_ns: 5 * REOPEN_BOUND,
                },
            }
        };
        assert_eq!(events, [expected]);
    }
}

/// Several endpoints that wait: one poll tries one of them, and each gets
/// its turn, so all end soon after their bound although they are due more
/// often than there are polls.
#[test]
fn one_poll_tries_one_waiting_endpoint_and_each_gets_its_turn() {
    const MS: u64 = 1_000_000;
    const COUNT: u16 = 8;

    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let mut observers = Vec::new();
    for port in 0..COUNT {
        let socket = ScriptedSocket::new();
        observers.push(socket.observer());
        let at = SocketAddr::from(([127, 0, 0, 1], 100 + port));
        let id = endpoints
            .open_over(&links, EndpointRequest::new(at), socket)
            .unwrap();
        poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
        for _ in 0..200 {
            observers.last().unwrap().push_open(Err(IN_USE));
        }
        endpoints.reset(&links, id).unwrap();
    }
    assert!(poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, 0).is_empty());
    let calls = || -> Vec<u64> { observers.iter().map(S::open_calls).collect() };
    let mut before = calls();
    assert_eq!(before, [2; COUNT as usize], "the first try is the reset's");
    let mut failed = 0;
    // Polled only every 5 ms: at most two endpoints could keep the full pace.
    for round in 1..=208 {
        failed += poll_at_once(
            &mut endpoints,
            &mut agents,
            &mut halves,
            &links,
            round * 5 * MS,
        )
        .len();
        let after = calls();
        let tries: u64 = after.iter().zip(&before).map(|(a, b)| a - b).sum();
        assert!(tries <= 1, "round {round}: {before:?} {after:?}");
        let (low, high) = (after.iter().min().unwrap(), after.iter().max().unwrap());
        assert!(high - low <= 1, "round {round}: {after:?}");
        before = after;
    }
    assert_eq!(failed, usize::from(COUNT));
    assert!(endpoints.is_empty());
}

/// An active endpoint at `port` whose every reopen finds its address in use.
fn never_reopens(
    endpoints: &mut Endpoints<Scripted>,
    agents: &mut NetworkAgents<Scripted>,
    halves: &mut NetworkHalves<Scripted>,
    links: &AgentLinks<Scripted>,
    port: u16,
    now: u64,
) -> (EndpointId, S) {
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let at = SocketAddr::from(([127, 0, 0, 1], port));
    let id = endpoints
        .open_over(links, EndpointRequest::new(at), socket)
        .unwrap();
    poll_at(endpoints, agents, halves, links, now);
    for _ in 0..200 {
        observer.push_open(Err(IN_USE));
    }
    (id, observer)
}

/// An endpoint near its bound does not lose its turn to those that start to
/// wait later, also when each of them is due in every poll: polled every
/// 10 ms, each one fails soon after its own bound.
#[test]
fn a_later_wait_does_not_hold_back_the_last_try_of_an_earlier_one() {
    const MS: u64 = 1_000_000;

    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let ids = [100, 101, 102]
        .map(|port| never_reopens(&mut endpoints, &mut agents, &mut halves, &links, port, 0).0);
    let mut failed = Vec::new();
    for ms in (0..3000).step_by(10) {
        // One every 450 ms, so two or three wait at a time.
        if let Some(id) = ids.get(ms / 450).filter(|_| ms % 450 == 0) {
            endpoints.reset(&links, *id).unwrap();
        }
        let now = u64::try_from(ms).unwrap() * MS;
        for event in poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, now) {
            let EndpointEvent::Failed { endpoint, .. } = event else {
                panic!("{event:?}");
            };
            failed.push((endpoint, ms));
        }
    }
    assert_eq!(failed.len(), ids.len(), "{failed:?}");
    for (index, (id, at)) in failed.into_iter().enumerate() {
        assert_eq!(id, ids[index]);
        let bound = index * 450 + 1000;
        assert!((bound..=bound + 30).contains(&at), "{index}: {at} ms");
    }
}

/// After a step back of the clock every waiting endpoint is due. Each gets
/// one try before any gets a second one, also when the first ones are due
/// again by then.
#[test]
fn after_a_step_back_each_waiting_endpoint_gets_a_try_first() {
    const SEC: u64 = 1_000_000_000;
    const MS: u64 = 1_000_000;

    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let waiting = [100, 101, 102, 103].map(|port| {
        never_reopens(
            &mut endpoints,
            &mut agents,
            &mut halves,
            &links,
            port,
            100 * SEC,
        )
    });
    for (id, _) in &waiting {
        endpoints.reset(&links, *id).unwrap();
    }
    poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, 100 * SEC);
    let calls = || {
        waiting
            .each_ref()
            .map(|(_, observer)| observer.open_calls())
    };
    assert_eq!(calls(), [2; 4]);
    for round in 0..4 {
        let now = 50 * SEC + round * 20 * MS;
        assert!(poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, now).is_empty());
        assert!(endpoints.retried());
    }
    assert_eq!(calls(), [3; 4]);
}

/// A poll that tries a reopen again says so, and one that only waits does
/// not.
#[test]
fn only_a_poll_with_a_try_counts_as_work() {
    const MS: u64 = 1_000_000;

    let (mut agents, mut halves, links, mut endpoints, id, _) = waiting_to_reopen(200, 0);
    for (now, tried) in [(MS - 1, false), (MS, true), (MS, false), (3 * MS, true)] {
        poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, now);
        assert_eq!(endpoints.retried(), tried, "at {now}");
    }
    endpoints.retire(&links, id).unwrap();
    poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, 100 * MS);
    assert!(!endpoints.retried());
}

/// An endpoint that waits to reopen and that nobody needs any more is gone
/// at once: it has nothing open. Its address counts as vacated, and while it
/// waits no other endpoint may take it.
#[test]
fn a_retirement_drops_an_endpoint_that_waits_to_reopen() {
    const SEC: u64 = 1_000_000_000;

    let (mut agents, mut halves, links, mut endpoints, id, observer) = waiting_to_reopen(1, SEC);
    let bound = endpoints.local_address(id).unwrap();
    assert!(endpoints.reserved(bound, None));
    endpoints.retire(&links, id).unwrap();
    assert!(endpoints.is_empty());
    assert!(!endpoints.reserved(bound, None));
    assert!(endpoints.vacated(bound, SEC));
    assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, 2 * SEC).is_empty());
    assert_eq!(observer.open_calls(), 2, "never tried again");
    assert_eq!(observer.live_descriptors(), 0);
}

/// karyos#1573: an address that is free again in time is bound again. The
/// wait is part of one reset: the next interval counts from its start and
/// doubles once, however many tries it took.
#[test]
fn a_reset_waits_for_its_address_and_counts_once() {
    const SEC: u64 = 1_000_000_000;

    let (mut agents, mut halves, links, mut endpoints, id, observer) =
        waiting_to_reopen(20, 10 * SEC);
    let (bound, epoch) = (endpoints.local_address(id), epoch_of(&endpoints, id));
    let mut now = 10 * SEC;
    let events = loop {
        now += SEC / 100;
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, now);
        if !events.is_empty() {
            break events;
        }
    };
    assert_eq!(
        events,
        [EndpointEvent::Reopened {
            endpoint: id,
            returned: 0,
        }]
    );
    assert_eq!(now, 10 * SEC + SEC / 5, "20 tries in vain, 10 ms apart");
    assert_eq!(endpoints.local_address(id), bound);
    assert_ne!(epoch_of(&endpoints, id), epoch);
    assert_eq!(observer.live_descriptors(), 2);
    let counters = endpoints.counters();
    assert_eq!(
        (counters.resets, counters.reopens_waited, counters.failed),
        (1, 1, 0)
    );
    // The fault comes back: deferred to the end of the first interval.
    let epoch = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(epoch), 11 * SEC - 1);
    assert_eq!(endpoints.counters().resets, 1);
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 11 * SEC);
    assert_eq!(endpoints.counters().resets, 2);
    // And then to that of the doubled one, 2 s.
    let epoch = epoch_of(&endpoints, id);
    endpoints.requested(&links, id, Some(epoch), 13 * SEC - 1);
    assert_eq!(endpoints.counters().resets, 2);
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 13 * SEC);
    assert_eq!(endpoints.counters().resets, 3);
}

/// Another error of a later try is final at once.
#[test]
fn another_error_while_waiting_to_reopen_is_final() {
    let (mut agents, mut halves, links, mut endpoints, id, observer) = waiting_to_reopen(1, 0);
    observer.push_open(Err(OpenError::Retired));
    assert_eq!(
        poll_at(
            &mut endpoints,
            &mut agents,
            &mut halves,
            &links,
            REOPEN_PAUSE_MIN
        ),
        [EndpointEvent::Failed {
            endpoint: id,
            error: EndpointError::Open(OpenError::Retired),
        }]
    );
    assert!(endpoints.is_empty());
}

/// A clock that steps back neither stops the tries nor ends the wait: the
/// time before the step and the time after it make up the bound.
#[test]
fn a_clock_stepped_back_keeps_the_bound_of_a_reopen() {
    const SEC: u64 = 1_000_000_000;

    let (mut agents, mut halves, links, mut endpoints, _, observer) =
        waiting_to_reopen(100, 100 * SEC);
    let mut tries = observer.open_calls();
    for now in [100 * SEC + SEC / 2, 50 * SEC, 50 * SEC + SEC / 4] {
        assert!(poll_at(&mut endpoints, &mut agents, &mut halves, &links, now).is_empty());
        tries += 1;
        assert_eq!(observer.open_calls(), tries);
    }
    let events = poll_at(
        &mut endpoints,
        &mut agents,
        &mut halves,
        &links,
        50 * SEC + SEC / 2,
    );
    assert!(
        matches!(
            events.as_slice(),
            [EndpointEvent::Failed {
                error: EndpointError::StillInUse { waited_ns: SEC, .. },
                ..
            }]
        ),
        "{events:?}"
    );
}

/// A stop while an endpoint waits for its address drops it: it has no
/// socket and nothing to retire.
#[test]
fn a_stop_drops_an_endpoint_that_waits_to_reopen() {
    let (agents, mut halves, links, mut endpoints, _, observer) = waiting_to_reopen(1, 0);
    assert_eq!(
        endpoints.reclaim(&links, agents, halves.take_halves(), || 0, |_| {}),
        0
    );
    assert!(endpoints.is_empty());
    assert_eq!(observer.live_descriptors(), 0);
}

/// The address of a retired endpoint counts as vacated for the bound, and
/// no other does; a reused table never remembers more than it can hold.
#[test]
fn a_retired_address_is_vacated_for_the_bound() {
    let agent_config = AgentConfig {
        max_endpoints: 2,
        ..AgentConfig::default()
    };
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    for port in [41, 42, 43] {
        let now = u64::from(port);
        let id = endpoints
            .open_over(
                &links,
                EndpointRequest::new(at(port)),
                ScriptedSocket::new(),
            )
            .unwrap();
        poll_at(&mut endpoints, &mut agents, &mut halves, &links, now);
        assert!(!endpoints.vacated(at(port), now), "still open");
        endpoints.retire(&links, id).unwrap();
        poll_at(&mut endpoints, &mut agents, &mut halves, &links, now);
        assert!(endpoints.vacated(at(port), now + REOPEN_BOUND - 1));
        assert!(!endpoints.vacated(at(port), now + REOPEN_BOUND));
    }
    assert!(!endpoints.vacated(at(41), 43), "the oldest one gives way");
    assert!(endpoints.vacated(at(42), 43));
    assert!(!endpoints.vacated(at(44), 43));
    assert!(!endpoints.vacated(at(42), 41), "a clock that stepped back");
    // An endpoint open there again: whoever finds the address in use now
    // does not find a leftover.
    endpoints
        .open_over(&links, EndpointRequest::new(at(42)), ScriptedSocket::new())
        .unwrap();
    assert!(!endpoints.vacated(at(42), 43));
}

/// An endpoint that its caller bound to a group is reserved and vacated at that
/// address, and not at the unspecified one: only for the endpoint of a NAK control
/// group does the driver choose the bind itself (karyos#1695).
#[test]
fn an_endpoint_bound_to_a_group_by_its_caller_keeps_that_address() {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let group = SocketAddr::from(([239, 1, 1, 1], 4002));
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 4002));
    let mut request = EndpointRequest::new(group);
    request.multicast = Some(MulticastConfig::new(
        group.ip(),
        InterfaceSel::Address(std::net::Ipv4Addr::UNSPECIFIED),
    ));
    let id = endpoints.open(&links, request).unwrap();
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 1);
    assert_eq!(endpoints.local_address(id), Some(group));

    endpoints.reset(&links, id).unwrap();
    assert!(endpoints.reserved(group, request.multicast));
    assert!(!endpoints.reserved(unspecified, request.multicast));
    for _ in 0..3 {
        poll_at(&mut endpoints, &mut agents, &mut halves, &links, 1);
    }
    assert!(endpoints.is_active(id));

    endpoints.retire(&links, id).unwrap();
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 1);
    assert!(endpoints.is_empty());
    assert!(endpoints.vacated(group, 1));
    assert!(!endpoints.vacated(unspecified, 1));
}

/// A step back of the clock ends every note of a retired address: it does
/// not count again when the clock comes to that time once more. A note made
/// after the step counts by the new clock, also that of an endpoint whose
/// last try was before it.
#[test]
fn a_vacated_address_stays_forgotten_after_a_step_back() {
    const SEC: u64 = 1_000_000_000;

    let (mut agents, mut halves, links, mut endpoints, id, _) = waiting_to_reopen(200, 100 * SEC);
    let waited = endpoints.local_address(id).unwrap();
    let retired = SocketAddr::from(([127, 0, 0, 1], 42));
    let other = endpoints
        .open_over(&links, EndpointRequest::new(retired), ScriptedSocket::new())
        .unwrap();
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 100 * SEC);
    endpoints.retire(&links, other).unwrap();
    poll_at(&mut endpoints, &mut agents, &mut halves, &links, 100 * SEC);
    assert!(endpoints.vacated(retired, 100 * SEC));

    // The poll at 50 s sees the step; only then does the other one go.
    let (first, _) = never_reopens(
        &mut endpoints,
        &mut agents,
        &mut halves,
        &links,
        43,
        100 * SEC,
    );
    endpoints.reset(&links, first).unwrap();
    poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, 100 * SEC);
    poll_at_once(&mut endpoints, &mut agents, &mut halves, &links, 50 * SEC);
    for now in [50 * SEC, 100 * SEC] {
        assert!(!endpoints.vacated(retired, now));
    }
    for id in [id, first] {
        endpoints.retire(&links, id).unwrap();
    }
    let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
    for address in [waited, at(43)] {
        assert!(endpoints.vacated(address, 50 * SEC));
        assert!(!endpoints.vacated(address, 51 * SEC));
        assert!(!endpoints.vacated(address, 100 * SEC));
    }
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
        .open_over(&links, request(), ScriptedSocket::new())
        .unwrap();
    assert_eq!(
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1),
        [EndpointEvent::Opened(id)]
    );
    let reset_at = |endpoints: &mut Endpoints<Scripted>,
                    agents: &mut NetworkAgents<Scripted>,
                    halves: &mut NetworkHalves<Scripted>,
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
        .open_over(&links, request(), ScriptedSocket::new())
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
    let agent_config = AgentConfig::default();
    let (_agents, links) = network_agents::<Os>(agent_config).unwrap();
    let mut endpoints = Endpoints::new(&agent_config, Os::default());
    let mut needy = request();
    // The baseline has no UDP segmentation offload.
    needy.require = CapabilitySet::EMPTY.with(Capability::Gso);
    assert!(matches!(
        endpoints.open(&links, needy),
        Err(EndpointError::Open(OpenError::RequiredCapability {
            capability: Capability::Gso,
            ..
        }))
    ));
    assert_eq!(endpoints.missing(), 1);
    assert_eq!(endpoints.capabilities().count(), 0);
    let used = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let taken = EndpointRequest::new(used.local_addr().unwrap());
    assert!(endpoints.open(&links, taken).is_err());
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
    let id = endpoints.open_over(&links, request(), socket).unwrap();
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
fn epoch_of(endpoints: &Endpoints<Scripted>, id: EndpointId) -> karyos_io::backend::BackendEpoch {
    endpoints
        .capabilities()
        .find(|(endpoint, _)| *endpoint == id)
        .map(|(_, capabilities)| capabilities.epoch)
        .unwrap()
}

/// Polls `endpoints` at `now` until the agents settle: the events.
fn poll_at(
    endpoints: &mut Endpoints<Scripted>,
    agents: &mut NetworkAgents<Scripted>,
    halves: &mut NetworkHalves<Scripted>,
    links: &AgentLinks<Scripted>,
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
            .open_over(&links, request(), ScriptedSocket::new())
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
            .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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
        .open_over(&links, request(), ScriptedSocket::new())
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

/// Posts a report that the half `agent` holds for `id` in its current epoch
/// failed; whether the ring took it.
fn half_failed(
    endpoints: &Endpoints<Scripted>,
    links: &AgentLinks<Scripted>,
    id: EndpointId,
    agent: AgentKind,
) -> bool {
    half_failed_in(epoch_of(endpoints, id), links, id, agent)
}

/// [`half_failed`] for the half of `epoch`.
fn half_failed_in(
    epoch: karyos_io::backend::BackendEpoch,
    links: &AgentLinks<Scripted>,
    id: EndpointId,
    agent: AgentKind,
) -> bool {
    link_of(links, agent).post_event(AgentEvent::HalfFailed {
        agent,
        endpoint: id,
        epoch,
        failure: karyos_io::backend::BackendFailure::Os {
            operation: "recv",
            errno: 103,
        },
    })
}

/// karyos#1572: a half that stops on an error of its socket leads to one
/// reset, whichever half received the error, and the event names it. The
/// kernel gives such an error once, so the other half sees none.
#[test]
fn a_socket_error_on_either_half_resets_the_endpoint_once() {
    use karyos_io::backend::{FlushRequest, GateDecision, SenderGate};
    use karyos_io::sockets::ops::{Errno, RecvResult, SendResult};

    struct Open;
    impl SenderGate for Open {
        fn check(&mut self, _: &karyos_io::backend::Exposure<'_>) -> GateDecision {
            GateDecision::Permit {
                count: NonZeroU16::MIN,
            }
        }
    }

    for agent in [AgentKind::Sender, AgentKind::Receiver] {
        let agent_config = AgentConfig::default();
        let (mut agents, links, mut endpoints) = table(&agent_config);
        let mut halves = NetworkHalves::for_agents(&agents);
        let socket = ScriptedSocket::new();
        let observer = socket.observer();
        let id = endpoints.open_over(&links, request(), socket).unwrap();
        settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
        match agent {
            AgentKind::Receiver => {
                observer.push_recv(RecvResult::Error(Errno::CONNABORTED), &[]);
            }
            AgentKind::Sender => {
                observer.push_send(SendResult::Error(Errno::CONNABORTED));
                let Some((_, Half::Tx(tx))) = halves.sender.halves.first_mut() else {
                    panic!("the sender holds the TX half");
                };
                let route = tx
                    .add_route(SocketAddr::from(([127, 0, 0, 1], 40_000)))
                    .unwrap();
                let queue = tx
                    .open_queue(TxQueueConfig::new(Authority::FIRST, route, NonZeroU16::MIN))
                    .unwrap();
                let frame = tx.claim_tx(queue, 10).unwrap();
                frame
                    .commit(Commit {
                        len: 10,
                        token: SenderToken::new(0),
                        options: TxOptions::none(),
                    })
                    .unwrap();
                let _ = tx.flush(
                    FlushRequest {
                        queue,
                        max_datagrams: NonZeroU16::MIN,
                        max_bytes: u32::MAX,
                    },
                    &mut Open,
                    &mut TxReport::new(),
                );
            }
        }
        let events: Vec<_> = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0)
            .into_iter()
            .filter(|event| !matches!(event, EndpointEvent::Returned { .. }))
            .collect();
        assert!(
            matches!(
                events.as_slice(),
                [
                    EndpointEvent::HalfFailed { endpoint, agent: half, failure, .. },
                    EndpointEvent::Reopened { .. }
                ] if *endpoint == id
                    && *half == agent
                    && matches!(failure, BackendFailure::Os { errno, .. }
                        if *errno == Errno::CONNABORTED.raw())
            ),
            "{agent:?}: {events:?}"
        );
        assert_eq!(endpoints.counters().resets, 1, "{agent:?}");
        assert_eq!(observer.open_calls(), 2, "{agent:?}");
    }
}

/// karyos#1572: a half that fails again in every epoch gets one reset per
/// interval, and the interval doubles up to its limit.
#[test]
fn a_half_that_fails_in_every_epoch_is_reset_at_growing_intervals() {
    const SEC: u64 = 1_000_000_000;

    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open_over(&links, request(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    let (mut resets, mut failed) = (Vec::new(), None);
    for half_second in 0..400u64 {
        let now = half_second * SEC / 2;
        let epoch = epoch_of(&endpoints, id);
        if failed != Some(epoch) {
            assert!(half_failed(&endpoints, &links, id, AgentKind::Receiver));
            failed = Some(epoch);
        }
        for _ in 0..10 {
            agents.do_work(&mut halves, now).unwrap();
            endpoints.poll(&links, now, |_| {}, |_| {});
        }
        if endpoints.counters().resets > resets.len() as u64 {
            resets.push(now / SEC);
        }
    }
    assert_eq!(resets, [0, 1, 3, 7, 15, 31, 63, 123, 183]);
}

/// The `HalfFailed` events among `events`.
fn failures_in(events: &[EndpointEvent]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, EndpointEvent::HalfFailed { .. }))
        .count()
}

/// The agent reports the failure of every epoch, each once: one inside the
/// interval waits for its end, and one after a quiet interval starts it over.
#[test]
fn an_agent_reports_the_failure_of_each_epoch_once() {
    use karyos_io::sockets::ops::{Errno, RecvResult};
    const SEC: u64 = 1_000_000_000;

    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let id = endpoints.open_over(&links, request(), socket).unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    // When, whether the socket fails then, and the resets and reports so far.
    for (now, fails, resets, reports) in [
        (0, true, 1, 1),
        (SEC / 2, true, 1, 1),
        (SEC * 3 / 4, false, 1, 0),
        (SEC, false, 2, 0),
        // The interval is 2 s now and has passed.
        (10 * SEC, true, 3, 1),
        (11 * SEC, true, 4, 1),
    ] {
        if fails {
            observer.push_recv(RecvResult::Error(Errno::CONNABORTED), &[]);
        }
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, now);
        assert_eq!(failures_in(&events), reports, "at {now}: {events:?}");
        assert_eq!(endpoints.counters().resets, resets, "at {now}");
    }
    assert!(endpoints.is_active(id));
}

/// A failure met while the agent's event ring is full is reported once the
/// ring has room.
#[test]
fn a_full_event_ring_keeps_the_report_of_a_failed_half() {
    use karyos_io::sockets::ops::{Errno, RecvResult};

    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    endpoints.open_over(&links, request(), socket).unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    // An event the table ignores: no endpoint has that id.
    while link_of(&links, AgentKind::Receiver).post_event(AgentEvent::ResetRequested {
        endpoint: EndpointId(99),
        standing: None,
    }) {}
    observer.push_recv(RecvResult::Error(Errno::CONNABORTED), &[]);
    agents.do_work(&mut halves, 0).unwrap();
    agents.do_work(&mut halves, 0).unwrap();
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
    assert_eq!(failures_in(&events), 1, "{events:?}");
    assert_eq!(endpoints.counters().resets, 1);
}

/// A half that fails before the other agent has answered its attachment is
/// reported, and the endpoint is reset once it is active.
#[test]
fn a_half_that_fails_while_attaching_is_reset_when_active() {
    use karyos_io::sockets::ops::{Errno, RecvResult};

    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let id = endpoints.open_over(&links, request(), socket).unwrap();
    observer.push_recv(RecvResult::Error(Errno::CONNABORTED), &[]);
    agents.receiver.do_work(&mut halves.receiver, 0).unwrap();
    let mut events = Vec::new();
    endpoints.poll(&links, 0, |event| events.push(event), |_| {});
    assert!(!endpoints.is_active(id));
    assert_eq!((events.len(), failures_in(&events)), (1, 1), "{events:?}");
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
    assert!(
        matches!(
            events.as_slice(),
            [EndpointEvent::Opened(_), EndpointEvent::Reopened { .. }]
        ),
        "{events:?}"
    );
    assert_eq!(endpoints.counters().resets, 1);
}

/// A failure reported for an epoch that has passed, or for a half on its
/// way back, asks for nothing.
#[test]
fn a_failure_of_an_older_epoch_or_of_a_retiring_endpoint_is_dropped() {
    let agent_config = AgentConfig::default();
    let (mut agents, links, mut endpoints) = table(&agent_config);
    let mut halves = NetworkHalves::for_agents(&agents);
    let id = endpoints
        .open_over(&links, request(), ScriptedSocket::new())
        .unwrap();
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    let old = epoch_of(&endpoints, id);
    endpoints.reset(&links, id).unwrap();
    assert!(half_failed(&endpoints, &links, id, AgentKind::Receiver));
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
    assert!(
        matches!(events.as_slice(), [EndpointEvent::Reopened { .. }]),
        "{events:?}"
    );
    // Active again, in the next epoch.
    assert!(half_failed_in(old, &links, id, AgentKind::Receiver));
    assert_eq!(
        poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0),
        []
    );
    endpoints.retire(&links, id).unwrap();
    assert!(half_failed(&endpoints, &links, id, AgentKind::Sender));
    let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, 0);
    assert!(
        matches!(events.as_slice(), [EndpointEvent::Retired { .. }]),
        "{events:?}"
    );
    assert_eq!(endpoints.counters().reset_requests, 0);
}

/// Only two interfaces that are both named, in the same way, are told apart:
/// index 0 and the unspecified address leave the choice to the system.
#[test]
fn an_interface_left_to_the_system_is_not_told_apart() {
    let on = |interface| {
        let group = std::net::IpAddr::from([239, 255, 0, 1]);
        Some(MulticastConfig::new(group, interface))
    };
    let index = InterfaceSel::Index;
    let address = |last| InterfaceSel::Address([10, 77, 0, last].into());
    let any = InterfaceSel::Address([0; 4].into());
    for (one, other, apart) in [
        (index(1), index(2), true),
        (index(1), index(1), false),
        (index(0), index(1), false),
        (address(1), address(2), true),
        (any, address(1), false),
        (index(1), address(1), false),
    ] {
        assert_eq!(
            on_two_interfaces(on(one), on(other)),
            apart,
            "{one:?} {other:?}"
        );
        assert_eq!(
            on_two_interfaces(on(other), on(one)),
            apart,
            "{other:?} {one:?}"
        );
    }
    assert!(!on_two_interfaces(on(index(1)), None));
}

/// ADR-0150: the scope ID of the first request comes back with every reopen, also
/// at a new port, though the backend reports the address without it.
#[test]
fn a_reopen_keeps_the_scope_of_the_request() {
    for (scope, reported) in [(7, 0), (0, 7)] {
        reopened_with_the_scope(scope, reported);
    }
}

fn reopened_with_the_scope(wanted: u32, reported: u32) {
    let (mut agents, links, mut endpoints) = table(&AgentConfig::default());
    let mut halves = NetworkHalves::for_agents(&agents);
    let socket = ScriptedSocket::new();
    let observer = socket.observer();
    let at = |port, scope| {
        let ip = std::net::Ipv6Addr::new(0xfd84, 0, 0, 0, 0, 0, 0, 1);
        SocketAddr::V6(std::net::SocketAddrV6::new(ip, port, 0, scope))
    };
    let probes = |port| default_probes(&SocketsConfig::new(at(port, reported)));
    let mut request = EndpointRequest::new(at(0, wanted));
    request.group_tx = Some(karyos_io::backend::driver::GroupTx::new());
    for answer in [Ok(probes(41)), Ok(probes(41)), Err(IN_USE), Ok(probes(42))] {
        observer.push_open(answer);
    }
    let id = endpoints.open_over(&links, request, socket).unwrap();
    endpoints.allow_move(id);
    settle(&mut agents, &mut halves, &links, &mut endpoints, 1);
    for now in [0, 1_000_000_000] {
        endpoints.requested(&links, id, None, now);
        let events = poll_at(&mut endpoints, &mut agents, &mut halves, &links, now);
        assert!(
            matches!(events.last(), Some(EndpointEvent::Reopened { .. })),
            "{events:?}"
        );
    }
    assert_eq!(endpoints.local_address(id), Some(at(42, reported)));
    let asked: Vec<_> = observer
        .opened()
        .iter()
        .map(|config| config.local)
        .collect();
    assert_eq!(asked, [0, 41, 41, 0].map(|port| at(port, wanted)));
    assert!(
        observer
            .opened()
            .iter()
            .all(|config| config.group_tx == request.group_tx)
    );
}

/// A wait for an interface has no bound, and its pause doubles up to a second. If the
/// address is in use after it, the endpoint gave it up meanwhile, and goes on waiting
/// without a bound, at the same pace.
#[test]
fn an_address_in_use_after_a_missing_interface_is_waited_for_without_a_bound() {
    let mut now = 0;
    let mut wait = Wait::away(Away::InterfaceGone, None, now);
    for _ in 0..20 {
        assert_eq!((wait.away, wait.waited), (Some(Away::InterfaceGone), 0));
        now += wait.pause;
        wait = Wait::away(Away::InterfaceGone, Some(wait), now);
    }
    assert_eq!(wait.pause, AWAY_PAUSE_MAX);
    now += wait.pause;
    let begins = Wait::in_use(Some(wait), now);
    assert_eq!((begins.away, begins.waited), (Some(Away::PortInUse), 0));
    assert_eq!(begins.pause, AWAY_PAUSE_MAX);
    now += 10 * REOPEN_BOUND;
    let goes_on = Wait::in_use(Some(begins), now);
    assert_eq!((goes_on.away, goes_on.waited), (Some(Away::PortInUse), 0));
    // One that did not wait for an interface has the bound.
    let bounded = Wait::in_use(Some(Wait::in_use(None, 0)), 7);
    assert_eq!((bounded.away, bounded.waited), (None, 7));
}

/// A question that the system does not answer ends no wait for an interface, and begins none.
#[test]
fn an_unanswered_question_is_no_missing_interface() {
    let os = |operation, errno| OpenError::Os { operation, errno };
    let unanswered = os("netlink RTM_GETROUTE", 5);
    assert!(interface_gone(&unanswered, true) && !interface_gone(&unanswered, false));
    let refused = os("bind", 5);
    assert!(!interface_gone(&refused, true));
    assert!(interface_gone(&os("netlink RTM_GETROUTE", 19), false));
}
