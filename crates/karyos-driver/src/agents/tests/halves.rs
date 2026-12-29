// SPDX-License-Identifier: Apache-2.0

//! The halves of an endpoint stay on their agent's thread (ADR-0145 rule 4,
//! karyos#1566): they come into its table and close there in every threading
//! mode, however the agent ends, and what they give back retires the endpoint.

use std::net::SocketAddr;
use std::thread::ThreadId;

use karyos_io::backend::driver::EndpointRequest;
use karyos_io::sockets::endpoint::SocketsConfig;

use super::super::endpoints::{EndpointEvent, Endpoints};
use super::*;
use crate::agents::test_backend::{Scripted, scripted};

/// How the agents of a case end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The endpoint retires first, so its halves close by `Detach`.
    Detach,
    Stop,
    /// This agent's duty cycle returns an error.
    Error(AgentKind),
    /// This agent's duty cycle panics.
    Panic(AgentKind),
}

const ENDS: [End; 6] = [
    End::Detach,
    End::Stop,
    End::Error(AgentKind::Sender),
    End::Error(AgentKind::Receiver),
    End::Panic(AgentKind::Sender),
    End::Panic(AgentKind::Receiver),
];

const KINDS: [AgentKind; 2] = [AgentKind::Sender, AgentKind::Receiver];

/// A stop budget that a loaded host does not use up.
fn patient() -> AgentConfig {
    AgentConfig {
        stop_timeout: Duration::from_secs(30),
        ..AgentConfig::default()
    }
}

fn config() -> SocketsConfig {
    SocketsConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)))
}

fn request() -> EndpointRequest {
    EndpointRequest::new(config().local)
}

fn link(links: &AgentLinks<Scripted>, kind: AgentKind) -> &AgentLink<Scripted> {
    match kind {
        AgentKind::Sender => &links.sender,
        AgentKind::Receiver => &links.receiver,
    }
}

/// The thread that runs `kind`: this one without a runner.
pub(super) fn thread_of<B: Backend>(runner: Option<&AgentRunner<B>>, kind: AgentKind) -> ThreadId {
    runner.map_or_else(
        || std::thread::current().id(),
        |runner| {
            let thread = runner
                .threads
                .iter()
                .find(|thread| thread.kinds.contains(&kind))
                .unwrap();
            thread.handle.thread().id()
        },
    )
}

/// The steps of `kind` in `record`, each with its thread.
fn steps(record: &HalfRecord, kind: AgentKind) -> Vec<(HalfStep, ThreadId)> {
    let record = record.lock().unwrap();
    let of_kind = record.iter().filter(|(of, ..)| *of == kind);
    of_kind.map(|(_, step, thread)| (*step, *thread)).collect()
}

/// Polls the table, with the agents of this thread, until its next event.
fn next_event(
    local: &mut Option<(NetworkAgents<Scripted>, NetworkHalves<Scripted>)>,
    links: &AgentLinks<Scripted>,
    endpoints: &mut Endpoints<Scripted>,
) -> EndpointEvent {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some((agents, halves)) = local.as_mut() {
            agents.do_work(halves, 0).unwrap();
        }
        let mut seen = None;
        endpoints.poll(links, 0, |event| seen = Some(event), |_| {});
        if let Some(event) = seen {
            return event;
        }
        std::thread::yield_now();
    }
    panic!("no event");
}

/// Makes the next duty cycle of `kind` fail as `end` says; returns the
/// failure it gives.
fn break_agent(links: &AgentLinks<Scripted>, end: End) -> Option<AgentError> {
    match end {
        End::Detach | End::Stop => None,
        End::Error(kind) => {
            // A reply slot of another ring: the answer to it breaks an
            // invariant of the agent.
            let (foreign, _) = ring::ring::<AgentEvent<Scripted>>(NonZeroUsize::MIN);
            let reply = foreign.reserve().unwrap();
            let ping = AgentCommand::Ping { reply, token: 0 };
            assert!(link(links, kind).commands.try_post(ping).is_ok());
            Some(AgentError::Invariant(kind))
        }
        End::Panic(kind) => {
            let commands = &link(links, kind).commands;
            assert!(commands.try_post(AgentCommand::Panic).is_ok());
            Some(AgentError::Panicked(kind))
        }
    }
}

/// In every mode, whether the endpoint retires, the agents stop, or one of
/// them returns an error or panics: each half comes in and closes once, on the
/// thread of its agent. Both give back what the endpoint needs to retire, and
/// no descriptor stays open.
#[test]
fn a_half_opens_and_closes_on_the_thread_of_its_agent() {
    for mode in MODES {
        for end in ENDS {
            let case = format!("{mode:?} {end:?}");
            let (mut agents, links) = new_agents(patient());
            let record = HalfRecord::default();
            agents.record_halves(&record);
            let mut endpoints = Endpoints::new(&patient(), scripted());
            let (mut local, runner) = if mode == ThreadingMode::Shared {
                let halves = NetworkHalves::for_agents(&agents);
                (Some((agents, halves)), None)
            } else {
                (None, Some(start(mode, agents, patient())))
            };
            let socket = S::new();
            let observer = socket.observer();
            let id = endpoints.open_over(&links, request(), socket).unwrap();
            assert_eq!(
                next_event(&mut local, &links, &mut endpoints),
                EndpointEvent::Opened(id),
                "{case}"
            );
            assert_eq!(observer.live_descriptors(), 2, "{case}");
            let threads = KINDS.map(|kind| (kind, thread_of(runner.as_ref(), kind)));
            for (kind, thread) in threads {
                assert_eq!(steps(&record, kind), [(HalfStep::Opened, thread)], "{case}");
            }

            if end == End::Detach {
                endpoints.retire(&links, id).unwrap();
                assert!(matches!(
                    next_event(&mut local, &links, &mut endpoints),
                    EndpointEvent::Retired { .. }
                ));
                assert_eq!(observer.live_descriptors(), 0, "{case}");
            }
            let failure = break_agent(&links, end);
            let (agents, halves) = match runner {
                Some(runner) => {
                    if let End::Error(kind) | End::Panic(kind) = end {
                        wait_failed(&runner, kind);
                    }
                    let mut stopped = runner.stop();
                    assert!(stopped.late.is_empty(), "{case}");
                    assert_eq!(stopped.failures, Vec::from_iter(failure), "{case}");
                    let halves = std::mem::take(&mut stopped.halves);
                    (stopped.into_agents().unwrap(), halves)
                }
                None => {
                    let (mut agents, mut halves) = local.take().unwrap();
                    if let End::Error(kind) | End::Panic(kind) = end {
                        let outcome = guarded(kind, || agents.do_work(&mut halves, 0));
                        assert_eq!(outcome.err(), failure, "{case}");
                    } else {
                        links.sender.request_stop();
                        links.receiver.request_stop();
                        agents.do_work(&mut halves, 0).unwrap();
                    }
                    (agents, halves.take_halves())
                }
            };
            for (kind, thread) in threads {
                assert_eq!(
                    steps(&record, kind),
                    [(HalfStep::Opened, thread), (HalfStep::Closed, thread)],
                    "{case}"
                );
            }
            let retired = endpoints.reclaim(&links, agents, halves, || 0, |_| {});
            assert_eq!(retired, usize::from(end != End::Detach), "{case}");
            assert_eq!(observer.live_descriptors(), 0, "{case}");
        }
    }
}

/// In Dedicated mode the failure of one agent closes its own half only: the
/// other agent runs on with the one it holds until the stop.
#[test]
fn a_failed_agent_closes_only_its_own_half() {
    for kind in KINDS {
        let (mut agents, links) = new_agents(patient());
        let record = HalfRecord::default();
        agents.record_halves(&record);
        let mut endpoints = Endpoints::new(&patient(), scripted());
        let runner = start(ThreadingMode::Dedicated, agents, patient());
        let _id = endpoints.open_over(&links, request(), S::new()).unwrap();
        next_event(&mut None, &links, &mut endpoints);

        break_agent(&links, End::Panic(kind));
        wait_failed(&runner, kind);
        let deadline = Instant::now() + Duration::from_secs(30);
        while steps(&record, kind).len() < 2 {
            assert!(Instant::now() < deadline, "{kind:?} never closed its half");
            std::thread::yield_now();
        }
        let other = KINDS.into_iter().find(|other| *other != kind).unwrap();
        assert_eq!(steps(&record, other).len(), 1, "{other:?} holds its half");
        let mut stopped = runner.stop();
        let halves = std::mem::take(&mut stopped.halves);
        let agents = stopped.into_agents().unwrap();
        assert_eq!(steps(&record, other).len(), 2);
        assert_eq!(endpoints.reclaim(&links, agents, halves, || 0, |_| {}), 1);
    }
}

/// An agent that is late at the stop closes its half on its own thread once it
/// goes on. Nothing is joined, and no descriptor stays open.
#[test]
fn a_late_agent_closes_its_half_on_its_own_thread() {
    let config_late = AgentConfig {
        stop_timeout: Duration::from_millis(50),
        ..AgentConfig::default()
    };
    let (mut agents, links) = new_agents(config_late);
    let record = HalfRecord::default();
    agents.record_halves(&record);
    let mut endpoints = Endpoints::new(&config_late, scripted());
    let runner = start(ThreadingMode::Dedicated, agents, config_late);
    let thread = thread_of(Some(&runner), AgentKind::Sender);
    let socket = S::new();
    let observer = socket.observer();
    let _id = endpoints.open_over(&links, request(), socket).unwrap();
    next_event(&mut None, &links, &mut endpoints);

    let gate = Arc::new(AtomicU8::new(BLOCK_ARMED));
    let block = AgentCommand::Block(Arc::clone(&gate));
    assert!(links.sender.commands.try_post(block).is_ok());
    let deadline = Instant::now() + Duration::from_secs(30);
    while gate.load(Ordering::Acquire) != BLOCK_ENTERED {
        assert!(Instant::now() < deadline, "never blocked");
        std::thread::yield_now();
    }
    let mut stopped = runner.stop();
    let late = stopped.late.pop().unwrap();
    assert_eq!(late.kinds(), [AgentKind::Sender]);
    assert_eq!(steps(&record, AgentKind::Sender).len(), 1, "still open");
    drop(stopped);
    drop(endpoints);
    gate.store(BLOCK_RELEASED, Ordering::Release);
    let joined = late.join();
    assert_eq!(
        steps(&record, AgentKind::Sender),
        [(HalfStep::Opened, thread), (HalfStep::Closed, thread)]
    );
    assert_eq!(joined.halves.len(), 1);
    drop(joined);
    assert_eq!(observer.live_descriptors(), 0);
}

/// The state of a thread is published before its halves close, so the
/// conductor sees a stop or a failure without waiting for a close. The test
/// holds the record that each close writes to, so none can end meanwhile.
#[test]
fn the_end_of_an_agent_shows_before_its_half_closes() {
    let kind = AgentKind::Sender;
    for (end, state) in [
        (End::Stop, STOPPED),
        (End::Error(kind), FAILED),
        (End::Panic(kind), FAILED),
    ] {
        let (mut agents, links) = new_agents(patient());
        let record = HalfRecord::default();
        agents.record_halves(&record);
        let mut endpoints = Endpoints::new(&patient(), scripted());
        let runner = start(ThreadingMode::Dedicated, agents, patient());
        endpoints.open_over(&links, request(), S::new()).unwrap();
        next_event(&mut None, &links, &mut endpoints);

        let closes = record.lock().unwrap();
        if break_agent(&links, end).is_none() {
            links.sender.request_stop();
        }
        let of_kind = |thread: &&AgentThread<Scripted>| thread.kinds.contains(&kind);
        let thread = runner.threads.iter().find(of_kind).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while thread.state.load(Ordering::Acquire) != state {
            assert!(Instant::now() < deadline, "{end:?} waits for the close");
            std::thread::yield_now();
        }
        assert!(!thread.handle.is_finished(), "{end:?}");
        drop(closes);
        let mut stopped = runner.stop();
        let halves = std::mem::take(&mut stopped.halves);
        let agents = stopped.into_agents().unwrap();
        assert_eq!(endpoints.reclaim(&links, agents, halves, || 0, |_| {}), 1);
    }
}

/// An agent that runs on after its halves were taken reports the failure of
/// a later half of the same endpoint too.
#[test]
fn a_failure_is_reported_again_for_a_half_that_came_after_the_halves_were_taken() {
    use karyos_io::backend::InstanceId;
    use karyos_io::sockets::endpoint::SocketsEndpoint;
    use karyos_io::sockets::ops::Errno;

    let (mut agents, links) = new_agents(patient());
    let mut table = NetworkHalves::for_agents(&agents);
    let endpoint = EndpointId(7);
    for round in 0..2 {
        let opened = SocketsEndpoint::open(&config(), InstanceId::FIRST, S::new()).unwrap();
        let (_tx, rx) = opened.split().unwrap();
        let commands = &links.receiver;
        commands
            .post(|reply| AgentCommand::Attach {
                reply,
                endpoint,
                seat: HalfSeat::Rx(Box::new(rx)),
                control_group: false,
            })
            .unwrap();
        commands
            .post(|_reply| AgentCommand::FailReceive {
                endpoint,
                errno: Errno::CONNABORTED,
            })
            .unwrap();
        for _ in 0..2 {
            agents.receiver.do_work(&mut table.receiver, 0).unwrap();
        }
        let failed = std::iter::from_fn(|| links.receiver.take_event())
            .filter(|event| matches!(event, AgentEvent::HalfFailed { .. }))
            .count();
        assert_eq!(failed, 1, "round {round}");
        assert_eq!(table.take_halves().len(), 1);
    }
}
