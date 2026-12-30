// SPDX-License-Identifier: Apache-2.0

//! The public run surface (R-CORE-4, karyos#748), as a consumer outside
//! the workspace uses it: only `karyos_cluster_sim::run`, the delivery
//! path's test service, and `karyos_cluster`'s service types.
//!
//! - a healthy run applies every command once, passes the core's checks,
//!   and the same seed gives the same history;
//! - hook 1: the leader crashes between a commit and its response, and
//!   the retry is answered from deduplication (C-DEDUP);
//! - the one-shot lost response: the client retries and takes the
//!   original outcome, the command applied once (C-OUTCOME, C-DEDUP);
//! - hook 2: a held server applies nothing from `from` on while the others
//!   go on, then catches up in order once released;
//! - hook 3: the leader's clock steps ahead, and the run stays safe;
//! - the service slot: sidecars exchange their own messages over the
//!   simulated network, which a partition cuts.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::cell::RefCell;
use std::rc::Rc;

use karyos_cluster::DedupConfig;
use karyos_cluster::service::ContainerConfig;
use karyos_cluster_sim::delivery::{Answer, AppendService};
use karyos_cluster_sim::net::NodeId;
use karyos_cluster_sim::run::{
    self, Applied, Event, Fault, History, LeaderFault, Place, Scenario, Sidecar, SidecarContext,
    Violation,
};

const SEEDS: [u64; 4] = [1, 2, 3, 4];

fn values(first: u64, count: u64) -> Vec<Vec<u8>> {
    (first..first + count)
        .map(|value| value.to_le_bytes().to_vec())
        .collect()
}

fn scenario(name: &'static str) -> Scenario<AppendService> {
    let mut scenario = Scenario::new(
        name,
        3,
        vec![values(100, 6), values(200, 6)],
        AppendService::default(),
    );
    scenario.config = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(8)
            .with_window(8)
            .with_response_bytes(16),
    );
    scenario
}

/// Every command was applied once, on every server that is up.
fn applied_once(history: &History<AppendService>, scenario: &Scenario<AppendService>) {
    let mut wanted: Vec<u64> = scenario
        .clients
        .iter()
        .flatten()
        .map(|command| u64::from_le_bytes(command.as_slice().try_into().unwrap()))
        .collect();
    wanted.sort_unstable();
    for (server, service) in history.services.iter().enumerate() {
        let Some(service) = service else {
            continue;
        };
        let mut got = service.values.clone();
        got.sort_unstable();
        assert_eq!(got, wanted, "server {server}: {:?}", service.values);
    }
}

fn answers(history: &History<AppendService>, client: NodeId) -> Vec<(u64, Answer)> {
    history
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Answered {
                client: c,
                sequence,
                answer,
                ..
            } if *c == client => Some((*sequence, answer.clone())),
            _ => None,
        })
        .collect()
}

/// Every answer was the command's own outcome: applied, or retained.
fn all_applied(history: &History<AppendService>) {
    for event in &history.events {
        if let Event::Answered { answer, .. } = event {
            assert!(
                matches!(answer, Answer::Applied(_) | Answer::Retained(_)),
                "{answer:?}"
            );
        }
    }
}

#[test]
fn a_healthy_run_applies_every_command_once_and_reproduces() {
    let scenario = scenario("healthy");
    for seed in SEEDS {
        let history = run::run(&scenario, seed).unwrap();
        assert!(history.done, "seed {seed}");
        run::check(&history).unwrap();
        applied_once(&history, &scenario);
        all_applied(&history);
        assert!(
            history
                .events
                .iter()
                .any(|event| matches!(event, Event::Leading { .. })),
            "seed {seed}: no leader"
        );
        assert_eq!(history, run::run(&scenario, seed).unwrap(), "seed {seed}");
    }
}

/// C-DEDUP through hook 1: the leader crashes having committed an entry
/// and before releasing its response; the client's retry reaches the new
/// leader, which answers it from the session table; nothing applies
/// twice.
#[test]
fn a_leader_crash_between_commit_and_response_is_answered_from_deduplication() {
    let mut scenario = scenario("hook 1: crash before reply");
    scenario.schedule = vec![(300, Fault::Leader(LeaderFault::CrashBeforeReply))];
    for seed in SEEDS {
        let history = run::run(&scenario, seed).unwrap();
        assert!(history.done, "seed {seed}");
        run::check(&history).unwrap();
        let crashed = history
            .events
            .iter()
            .position(|event| matches!(event, Event::CrashedBeforeReply { .. }))
            .unwrap_or_else(|| panic!("seed {seed}: the hook never fired"));
        // A new leader, in a later term, after the crash.
        assert!(
            history.events[crashed..]
                .iter()
                .any(|event| matches!(event, Event::Leading { .. })),
            "seed {seed}: no leader after the crash"
        );
        applied_once(&history, &scenario);
        all_applied(&history);
        assert_eq!(history, run::run(&scenario, seed).unwrap(), "seed {seed}");
    }
}

/// C-OUTCOME and C-DEDUP through the client link: the response to a
/// client's command is lost; the client retries the same command and
/// takes its original outcome; the command applied once.
#[test]
fn a_lost_response_is_retried_and_answered_with_the_original_outcome() {
    let mut scenario = scenario("lost response");
    // Client 3 (the first client), early, and client 4 later.
    scenario.schedule = vec![
        (1, Fault::LoseNextResponse { client: 3 }),
        (400, Fault::LoseNextResponse { client: 4 }),
    ];
    for seed in SEEDS {
        let history = run::run(&scenario, seed).unwrap();
        assert!(history.done, "seed {seed}");
        run::check(&history).unwrap();
        for client in [3, 4] {
            let lost: Vec<u64> = history
                .events
                .iter()
                .filter_map(|event| match event {
                    Event::ResponseLost {
                        client: c,
                        sequence,
                        ..
                    } if *c == client => Some(*sequence),
                    _ => None,
                })
                .collect();
            assert_eq!(lost.len(), 1, "seed {seed}, client {client}: {lost:?}");
            // The retried command's outcome: the count after it, as the
            // service replied the first time.
            let answers = answers(&history, client);
            let (_, answer) = answers
                .iter()
                .find(|(sequence, _)| *sequence == lost[0])
                .unwrap();
            assert!(
                matches!(answer, Answer::Applied(_) | Answer::Retained(_)),
                "seed {seed}, client {client}: {answer:?}"
            );
            assert_eq!(answers.len(), 6, "seed {seed}, client {client}");
        }
        applied_once(&history, &scenario);
        assert_eq!(history, run::run(&scenario, seed).unwrap(), "seed {seed}");
    }
}

/// What a sidecar saw: per node, its step's time and its server's
/// applied index.
type Seen = Rc<RefCell<Vec<(NodeId, u64, Option<u64>)>>>;

/// A sidecar that records what its server applied, and pings the other
/// servers' sidecars every 50 time units, recording what it receives.
#[derive(Clone, Default)]
struct Probe {
    seen: Seen,
    received: Rc<RefCell<Vec<(NodeId, NodeId)>>>,
}

impl Sidecar<AppendService> for Probe {
    type Message = NodeId;

    fn tick(&mut self, cx: &mut SidecarContext<'_, AppendService, NodeId>) {
        if let Place::Server { applied, .. } = cx.place {
            self.seen.borrow_mut().push((cx.node, cx.now, applied));
            if cx.now.is_multiple_of(50) {
                for to in 0..3 {
                    if to != cx.node {
                        cx.send(to, cx.node);
                    }
                }
            }
        }
    }

    fn deliver(
        &mut self,
        from: NodeId,
        message: NodeId,
        cx: &mut SidecarContext<'_, AppendService, NodeId>,
    ) {
        assert_eq!(from, message);
        self.received.borrow_mut().push((cx.node, from));
    }
}

const HELD_FROM: u64 = 6;
const HOLD_AT: u64 = 5;
const RELEASE_AT: u64 = 900;

/// Hook 2: server 1 holds its application from entry 6 on: while held,
/// the others apply past it and it applies nothing from 6; released, it
/// catches up, in order, to the same state.
#[test]
fn a_held_server_applies_nothing_from_its_entry_until_released() {
    for seed in SEEDS {
        let probe = Probe::default();
        let mut scenario = scenario("hook 2: delayed apply").with_sidecar(probe.clone());
        scenario.schedule = vec![
            (
                HOLD_AT,
                Fault::HoldApply {
                    node: 1,
                    from: HELD_FROM,
                },
            ),
            (RELEASE_AT, Fault::ReleaseApply(1)),
        ];
        let history = run::run(&scenario, seed).unwrap();
        assert!(history.done, "seed {seed}");
        run::check(&history).unwrap();
        let seen = probe.seen.borrow();
        let held = |node: NodeId| {
            seen.iter()
                .filter(|(n, now, _)| *n == node && (HOLD_AT..RELEASE_AT).contains(now))
                .filter_map(|(_, _, applied)| *applied)
                .max()
        };
        // While held, server 1 applied below `from`, and another server
        // applied past it.
        assert!(
            held(1).is_none_or(|applied| applied < HELD_FROM),
            "seed {seed}: server 1 applied {:?} while held",
            held(1)
        );
        assert!(
            held(0)
                .max(held(2))
                .is_some_and(|applied| applied >= HELD_FROM),
            "seed {seed}: nobody committed past the hold"
        );
        // Released, it caught up to the same service.
        let services: Vec<_> = history.services.iter().flatten().collect();
        assert_eq!(services.len(), 3);
        assert!(
            services.windows(2).all(|pair| pair[0] == pair[1]),
            "seed {seed}"
        );
        drop(seen);
        let again = run::run(&scenario.clone().with_sidecar(Probe::default()), seed).unwrap();
        assert_eq!(history, again, "seed {seed}");
    }
}

/// Hook 3: the leader's clock steps ahead; the run stays safe and
/// finishes. The step may expire sessions (their TTL is on the log's
/// time), so an outcome can be a refusal, but the replicas agree.
#[test]
fn a_leader_clock_step_keeps_the_run_safe() {
    let mut scenario = scenario("hook 3: leader clock step");
    scenario.schedule = vec![(300, Fault::Leader(LeaderFault::ClockStep(1_000_000)))];
    for seed in SEEDS {
        let history = run::run(&scenario, seed).unwrap();
        run::check(&history).unwrap();
        assert!(history.done, "seed {seed}");
        assert!(
            history.events.iter().any(|event| matches!(
                event,
                Event::Fault {
                    fault: Fault::Leader(LeaderFault::ClockStep(_)),
                    node: Some(_),
                    ..
                }
            )),
            "seed {seed}"
        );
        let services: Vec<_> = history.services.iter().flatten().collect();
        assert!(
            services.windows(2).all(|pair| pair[0] == pair[1]),
            "seed {seed}: the replicas differ"
        );
        for event in &history.events {
            if let Event::Answered { answer, .. } = event {
                assert!(
                    !matches!(answer, Answer::OutOfOrder { .. }),
                    "seed {seed}: {answer:?}"
                );
            }
        }
    }
}

/// The service slot: sidecars on the servers exchange their own messages
/// over the simulated network, and an isolation cuts them as it cuts the
/// core's.
#[test]
fn sidecars_exchange_messages_over_the_simulated_network() {
    let probe = Probe::default();
    let mut scenario = scenario("sidecars").with_sidecar(probe.clone());
    scenario.schedule = vec![(400, Fault::Isolate(2))];
    let history = run::run(&scenario, 1).unwrap();
    run::check(&history).unwrap();
    let received = probe.received.borrow();
    assert!(received.iter().any(|(at, from)| *at == 2 && *from == 0));
    assert!(received.iter().any(|(at, from)| *at == 0 && *from == 2));
    // Isolated from step 400, server 2 hears from nobody after a delay's
    // worth of steps: count what it received before and after.
    let total = received.iter().filter(|(at, _)| *at == 2).count();
    drop(received);
    let mut longer = scenario.clone();
    longer.steps += 3_000;
    let probe2 = Probe::default();
    let history2 = run::run(&longer.with_sidecar(probe2.clone()), 1).unwrap();
    run::check(&history2).unwrap();
    let total2 = probe2
        .received
        .borrow()
        .iter()
        .filter(|(at, _)| *at == 2)
        .count();
    assert_eq!(total, total2, "server 2 kept receiving while isolated");
}

/// `check` compares what each server applied at an index by its term and
/// payload, not only its kind: two servers that applied different commands
/// at one index diverge, the same command does not.
#[test]
fn check_finds_two_servers_that_applied_different_commands_at_one_index() {
    let history = |digests: [u64; 2]| History::<AppendService> {
        events: Vec::new(),
        services: vec![None, None],
        guards: vec![None, None],
        applied: digests
            .iter()
            .map(|&digest| {
                vec![Applied {
                    index: 7,
                    term: 2,
                    digest,
                    kind: "request",
                }]
            })
            .collect(),
        done: true,
        digest: 0,
    };
    assert_eq!(run::check(&history([11, 11])), Ok(()));
    assert_eq!(
        run::check(&history([11, 12])),
        Err(Violation::Diverged {
            index: 7,
            first: 0,
            second: 1
        })
    );
    // A real run records the identities, and they agree.
    let real = run::run(&scenario("identities"), 1).unwrap();
    assert!(real.applied.iter().all(|entries| !entries.is_empty()));
    let a: Vec<_> = real.applied[0]
        .iter()
        .map(|e| (e.index, e.term, e.digest))
        .collect();
    assert!(real.applied[1..].iter().all(|entries| {
        entries.iter().all(|e| {
            a.iter()
                .all(|&(i, t, d)| i != e.index || (t, d) == (e.term, e.digest))
        })
    }));
}
