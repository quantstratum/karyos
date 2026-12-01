// SPDX-License-Identifier: Apache-2.0

//! Two of R-CORE-4's core fault hooks (quantstratum/karyos#748; the
//! public simulation surface's design, quantstratum-docs:
//! karyos/design/public-simulation-surface.md §3.4), as harness actions,
//! on the custom core (ADR-0105):
//!
//! - hook 1, a leader crash between an entry's commit and its reply's
//!   release ([`LeaderAction::CrashBeforeReply`]): the client's retry is
//!   answered from deduplication by a later leader (C-DEDUP);
//! - hook 2, a delayed apply ([`Action::HoldApply`],
//!   [`Action::ReleaseApply`]): a server's application held from a chosen
//!   entry while its core keeps committing, then released;
//! - hook 3, a clock offset applied at a step ([`Action::ClockStep`],
//!   [`LeaderAction::ClockStep`]).
//!
//! Each run is reproduced exactly from its seed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_sim::cluster::NodeError;
use karyos_sim::harness::check;
use karyos_sim::harness::custom::Custom;
use karyos_sim::harness::node::Observation;
use karyos_sim::harness::workloads::{self, Action, Case, LeaderAction, Progress, RunError};

const SEEDS: [u64; 4] = [1, 0xC5, 0x0043, 0xDEAD_BEEF];

/// A clock step far larger than any run.
const AHEAD: u64 = 1_000_000_000;

fn crash_before_reply() -> Case {
    // Four clients with four requests open each, so the armed leader
    // drives again in the step it drops a reply.
    let mut case = Case::healthy("R-CORE-4 hook 1: crash before reply", 3, 4, 32);
    case.window = 4;
    case.schedule = vec![
        (20, Action::Leader(LeaderAction::CrashBeforeReply)),
        (120, Action::Leader(LeaderAction::RestartCrashed)),
    ];
    case
}

/// The armed leader's run, in order: it committed the affected request
/// `R` (its client, index and sequence, from the trigger), released no
/// reply to that client between that commit and its crash, crashed; then
/// a later leader answered `R`'s retry from deduplication, replied to the
/// client, and the client took that reply. Returns the armed server.
fn crashed_before_reply(observations: &[Observation]) -> Option<u32> {
    let at = observations.iter().position(|observation| {
        matches!(
            observation,
            Observation::Triggered {
                what: "crash before reply",
                ..
            }
        )
    })?;
    let Observation::Triggered {
        node: armed,
        client,
        request: Some((index, _, sequence)),
        ..
    } = &observations[at]
    else {
        panic!("the trigger does not name its request")
    };
    let (armed, client, index, sequence) = (*armed, *client, *index, *sequence);
    // Its crash, right after the trigger.
    let crashed = at + observations[at..]
        .iter()
        .position(
            |observation| matches!(observation, Observation::Crashed { node } if *node == armed),
        )
        .expect("the armed leader did not crash");
    // The commit of `R` by the armed leader, before its crash (the drive
    // that dropped the reply records it after the drop), and the term it
    // led.
    let committed = observations[..crashed]
        .iter()
        .rposition(|observation| {
            matches!(observation, Observation::Commit { node, leader: true, index: i, .. }
                if *node == armed && *i >= index)
        })
        .expect("the armed leader did not commit R before it crashed");
    let Observation::Commit {
        term: armed_term, ..
    } = observations[committed]
    else {
        unreachable!()
    };
    // No reply from the armed leader, to any client, between the drop
    // (the trigger) and the crash, and none to R's client since R's commit.
    assert!(
        !observations[at..crashed].iter().any(|observation| {
            matches!(observation, Observation::Reply { node, .. } if *node == armed)
        }),
        "the armed leader released a reply after it dropped one, before it crashed"
    );
    assert!(
        !observations[committed..crashed].iter().any(|observation| {
            matches!(observation, Observation::Reply { node, client: c, .. } if *node == armed && *c == client)
        }),
        "the armed leader replied to client {client} before it crashed"
    );
    // The retry, answered from deduplication by another server after the
    // crash; its reply to the client; the client's success for it.
    let (dedup, server) = observations
        .iter()
        .enumerate()
        .skip(crashed)
        .find_map(|(seen, observation)| match observation {
            Observation::Deduplicated {
                node,
                client: c,
                sequence: s,
            } if *c == client && *s == sequence && *node != armed => Some((seen, *node)),
            _ => None,
        })
        .expect("R's retry was not answered from deduplication by another server");
    // That server led a later term when it answered: the last leadership
    // it took before the answer, with no crash since, is in a term above
    // the armed one. (A commit would not do: a duty records its answers
    // before its commit, so a new leader's first commit can follow them.)
    let led = observations[..dedup]
        .iter()
        .rev()
        .find_map(|observation| match observation {
            Observation::Leading { node, term } if *node == server => Some(Some(*term)),
            Observation::Crashed { node } if *node == server => Some(None),
            _ => None,
        })
        .flatten();
    assert!(
        led.is_some_and(|led| led > armed_term),
        "server {server} answered R's retry without leading a term above {armed_term}"
    );
    let (replied, reply_index) = observations
        .iter()
        .enumerate()
        .skip(dedup)
        .find_map(|(seen, observation)| match observation {
            Observation::Reply {
                node,
                client: c,
                index: i,
                ..
            } if *node == server && *c == client => Some((seen, *i)),
            _ => None,
        })
        .expect("the later leader did not reply to R's client");
    assert!(
        observations[replied..].iter().any(|observation| {
            matches!(observation, Observation::Success { client: c, index: i, .. }
                if *c == client && *i == reply_index)
        }),
        "the client did not take the later leader's reply"
    );
    Some(armed)
}

#[test]
fn a_leader_crash_between_commit_and_reply_is_answered_from_deduplication() {
    let case = crash_before_reply();
    let mut fired = 0;
    for seed in SEEDS {
        let outcome = workloads::run::<Custom>(&case, seed).unwrap();
        assert_eq!(
            workloads::pass(&case, &outcome),
            Ok(None),
            "{} seed {seed}",
            case.name
        );
        if crashed_before_reply(&outcome.observations).is_some() {
            fired += 1;
        }
        let again = workloads::run::<Custom>(&case, seed).unwrap();
        assert_eq!(outcome.digest, again.digest, "seed {seed} not reproduced");
    }
    assert_eq!(fired, SEEDS.len(), "the hook did not fire on every seed");
}

#[test]
fn a_crash_before_reply_armed_at_the_last_step_fires_in_the_quiet_period() {
    // Armed at the last scheduled step, with commands still in flight:
    // the commit, and so the crash, lands in the quiet period.
    let mut case = Case::healthy("R-CORE-4 hook 1: crash in the quiet period", 3, 2, 8);
    case.steps = 20;
    // The run stops at step 20 with commands left: a liveness gap, not a
    // failure; the safety checks still hold.
    case.progress = Progress::MayStop;
    case.schedule = vec![(case.steps, Action::Leader(LeaderAction::CrashBeforeReply))];
    let mut late = 0;
    for seed in SEEDS {
        let outcome = workloads::run::<Custom>(&case, seed).unwrap();
        // The server crashed in the quiet period is reopened, so what it
        // held durably is verified, and every safety check holds.
        assert_eq!(
            check::durable_kept(&outcome.observations),
            Ok(()),
            "{} seed {seed}",
            case.name
        );
        assert!(
            workloads::pass(&case, &outcome).is_ok(),
            "{} seed {seed}: {:?}",
            case.name,
            workloads::pass(&case, &outcome)
        );
        let fired = outcome.observations.iter().position(|observation| {
            matches!(
                observation,
                Observation::Triggered {
                    what: "crash before reply",
                    ..
                }
            )
        });
        let Some(at) = fired else {
            continue;
        };
        late += 1;
        let Observation::Triggered { node, .. } = &outcome.observations[at] else {
            unreachable!()
        };
        assert!(
            outcome.observations[at..].iter().any(
                |observation| matches!(observation, Observation::Crashed { node: n } if n == node)
            ),
            "seed {seed}: the hook fired in the quiet period and the server did not crash"
        );
    }
    assert!(late > 0, "the late hook never fired");
}

#[test]
fn a_clock_step_moves_one_server_ahead_at_its_step() {
    for action in [
        Action::ClockStep { node: 0, by: AHEAD },
        Action::Leader(LeaderAction::ClockStep(AHEAD)),
    ] {
        let mut case = Case::healthy("R-CORE-4 hook 3: clock step", 3, 2, 8);
        // After a leader has served for a while, with commands in flight.
        case.schedule = vec![(50, action.clone())];
        let mut stepped_seeds = 0;
        for seed in SEEDS {
            let outcome = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(
                workloads::pass(&case, &outcome),
                Ok(None),
                "{action:?} seed {seed}"
            );
            assert!(
                outcome
                    .trace
                    .iter()
                    .any(|line| line.contains(&format!("clock stepped by {AHEAD}"))),
                "{action:?} seed {seed}: no clock step in the trace"
            );
            // The stepped server, from the trace.
            let stepped: u32 = outcome
                .trace
                .iter()
                .find_map(|line| {
                    let rest = line.split("node ").nth(1)?;
                    let (id, tail) = rest.split_once(' ')?;
                    tail.starts_with("clock stepped").then(|| id.parse().ok())?
                })
                .unwrap();
            // Only the stepped server stamps a reply with the new time, and
            // only after its step: some replies came before it.
            let mut stepped_replies = 0;
            let mut earlier_replies = 0;
            for observation in &outcome.observations {
                if let Observation::Reply { node, at, .. } = observation {
                    if *at >= AHEAD {
                        assert_eq!(
                            *node, stepped,
                            "{action:?} seed {seed}: an unstepped server is ahead"
                        );
                        stepped_replies += 1;
                    } else {
                        earlier_replies += 1;
                    }
                }
            }
            assert!(
                earlier_replies > 0,
                "{action:?} seed {seed}: stepped before its step"
            );
            if stepped_replies > 0 {
                stepped_seeds += 1;
            }
            let again = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(
                outcome.digest, again.digest,
                "{action:?} seed {seed} not reproduced"
            );
        }
        // The leader replies, so a stepped leader stamps replies ahead
        // (on a seed where it loses its leadership first, another
        // server answers at the old time).
        if matches!(action, Action::Leader(_)) {
            assert!(
                stepped_seeds > 0,
                "{action:?}: no stepped leader's reply carried its new time"
            );
        }
    }
}

#[test]
fn a_clock_step_past_u64_is_refused() {
    let mut case = Case::healthy("R-CORE-4 hook 3: overflowing step", 3, 1, 2);
    case.schedule = vec![(
        5,
        Action::ClockStep {
            node: 1,
            by: u64::MAX,
        },
    )];
    assert!(matches!(
        workloads::run::<Custom>(&case, 1),
        Err(RunError::Node(NodeError::Clock(1, _)))
    ));
}

#[test]
fn a_clock_step_moves_only_that_node_s_clock() {
    use karyos_sim::cluster::{ClusterSim, Echo, EchoNode};
    use karyos_sim::net::LinkConfig;

    // Node 1 pings node 0 every unit; node 0 answers each, so each node
    // records receipts stamped with its own clock.
    let mut sim =
        ClusterSim::<EchoNode, Echo>::new("clock step", 1, LinkConfig::default()).unwrap();
    let zero = sim.add_node(EchoNode::new(0, Vec::new()), 0, 0).unwrap();
    let one = sim.add_node(EchoNode::new(1, vec![0]), 0, 0).unwrap();
    sim.run_for(20).unwrap();
    let before = |sim: &ClusterSim<EchoNode, Echo>, id| {
        sim.node(id)
            .unwrap()
            .received
            .last()
            .map(|(_, _, at)| *at)
            .unwrap()
    };
    let (zero_before, one_before) = (before(&sim, zero), before(&sim, one));
    assert!(zero_before < AHEAD && one_before < AHEAD);
    sim.step_clock(zero, AHEAD).unwrap();
    sim.run_for(20).unwrap();
    let (zero_after, one_after) = (before(&sim, zero), before(&sim, one));
    // The stepped node's readings jumped by the step; the other's did not.
    assert!(
        zero_after >= zero_before + AHEAD,
        "node 0's clock was not stepped: {zero_after}"
    );
    assert!(
        one_after < AHEAD,
        "node 1's clock moved with node 0's: {one_after}"
    );
    assert!(one_after > one_before);
}

/// The first entry hook 2 holds.
const HELD_FROM: u64 = 6;

/// Where `node`'s release was recorded.
fn released(observations: &[Observation], node: u32) -> usize {
    observations
        .iter()
        .position(|observation| {
            matches!(observation, Observation::Triggered { what: "release apply", node: n, .. }
                if *n == node)
        })
        .expect("no release")
}

/// The highest index `node`'s core committed.
fn last_commit(observations: &[Observation], node: u32) -> u64 {
    observations
        .iter()
        .filter_map(|observation| match observation {
            Observation::Commit { node: n, index, .. } if *n == node => Some(*index),
            _ => None,
        })
        .max()
        .unwrap()
}

#[test]
fn a_held_application_waits_while_commits_continue_then_applies_in_order() {
    // On each server in turn, so the leader is held on some seeds.
    for node in 0..3 {
        let mut case = Case::healthy("R-CORE-4 hook 2: delayed apply", 3, 2, 8);
        case.schedule = vec![
            (
                5,
                Action::HoldApply {
                    node,
                    from: HELD_FROM,
                },
            ),
            (150, Action::ReleaseApply(node)),
        ];
        for seed in SEEDS {
            let outcome = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(
                workloads::pass(&case, &outcome),
                Ok(None),
                "node {node} seed {seed}"
            );
            let observations = &outcome.observations;
            // What the held server applied, in order: each index once,
            // ascending.
            let applied: Vec<(usize, u64)> = observations
                .iter()
                .enumerate()
                .filter_map(|(at, observation)| match observation {
                    Observation::Applied { node: n, entry, .. } if *n == node => {
                        Some((at, entry.index))
                    }
                    _ => None,
                })
                .collect();
            assert!(
                applied.windows(2).all(|pair| pair[0].1 < pair[1].1),
                "node {node} seed {seed}: applied out of order"
            );
            // Held until the release: the core committed past `from`
            // before it, and nothing from `from` on was applied before it.
            let released = released(observations, node);
            assert!(
                observations[..released].iter().any(|observation| {
                    matches!(observation, Observation::Commit { node: n, index, .. }
                        if *n == node && *index >= HELD_FROM)
                }),
                "node {node} seed {seed}: nothing committed past the hold before the release"
            );
            assert!(
                applied
                    .iter()
                    .all(|&(at, index)| index < HELD_FROM || at > released),
                "node {node} seed {seed}: a held entry was applied before the release"
            );
            // After it, every committed index from `from` on, once.
            let after: Vec<u64> = applied
                .iter()
                .filter(|(_, index)| *index >= HELD_FROM)
                .map(|&(_, index)| index)
                .collect();
            assert_eq!(
                after,
                (HELD_FROM..=last_commit(observations, node)).collect::<Vec<_>>(),
                "node {node} seed {seed}: the held entries were not each applied once"
            );
            let again = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(
                outcome.digest, again.digest,
                "node {node} seed {seed} not reproduced"
            );
        }
    }
}

/// A crash during a hold drops what waited, as a process's memory would:
/// the restarted server is no longer held, replays the log and applies
/// each committed index once, in order.
#[test]
fn a_crash_during_a_hold_drops_it_and_the_restart_replays_the_log() {
    for node in 0..3 {
        let mut case = Case::healthy("R-CORE-4 hook 2: crash while held", 3, 2, 8);
        case.schedule = vec![
            (
                5,
                Action::HoldApply {
                    node,
                    from: HELD_FROM,
                },
            ),
            (100, Action::Crash(node)),
            (120, Action::Restart(node)),
        ];
        for seed in SEEDS {
            let outcome = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(
                workloads::pass(&case, &outcome),
                Ok(None),
                "node {node} seed {seed}"
            );
            let observations = &outcome.observations;
            let crashed = observations
                .iter()
                .position(|o| matches!(o, Observation::Crashed { node: n } if *n == node))
                .unwrap();
            // Held until the crash.
            assert!(
                !observations[..crashed].iter().any(|o| matches!(o,
                    Observation::Applied { node: n, entry, .. }
                        if *n == node && entry.index >= HELD_FROM)),
                "node {node} seed {seed}: applied a held entry before the crash"
            );
            // After the restart, with no release: the log replayed, each
            // index once and in order, up to the last commit.
            let replayed: Vec<u64> = observations[crashed..]
                .iter()
                .filter_map(|o| match o {
                    Observation::Applied { node: n, entry, .. } if *n == node => Some(entry.index),
                    _ => None,
                })
                .collect();
            let last = last_commit(observations, node);
            // From its snapshot's next index, or the log's first.
            let first = *replayed.first().unwrap();
            assert!(
                first <= HELD_FROM,
                "node {node} seed {seed}: replay began at {first}"
            );
            assert_eq!(
                replayed,
                (first..=last).collect::<Vec<_>>(),
                "node {node} seed {seed}: the restart did not replay the log once, in order"
            );
            let again = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(outcome.digest, again.digest, "node {node} seed {seed}");
        }
    }
}
