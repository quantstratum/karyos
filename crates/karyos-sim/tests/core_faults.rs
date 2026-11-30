// SPDX-License-Identifier: Apache-2.0

//! Two of R-CORE-4's core fault hooks (quantstratum/karyos#748; the
//! public simulation surface's design, quantstratum-docs:
//! karyos/design/public-simulation-surface.md §3.4), as harness actions,
//! on the custom core (ADR-0105):
//!
//! - hook 1, a leader crash between an entry's commit and its reply's
//!   release ([`LeaderAction::CrashBeforeReply`]): the client's retry is
//!   answered from deduplication by a later leader (C-DEDUP);
//! - hook 3, a clock offset applied at a step ([`Action::ClockStep`],
//!   [`LeaderAction::ClockStep`]).
//!
//! Each run is reproduced exactly from its seed.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_sim::cluster::NodeError;
use karyos_sim::harness::custom::Custom;
use karyos_sim::harness::node::Observation;
use karyos_sim::harness::workloads::{self, Action, Case, LeaderAction, RunError};

const SEEDS: [u64; 4] = [1, 0xC5, 0x0043, 0xDEAD_BEEF];

/// A clock step far larger than any run.
const AHEAD: u64 = 1_000_000_000;

fn crash_before_reply() -> Case {
    let mut case = Case::healthy("R-CORE-4 hook 1: crash before reply", 3, 2, 8);
    case.schedule = vec![
        (20, Action::Leader(LeaderAction::CrashBeforeReply)),
        (120, Action::Leader(LeaderAction::RestartCrashed)),
    ];
    case
}

/// Where the armed leader dropped its replies and crashed: the server.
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
    let Observation::Triggered { node, .. } = &observations[at] else {
        unreachable!()
    };
    // It crashed right after, and released no reply in between.
    assert!(
        observations[at..]
            .iter()
            .any(|observation| matches!(observation, Observation::Crashed { node: crashed } if crashed == node)),
        "the armed leader did not crash"
    );
    Some(*node)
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
        if let Some(node) = crashed_before_reply(&outcome.observations) {
            fired += 1;
            // The dropped reply's command took effect once: its retry
            // was answered from the deduplication table.
            assert!(
                outcome.deduplicated > 0,
                "seed {seed}: server {node} dropped a committed reply, and no retry was deduplicated"
            );
        }
        let again = workloads::run::<Custom>(&case, seed).unwrap();
        assert_eq!(outcome.digest, again.digest, "seed {seed} not reproduced");
    }
    assert_eq!(fired, SEEDS.len(), "the hook did not fire on every seed");
}

#[test]
fn a_clock_step_moves_one_server_ahead_at_its_step() {
    for action in [
        Action::ClockStep { node: 0, by: AHEAD },
        Action::Leader(LeaderAction::ClockStep(AHEAD)),
    ] {
        let mut case = Case::healthy("R-CORE-4 hook 3: clock step", 3, 2, 8);
        case.schedule = vec![(30, action.clone())];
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
            // Replies stamped by a stepped server carry its new time.
            let stepped_replies = outcome
                .observations
                .iter()
                .filter(|observation| matches!(observation, Observation::Reply { at, .. } if *at >= AHEAD))
                .count();
            let all_replies = outcome
                .observations
                .iter()
                .filter(|observation| matches!(observation, Observation::Reply { .. }))
                .count();
            assert!(
                stepped_replies < all_replies,
                "{action:?} seed {seed}: stepped before its step"
            );
            let again = workloads::run::<Custom>(&case, seed).unwrap();
            assert_eq!(
                outcome.digest, again.digest,
                "{action:?} seed {seed} not reproduced"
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
