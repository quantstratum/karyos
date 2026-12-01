// SPDX-License-Identifier: Apache-2.0

//! The phase 4 gate under the chosen core (quantstratum/karyos#684; SPEC
//! §15, the phase 4 row: "Current-term Raft commitment, durable vote/log
//! recovery, partition/crash simulation, linearizability and
//! snapshot/retry tests"): the five items, each run against the custom
//! core of ADR-0105 (`harness::custom::Custom`), under the faults C1 and
//! C2 model and the checks C3 and the harness provide.
//!
//! Two disciplines carry over from the foundations:
//!
//! - **Each check is shown to catch its violation** with the core behind
//!   it: a fault injected around the unmutated core (a lying disk, a
//!   driver that releases early, a client that records a value no one
//!   wrote; the `test-hooks` feature, karyos#1038), or, for the old-term
//!   commit, which no fault around a correct core can produce, a mutant
//!   core whose commit rule counts replicas of an older term's entry
//!   (`Custom::commit_old_terms`, `test-hooks`).
//! - **Every seed reproduces**: each failing run here is run twice under
//!   its seed and gives the same outcome, trace digest included.
//!
//! Names follow SPEC §13 "Test layout" (`test_<unit>_<scenario>_<expected>`).
//! The CI corpus (seeds 1 to 1,000) and the nightly corpus (1,001 to
//! 101,000) run on request, as `test_gate_corpus_of_the_custom_core_passes`
//! says; the evidence record names the heads, seeds and environments.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::io::BufWriter;
use std::path::PathBuf;
use std::time::Instant;

use karyos_sim::disk::Survives;
use karyos_sim::harness::check::{self, Violation};
use karyos_sim::harness::core::{
    Configuration, ConsensusCore, DriveFault, InstallRefused, Limits, LogView, Persisted, Ready,
    ReadyBuf, Refused, SnapshotBase, Unsupported,
};
use karyos_sim::harness::corpus::{Evidence, Workload, run_corpus};
use karyos_sim::harness::custom::Custom;
use karyos_sim::harness::node::Observation;
use karyos_sim::harness::workloads::{
    self, Action, Case, Faults, LeaderAction, Liveness, Outcome, Progress, RunError, W1, W2, W3,
    W4, W5, W6,
};
use karyos_sim::net::{LinkConfig, LinkFaults, LinkState, NodeId};

/// Seeds every sweep runs: the candidates' suite's, as `tests/custom.rs`.
const SEEDS: [u64; 4] = [1, 0xC5, 0x0043, 0xDEAD_BEEF];

/// The manifest's CI corpus.
const CI_SEEDS: std::ops::RangeInclusive<u64> = 1..=1_000;

/// Runs of each corpus case under its seed: the determinism mode, so a
/// seed whose runs differ is reported, not passed.
const REPETITIONS: u32 = 2;

/// Runs `case` under `seed` on the custom core.
fn run(case: &Case, seed: u64) -> Outcome {
    workloads::run::<Custom>(case, seed)
        .unwrap_or_else(|error| panic!("{} seed {seed}: {error:?}", case.name))
}

/// Runs `case` twice under `seed` and asserts the two runs are the same.
fn reproduced(case: &Case, seed: u64) -> Outcome {
    let first = run(case, seed);
    let second = run(case, seed);
    assert_eq!(
        first, second,
        "{} seed {seed} does not reproduce",
        case.name
    );
    first
}

/// The servers that committed as leader, in the order each first did.
fn committing_leaders(observations: &[Observation]) -> Vec<NodeId> {
    let mut leaders = Vec::new();
    for observation in observations {
        if let Observation::Commit {
            node, leader: true, ..
        } = observation
            && !leaders.contains(node)
        {
            leaders.push(*node);
        }
    }
    leaders
}

/// W1, W3 and W4, every case: the healthy, crash and partition runs.
fn elections() -> Vec<Case> {
    let mut cases = W1::skeleton().cases();
    cases.extend(W3::skeleton().cases());
    cases.extend(W4::skeleton(1).cases());
    cases
}

// Gate item 1: current-term Raft commitment.

/// Every leader commit of the core, over runs that change leaders, lands
/// on an entry of the leader's own term, and the runs pass.
#[test]
fn test_cluster_leader_changes_commit_only_current_term_entries() {
    let mut changed = 0;
    for seed in SEEDS {
        for case in elections() {
            let outcome = run(&case, seed);
            check::no_old_term_direct_commit(&outcome.observations)
                .unwrap_or_else(|violation| panic!("{} seed {seed}: {violation:?}", case.name));
            assert!(
                outcome.safety.is_ok(),
                "{} seed {seed}: {:?}",
                case.name,
                outcome.safety
            );
            // A leader change: a second server commits as leader, not
            // only a later term (a contested first election is one).
            if committing_leaders(&outcome.observations).len() > 1 {
                changed += 1;
            }
        }
    }
    assert!(changed > 0, "no run committed under a later leader");
}

/// The old-term commit mutant: the custom core with its commit rule
/// changed (`Custom::commit_old_terms`, the `test-hooks` feature), so as
/// leader it commits the index a majority holds whatever its entry's
/// term, an older term's entry included. Every call goes to that core.
#[derive(Debug)]
struct OldTermLeader(Custom);

impl ConsensusCore for OldTermLeader {
    type Message = <Custom as ConsensusCore>::Message;

    fn recover(id: NodeId, peers: &[NodeId], log: &mut LogView<'_>) -> Self {
        let mut core = Custom::recover(id, peers, log);
        core.commit_old_terms();
        Self(core)
    }

    fn recover_with(
        id: NodeId,
        peers: &[NodeId],
        limits: &Limits,
        log: &mut LogView<'_>,
    ) -> Result<Self, Unsupported> {
        let mut core = Custom::recover_with(id, peers, limits, log)?;
        core.commit_old_terms();
        Ok(Self(core))
    }

    fn propose(&mut self, command: Vec<u8>, log: &mut LogView<'_>) -> Result<(), Refused> {
        self.0.propose(command, log)
    }

    fn propose_slice(&mut self, command: &[u8], log: &mut LogView<'_>) -> Result<(), Refused> {
        self.0.propose_slice(command, log)
    }

    fn ready_into(&mut self, out: &mut ReadyBuf<Self::Message>, log: &mut LogView<'_>) -> bool {
        self.0.ready_into(out, log)
    }

    fn recycle_ready(&mut self, out: &mut ReadyBuf<Self::Message>) {
        self.0.recycle_ready(out);
    }

    fn step(&mut self, from: NodeId, message: Self::Message, log: &mut LogView<'_>) {
        self.0.step(from, message, log);
    }

    fn step_lent(&mut self, from: NodeId, message: &mut Self::Message, log: &mut LogView<'_>) {
        self.0.step_lent(from, message, log);
    }

    fn tick(&mut self, now: u64, log: &mut LogView<'_>) {
        self.0.tick(now, log);
    }

    fn ready(&mut self, log: &mut LogView<'_>) -> Option<Ready<Self::Message>> {
        self.0.ready(log)
    }

    fn advance(&mut self, persisted: Persisted, log: &mut LogView<'_>) {
        self.0.advance(persisted, log);
    }

    fn term(&self) -> u64 {
        self.0.term()
    }

    fn leads(&self) -> bool {
        self.0.leads()
    }

    fn received(&self) -> Option<u64> {
        self.0.received()
    }

    fn committed(&self) -> Option<u64> {
        self.0.committed()
    }

    fn configuration(&self) -> Option<Configuration> {
        self.0.configuration()
    }

    fn configuration_stamp(&self) -> Option<u64> {
        self.0.configuration_stamp()
    }

    fn is_configuration_entry(payload: &[u8]) -> bool {
        Custom::is_configuration_entry(payload)
    }

    fn compacted(&mut self, base: SnapshotBase, log: &mut LogView<'_>) -> Result<(), Unsupported> {
        self.0.compacted(base, log)
    }

    fn install(&mut self, base: SnapshotBase, log: &mut LogView<'_>) -> Result<(), InstallRefused> {
        self.0.install(base, log)
    }
}

/// A follower cut off from step 20 lags the leader by more than a
/// batch (`custom::BATCH`, 16 entries) when the leader crashes at step
/// 120 and the cut heals. The next leader catches the follower up a batch
/// at a time, so the follower's acks reach entries of the old term above
/// the new leader's commit before they reach its no-op.
fn lagging_follower() -> Case {
    let mut case = Case::healthy("current term: lagging follower", 3, 4, 24);
    case.schedule = vec![
        (20, Action::Isolate(2)),
        (120, Action::Leader(LeaderAction::Crash)),
        (120, Action::Heal),
        (220, Action::Leader(LeaderAction::RestartCrashed)),
    ];
    case.steps = 900;
    case
}

/// The current-term check catches an old-term direct commit made by the
/// core: [`OldTermLeader`] is the custom core with its commit rule
/// changed (counting replicas of an older term's entry), nothing in its
/// observations edited. Over seeds 1 to 100 of [`lagging_follower`], the
/// unmutated core passes and commits only entries of its term; the
/// mutant's runs are named `OldTermCommit` on some seeds, and each such
/// run reproduces under its seed.
#[test]
fn test_cluster_old_term_direct_commit_of_the_core_is_caught() {
    let case = lagging_follower();
    let mut caught = 0;
    for seed in 1..=100 {
        let outcome = run(&case, seed);
        check::no_old_term_direct_commit(&outcome.observations)
            .unwrap_or_else(|violation| panic!("seed {seed}: {violation:?}"));
        assert_eq!(workloads::pass(&case, &outcome), Ok(None), "seed {seed}");
        let first = workloads::run::<OldTermLeader>(&case, seed).unwrap();
        if let Err(violation) = check::no_old_term_direct_commit(&first.observations) {
            assert!(
                matches!(violation, Violation::OldTermCommit { .. }),
                "seed {seed}: {violation:?}"
            );
            let second = workloads::run::<OldTermLeader>(&case, seed).unwrap();
            assert_eq!(first, second, "seed {seed} does not reproduce");
            caught += 1;
        }
    }
    assert!(caught > 0, "the mutant's old-term commits were never named");
}

// Gate item 2: durable vote and log recovery.

/// The leader's crash at each point of a run, under each of `SimDisk`'s
/// crash modes: the restarted server recovers its vote and log, nothing
/// reported durable is lost, and every client finishes.
#[test]
fn test_cluster_crash_at_every_point_recovers_the_vote_and_log() {
    let modes = [
        Survives::Synced,
        Survives::Everything,
        Survives::Subset { seed: 7 },
        Survives::Torn { seed: 7 },
    ];
    for survives in modes {
        for at in (10..=230).step_by(20) {
            let mut case = Case::healthy("durable recovery: leader crash", 3, 4, 24);
            case.survives = survives;
            case.schedule = vec![
                (at, Action::Leader(LeaderAction::Crash)),
                (at + 60, Action::Leader(LeaderAction::RestartCrashed)),
            ];
            for seed in SEEDS {
                let outcome = run(&case, seed);
                check::durable_kept(&outcome.observations).unwrap_or_else(|violation| {
                    panic!("{survives:?} at {at} seed {seed}: {violation:?}")
                });
                assert_eq!(
                    workloads::pass(&case, &outcome),
                    Ok(None),
                    "{survives:?} at {at} seed {seed}"
                );
            }
        }
    }
}

/// A failed persistence stops the server that failed it: W4's failed
/// flushes never reply on a vote or entry that was not saved. Each run
/// shows a flush failed (`Triggered { what: "failed_flush" }`), so a fault
/// never applied fails the test.
#[test]
fn test_cluster_failed_persistence_gives_no_dependent_reply() {
    for seed in SEEDS {
        for case in W4::skeleton(seed).cases() {
            if case.failing_flushes.is_empty() {
                continue;
            }
            let outcome = run(&case, seed);
            assert!(
                outcome.observations.iter().any(|observation| matches!(
                    observation,
                    Observation::Triggered {
                        what: "failed_flush",
                        ..
                    }
                )),
                "{} seed {seed}: no flush failed",
                case.name
            );
            assert!(
                outcome.safety.is_ok(),
                "{} seed {seed}: {:?}",
                case.name,
                outcome.safety
            );
        }
    }
}

/// The durability check catches a lost durable entry with the core
/// behind it: a disk that acknowledges syncs without making them durable
/// loses them at a crash, and `DurableLost` names the server. The run
/// reproduces under its seed.
#[test]
fn test_cluster_disk_that_lies_about_syncs_is_caught() {
    let mut case = W1::skeleton().cases().into_iter().nth(1).unwrap();
    case.faults = Faults {
        lying_disks: vec![1],
        ..Faults::default()
    };
    case.schedule = vec![(300, Action::Crash(1)), (340, Action::Restart(1))];
    let outcome = reproduced(&case, 1);
    assert!(
        matches!(outcome.safety, Err(Violation::DurableLost { node: 1, .. })),
        "{:?}",
        outcome.safety
    );
}

/// The persist-before-release check catches a driver that releases a
/// message before its sync, with the core behind it.
#[test]
fn test_cluster_release_before_persistence_is_caught() {
    let mut case = W1::skeleton().cases().into_iter().nth(1).unwrap();
    case.faults = Faults {
        drive: vec![(1, DriveFault::ReleaseEarly)],
        ..Faults::default()
    };
    let outcome = reproduced(&case, 1);
    assert!(
        matches!(
            outcome.safety,
            Err(Violation::ReleasedBeforePersisted { .. })
        ),
        "{:?}",
        outcome.safety
    );
}

// Gate item 3: partition and crash simulation.

/// The step bound of [`partitions`]. Once a leader holds, the 96
/// operations (4 clients, window 1, 24 each) over the lossy links take
/// about 690 steps: a request, its append and its reply each wait 1 to 8
/// steps and some are lost and retried. Before that, the election can take
/// most of the faults' window: under seed 122 of the CI corpus, with
/// the leader isolated at step 65 and healed at 200, the two other
/// servers split their votes in terms 3 to 6 (their election timeouts,
/// 16 to 32 ticks, against a pre-vote and a vote of up to 8 steps each
/// way), the term 7 leader of step 218 is displaced at once by the healed
/// server's longer log, and the term 8 leader holds from step 234; its
/// clients finish at step 924. 900 steps failed that seed's liveness
/// with no safety violation; 1,500 passes it, with margin.
const PARTITION_STEPS: u64 = 1_500;

/// The faults of C1: lossy, reordering and duplicating links with
/// delays, skewed clocks, a two-way isolation, a one-way cut, a split,
/// and crashed nodes restarted; each case under each of C2's crash modes.
fn partitions() -> Vec<Case> {
    let lossy = LinkConfig {
        state: LinkState::Lossy(LinkFaults {
            loss_ppm: 20_000,
            reorder_ppm: 50_000,
            duplicate_ppm: 20_000,
        }),
        min_delay: 1,
        max_delay: 8,
        cap: 1024,
    };
    let schedules: [(&str, Vec<(u64, Action)>); 5] = [
        (
            "leader isolated",
            vec![
                (60, Action::Leader(LeaderAction::Isolate)),
                (200, Action::Heal),
            ],
        ),
        (
            "one-way cut",
            vec![
                (40, Action::Cut { from: 0, to: 1 }),
                (40, Action::Cut { from: 2, to: 0 }),
                (220, Action::Heal),
            ],
        ),
        (
            "split, minority leader",
            vec![
                (60, Action::Leader(LeaderAction::Split { with: 0 })),
                (240, Action::Heal),
            ],
        ),
        (
            "follower crash",
            vec![(50, Action::Crash(1)), (150, Action::Restart(1))],
        ),
        (
            "leader crash, skewed clock",
            vec![
                (30, Action::ClockStep { node: 2, by: 40 }),
                (80, Action::Leader(LeaderAction::Crash)),
                (180, Action::Leader(LeaderAction::RestartCrashed)),
            ],
        ),
    ];
    let mut cases = Vec::new();
    for survives in [Survives::Synced, Survives::Torn { seed: 3 }] {
        for (name, schedule) in &schedules {
            let mut case = Case::healthy(&format!("partition: {name}, {survives:?}"), 3, 4, 24);
            case.server_links = lossy;
            case.drift_ppm = vec![0, 200, -200];
            case.survives = survives;
            case.schedule = schedule.clone();
            case.steps = PARTITION_STEPS;
            cases.push(case);
        }
    }
    cases
}

/// The core under every fault of C1 and C2 keeps every safety check, its
/// up servers agree, and the clients finish once the faults heal.
#[test]
fn test_cluster_partitions_and_crashes_keep_safety() {
    for case in partitions() {
        for seed in SEEDS {
            let outcome = run(&case, seed);
            assert_eq!(
                workloads::pass(&case, &outcome),
                Ok(None),
                "{} seed {seed}",
                case.name
            );
        }
    }
}

/// Five servers under the same faults.
#[test]
fn test_cluster_five_servers_under_partitions_keep_safety() {
    for mut case in partitions().into_iter().step_by(2) {
        case.servers = 5;
        case.drift_ppm = vec![0, 200, -200, 100, -100];
        for seed in SEEDS {
            let outcome = run(&case, seed);
            assert_eq!(
                workloads::pass(&case, &outcome),
                Ok(None),
                "{} seed {seed}",
                case.name
            );
        }
    }
}

/// The partition runs reproduce exactly under their seeds.
#[test]
fn test_cluster_partition_runs_reproduce_from_their_seed() {
    for case in partitions().into_iter().step_by(3) {
        reproduced(&case, 0xC5);
    }
}

// Gate item 4: linearizability.

/// Histories of the core under the faults above, over a sweep of seeds
/// beyond the fixed four, are linearizable.
#[test]
fn test_cluster_histories_under_faults_are_linearizable() {
    for seed in 100..116 {
        for case in partitions().into_iter().step_by(2) {
            let outcome = run(&case, seed);
            check::linearizable(&outcome.history)
                .unwrap_or_else(|violation| panic!("{} seed {seed}: {violation:?}", case.name));
        }
    }
}

/// The linearizability check catches a history no order explains, with
/// the core behind it (a client that records a value no one wrote), and
/// records the shortest failing prefix; the run reproduces.
#[test]
fn test_cluster_non_linearizable_history_is_caught_with_its_shortest_prefix() {
    let mut case = W1::skeleton().cases().into_iter().nth(1).unwrap();
    case.faults = Faults {
        corrupt_reads: vec![0],
        ..Faults::default()
    };
    let outcome = reproduced(&case, 1);
    let Err(Violation::NotLinearizable(counterexample)) = outcome.safety else {
        panic!("{:?}", outcome.safety);
    };
    assert!(
        !counterexample.prefix.events().is_empty()
            && counterexample.prefix.events().len() <= outcome.history.events().len(),
        "the prefix is longer than the history"
    );
}

/// The divergent-response check catches a service that answers
/// differently on one server, with the core behind it.
#[test]
fn test_cluster_divergent_service_answer_is_caught() {
    let mut case = W1::skeleton().cases().into_iter().nth(1).unwrap();
    case.faults = Faults {
        altered_responses: vec![1],
        ..Faults::default()
    };
    let outcome = reproduced(&case, 1);
    assert!(
        matches!(outcome.safety, Err(Violation::DivergentResponse { .. })),
        "{:?}",
        outcome.safety
    );
}

/// The gate's corpus: every case of W1 to W6 of the custom core over the
/// CI corpus (seeds 1 to 1,000), each run a JSON line of raw results.
/// Ignored by default, as it takes long; run with
/// `cargo test --release -p karyos-sim --features test-hooks --test phase4_gate -- --ignored --nocapture`.
/// `KARYOS_GATE_OUT` names the output (default: the target directory's
/// `phase4-gate-custom.jsonl`); `KARYOS_GATE_SEEDS=FIRST..=LAST` picks
/// the seeds, the nightly corpus being 1,001 to 101,000 split by range.
/// A failing run's line carries its case minimised under the same seed.
#[test]
#[ignore = "the gate corpus takes long; run on request"]
#[allow(
    clippy::print_stdout,
    reason = "the run's summary, for the evidence record"
)]
fn test_gate_corpus_of_the_custom_core_passes() {
    let out = std::env::var_os("KARYOS_GATE_OUT").map_or_else(
        || PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("phase4-gate-custom.jsonl"),
        PathBuf::from,
    );
    let seeds = std::env::var("KARYOS_GATE_SEEDS")
        .ok()
        .map_or(CI_SEEDS, |range| {
            let (first, last) = range.split_once("..=").unwrap();
            first.parse().unwrap()..=last.parse().unwrap()
        });
    let w1 = |_seed: u64| W1::skeleton().cases();
    let w2 = |_seed: u64| W2::skeleton().cases().unwrap();
    let w3 = |_seed: u64| W3::skeleton().cases();
    let w4 = |seed: u64| W4::skeleton(seed).cases();
    let w5 = |_seed: u64| W5::skeleton().cases().unwrap();
    let w6 = |_seed: u64| W6::skeleton().cases();
    let faults = |_seed: u64| partitions();
    let workloads: [Workload<'_>; 7] = [
        ("W1", &w1),
        ("W2", &w2),
        ("W3", &w3),
        ("W4", &w4),
        ("W5", &w5),
        ("W6", &w6),
        ("faults", &faults),
    ];
    let start = Instant::now();
    let mut file = BufWriter::new(std::fs::File::create(&out).unwrap());
    let summary = run_corpus::<Custom>(
        "custom",
        Evidence::Phase4Gate,
        &workloads,
        (seeds.clone(), REPETITIONS),
        &mut file,
    )
    .unwrap();
    drop(file);
    println!(
        "phase 4 gate corpus: custom, seeds {seeds:?}, runs {}, passed {}, liveness gaps {}, step bound {}, failed {}, errors {}, not demonstrated {}, {:.1} s, {}",
        summary.runs,
        summary.passed,
        summary.liveness_gaps,
        summary.step_bound,
        summary.failed.len(),
        summary.errors,
        summary.not_demonstrated,
        start.elapsed().as_secs_f64(),
        out.display()
    );
    assert!(summary.failed.is_empty(), "{:?}", summary.failed);
    assert_eq!(summary.errors, 0);
}

// Gate item 5: snapshot install and retries.

/// W5 on the core: compaction, a follower behind it installs the
/// leader's snapshot, and the runs pass. The handover retry needs a
/// leadership transfer the custom core does not take (ADR-0105); it is
/// reported unsupported, never passed, and the retry after a fault-forced
/// leader change stands in for it
/// (`test_cluster_w5_lost_reply_retry_passes_whoever_leads`).
#[test]
fn test_cluster_w5_snapshots_install_through_the_core() {
    for case in W5::skeleton().cases().unwrap() {
        for seed in SEEDS {
            let result = workloads::run::<Custom>(&case, seed);
            if case.handover.is_some() {
                assert!(
                    matches!(result, Err(RunError::Unsupported(_))),
                    "{} seed {seed}: {result:?}",
                    case.name
                );
                continue;
            }
            let outcome = result.unwrap();
            assert_eq!(
                workloads::pass(&case, &outcome),
                Ok(None),
                "{} seed {seed}",
                case.name
            );
        }
    }
}

/// W5's retry after a fault-forced leader change, in place of the
/// handover retry the core cannot take (ADR-0105 has no leadership
/// transfer): the leader is cut, loses a request's reply and crashes; the
/// client retries the request under a later leader, and the runs pass on
/// every seed (`tests/custom.rs`,
/// `the_lost_reply_whoever_leads_passes_on_its_own_witness`, checks the
/// triggers and the witness).
#[test]
fn test_cluster_w5_lost_reply_retry_passes_whoever_leads() {
    let case = W5::manifest().lost_reply_whoever_leads();
    for seed in SEEDS {
        let outcome = reproduced(&case, seed);
        assert_eq!(
            workloads::pass(&case, &outcome),
            Ok(None),
            "{} seed {seed}",
            case.name
        );
    }
}

/// A snapshot transfer to the core's follower loses a piece: the
/// transfer breaks off, the leader's core sends again, and the follower
/// installs a later transfer.
#[test]
fn test_cluster_lost_snapshot_piece_is_retried_and_installs() {
    let mut case = W5::manifest()
        .cases()
        .unwrap()
        .into_iter()
        .find(|case| case.name.contains("follower behind the compaction point"))
        .unwrap();
    case.lose_snapshot_piece = Some(1);
    for seed in SEEDS {
        let outcome = run(&case, seed);
        assert_eq!(workloads::pass(&case, &outcome), Ok(None), "seed {seed}");
        assert!(
            outcome
                .observations
                .iter()
                .any(|observation| matches!(observation, Observation::SnapshotPieceLost { .. })),
            "seed {seed}: no piece lost"
        );
        assert!(
            outcome
                .observations
                .iter()
                .any(|observation| matches!(observation, Observation::Installed { .. })),
            "seed {seed}: no install"
        );
    }
}

/// W2 on the core under its declared limits: every case keeps safety and
/// passes or stops only where the case allows it.
#[test]
fn test_cluster_w2_under_declared_limits_passes() {
    for case in W2::skeleton().cases().unwrap() {
        for seed in SEEDS {
            let outcome = run(&case, seed);
            let result = workloads::pass(&case, &outcome);
            match case.progress {
                Progress::Expected => {
                    assert_eq!(result, Ok(None), "{} seed {seed}", case.name);
                }
                Progress::MayStop => assert!(
                    matches!(
                        result,
                        Ok(None | Some(Liveness::Stalled { .. } | Liveness::NoLeader))
                    ),
                    "{} seed {seed}: {result:?}",
                    case.name
                ),
            }
        }
    }
}
