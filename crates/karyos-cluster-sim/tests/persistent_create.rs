// SPDX-License-Identifier: Apache-2.0

//! The creation of a node's directory, cut short at every operation and
//! with every flush failed (karyos#1717, ADR-0152 section 2): what is left
//! goes on with `create` or with `open`, never with both and never with
//! neither, and what is durable of the voters and the identity is fixed.
//! And the replay of a long log, cut short at every operation. And what a node
//! says to the other servers before its disk fails: it is durable.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

#[path = "../../karyos-cluster/tests/frames/mod.rs"]
mod frames;

use std::path::Path;

use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::cluster_identity::{ClusterId, IdentityRecord};
use karyos_cluster::cluster_members;
use karyos_cluster::consensus::LAN_DEDICATED;
use karyos_cluster::driver::Limits;
use karyos_cluster::node::{NodeFault, TimedConfig, TimedMessage};
use karyos_cluster::output::OutputSizes;
use karyos_cluster::peer_codec::LARGEST_FRAME;
use karyos_cluster::persistent::{PersistentConfig, PersistentError, PersistentNode, Record};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context, Envelope};
use karyos_cluster::snapshot::{SectionRead, SnapshotConfig};
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{DedupConfig, Entry, HardState, RaftLog};
use karyos_cluster_sim::disk::{SimDisk, Survives};

use frames::Values as _;

#[derive(Debug, Clone)]
struct Nothing;

impl ClusteredService for Nothing {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

type Node = PersistentNode<Nothing, SimDisk>;

fn dir() -> &'static Path {
    Path::new("/node")
}

fn config() -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(2)
            .with_response_bytes(16),
    );
    PersistentConfig {
        id: 1,
        voters: vec![1, 2, 3],
        identity: ClusterId([7; 32]),
        geometry: Geometry::new(1 << 12, 1 << 14).unwrap(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits::W2,
            largest_frame: LARGEST_FRAME,
            container,
            backlog: BacklogLimits::of(&container),
        },
        snapshots: SnapshotConfig::default(),
        part_bytes: 64,
        parts: 1,
        largest_snapshot: 1 << 30,
        output: OutputSizes::least(3, LARGEST_FRAME).unwrap(),
    }
}

fn other_voters() -> PersistentConfig {
    PersistentConfig {
        voters: vec![1, 2, 4],
        ..config()
    }
}

fn other_identity() -> PersistentConfig {
    PersistentConfig {
        identity: ClusterId([8; 32]),
        ..config()
    }
}

fn create(disk: &SimDisk, config: &PersistentConfig) -> Result<Node, PersistentError> {
    Node::create((disk.clone(), dir()), Nothing, config)
}

fn open(disk: &SimDisk, config: &PersistentConfig) -> Result<Node, PersistentError> {
    Node::open((disk.clone(), dir()), Nothing, config)
}

fn survivals() -> Vec<Survives> {
    let mut all = vec![Survives::Synced, Survives::Everything];
    for seed in 0..6 {
        all.push(Survives::Subset { seed });
        all.push(Survives::Torn { seed });
    }
    all
}

/// What the records of a disk hold.
fn records(disk: &SimDisk) -> (bool, bool) {
    let mut disk = disk.clone();
    (
        cluster_members::load(&mut disk, dir()).unwrap().is_some(),
        IdentityRecord::load(&mut disk, dir()).unwrap().is_some(),
    )
}

/// How a state goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Goes {
    Create,
    Open,
}

/// Checks the state that `fresh` gives a copy of, against the matrix: with
/// the same configuration one call goes on; with another list of voters or
/// another identity only a creation can, while that record is not there.
fn check(fresh: &dyn Fn() -> SimDisk, at: &str) -> Goes {
    let (voters, identity) = records(&fresh());
    assert!(voters || !identity, "{at}: an identity without voters");

    let disk = fresh();
    let goes = match open(&disk, &config()) {
        Ok(node) => {
            drop(node);
            assert!(
                matches!(create(&fresh(), &config()), Err(PersistentError::Exists)),
                "{at}"
            );
            Goes::Open
        }
        Err(PersistentError::NotCreated) => {
            // The refusal changed nothing that matters to a creation.
            drop(create(&disk, &config()).unwrap_or_else(|error| panic!("{at}: {error:?}")));
            assert!(open(&disk, &config()).is_ok(), "{at}");
            Goes::Create
        }
        Err(error) => panic!("{at}: {error:?}"),
    };

    for (other, fixed) in [(other_voters(), voters), (other_identity(), identity)] {
        assert!(open(&fresh(), &other).is_err(), "{at}");
        let disk = fresh();
        match create(&disk, &other) {
            Ok(node) => {
                assert!(!fixed, "{at}: a durable record gave way");
                drop(node);
                assert!(open(&disk, &other).is_ok(), "{at}");
                assert!(open(&disk, &config()).is_err(), "{at}");
            }
            Err(PersistentError::OtherVoters { .. } | PersistentError::OtherIdentity { .. }) => {
                assert!(fixed, "{at}")
            }
            Err(error) => panic!("{at}: {error:?}"),
        }
    }
    goes
}

#[test]
fn a_creation_cut_short_anywhere_goes_on_in_one_way() {
    let whole = SimDisk::new();
    drop(create(&whole, &config()).unwrap());
    let mut seen = Vec::new();
    for budget in 0..whole.used() {
        let cut = SimDisk::with_budget(budget);
        assert!(create(&cut, &config()).is_err());
        for survives in survivals() {
            let at = format!("operation {budget}, {survives:?}");
            let fresh = || cut.after_crash(survives).unwrap();
            seen.push((records(&fresh()), check(&fresh, &at)));
        }
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(
        seen,
        [
            ((false, false), Goes::Create),
            ((true, false), Goes::Create),
            ((true, true), Goes::Create),
            ((true, true), Goes::Open),
        ]
    );
}

/// The flushes of a whole creation.
fn flushes() -> u64 {
    let failed = |sync| {
        let disk = SimDisk::new().with_failed_syncs([sync]);
        let _ = create(&disk, &config());
        disk.failed_syncs() == 1
    };
    let count = (1..).take_while(|&sync| failed(sync)).count();
    u64::try_from(count).unwrap()
}

#[test]
fn a_creation_whose_flush_failed_goes_on_in_the_same_process() {
    let flushes = flushes();
    // Each of the two records, the mark, the origin and the first index
    // has two.
    assert!(flushes >= 10, "{flushes}");
    for sync in 1..=flushes {
        for optimistic in [false, true] {
            let at = format!("flush {sync}, optimistic {optimistic}");
            let failed = || {
                let disk = SimDisk::new().with_failed_syncs([sync]);
                let disk = if optimistic {
                    disk.with_optimistic_flushes()
                } else {
                    disk
                };
                assert!(create(&disk, &config()).is_err(), "{at}");
                disk
            };
            let _ = check(&failed, &at);
        }
    }
}

#[test]
fn a_retry_makes_the_voters_durable_before_the_identity() {
    let whole = SimDisk::new();
    drop(create(&whole, &config()).unwrap());
    for sync in 1..=flushes() {
        // A record can be there and not durable: the retry finds it.
        for budget in 0..whole.used() * 2 {
            let disk = SimDisk::with_budget(budget)
                .with_failed_syncs([sync])
                .with_optimistic_flushes();
            assert!(create(&disk, &config()).is_err());
            let retried = create(&disk, &config()).or_else(|_| open(&disk, &config()));
            let done = retried.is_ok();
            drop(retried);
            // Names reach the disk in any order.
            let subsets = (0..24).map(|seed| Survives::Subset { seed });
            for survives in subsets.chain([Survives::Synced]) {
                let at = format!("flush {sync}, operation {budget}, {survives:?}");
                let goes = check(&|| disk.after_crash(survives).unwrap(), &at);
                if done {
                    assert_eq!(goes, Goes::Open, "{at}");
                }
            }
            if done {
                break;
            }
        }
    }
}

#[test]
fn a_node_whose_disk_fails_goes_down_and_an_open_goes_on() {
    let whole = SimDisk::new();
    drop(create(&whole, &config()).unwrap());
    let mut faults = 0;
    for more in 0..40 {
        let disk = SimDisk::with_budget(whole.used() + more);
        let mut node = create(&disk, &config()).unwrap();
        let extent = node.log_extent();
        let mut out = Vec::new();
        for step in 0..2_000u64 {
            let ns = step * 1_000_000;
            node.tick_values(
                ClockSample {
                    monotonic_ns: ns,
                    event_time_ns: 1_800_000_000_000_000_000 + ns,
                },
                &mut out,
            );
            // A vote of each peer, so that it reaches its disk.
            for (to, message) in std::mem::take(&mut out) {
                if let Some(granted) = grant(&message) {
                    node.deliver_values(to, granted, &mut out);
                }
            }
        }
        if let Some(fault) = node.stopped() {
            assert!(matches!(fault, NodeFault::Storage(_)), "{fault:?}");
            assert!(!node.node().is_up());
            assert_eq!(node.log_extent().first_index, extent.first_index);
            faults += 1;
        }
        drop(node);
        for survives in survivals() {
            let disk = disk.after_crash(survives).unwrap();
            assert!(open(&disk, &config()).is_ok());
        }
    }
    assert!(faults > 0);
}

/// The answer that lets a candidate go on.
fn grant(message: &TimedMessage) -> Option<TimedMessage> {
    use karyos_cluster::consensus::Message;
    use karyos_cluster::node::Delivery;
    let Delivery::Core(core) = message else {
        return None;
    };
    let answer = match core.core {
        Message::PreVote { term, round, .. } => Message::PreVoteReply {
            term,
            granted: true,
            round,
        },
        Message::Vote { term, .. } => Message::VoteReply {
            term,
            granted: true,
        },
        _ => return None,
    };
    let mut reply = core.clone();
    reply.core = answer;
    reply.entries.clear();
    Some(Delivery::Core(reply))
}

#[test]
fn a_record_that_is_lost_afterwards_is_missing() {
    use karyos_archive::disk::Disk as _;
    let mut disk = SimDisk::new();
    drop(create(&disk, &config()).unwrap());
    disk.remove(&dir().join("cluster-identity")).unwrap();
    for result in [create(&disk, &config()), open(&disk, &config())] {
        assert!(matches!(
            result.err(),
            Some(PersistentError::Missing(Record::Identity))
        ));
    }
}

/// The entries of the long log: three shares of a call.
const LONG: u64 = 2_700;

/// A node on `disk` whose log has `LONG` committed entries, none applied.
/// Some open a session, so the state is not the index alone.
fn prepare(disk: &SimDisk, config: &PersistentConfig) {
    drop(create(disk, config).unwrap());
    let entries: Vec<Entry> = (1..=LONG)
        .map(|index| Entry {
            index,
            term: 1,
            event_time: index,
            payload: match index % 700 {
                0 => Envelope::Register { client: index }.to_vec().unwrap(),
                _ => Vec::new(),
            },
        })
        .collect();
    let mut log = RaftLog::open(disk.clone(), dir(), config.geometry)
        .unwrap()
        .log;
    let _ = log.append(&entries).unwrap();
    let _ = log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(LONG),
    })
    .unwrap();
    log.close().unwrap();
}

/// Opens the node and lets it apply all it can: where it started from, and
/// its last snapshot once it has applied every entry.
fn replay(
    disk: &SimDisk,
    config: &PersistentConfig,
) -> Result<(u64, Option<Vec<SectionRead>>), PersistentError> {
    let mut node = open(disk, config)?;
    let from = node.node().base().map_or(0, |base| base.index);
    assert_eq!(node.node().behind(), LONG - from);
    while node.node().behind() > 0 {
        node.tick_values(
            ClockSample {
                monotonic_ns: 1,
                event_time_ns: 1,
            },
            &mut Vec::new(),
        );
    }
    let state = node.node().latest_snapshot().filter(|_| {
        node.node().is_up() && node.node().base().is_some_and(|base| base.index == LONG)
    });
    Ok((from, state.map(|(_, sections)| sections)))
}

#[test]
fn a_long_replay_cut_short_anywhere_ends_in_the_same_state() {
    let mut config = config();
    config.geometry = Geometry::new(1 << 16, 1 << 20).unwrap();
    config.snapshots = config.snapshots.with_every_entries(500).with_keep(1);
    let whole = SimDisk::new();
    prepare(&whole, &config);
    // The open of a whole log only reads it.
    let opened = SimDisk::new();
    prepare(&opened, &config);
    drop(open(&opened, &config).unwrap());
    let (from, state) = replay(&whole, &config).unwrap();
    assert_eq!(from, 0);
    let state = state.unwrap();
    let mut starts = Vec::new();
    for budget in opened.used()..whole.used() {
        let cut = SimDisk::with_budget(budget);
        prepare(&cut, &config);
        let _ = replay(&cut, &config);
        for survives in survivals() {
            let at = format!("operation {budget}, {survives:?}");
            let disk = cut.after_crash(survives).unwrap();
            let (from, end) =
                replay(&disk, &config).unwrap_or_else(|error| panic!("{at}: {error:?}"));
            starts.push(from);
            if from < LONG {
                assert_eq!(end.as_ref(), Some(&state), "{at} from {from}");
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();
    // It goes on from the last share whose snapshot is durable.
    assert_eq!(starts, [0, 1_024, 2_048, LONG]);
}

/// The answer to an append of a server that has the first entry of the log
/// alone.
fn first_entry(message: &TimedMessage) -> Option<TimedMessage> {
    use karyos_cluster::consensus::{AppendOutcome, Message as CoreMessage};
    use karyos_cluster::custom::Message;
    use karyos_cluster::node::Delivery;
    let Delivery::Core(append) = message else {
        return None;
    };
    let CoreMessage::Append { term, epoch, .. } = append.core else {
        return None;
    };
    Some(Delivery::Core(Message {
        core: CoreMessage::AppendReply {
            term,
            outcome: AppendOutcome::Accepted { index: 1 },
            epoch,
        },
        entries: Vec::new(),
    }))
}

/// A leader whose disk fails says once of each request and registration it
/// had taken that its outcome is unknown, in the call that fails.
#[test]
fn a_leader_whose_disk_fails_answers_all_that_it_took() {
    use karyos_cluster::Request;
    use karyos_cluster::node::{Answer, Delivery};
    const CLIENT: u32 = 9;
    let whole = SimDisk::new();
    drop(create(&whole, &config()).unwrap());
    let mut most = 0;
    for more in 0..60 {
        let disk = SimDisk::with_budget(whole.used() + more);
        let mut node = create(&disk, &config()).unwrap();
        let (mut taken, mut unknown) = (0, 0);
        let mut opened = false;
        for step in 0..200u64 {
            let mut out = Vec::new();
            let ns = step * 1_000_000;
            node.tick_values(
                ClockSample {
                    monotonic_ns: ns,
                    event_time_ns: 1_800_000_000_000_000_000 + ns,
                },
                &mut out,
            );
            // The answers to a round of votes can ask for the next one.
            for _ in 0..2 {
                for (to, message) in std::mem::take(&mut out) {
                    // The first entry commits, and nobody acknowledges more.
                    let first = first_entry(&message).filter(|_| !opened);
                    opened |= first.is_some();
                    match grant(&message).or(first) {
                        Some(answer) => node.deliver_values(to, answer, &mut out),
                        None if to == CLIENT => out.push((to, message)),
                        None => {}
                    }
                }
            }
            let leads = |node: &Node| {
                node.node()
                    .core()
                    .is_some_and(karyos_cluster::driver::ConsensusCore::leads)
            };
            // The session bounds do not commit, so both wait: one for them,
            // the other in the log after them.
            if leads(&node) && taken < 6 {
                node.deliver_values(CLIENT, Delivery::Register, &mut out);
                taken += 1;
                if leads(&node) && node.log_extent().entries > 1 {
                    let request = Request::new(u64::from(CLIENT), 1, step, step);
                    let command = vec![1];
                    node.deliver_values(CLIENT, Delivery::Request { request, command }, &mut out);
                    taken += 1;
                }
            }
            for (to, message) in out {
                if to == CLIENT {
                    assert!(matches!(
                        message,
                        Delivery::RegisterUnknown
                            | Delivery::Answer {
                                answer: Answer::Unknown,
                                ..
                            }
                    ));
                    unknown += 1;
                }
            }
            // It fails, or gives the leadership up for want of a quorum.
            if node.stopped().is_some() || (taken > 0 && !leads(&node)) {
                break;
            }
            assert_eq!(unknown, 0);
        }
        assert_eq!(unknown, taken, "operation {more}");
        if node.stopped().is_some() {
            most = most.max(taken);
            // The close has nothing more to say.
            let mut out = Vec::new();
            let _ = node.close_values(&mut out);
            assert!(out.is_empty(), "operation {more}: {out:?}");
        }
    }
    assert!(most > 3, "{most}");
}

/// A leader that closes says of each request and registration it had taken
/// that its outcome is unknown, once, also when the close fails.
#[test]
fn a_leader_that_closes_answers_all_that_it_took() {
    use karyos_cluster::Request;
    use karyos_cluster::driver::ConsensusCore;
    use karyos_cluster::node::{Answer, Delivery};
    const CLIENT: u32 = 9;
    let whole = SimDisk::new();
    drop(create(&whole, &config()).unwrap());
    let (mut closed, mut failed) = (0, 0);
    for more in 0..60 {
        let disk = SimDisk::with_budget(whole.used() + more);
        let mut node = create(&disk, &config()).unwrap();
        let leads = |node: &Node| node.node().core().is_some_and(ConsensusCore::leads);
        let mut out = Vec::new();
        for step in 0..200u64 {
            out.clear();
            let ns = step * 1_000_000;
            let sample = ClockSample {
                monotonic_ns: ns,
                event_time_ns: 1_800_000_000_000_000_000 + ns,
            };
            node.tick_values(sample, &mut out);
            // The first entry commits, so the session bounds are in the log
            // and the close has something to seal.
            let ready = |node: &Node| leads(node) && node.log_extent().entries > 1;
            for _ in 0..2 {
                if ready(&node) {
                    break;
                }
                for (to, message) in std::mem::take(&mut out) {
                    if let Some(answer) = grant(&message).or_else(|| first_entry(&message)) {
                        node.deliver_values(to, answer, &mut out);
                    }
                }
            }
            if ready(&node) {
                break;
            }
        }
        // One is held for the session bounds, the other is in the log.
        let request = Delivery::Request {
            request: Request::new(u64::from(CLIENT), 1, 0, 0),
            command: vec![1],
        };
        node.deliver_values(CLIENT, Delivery::Register, &mut out);
        node.deliver_values(CLIENT, request, &mut out);
        if !leads(&node) {
            continue;
        }
        out.clear();
        match node.close_values(&mut out) {
            Ok(()) => closed += 1,
            Err(_) => failed += 1,
        }
        assert!(
            matches!(
                out[..],
                [
                    (
                        CLIENT,
                        Delivery::Answer {
                            answer: Answer::Unknown,
                            ..
                        }
                    ),
                    (CLIENT, Delivery::RegisterUnknown)
                ]
            ),
            "operation {more}: {out:?}"
        );
    }
    assert!(closed > 0 && failed > 0, "{closed} {failed}");
}

/// What a follower has said: the votes it gave and the entries it has.
#[derive(Debug, Default)]
struct Said {
    votes: Vec<(u64, u32)>,
    accepted: u64,
}

/// At every operation at which a follower's disk can fail: the calls leave in
/// the output what was there, also the one that fails, and whatever the crash
/// keeps, the votes and the entries that a frame in it speaks of are durable.
#[test]
fn a_frame_in_the_output_speaks_of_what_is_durable() {
    use karyos_cluster::consensus::{AppendOutcome, Message as CoreMessage};
    use karyos_cluster::custom::Message;
    use karyos_cluster::output::NodeOutput;

    let config = config();
    let vote = |term, last_index| Message {
        core: CoreMessage::Vote {
            term,
            last_index,
            last_term: term - 1,
        },
        entries: Vec::new(),
    };
    let append = |term, prev_index, count: u64| Message {
        core: CoreMessage::Append {
            term,
            prev_index,
            prev_term: if prev_index == 0 { 0 } else { term },
            entries: count,
            commit: prev_index,
            epoch: 1,
        },
        entries: (prev_index + 1..=prev_index + count)
            .map(|index| Entry {
                index,
                term,
                event_time: index,
                payload: Vec::new(),
            })
            .collect(),
    };
    // A vote, entries of that term, a vote of the next one for another
    // server, and its entries after those.
    let mut later = append(2, 5, 2);
    if let CoreMessage::Append { prev_term, .. } = &mut later.core {
        *prev_term = 1;
    }
    let script = [
        (2, vote(1, 0)),
        (2, append(1, 0, 3)),
        (2, append(1, 3, 2)),
        (3, vote(2, 5)),
        (3, later),
    ];

    let whole = SimDisk::new();
    drop(create(&whole, &config).unwrap());
    let (mut failed, mut held, mut later) = (0, 0, 0);
    for more in 0..200 {
        let disk = SimDisk::with_budget(whole.used() + more);
        let mut node = create(&disk, &config).unwrap();
        let mut output = NodeOutput::try_new(config.output).unwrap();
        let mut before: Vec<(u32, Vec<u8>)> = Vec::new();
        for (from, message) in &script {
            let frame = frames::frame(*from, message);
            let taken = node.receive(frames::server(*from), &frame, &mut output);
            assert!(taken.is_ok(), "{taken:?}");
            let now: Vec<(u32, Vec<u8>)> = output
                .peers()
                .map(|(to, frame)| (to.get(), frame.to_vec()))
                .collect();
            assert!(now.starts_with(&before), "operation {more}");
            // A frame of the call that failed: what it answers was durable
            // by then, and the read of what it was to apply failed.
            later += usize::from(node.stopped().is_some() && now.len() > before.len());
            before = now;
            if node.stopped().is_some() {
                break;
            }
        }
        let mut said = Said::default();
        for (to, frame) in &before {
            match frames::message(1, frame).core {
                CoreMessage::VoteReply { term, granted } => {
                    assert!(granted);
                    said.votes.push((term, *to));
                }
                CoreMessage::AppendReply {
                    outcome: AppendOutcome::Accepted { index },
                    ..
                } => said.accepted = said.accepted.max(index),
                other => panic!("{other:?}"),
            }
        }
        held += usize::from(said.accepted > 0 || !said.votes.is_empty());
        // What it lost can be read also once it is down.
        let lost = node.lost(frames::server(2)).unwrap();
        assert_eq!((lost.appends, lost.messages, node.unreleased()), (0, 0, 0));
        let done = node.stopped().is_none();
        failed += usize::from(!done);
        if done {
            assert_eq!((said.votes.len(), said.accepted), (2, 7));
        }
        drop(node);
        for survives in survivals() {
            let at = format!("operation {more}, {survives:?}: {said:?}");
            let disk = disk.after_crash(survives).unwrap();
            let log = RaftLog::open(disk, dir(), config.geometry).unwrap().log;
            let last = log.last_index().unwrap_or(0);
            assert!(last >= said.accepted, "{at}, {last}");
            if let Some(&(term, to)) = said.votes.last() {
                let state = log.hard_state().unwrap();
                assert!(state.current_term >= term, "{at}");
                if state.current_term == term {
                    assert_eq!(state.voted_for, Some(to.into()), "{at}");
                }
            }
        }
        if done {
            break;
        }
    }
    assert!(failed > 5 && held > 5, "{failed} {held}");
    assert!(later > 0);
}
