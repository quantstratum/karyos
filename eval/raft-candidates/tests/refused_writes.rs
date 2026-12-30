// SPDX-License-Identifier: Apache-2.0

//! A write OpenRaft does not take is refused to the harness
//! (karyos#1363). OpenRaft answers a write through its responder, not
//! through `client_write_ff`'s return, and a server whose metrics read
//! `Leader` refuses one while its quorum lease is not valid: from its
//! election to the first acknowledgement by a quorum, and after a lease
//! with no acknowledgement. The adapter passed no responder and reported
//! each such write accepted; it was in no log entry, and its client waited
//! out its retry delay under a leader that kept leading.
//!
//! Three cores over C4 logs on simulated disks, driven by the harness's
//! own [`drive`], with a hand-run network that can cut one node off and
//! keeps what it withheld.

// Test helpers outside #[test] functions are not covered by clippy.toml's
// test exemptions (ADR-0007 exempts tests from these lints).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::path::Path;

use karyos_cluster::RaftLog;
use karyos_raft_eval::openraft_core::{Message, OpenRaft, PUMP_BUDGET};
use karyos_sim::disk::SimDisk;
use karyos_sim::harness::core::{
    ConsensusCore, LogView, NotLeader, Persisted, Ready, Refused, drive,
};
use karyos_sim::harness::workloads;
use karyos_sim::net::NodeId;

const SERVERS: NodeId = 3;

/// A refusal that names no leader: what a server that reads as leading
/// answers for a write OpenRaft did not take.
const NO_LEADER: Result<(), Refused> = Err(Refused::NotLeader(NotLeader { leader: None }));

/// What the hand-run network does next.
enum Act {
    /// A tick of a node.
    Tick(NodeId),
    /// What the nodes sent since the last one is scheduled for delivery.
    Flush,
    /// A message from a node to another.
    Deliver(NodeId, NodeId, Message),
}

struct Mini {
    cores: Vec<OpenRaft>,
    logs: Vec<RaftLog<SimDisk>>,
    /// Sent and not scheduled yet.
    queue: Vec<(NodeId, NodeId, Message)>,
    /// The rest of the current step: every node's tick, then one delivery
    /// of everything sent up to its last tick.
    pending: VecDeque<Act>,
    /// The node cut off, and the messages to it that were withheld.
    cut: Option<NodeId>,
    withheld: Vec<(NodeId, Message)>,
    /// The commands each node applied, in order.
    applied: Vec<Vec<Vec<u8>>>,
    now: u64,
}

impl Mini {
    fn new() -> Self {
        let peers: Vec<NodeId> = (0..SERVERS).collect();
        let mut logs: Vec<RaftLog<SimDisk>> = peers
            .iter()
            .map(|_| {
                RaftLog::create(
                    SimDisk::new(),
                    Path::new("log"),
                    workloads::geometry().unwrap(),
                    1,
                )
                .unwrap()
            })
            .collect();
        let cores = peers
            .iter()
            .zip(&mut logs)
            .map(|(id, log)| OpenRaft::recover(*id, &peers, &mut LogView::new(log)))
            .collect();
        Self {
            cores,
            logs,
            queue: Vec::new(),
            pending: VecDeque::new(),
            cut: None,
            withheld: Vec::new(),
            applied: peers.iter().map(|_| Vec::new()).collect(),
            now: 0,
        }
    }

    fn drive(&mut self, id: NodeId) {
        let index = usize::try_from(id).unwrap();
        let mut sent = Vec::new();
        let applied = &mut self.applied[index];
        drive(
            &mut self.cores[index],
            &mut self.logs[index],
            &mut |to, message, _| sent.push((id, to, message)),
            &mut |entry, _| applied.push(entry.payload.clone()),
            &mut |_| {},
        )
        .unwrap();
        self.queue.extend(sent);
    }

    /// What `drive` does with one Ready, by hand, for a call between a
    /// Ready and its advance, where `drive` leaves no room for one.
    fn take(&mut self, id: NodeId, ready: Ready<Message>) {
        let index = usize::try_from(id).unwrap();
        let log = &mut self.logs[index];
        self.queue.extend(
            ready
                .messages
                .into_iter()
                .map(|(to, message)| (id, to, message)),
        );
        if let Some(from) = ready.truncate_from {
            log.truncate_suffix(from).unwrap();
        }
        let durable = if ready.entries.is_empty() && ready.truncate_from.is_none() {
            log.durable_index()
        } else {
            if !ready.entries.is_empty() {
                let _ = log.append(&ready.entries).unwrap();
            }
            log.sync().unwrap()
        };
        if let Some(state) = ready.hard_state {
            log.save_hard_state(state).unwrap();
        }
        let persisted = Persisted {
            durable,
            hard_state: ready.hard_state,
        };
        self.cores[index].advance(persisted, &mut LogView::new(log));
        self.queue.extend(
            ready
                .after_persist
                .into_iter()
                .map(|(to, message)| (id, to, message)),
        );
        self.applied[index].extend(ready.committed.into_iter().map(|entry| entry.payload));
    }

    /// The next call into a core, driven: a node's tick or a message's
    /// delivery. A message to or from the node cut off is no call.
    fn call(&mut self) {
        loop {
            if self.pending.is_empty() {
                self.now += 1;
                self.pending.extend((0..SERVERS).map(Act::Tick));
                self.pending.push_back(Act::Flush);
            }
            match self.pending.pop_front().unwrap() {
                Act::Tick(id) => {
                    let index = usize::try_from(id).unwrap();
                    self.cores[index].tick(self.now, &mut LogView::new(&mut self.logs[index]));
                    self.drive(id);
                    return;
                }
                Act::Flush => {
                    let sent = std::mem::take(&mut self.queue);
                    self.pending.extend(
                        sent.into_iter()
                            .map(|(from, to, message)| Act::Deliver(from, to, message)),
                    );
                }
                Act::Deliver(from, to, message) => {
                    if self.cut == Some(to) {
                        self.withheld.push((from, message));
                    } else if self.cut != Some(from) {
                        let index = usize::try_from(to).unwrap();
                        self.cores[index].step(
                            from,
                            message,
                            &mut LogView::new(&mut self.logs[index]),
                        );
                        self.drive(to);
                        return;
                    }
                }
            }
        }
    }

    /// `steps` whole steps: each a tick of every node, then one delivery
    /// of everything sent.
    fn run(&mut self, steps: u64) {
        let end = self.now + steps;
        while self.now < end || !self.pending.is_empty() {
            self.call();
        }
    }

    /// Runs to the first call into a core after which `stop` holds, for
    /// at most `calls` calls.
    fn run_until(&mut self, calls: u32, stop: &dyn Fn(&Self) -> bool) -> bool {
        (0..calls).any(|_| {
            self.call();
            stop(self)
        })
    }

    /// The node that leads, other than `but`.
    fn leader(&self, but: Option<NodeId>) -> Option<NodeId> {
        (0..SERVERS)
            .zip(&self.cores)
            .find(|(id, core)| Some(*id) != but && core.leads())
            .map(|(id, _)| id)
    }

    fn core(&self, id: NodeId) -> &OpenRaft {
        &self.cores[usize::try_from(id).unwrap()]
    }

    fn propose(&mut self, id: NodeId, command: &[u8]) -> Result<(), Refused> {
        let index = usize::try_from(id).unwrap();
        self.cores[index].propose(command.to_vec(), &mut LogView::new(&mut self.logs[index]))
    }

    /// How many nodes applied `command`, and how many times in all.
    fn applied(&self, command: &[u8]) -> (usize, usize) {
        let times = |node: &Vec<Vec<u8>>| node.iter().filter(|one| *one == command).count();
        (
            self.applied.iter().filter(|node| times(node) > 0).count(),
            self.applied.iter().map(times).sum(),
        )
    }
}

/// A leader refuses the writes it is handed from its election to the first
/// acknowledgement by a quorum, and none of them reaches a log; the first
/// one it accepts is in its log when the call returns, and every node
/// applies it once. Without the write's responder each of the refused
/// ones was reported accepted.
#[test]
fn a_just_elected_leader_refuses_a_write_until_a_quorum_acknowledged_it() {
    let mut mini = Mini::new();
    // To the very call that makes a node read as leading.
    assert!(mini.run_until(2_000, &|mini| mini.leader(None).is_some()));
    let leader = mini.leader(None).unwrap();
    let index = usize::try_from(leader).unwrap();
    // A write at every call into a core from there on, each its own
    // command, until one is accepted.
    let mut refused: Vec<Vec<u8>> = Vec::new();
    let mut accepted = None;
    for attempt in 0u32..400 {
        let command = attempt.to_le_bytes().to_vec();
        let before = mini.logs[index].last_index();
        let answer = mini.propose(leader, &command);
        assert!(mini.core(leader).leads(), "attempt {attempt}");
        if answer.is_ok() {
            // In the log's view at the call's return, and on the disk at
            // the next drive.
            mini.drive(leader);
            assert!(mini.logs[index].last_index() > before, "attempt {attempt}");
            accepted = Some(command);
            break;
        }
        assert_eq!(answer, NO_LEADER, "attempt {attempt}");
        refused.push(command);
        mini.call();
    }
    let accepted = accepted.expect("the leader accepted no write in 400 calls");
    assert!(
        !refused.is_empty(),
        "the leader refused no write before its first acknowledgement"
    );
    mini.run(100);
    assert_eq!(mini.applied(&accepted), (3, 3));
    for command in &refused {
        assert_eq!(mini.applied(command), (0, 0), "{command:?}");
    }
    // Each was refused or appended within its call.
    assert_eq!(mini.core(leader).undecided(), 0);
    assert_eq!(mini.core(leader).overruns(), 0);
}

/// A leader cut off from its quorum reads as leading for as long as no
/// later vote reaches it, and refuses every write once its lease ran out
/// with no acknowledgement; back among the others, it names the leader.
#[test]
fn a_leader_whose_lease_ran_out_refuses_a_write() {
    let mut mini = Mini::new();
    mini.run(100);
    let old = mini.leader(None).unwrap();
    assert_eq!(mini.propose(old, b"before"), Ok(()));
    mini.run(20);
    assert_eq!(mini.applied(b"before"), (3, 3));
    mini.cut = Some(old);
    // Past the lease, and until the two others elected a leader.
    mini.run(100);
    assert!(mini.run_until(4_000, &|mini| mini.leader(Some(old)).is_some()));
    assert!(mini.core(old).leads());
    assert_eq!(mini.propose(old, b"cut off"), NO_LEADER);
    assert!(mini.core(old).leads());
    mini.cut = None;
    mini.run(100);
    let new = mini.leader(None).unwrap();
    assert_ne!(new, old);
    assert_eq!(
        mini.propose(old, b"deposed"),
        Err(Refused::NotLeader(NotLeader { leader: Some(new) }))
    );
    assert_eq!(mini.propose(new, b"after"), Ok(()));
    mini.run(100);
    assert_eq!(mini.applied(b"after"), (3, 3));
    assert_eq!(mini.applied(b"cut off"), (0, 0));
    assert_eq!(mini.applied(b"deposed"), (0, 0));
    assert_eq!(mini.core(old).undecided(), 0);
}

/// A leader that a later vote reached reads as leading until that vote is
/// on its disk, and OpenRaft's core handles nothing meanwhile: a write
/// handed to it then would be answered after the call, with a refusal no
/// one could hear. It is refused in the call, before it is queued: while
/// the vote waits for the next Ready, and while it is in the harness's
/// hands, between that Ready and its advance.
#[test]
fn a_leader_saving_a_later_vote_refuses_a_write_without_queueing_it() {
    let mut mini = Mini::new();
    mini.run(100);
    let old = mini.leader(None).unwrap();
    let index = usize::try_from(old).unwrap();
    mini.cut = Some(old);
    mini.run(100);
    assert!(mini.run_until(4_000, &|mini| mini.leader(Some(old)).is_some()));
    let new = mini.leader(Some(old)).unwrap();
    // The new leader's next message to the old one, withheld so far.
    mini.withheld.clear();
    assert!(mini.run_until(1_000, &|mini| {
        mini.withheld.iter().any(|(from, _)| *from == new)
    }));
    let at = mini
        .withheld
        .iter()
        .position(|(from, _)| *from == new)
        .unwrap();
    let (from, message) = mini.withheld.swap_remove(at);
    // Stepped and not driven: the vote it carries waits for the disk.
    mini.cores[index].step(from, message, &mut LogView::new(&mut mini.logs[index]));
    assert!(mini.core(old).leads());
    assert_eq!(mini.propose(old, b"late"), NO_LEADER);
    // Refused before it was queued, not because the call's budget ended
    // with the write undecided.
    assert_eq!(mini.core(old).undecided(), 0);
    // The Ready that carries the vote, taken by hand: the vote is handed
    // over and not on the disk, and the node still reads as leading.
    let ready = mini.cores[index]
        .ready(&mut LogView::new(&mut mini.logs[index]))
        .expect("a vote to save asks for a Ready");
    assert!(ready.hard_state.is_some());
    assert!(mini.core(old).leads());
    assert_eq!(mini.propose(old, b"later"), NO_LEADER);
    assert_eq!(mini.core(old).undecided(), 0);
    mini.take(old, ready);
    mini.drive(old);
    assert!(!mini.core(old).leads());
    mini.cut = None;
    mini.run(100);
    let new = mini.leader(None).unwrap();
    assert_eq!(mini.propose(new, b"after"), Ok(()));
    mini.run(100);
    assert_eq!(mini.applied(b"after"), (3, 3));
    assert_eq!(mini.applied(b"late"), (0, 0));
    assert_eq!(mini.applied(b"later"), (0, 0));
}

/// With one poll a call, the leader is handed `first` and then `second`.
/// The first write is queued for OpenRaft's core and its call ends before
/// the core runs: refused, undecided. The second call's one poll is the
/// core's, which appends the first write's entry and nothing of the
/// second, still to be sent: the log grew, and the second write is in no
/// entry, so it is refused too. Returns the cluster with the budget back
/// and both writes appended, and its leader.
fn the_second_of_two_writes_at_the_budget(first: &[u8], second: &[u8]) -> (Mini, NodeId) {
    let mut mini = Mini::new();
    mini.run(100);
    let leader = mini.leader(None).unwrap();
    let index = usize::try_from(leader).unwrap();
    assert_eq!(mini.propose(leader, b"settled"), Ok(()));
    mini.run(20);
    assert_eq!(mini.applied(b"settled"), (3, 3));
    let (overruns, on_disk) = (mini.core(leader).overruns(), mini.logs[index].last_index());

    mini.cores[index].set_pump_budget(1);
    assert_eq!(mini.propose(leader, first), NO_LEADER);
    assert_eq!(mini.core(leader).undecided(), 1);
    assert_eq!(mini.propose(leader, second), NO_LEADER);
    assert_eq!(mini.core(leader).undecided(), 2);
    assert_eq!(mini.core(leader).overruns(), overruns + 2);
    // What the second call left for the disk: one entry, the first
    // write's (the second was not sent to OpenRaft's core yet). Driven
    // with no poll at all, so that nothing else is appended meanwhile.
    mini.cores[index].set_pump_budget(0);
    mini.drive(leader);
    assert_eq!(mini.logs[index].last_index(), on_disk.map(|last| last + 1));

    // Both writes were queued and neither withdrawn: with the budget back
    // each is appended, as the refusals allow (a client sends again, and
    // the service deduplicates).
    mini.cores[index].set_pump_budget(PUMP_BUDGET);
    mini.run(100);
    assert_eq!(mini.logs[index].last_index(), on_disk.map(|last| last + 2));
    assert_eq!(mini.core(leader).undecided(), 2);
    (mini, leader)
}

/// A proposal is accepted on its own entry, not on the log having grown
/// in its call (the review of karyos#1369 at `4dfb7a8a`). Accepted on the
/// log's growth, the second write was reported in the log while OpenRaft
/// had yet to take or refuse it.
#[test]
fn a_proposal_is_not_accepted_on_another_writes_entry() {
    let (mini, _) = the_second_of_two_writes_at_the_budget(b"first", b"second");
    assert_eq!(mini.applied(b"first"), (3, 3));
    assert_eq!(mini.applied(b"second"), (3, 3));
}

/// Nor on the entry of a write with the same bytes: each is applied once
/// on every node, two entries.
#[test]
fn a_proposal_is_not_accepted_on_the_entry_of_a_write_with_its_bytes() {
    let (mini, _) = the_second_of_two_writes_at_the_budget(b"same", b"same");
    assert_eq!(mini.applied(b"same"), (3, 6));
}

/// Nor, empty, on another empty write's entry (the review of karyos#1369
/// at `b2f2bc53`): two empty commands own no buffer and read at one
/// address, so each is given a buffer of its own before it is handed to
/// OpenRaft. Told by the address alone, the second was answered `Ok(())`
/// with the first one's entry in the log.
#[test]
fn an_empty_proposal_is_not_accepted_on_another_empty_writes_entry() {
    let _ = the_second_of_two_writes_at_the_budget(b"", b"");
}

/// A write refused undecided can be appended in the call of the next one.
/// `received` then still names the next one's own entry, also when both
/// carry the same bytes, as a client's retry does (karyos#1722).
#[test]
fn an_accepted_proposal_is_told_its_index_after_an_undecided_one() {
    for (first, second) in [(b"first", b"after"), (b"retry", b"retry")] {
        let mut mini = Mini::new();
        mini.run(100);
        let leader = mini.leader(None).unwrap();
        let index = usize::try_from(leader).unwrap();
        assert_eq!(mini.propose(leader, b"settled"), Ok(()));
        mini.run(20);
        let before = mini.core(leader).received().unwrap();

        mini.cores[index].set_pump_budget(1);
        assert_eq!(mini.propose(leader, first), NO_LEADER);
        assert_eq!(mini.core(leader).undecided(), 1);
        mini.cores[index].set_pump_budget(PUMP_BUDGET);
        assert_eq!(mini.propose(leader, second), Ok(()));
        let told = mini.core(leader).received().unwrap();
        assert_eq!(told, before + 2);
        mini.drive(leader);
        let held = mini.logs[index]
            .entries(before + 1..before + 3, u64::MAX)
            .unwrap();
        let payloads: Vec<&[u8]> = held.iter().map(|entry| &entry.payload[..]).collect();
        assert_eq!(payloads, [&first[..], &second[..]]);
        mini.run(100);
        assert_eq!(mini.applied(second).0, 3);
    }
}
