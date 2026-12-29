// SPDX-License-Identifier: Apache-2.0

//! What the node asks of every core about an accepted proposal
//! (karyos#1722): directly after it, [`ConsensusCore::received`] is the
//! index of its entry, and [`ConsensusCore::term`] the entry's term. The
//! Raft evaluation crate runs the same check over its candidates. It
//! installs no snapshot, and no core here changes its term inside a
//! proposal.

use std::path::Path;

use karyos_cluster::driver::{ConsensusCore, LogView, NodeId, drive};
use karyos_cluster::{Entry, RaftLog};
use karyos_sim::disk::SimDisk;
use karyos_sim::harness::workloads;

const SERVERS: NodeId = 3;

/// An accepted proposal: what its core said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Proposed {
    index: u64,
    term: u64,
    payload: Vec<u8>,
}

/// Three cores over logs on simulated disks, and the messages between
/// them, each step's delivered in the next.
pub struct Group<C: ConsensusCore> {
    cores: Vec<C>,
    logs: Vec<RaftLog<SimDisk>>,
    queue: Vec<(NodeId, NodeId, C::Message)>,
    applied: Vec<Vec<Entry>>,
    cut: Option<NodeId>,
    now: u64,
    proposed: u32,
}

impl<C: ConsensusCore> Group<C> {
    fn new() -> Self {
        let peers: Vec<NodeId> = (0..SERVERS).collect();
        let mut logs: Vec<_> = peers
            .iter()
            .map(|_| {
                let geometry = workloads::geometry().unwrap();
                RaftLog::create(SimDisk::new(), Path::new("log"), geometry, 1).unwrap()
            })
            .collect();
        let cores = peers
            .iter()
            .zip(&mut logs)
            .map(|(id, log)| C::recover(*id, &peers, &mut LogView::new(log)))
            .collect();
        Self {
            cores,
            logs,
            queue: Vec::new(),
            applied: vec![Vec::new(); 3],
            cut: None,
            now: 0,
            proposed: 0,
        }
    }

    fn drive(&mut self, id: NodeId) {
        let at = id as usize;
        let (queue, applied) = (&mut self.queue, &mut self.applied[at]);
        drive(
            &mut self.cores[at],
            &mut self.logs[at],
            &mut |to, message, _| queue.push((id, to, message)),
            &mut |entry, _| applied.push(entry.clone()),
            &mut |_| {},
        )
        .unwrap();
    }

    /// One step: a tick of every core, then what they had sent.
    pub fn step(&mut self) {
        self.now += 1;
        let sent = std::mem::take(&mut self.queue);
        for id in 0..SERVERS {
            let at = id as usize;
            self.cores[at].tick(self.now, &mut LogView::new(&mut self.logs[at]));
            self.drive(id);
        }
        for (from, to, message) in sent {
            if self.cut == Some(from) || self.cut == Some(to) {
                continue;
            }
            let at = to as usize;
            self.cores[at].step(from, message, &mut LogView::new(&mut self.logs[at]));
            self.drive(to);
        }
    }

    /// Steps until a server other than `but` leads.
    pub fn elect(&mut self, but: Option<NodeId>) -> NodeId {
        for _ in 0..5_000 {
            let leads = |id: &NodeId| Some(*id) != but && self.cores[*id as usize].leads();
            if let Some(leader) = (0..SERVERS).find(leads) {
                return leader;
            }
            self.step();
        }
        panic!("no leader in 5000 steps");
    }

    /// `count` proposals to `id` in a row, with no other call between two
    /// accepted ones. A leader that takes none yet is asked again a step
    /// later. Then its log holds each at the index and term it was told.
    fn propose(&mut self, id: NodeId, count: usize) -> Vec<Proposed> {
        let at = id as usize;
        let mut accepted: Vec<Proposed> = Vec::new();
        for _ in 0..2_000 {
            while accepted.len() < count {
                self.proposed += 1;
                let payload = format!("proposal {}", self.proposed).into_bytes();
                let mut view = LogView::new(&mut self.logs[at]);
                if self.cores[at].propose_slice(&payload, &mut view).is_err() {
                    break;
                }
                accepted.push(Proposed {
                    index: self.cores[at].received().unwrap(),
                    term: self.cores[at].term(),
                    payload,
                });
            }
            if accepted.len() == count {
                break;
            }
            assert!(accepted.is_empty(), "a row was cut short");
            self.step();
        }
        assert_eq!(accepted.len(), count, "the leader took no proposal");
        self.drive(id);
        for one in &accepted {
            let held = self.logs[at]
                .entries(one.index..one.index + 1, u64::MAX)
                .unwrap();
            assert_eq!(held.len(), 1, "no entry at {}", one.index);
            assert_eq!(&entry(&held[0]), one, "another entry at its index");
        }
        accepted
    }
}

fn entry(entry: &Entry) -> Proposed {
    Proposed {
        index: entry.index,
        term: entry.term,
        payload: entry.payload.clone(),
    }
}

/// Cuts the leader off, with proposals that only it holds, until another
/// server leads.
#[allow(dead_code, reason = "each including test uses its own change")]
pub fn cut_off<C: ConsensusCore>(group: &mut Group<C>, old: NodeId) -> NodeId {
    group.cut = Some(old);
    let _ = group.propose(old, 2);
    let new = group.elect(Some(old));
    group.cut = None;
    new
}

/// Hands the leadership over.
#[allow(dead_code, reason = "each including test uses its own change")]
pub fn hand_over<C: ConsensusCore>(group: &mut Group<C>, old: NodeId) -> NodeId {
    let to = (old + 1) % SERVERS;
    let at = old as usize;
    let mut view = LogView::new(&mut group.logs[at]);
    group.cores[at].transfer_leadership(to, &mut view).unwrap();
    group.drive(old);
    assert_eq!(group.elect(Some(old)), to);
    to
}

/// Several proposals in a row, then some after `change` moved the
/// leadership, from the leader `change` is given to the one it names: each
/// is at the index and term its core told, in its leader's log at once and
/// on every server once applied.
pub fn received_names_each_proposal<C: ConsensusCore>(
    change: impl FnOnce(&mut Group<C>, NodeId) -> NodeId,
) {
    let mut group = Group::<C>::new();
    let old = group.elect(None);
    let mut wanted = group.propose(old, 5);
    // With entries on their way, and none.
    wanted.extend(group.propose(old, 3));
    for _ in 0..100 {
        group.step();
    }
    wanted.extend(group.propose(old, 1));
    for _ in 0..100 {
        group.step();
    }
    let new = change(&mut group, old);
    wanted.extend(group.propose(new, 1));
    wanted.extend(group.propose(new, 4));
    for _ in 0..500 {
        group.step();
    }
    for applied in &group.applied {
        for one in &wanted {
            let found = applied.iter().find(|held| held.index == one.index);
            assert_eq!(found.map(entry).as_ref(), Some(one));
        }
    }
}
