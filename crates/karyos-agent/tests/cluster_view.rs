// SPDX-License-Identifier: Apache-2.0

//! A Cluster's replication view (karyos#703; `karyos_agent::cluster_view`)
//! against a simulated three-node Cluster on the custom Raft core: the
//! views a product builds from each node's `Core` report the roles, the
//! term, the commit and applied indices, and on the leader each member's
//! progress, and a follower cut off from the leader fires the lag alert
//! and clears it once it catches up.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::{BTreeMap, BTreeSet};

use karyos_agent::alerts::AlertRules;
use karyos_agent::api::AlertKind;
use karyos_agent::cluster_view::{ClusterRole, ClusterView, ClusterWatch, MemberView};
use karyos_cluster::consensus::{Config, Core, Effects, LogTerms, Message, Role, TermVote};

/// A node's log: each entry's term.
#[derive(Debug, Default)]
struct Log(Vec<u64>);

impl LogTerms for Log {
    fn last_index(&self) -> u64 {
        self.0.len() as u64
    }

    fn term(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        self.0.get(usize::try_from(index - 1).ok()?).copied()
    }

    fn size(&self, index: u64) -> Option<u64> {
        self.term(index).filter(|_| index > 0).map(|_| 10)
    }
}

#[derive(Debug, Clone, Copy)]
enum Effect {
    Write(u64, u64),
    Append(u64, u64),
    Send(u64, Message),
}

#[derive(Debug, Default)]
struct Recorded(Vec<Effect>);

impl Effects for Recorded {
    fn persist(&mut self, _: TermVote) {}
    fn write(&mut self, index: u64, skip: u64) {
        self.0.push(Effect::Write(index, skip));
    }
    fn append(&mut self, index: u64, term: u64) {
        self.0.push(Effect::Append(index, term));
    }
    fn send(&mut self, to: u64, message: Message) {
        self.0.push(Effect::Send(to, message));
    }
    fn send_after_persist(&mut self, to: u64, message: Message) {
        self.0.push(Effect::Send(to, message));
    }
    fn commit(&mut self, _: u64) {}
    fn send_snapshot(&mut self, _: u64) {
        panic!("a snapshot asked without compaction");
    }
}

struct Flight {
    from: u64,
    to: u64,
    message: Message,
    entries: Vec<u64>,
}

struct Node {
    core: Core,
    log: Log,
}

/// Voters 1 to 3, whose state machines apply every committed entry.
struct Cluster {
    nodes: BTreeMap<u64, Node>,
    net: Vec<Flight>,
    /// Nodes cut off from every other, both ways.
    cut: BTreeSet<u64>,
}

impl Cluster {
    fn new() -> Self {
        let nodes = (1..=3)
            .map(|id| {
                let config = Config::new(id, &[1, 2, 3], 10, 20, 3, 4, 7).unwrap();
                let node = Node {
                    core: Core::new(config, TermVote::default(), 0),
                    log: Log::default(),
                };
                (id, node)
            })
            .collect();
        Self {
            nodes,
            net: Vec::new(),
            cut: BTreeSet::new(),
        }
    }

    fn node(&mut self, id: u64) -> &mut Node {
        self.nodes.get_mut(&id).unwrap()
    }

    fn apply(&mut self, id: u64, recorded: Recorded, incoming: &[u64]) {
        let mut appended = false;
        let mut flights = Vec::new();
        let node = self.nodes.get_mut(&id).unwrap();
        for effect in recorded.0 {
            match effect {
                Effect::Write(index, skip) => {
                    node.log.0.truncate(usize::try_from(index - 1).unwrap());
                    node.log
                        .0
                        .extend(incoming.iter().skip(usize::try_from(skip).unwrap()));
                }
                Effect::Append(index, term) => {
                    assert_eq!(index, node.log.last_index() + 1);
                    node.log.0.push(term);
                    appended = true;
                }
                Effect::Send(to, message) => {
                    let entries = match message {
                        Message::Append {
                            prev_index,
                            entries,
                            ..
                        } => node
                            .log
                            .0
                            .iter()
                            .skip(usize::try_from(prev_index).unwrap())
                            .take(usize::try_from(entries).unwrap())
                            .copied()
                            .collect(),
                        _ => Vec::new(),
                    };
                    flights.push(Flight {
                        from: id,
                        to,
                        message,
                        entries,
                    });
                }
            }
        }
        self.net.extend(flights);
        if appended {
            self.persisted(id);
        }
    }

    fn persisted(&mut self, id: u64) {
        let node = self.node(id);
        let mut recorded = Recorded::default();
        node.core
            .persisted(node.log.last_index(), &node.log, &mut recorded);
        node.core.replicate(&node.log, &mut recorded);
        self.apply(id, recorded, &[]);
    }

    /// Ticks every node and delivers everything in flight, `rounds` times.
    fn run(&mut self, rounds: u32) {
        for _ in 0..rounds {
            for id in 1..=3 {
                let node = self.node(id);
                let mut recorded = Recorded::default();
                node.core.tick(&node.log, &mut recorded);
                self.apply(id, recorded, &[]);
            }
            for _ in 0..10_000 {
                if self.net.is_empty() {
                    break;
                }
                let flight = self.net.remove(0);
                if self.cut.contains(&flight.from) || self.cut.contains(&flight.to) {
                    continue;
                }
                let node = self.node(flight.to);
                let mut recorded = Recorded::default();
                let stepped = node.core.step(
                    flight.from,
                    flight.message,
                    &flight.entries,
                    &node.log,
                    &mut recorded,
                );
                if stepped.is_ok() {
                    self.apply(flight.to, recorded, &flight.entries);
                }
            }
        }
    }

    fn leader(&self) -> u64 {
        self.nodes
            .iter()
            .filter(|(_, node)| node.core.role() == Role::Leader)
            .map(|(id, node)| (node.core.term_vote().term, *id))
            .max()
            .map(|(_, id)| id)
            .unwrap()
    }

    fn propose(&mut self, id: u64) {
        let node = self.node(id);
        let (index, term) = node.core.propose(10, &node.log).unwrap();
        assert_eq!(index, node.log.last_index() + 1);
        node.log.0.push(term);
        self.persisted(id);
    }

    /// The view node `id`'s product builds from its core; its state
    /// machine applies every committed entry.
    fn view(&self, id: u64) -> ClusterView {
        let core = &self.nodes[&id].core;
        let (role, leader) = match core.role() {
            Role::Leader => (ClusterRole::Leader, Some(core.id())),
            Role::Follower { leader } => (ClusterRole::Follower, leader),
            Role::Candidate => (ClusterRole::Candidate, None),
            Role::PreCandidate => (ClusterRole::PreCandidate, None),
        };
        let members = core
            .membership()
            .members()
            .map(|(member, voter)| MemberView::new(member, voter, core.matched(member)))
            .collect();
        ClusterView::new(
            (core.id(), role, core.term_vote().term, leader),
            (core.commit(), core.commit()),
            members,
        )
        .unwrap()
    }
}

/// A running Cluster, as each node reports it: one leader, the others
/// following it in its term at its commit; only the leader knows each
/// member's progress, and every member holds the commit.
#[test]
fn each_node_reports_its_role_term_commit_and_the_leaders_progress() {
    let mut cluster = Cluster::new();
    for _ in 0..200 {
        cluster.run(1);
        if cluster
            .nodes
            .values()
            .any(|node| node.core.role() == Role::Leader)
        {
            break;
        }
    }
    let leader = cluster.leader();
    for _ in 0..5 {
        cluster.propose(leader);
    }
    cluster.run(3);
    let led = cluster.view(leader);
    assert_eq!(led.role, ClusterRole::Leader);
    assert_eq!(led.leader, Some(leader));
    assert!(led.commit >= 6, "the no-op and five entries: {led:?}");
    assert_eq!(
        led.members
            .iter()
            .map(|member| member.id)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    for member in &led.members {
        assert!(member.voter);
        assert_eq!(led.lag(member), Some(0), "{led:?}");
    }
    for follower in (1..=3).filter(|id| *id != leader) {
        let view = cluster.view(follower);
        assert_eq!(view.role, ClusterRole::Follower);
        assert_eq!(
            (view.term, view.leader, view.commit),
            (led.term, Some(leader), led.commit)
        );
        assert!(
            view.members.iter().all(|member| member.matched.is_none()),
            "a follower knows no peer's progress: {view:?}"
        );
    }
}

/// A follower cut off while the leader commits lags by what it misses;
/// the lag alert fires after the declared views, and clears once the
/// follower is back and caught up.
#[test]
fn a_cut_follower_fires_the_lag_alert_and_clears_it_on_catching_up() {
    let mut cluster = Cluster::new();
    for _ in 0..200 {
        cluster.run(1);
        if cluster
            .nodes
            .values()
            .any(|node| node.core.role() == Role::Leader)
        {
            break;
        }
    }
    let leader = cluster.leader();
    cluster.run(2);
    let lost = (1..=3).find(|id| *id != leader).unwrap();
    cluster.cut.insert(lost);
    let rules = AlertRules::default()
        .with_cluster_lag_entries(4)
        .with_lag_refreshes(2);
    let mut watch = ClusterWatch::default();
    let mut now = 0;
    for _ in 0..8 {
        cluster.propose(leader);
        // A short run: no election timeout passes on the leader's side.
        cluster.run(1);
        now += 1;
        watch.update(&rules, Some(cluster.view(leader)), now);
    }
    let view = cluster.view(leader);
    let lost_member = view
        .members
        .iter()
        .find(|member| member.id == lost)
        .unwrap();
    let lag = view.lag(lost_member).unwrap();
    assert!(lag >= 8, "it missed every entry: {view:?}");
    let firing = watch.firing();
    assert_eq!(firing.len(), 1, "{firing:?}");
    assert_eq!(
        (firing[0].kind, firing[0].participant, firing[0].value),
        (AlertKind::ClusterLag, lost, lag)
    );
    cluster.cut.clear();
    cluster.run(4);
    now += 1;
    watch.update(&rules, Some(cluster.view(leader)), now);
    assert!(watch.firing().is_empty(), "{:?}", cluster.view(leader));
}
