// SPDX-License-Identifier: Apache-2.0

//! A request whose log entry the container refuses as it applies is
//! answered with that refusal (ADR-0122, decisions 3 and 6; karyos#1722),
//! by three shipped nodes on the custom core, over real logs. The refusal
//! is about one entry, so each entry a server proposed has its own waiter:
//! an earlier leader's entry of the same request answers nobody, and a
//! request sent twice is answered twice.
//!
//! A server whose container stopped leaves the cluster to those that can apply
//! (karyos#1748).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::{
    Change, ConsensusCore, LogView, NodeId, Persisted, Ready, Refused, RunSeed, Unsupported,
};
use karyos_cluster::node::{Answer, ClusterNode, Delivery, Storage};
use karyos_cluster::service::{
    Activation, ActiveVersion, ApplyError, ClusteredService, ContainerConfig, Context,
    CoordinatedStop, CoreRefusal, Envelope, SessionBounds,
};
use karyos_cluster::{Entry, HardState, RaftLog, Request};

type Message = Delivery<<Custom as ConsensusCore>::Message>;
type Node<C> = ClusterNode<C, Locking, StdDisk>;

const CLIENT: NodeId = 9;
/// Raises the version [`WORK`] needs above the active one.
const LOCK: &[u8] = b"lock";
/// Lowers it again.
const UNLOCK: &[u8] = b"unlock";
const WORK: &[u8] = b"work";

const INACTIVE: Answer = Answer::Refused(CoreRefusal::VersionInactive {
    active: ActiveVersion::INITIAL,
});
const PAST_STOP: Answer = Answer::Refused(CoreRefusal::PastStop);

/// A service whose log decides which version [`WORK`] needs, so a command
/// its leader admits can be refused, on every replica, once the entries
/// before it have applied.
#[derive(Debug, Clone, Default)]
struct Locking {
    locked: bool,
    worked: u32,
    /// It runs version 3 too.
    newer: bool,
}

impl ClusteredService for Locking {
    fn on_command(
        &mut self,
        _: &mut Context<'_>,
        _: u64,
        command: &[u8],
        _: &mut [u8],
    ) -> Option<usize> {
        match command {
            LOCK => self.locked = true,
            UNLOCK => self.locked = false,
            _ => self.worked += 1,
        }
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn required_version(&self, command: &[u8]) -> Option<u32> {
        Some(if command == WORK && self.locked { 2 } else { 1 })
    }

    fn supported_version(&self) -> u32 {
        if self.newer { 3 } else { 2 }
    }
}

/// Three nodes and the messages between them, delivered in order.
struct Cluster<C: ConsensusCore = Custom> {
    root: PathBuf,
    nodes: Vec<Node<C>>,
    now: u64,
    queue: VecDeque<(NodeId, NodeId, Message)>,
    /// What reached the client, in order.
    received: Vec<Message>,
    cut: Option<NodeId>,
}

impl<C: ConsensusCore> Drop for Cluster<C> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Cluster {
    /// Three nodes whose logs hold `payloads`, all of term 1, the first
    /// `committed` of them known to be committed.
    fn over(payloads: &[Vec<u8>], committed: u64) -> Self {
        Self::of([false; 3], payloads, committed)
    }
}

impl<C: ConsensusCore<Message = <Custom as ConsensusCore>::Message>> Cluster<C> {
    /// As [`Cluster::over`], with the servers that are `newer`.
    fn of(newer: [bool; 3], payloads: &[Vec<u8>], committed: u64) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "karyos-applied-refusal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let geometry = Geometry::new(1 << 20, 1 << 24).unwrap();
        let entries: Vec<Entry> = (1..)
            .zip(payloads)
            .map(|(index, payload)| Entry {
                index,
                term: 1,
                event_time: 0,
                payload: payload.clone(),
            })
            .collect();
        let nodes = (0..3)
            .zip(newer)
            .map(|(id, newer)| {
                let dir = root.join(id.to_string());
                std::fs::create_dir_all(&dir).unwrap();
                let mut log = RaftLog::create(StdDisk, &dir, geometry, 1).unwrap();
                if !entries.is_empty() {
                    log.append(&entries).unwrap();
                    log.sync().unwrap();
                    log.save_hard_state(HardState {
                        current_term: 1,
                        voted_for: None,
                        commit: (committed > 0).then_some(committed),
                    })
                    .unwrap();
                }
                log.close().unwrap();
                Node::<C>::open(
                    id,
                    vec![0, 1, 2],
                    (StdDisk, &dir),
                    geometry,
                    Locking {
                        newer,
                        ..Locking::default()
                    },
                    ContainerConfig::default(),
                    Storage::default(),
                )
                .unwrap()
            })
            .collect();
        Self {
            root,
            nodes,
            now: 0,
            queue: VecDeque::new(),
            received: Vec::new(),
            cut: None,
        }
    }

    fn node(&self, id: NodeId) -> &Node<C> {
        &self.nodes[id as usize]
    }

    fn leader(&self) -> Option<NodeId> {
        (0..3)
            .filter(|&id| Some(id) != self.cut)
            .find(|&id| self.node(id).core().unwrap().leads())
    }

    /// `message` from `from` reaches `to` now; what it answers waits.
    fn deliver(&mut self, from: NodeId, to: NodeId, message: Message) {
        let mut out = Vec::new();
        self.nodes[to as usize].deliver(from, message, &mut out);
        self.queue
            .extend(out.into_iter().map(|(next, message)| (to, next, message)));
    }

    /// The next message waiting is delivered; false when none is.
    fn pump(&mut self) -> bool {
        let Some((from, to, message)) = self.queue.pop_front() else {
            return false;
        };
        if to == CLIENT {
            self.received.push(message);
        } else if self.cut != Some(from) && self.cut != Some(to) {
            self.deliver(from, to, message);
        }
        true
    }

    fn tick(&mut self) {
        self.now += 1;
        for id in 0..3 {
            let mut out = Vec::new();
            self.nodes[id as usize].tick(self.now, &mut out);
            self.queue
                .extend(out.into_iter().map(|(to, message)| (id, to, message)));
        }
    }

    fn run(&mut self, steps: u32) {
        for _ in 0..steps {
            self.tick();
            while self.pump() {}
        }
    }

    /// Runs until `done`, checked before every message; the others wait.
    fn until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..400 {
            loop {
                if done(self) {
                    return;
                }
                if !self.pump() {
                    break;
                }
            }
            self.tick();
        }
        panic!("the cluster did not get there");
    }

    /// Runs until a node leads, before it hears of any acknowledgement.
    fn elect(&mut self) -> NodeId {
        self.until(|cluster| cluster.leader().is_some());
        self.leader().unwrap()
    }

    /// A session for the client on the leader, and its epoch.
    fn register(&mut self) -> (NodeId, u64) {
        let leader = self.elect();
        self.deliver(CLIENT, leader, Delivery::Register);
        self.run(20);
        match self.received.pop() {
            Some(Delivery::Registered { epoch }) => (leader, epoch),
            other => panic!("not registered: {other:?}"),
        }
    }

    fn answers(&self) -> Vec<(u64, Answer)> {
        self.received
            .iter()
            .map(|message| match message {
                Delivery::Answer { request, answer } => (request.sequence, answer.clone()),
                other => panic!("not an answer: {other:?}"),
            })
            .collect()
    }

    /// Cuts `leader` off until another leads, then heals: the old leader
    /// answers unknown what it still holds.
    fn depose(&mut self, leader: NodeId) {
        self.cut = Some(leader);
        self.run(200);
        assert!(self.leader().is_some());
        self.cut = None;
        self.run(100);
        assert!(!self.node(leader).core().unwrap().leads());
    }

    fn assert_worked(&self, times: u32) {
        for node in &self.nodes {
            assert_eq!(node.halted(), None);
            assert_eq!(node.container().service().worked, times);
            assert_eq!(node.pending_requests(), 0);
        }
    }
}

fn request(epoch: u64, sequence: u64, command: &[u8]) -> Message {
    Delivery::Request {
        request: Request::new(u64::from(CLIENT), epoch, sequence, 0),
        command: command.to_vec(),
    }
}

fn logged(epoch: u64, sequence: u64, command: &[u8]) -> Vec<u8> {
    Envelope::Request {
        request: Request::new(u64::from(CLIENT), epoch, sequence, 0),
        command,
    }
    .to_vec()
    .unwrap()
}

fn stop() -> Vec<u8> {
    CoordinatedStop::new(0, 2).to_vec().unwrap()
}

fn bounds() -> Vec<u8> {
    SessionBounds::new(ContainerConfig::default().dedup)
        .to_vec()
        .unwrap()
}

/// A leader that has not applied the stop its log holds takes a request:
/// the entry is refused as it applies, the client is told so once, and the
/// server has nothing left to call unknown when it stops leading.
#[test]
fn a_request_past_a_stop_is_answered_refused() {
    let mut cluster = Cluster::over(&[stop()], 0);
    let leader = cluster.elect();
    assert_eq!(cluster.node(leader).container().applied(), None);
    cluster.deliver(CLIENT, leader, request(1, 0, WORK));
    assert_eq!(cluster.node(leader).pending_requests(), 1);
    cluster.run(50);
    assert_eq!(cluster.answers(), vec![(0, PAST_STOP)]);
    cluster.assert_worked(0);
    cluster.depose(leader);
    assert_eq!(cluster.answers(), vec![(0, PAST_STOP)]);
}

/// The same, taken by a follower: the refusal comes back through it.
#[test]
fn a_forwarded_request_is_answered_refused() {
    let mut cluster = Cluster::over(&[stop()], 0);
    let leader = cluster.elect();
    let follower = (leader + 1) % 3;
    // The client tries until the follower has heard of its leader; the
    // follower's acknowledgement then waits, so the leader has not applied
    // the stop.
    let forward = loop {
        let mut out = Vec::new();
        cluster.nodes[follower as usize].deliver(CLIENT, request(1, 0, WORK), &mut out);
        let forward = out
            .into_iter()
            .find(|(_, message)| matches!(message, Delivery::Forward { .. }));
        if let Some((to, forward)) = forward {
            assert_eq!(to, leader);
            break forward;
        }
        // Appends go out at the leader's next tick.
        if !cluster.pump() {
            cluster.tick();
        }
        assert!(cluster.now < 100, "the follower heard of no leader");
    };
    assert_eq!(cluster.node(leader).container().applied(), None);
    cluster.deliver(follower, leader, forward);
    assert_eq!(cluster.node(leader).pending_requests(), 1);
    cluster.run(50);
    assert_eq!(cluster.answers(), vec![(0, PAST_STOP)]);
    cluster.assert_worked(0);
}

/// A registration past the stop is answered too.
#[test]
fn a_registration_past_a_stop_is_answered_refused() {
    let mut cluster = Cluster::over(&[bounds(), stop()], 1);
    let leader = cluster.elect();
    cluster.until(|cluster| cluster.node(leader).container().applied() == Some(1));
    cluster.deliver(CLIENT, leader, Delivery::Register);
    cluster.run(50);
    assert_eq!(cluster.received, vec![Delivery::RegisterRefused]);
    cluster.depose(leader);
    assert_eq!(cluster.received, vec![Delivery::RegisterRefused]);
}

/// A command the active version cannot run once the entry before it has
/// applied: the answer carries the active version, which the log fixes.
#[test]
fn a_command_the_active_version_cannot_run_is_answered_refused() {
    let mut cluster = Cluster::over(&[], 0);
    let (leader, epoch) = cluster.register();
    cluster.deliver(CLIENT, leader, request(epoch, 0, LOCK));
    cluster.deliver(CLIENT, leader, request(epoch, 1, WORK));
    cluster.run(20);
    assert_eq!(
        cluster.answers(),
        vec![(0, Answer::Applied(Vec::new())), (1, INACTIVE)]
    );
    cluster.assert_worked(0);
}

/// One request sent twice, its first entry refused and its second applied:
/// the client gets the refusal, then the success, and it ran once.
#[test]
fn a_request_refused_once_and_applied_once_gets_both_answers() {
    let mut cluster = Cluster::over(&[], 0);
    let (leader, epoch) = cluster.register();
    for (sequence, command) in [(0, LOCK), (1, WORK), (2, UNLOCK), (1, WORK)] {
        cluster.deliver(CLIENT, leader, request(epoch, sequence, command));
    }
    assert_eq!(cluster.node(leader).pending_requests(), 4);
    cluster.run(20);
    let applied = Answer::Applied(Vec::new());
    assert_eq!(
        cluster.answers(),
        vec![
            (0, applied.clone()),
            (1, INACTIVE),
            (2, applied.clone()),
            (1, applied)
        ]
    );
    cluster.assert_worked(1);
}

/// An earlier leader left an entry of the request that is refused: it is
/// not the entry the client waits for here, which applies.
#[test]
fn an_earlier_leaders_refused_entry_answers_nobody() {
    let epoch = 2;
    let register = Envelope::Register {
        client: u64::from(CLIENT),
    };
    let mut cluster = Cluster::over(
        &[
            bounds(),
            register.to_vec().unwrap(),
            logged(epoch, 0, LOCK),
            logged(epoch, 1, WORK),
            logged(epoch, 2, UNLOCK),
        ],
        0,
    );
    let leader = cluster.elect();
    assert_eq!(cluster.node(leader).container().applied(), None);
    cluster.deliver(CLIENT, leader, request(epoch, 1, WORK));
    cluster.run(50);
    assert_eq!(cluster.answers(), vec![(1, Answer::Applied(Vec::new()))]);
    cluster.assert_worked(1);
}

/// Service version 3, which this binary does not run, from the entry
/// after its own: the leader's first, so its container stops there.
fn unsupported() -> Vec<u8> {
    Activation::new(ActiveVersion::new(3, 1), 1, &[])
        .to_vec()
        .unwrap()
}

/// A leader whose container stopped answers the request it took unknown,
/// once, and takes no more, however often the client tries: none of them
/// is logged, and none waits.
#[test]
fn a_leader_whose_container_stopped_takes_no_more() {
    let register = Envelope::Register {
        client: u64::from(CLIENT),
    };
    let mut cluster = Cluster::over(&[bounds(), register.to_vec().unwrap(), unsupported()], 0);
    let leader = cluster.elect();
    cluster.deliver(CLIENT, leader, request(2, 0, WORK));
    cluster.deliver(CLIENT, leader, request(2, 0, WORK));
    assert_eq!(cluster.node(leader).pending_requests(), 2);
    cluster.run(50);
    assert!(cluster.node(leader).halted().is_some());
    assert_eq!(
        cluster.answers(),
        vec![(0, Answer::Unknown), (0, Answer::Unknown)]
    );
    cluster.received.clear();
    // The others stop at the same entry, so in the end nobody leads
    // (karyos#1748).
    cluster.run(1000);
    let last = cluster.node(leader).core().unwrap().received();
    let follower = (leader + 1) % 3;
    for _ in 0..1000 {
        for message in [request(2, 0, WORK), Delivery::Register] {
            cluster.deliver(CLIENT, leader, message.clone());
            cluster.deliver(CLIENT, follower, message);
            assert_eq!(cluster.node(leader).pending_requests(), 0);
        }
        cluster.deliver(CLIENT, leader, Delivery::Change(Change::AddLearner(3)));
        cluster.run(1);
        assert_eq!(cluster.leader(), None);
    }
    assert_eq!(
        cluster.received,
        vec![Delivery::NotLeader { leader: None }; 4000]
    );
    assert_eq!(cluster.node(leader).core().unwrap().received(), last);
}

/// A registration held for bounds that will never apply is answered too.
#[test]
fn a_leader_whose_container_stopped_answers_the_registrations_it_held() {
    let mut cluster = Cluster::over(&[unsupported()], 0);
    let leader = cluster.elect();
    cluster.deliver(CLIENT, leader, Delivery::Register);
    assert_eq!(cluster.node(leader).held_registrations(), 1);
    cluster.run(50);
    assert!(cluster.node(leader).halted().is_some());
    assert_eq!(cluster.node(leader).held_registrations(), 0);
    assert_eq!(cluster.received, vec![Delivery::NotLeader { leader: None }]);
}

/// The log of a session, epoch 2, and an activation of version 3 at the first
/// entry of the next leader.
fn activated() -> Vec<Vec<u8>> {
    let register = Envelope::Register {
        client: u64::from(CLIENT),
    };
    vec![bounds(), register.to_vec().unwrap(), unsupported()]
}

/// The longest election timeout of the harness's cores, in ticks, with room.
const ELECTION: u32 = 40;

impl<C: ConsensusCore<Message = <Custom as ConsensusCore>::Message>> Cluster<C> {
    /// A cluster over [`activated`] in which server 0 leads first, and nobody
    /// has applied the activation. The seed of the timeouts decides who leads.
    fn led_by_the_first(newer: [bool; 3]) -> Self {
        for seed in 1..100 {
            let _seed = RunSeed::set(seed);
            let mut cluster = Self::of(newer, &activated(), 0);
            if cluster.elect() == 0 {
                assert_eq!(cluster.node(0).halted(), None);
                return cluster;
            }
        }
        panic!("server 0 never leads first");
    }

    /// Runs `ticks` in which server 0 never leads.
    fn run_without_the_first(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.run(1);
            assert!(!self.node(0).core().unwrap().leads());
        }
    }
}

/// One of three servers does not support the version, and leads as the
/// activation applies. Another leads soon and a client is served, also through
/// the stopped one, which never leads again: not when the new leader is cut off
/// either, though its vote is then needed.
#[test]
fn another_server_leads_when_the_leaders_container_stops() {
    let mut cluster = Cluster::<Custom>::led_by_the_first([false, true, true]);
    cluster.until(|cluster| cluster.node(0).halted().is_some());
    cluster.run(3 * ELECTION);
    let second = cluster.leader().unwrap();
    assert_ne!(second, 0);
    cluster.deliver(CLIENT, second, request(2, 0, WORK));
    cluster.deliver(CLIENT, 0, request(2, 1, WORK));
    cluster.run_without_the_first(20);
    let mut answers = cluster.answers();
    answers.sort_by_key(|(sequence, _)| *sequence);
    let applied = Answer::Applied(Vec::new());
    assert_eq!(answers, [(0, applied.clone()), (1, applied.clone())]);

    cluster.received.clear();
    cluster.cut = Some(second);
    cluster.run_without_the_first(4 * ELECTION);
    let third = cluster.leader().unwrap();
    assert_eq!(third, 3 - second);
    cluster.deliver(CLIENT, third, request(2, 2, WORK));
    cluster.run_without_the_first(20);
    assert_eq!(cluster.answers(), [(2, applied)]);
    // It stores what it does not apply.
    let last = cluster.node(third).core().unwrap().committed();
    assert_eq!(cluster.node(0).core().unwrap().committed(), last);
    assert!(cluster.node(0).container().applied() < last);

    cluster.cut = None;
    cluster.run_without_the_first(4 * ELECTION);
    for id in [1, 2] {
        assert_eq!(cluster.node(id).container().service().worked, 3);
    }
}

/// With all three stopped nobody leads, and each says why and where.
#[test]
fn nobody_leads_when_every_container_stopped() {
    let mut cluster = Cluster::<Custom>::led_by_the_first([false; 3]);
    cluster.run(30 * ELECTION);
    for _ in 0..500 {
        cluster.run(1);
        assert_eq!(cluster.leader(), None);
    }
    for node in &cluster.nodes {
        assert!(matches!(
            node.halted(),
            Some(ApplyError::VersionUnsupported { .. })
        ));
        assert_eq!(node.container().applied(), Some(3));
    }
}

/// The custom core without [`ConsensusCore::withdraw`].
struct Keeps(Custom);

impl ConsensusCore for Keeps {
    type Message = <Custom as ConsensusCore>::Message;

    fn recover(id: NodeId, peers: &[NodeId], log: &mut LogView<'_>) -> Self {
        Self(Custom::recover(id, peers, log))
    }
    fn propose(&mut self, command: Vec<u8>, log: &mut LogView<'_>) -> Result<(), Refused> {
        self.0.propose(command, log)
    }
    fn step(&mut self, from: NodeId, message: Self::Message, log: &mut LogView<'_>) {
        self.0.step(from, message, log);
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
}

/// A core that cannot give its leadership up keeps it, as before: it takes
/// nothing, and its status shows the stop.
#[test]
fn a_core_that_cannot_withdraw_goes_on_leading() {
    let mut cluster = Cluster::<Keeps>::led_by_the_first([false, true, true]);
    cluster.until(|cluster| cluster.node(0).halted().is_some());
    for _ in 0..500 {
        cluster.run(1);
        assert_eq!(cluster.leader(), Some(0));
    }
    let log = &mut RaftLog::create(
        StdDisk,
        &cluster.root,
        Geometry::new(1 << 20, 1 << 24).unwrap(),
        1,
    )
    .unwrap();
    let mut core = Keeps::recover(0, &[0, 1, 2], &mut LogView::new(log));
    assert_eq!(core.withdraw(), Err(Unsupported));
    cluster.deliver(CLIENT, 0, request(2, 0, WORK));
    cluster.deliver(CLIENT, 1, request(2, 0, WORK));
    cluster.run(50);
    assert_eq!(
        cluster.received,
        vec![Delivery::NotLeader { leader: None }; 2]
    );
}
