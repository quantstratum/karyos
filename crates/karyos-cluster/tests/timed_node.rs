// SPDX-License-Identifier: Apache-2.0

//! A node on a host's two clocks (ADR-0152 section 4; karyos#1723): three
//! shipped nodes on the custom core, over real logs, driven in
//! nanoseconds. Each server's monotonic clock has its own origin, and its
//! event time its own error.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::consensus::{
    ConfigError as CoreConfigError, LAN_DEDICATED, LAN_SHARED, SAME_HOST, TimeoutProfile,
};
use karyos_cluster::custom::{Custom, StartError};
use karyos_cluster::driver::{ConsensusCore, Limits, NodeId};
use karyos_cluster::node::{
    Answer, ClusterNode, Delivery, NodeError, Outbox, TimedConfig, TimedMessage, TimedNode,
};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context};
use karyos_cluster::timed::{ClockError, ClockSample};
use karyos_cluster::{DedupConfig, Request};

const CLIENT: NodeId = 9;
const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;
/// An event time of today's size, in nanoseconds.
const EPOCH: u64 = 1_800_000_000 * SECOND;
/// Each server's monotonic origin: they have nothing in common.
const ORIGINS: [u64; 3] = [17, 3_600 * SECOND + 400_001, 9 * SECOND + 999_999];

fn geometry() -> Geometry {
    Geometry::new(1 << 20, 1 << 24).unwrap()
}

/// Records the log time of every command and firing. A command of eight
/// bytes schedules timer 1 for that log time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Journal {
    commands: Vec<u64>,
    fired: Vec<u64>,
}

impl ClusteredService for Journal {
    fn on_command(
        &mut self,
        context: &mut Context<'_>,
        _: u64,
        command: &[u8],
        _: &mut [u8],
    ) -> Option<usize> {
        self.commands.push(context.log_time());
        if let Ok(deadline) = <[u8; 8]>::try_from(command) {
            context.schedule(1, u64::from_le_bytes(deadline)).unwrap();
        }
        Some(0)
    }

    fn on_timer(&mut self, context: &mut Context<'_>, _: u64) {
        self.fired.push(context.log_time());
    }

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

/// A node under test, or one on the harness's one clock.
enum Node {
    Timed(TimedNode<Journal, StdDisk>),
    Harness(ClusterNode<Custom, Journal, StdDisk>),
}

impl Node {
    fn read(&self) -> &ClusterNode<Custom, Journal, StdDisk> {
        match self {
            Self::Timed(node) => node.node(),
            Self::Harness(node) => node,
        }
    }

    fn deliver(&mut self, from: NodeId, message: TimedMessage, out: &mut Outbox<TimedMessage>) {
        match self {
            Self::Timed(node) => node.deliver(from, message, out),
            Self::Harness(node) => node.deliver(from, message, out),
        }
    }
}

/// A directory of its own, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "karyos-timed-node-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        Self(root)
    }

    fn server(&self, id: NodeId) -> PathBuf {
        let dir = self.0.join(id.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(profile: TimeoutProfile) -> TimedConfig {
    TimedConfig {
        profile,
        limits: Limits::W2,
        container: ContainerConfig::default().with_dedup(DedupConfig::default().with_sessions(4)),
    }
}

fn create(
    root: &Root,
    id: NodeId,
    config: &TimedConfig,
) -> Result<TimedNode<Journal, StdDisk>, NodeError> {
    TimedNode::create(
        id,
        vec![0, 1, 2],
        (StdDisk, &root.server(id)),
        geometry(),
        Journal::default(),
        config,
    )
}

/// When the messages of a step travel.
#[derive(Debug, Clone, Copy)]
enum Order {
    AfterAllTick,
    AfterEachTick,
}

struct Cluster {
    root: Root,
    nodes: Vec<Node>,
    order: Order,
    monotonic: [u64; 3],
    event: [u64; 3],
    queue: VecDeque<(NodeId, NodeId, TimedMessage)>,
    received: Vec<TimedMessage>,
    down: Option<NodeId>,
    leader_changes: u32,
    last_leader: Option<NodeId>,
    sequence: u64,
}

impl Cluster {
    fn new(config: &TimedConfig, order: Order) -> Self {
        let root = Root::new();
        let nodes = (0..3)
            .map(|id| Node::Timed(create(&root, id, config).unwrap().with_guards()))
            .collect();
        Self::of(root, nodes, order)
    }

    fn of(root: Root, nodes: Vec<Node>, order: Order) -> Self {
        Self {
            root,
            nodes,
            order,
            monotonic: ORIGINS,
            event: [EPOCH; 3],
            queue: VecDeque::new(),
            received: Vec::new(),
            down: None,
            leader_changes: 0,
            last_leader: None,
            sequence: 0,
        }
    }

    fn read(&self, id: NodeId) -> &ClusterNode<Custom, Journal, StdDisk> {
        self.nodes[id as usize].read()
    }

    fn service(&self, id: NodeId) -> &Journal {
        self.read(id).container().service()
    }

    fn leader(&self) -> Option<NodeId> {
        (0..3).find(|&id| {
            Some(id) != self.down && self.read(id).core().is_some_and(ConsensusCore::leads)
        })
    }

    fn send(&mut self, from: NodeId, out: Outbox<TimedMessage>) {
        self.queue
            .extend(out.into_iter().map(|(to, message)| (from, to, message)));
    }

    fn pump(&mut self) {
        while let Some((from, to, message)) = self.queue.pop_front() {
            if to == CLIENT {
                self.received.push(message);
            } else if self.down != Some(from) && self.down != Some(to) {
                self.deliver(from, to, message);
            }
        }
    }

    fn deliver(&mut self, from: NodeId, to: NodeId, message: TimedMessage) {
        let mut out = Vec::new();
        self.nodes[to as usize].deliver(from, message, &mut out);
        self.send(to, out);
    }

    /// Server `id` reads its clocks as they stand.
    fn sample(&mut self, id: NodeId) {
        let at = id as usize;
        let sample = ClockSample {
            monotonic_ns: self.monotonic[at],
            event_time_ns: self.event[at],
        };
        let mut out = Vec::new();
        match &mut self.nodes[at] {
            Node::Timed(node) => node.tick(sample, &mut out),
            // One clock: the nanoseconds of the monotonic one.
            Node::Harness(node) => node.tick(sample.monotonic_ns, &mut out),
        }
        self.send(id, out);
    }

    /// `ns` pass on every clock, in one step.
    fn step(&mut self, ns: u64) {
        for id in 0..3 {
            self.monotonic[id as usize] += ns;
            self.event[id as usize] += ns;
            if Some(id) == self.down {
                continue;
            }
            self.sample(id);
            if matches!(self.order, Order::AfterEachTick) {
                self.pump();
            }
        }
        self.pump();
        let leader = self.leader();
        if leader.is_some() && leader != self.last_leader {
            self.leader_changes += 1;
            self.last_leader = leader;
        }
    }

    fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.step(MS);
        }
    }

    /// Runs until a server leads, then lets its first entries commit.
    fn elect(&mut self) -> NodeId {
        for _ in 0..2_000 {
            if self.leader().is_some() {
                self.run(40);
                return self.leader().unwrap();
            }
            self.step(MS);
        }
        panic!("no server leads");
    }

    fn register(&mut self) -> (NodeId, u64) {
        let leader = self.elect();
        self.deliver(CLIENT, leader, Delivery::Register);
        self.run(40);
        self.sequence = 0;
        match self.received.pop() {
            Some(Delivery::Registered { epoch }) => (leader, epoch),
            other => panic!("not registered: {other:?}"),
        }
    }

    /// A command to `leader` between two samples, committed by messages
    /// alone.
    fn command(&mut self, leader: NodeId, epoch: u64, command: &[u8]) -> Answer {
        let request = Request::new(u64::from(CLIENT), epoch, self.sequence, self.sequence);
        self.sequence += 1;
        let command = command.to_vec();
        self.deliver(CLIENT, leader, Delivery::Request { request, command });
        self.pump();
        match self.received.pop() {
            Some(Delivery::Answer { answer, .. }) => answer,
            other => panic!("not an answer: {other:?}"),
        }
    }
}

const APPLIED: Answer = Answer::Applied(Vec::new());

/// Steps of 1 ms: one leader, and its entries commit, in both orders and
/// under each profile.
#[test]
fn three_nodes_in_nanoseconds_elect_one_leader_and_commit() {
    for profile in [SAME_HOST, LAN_DEDICATED, LAN_SHARED] {
        for order in [Order::AfterAllTick, Order::AfterEachTick] {
            let mut cluster = Cluster::new(&config(profile), order);
            cluster.run(600);
            assert_eq!(cluster.leader_changes, 1, "{} {order:?}", profile.name);
            let (leader, epoch) = cluster.register();
            assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
            cluster.run(40);
            for id in 0..3 {
                assert_eq!(cluster.service(id).commands.len(), 1);
                assert_eq!(cluster.service(id), cluster.service(leader));
            }
            // The stamp is the last sample's event time.
            assert_eq!(cluster.service(0).commands, [EPOCH + 680 * MS]);
        }
    }
}

/// The control: the same numbers on the harness's one clock commit
/// nothing, in more time than the two clocks need. Few steps, since each
/// one runs 64 ticks and writes a term.
#[test]
fn the_same_steps_on_one_clock_commit_nothing() {
    for order in [Order::AfterAllTick, Order::AfterEachTick] {
        let root = Root::new();
        let nodes = (0..3)
            .map(|id| {
                Node::Harness(
                    ClusterNode::new(
                        id,
                        vec![0, 1, 2],
                        (StdDisk, &root.server(id)),
                        geometry(),
                        Journal::default(),
                        config(SAME_HOST).container,
                    )
                    .unwrap(),
                )
            })
            .collect();
        let mut cluster = Cluster::of(root, nodes, order);
        cluster.run(100);
        for id in 0..3 {
            assert_eq!(cluster.read(id).container().applied(), None, "{order:?}");
        }
    }
}

/// Steps of 100 us and steps with a part of a tick work as well.
#[test]
fn steps_shorter_than_a_tick_and_uneven_ones_elect_a_leader() {
    for step in [100_000, 1_300_000] {
        let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
        let mut elapsed = 0;
        while elapsed < 100 * MS {
            cluster.step(step);
            elapsed += step;
        }
        assert_eq!(cluster.leader_changes, 1, "steps of {step} ns");
        assert!(cluster.read(0).container().applied().is_some());
    }
}

/// What the core or the clock refuses is said before anything is written.
#[test]
fn a_refused_profile_membership_or_limit_writes_nothing() {
    let root = Root::new();
    let refused = |config: &TimedConfig, peers: Vec<NodeId>| {
        let dir = root.server(0);
        let error = TimedNode::create(
            0,
            peers,
            (StdDisk, &dir),
            geometry(),
            Journal::default(),
            config,
        )
        .err()
        .unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{error}");
        error
    };
    let with = |change: fn(&mut TimedConfig)| {
        let mut config = config(SAME_HOST);
        change(&mut config);
        config
    };
    assert!(matches!(
        refused(&with(|config| config.profile.tick_us = 0), vec![0, 1, 2]),
        NodeError::Clock(ClockError::Tick(0))
    ));
    assert!(matches!(
        refused(&with(|config| config.profile.heartbeat = 16), vec![0, 1, 2]),
        NodeError::Core(StartError::Config(CoreConfigError::Timeouts))
    ));
    assert!(matches!(
        refused(&with(|_| {}), vec![0, 1]),
        NodeError::Core(StartError::Config(CoreConfigError::VoterCount(2)))
    ));
    assert!(matches!(
        refused(&with(|config| config.limits.queue = 0), vec![0, 1, 2]),
        NodeError::Core(_)
    ));
}

/// Every byte of a server's directory.
fn bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .flat_map(|path| {
            if path.is_dir() {
                bytes(&path)
            } else {
                vec![(path.clone(), std::fs::read(&path).unwrap())]
            }
        })
        .collect();
    files.sort();
    files
}

/// A committed tail waits one second of the monotonic clock for its seal,
/// not the harness's 64 units.
#[test]
fn an_idle_log_is_sealed_after_a_second() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    // No renewal, so nothing else is written.
    for id in 0..3 {
        let dir = cluster.root.server(id);
        std::fs::remove_dir_all(&dir).unwrap();
        cluster.nodes[id as usize] =
            Node::Timed(create(&cluster.root, id, &config(SAME_HOST)).unwrap());
    }
    let _ = cluster.register();
    let dir = cluster.root.server(0);
    let before = bytes(&dir);
    cluster.run(900);
    assert!(before == bytes(&dir), "sealed too early");
    cluster.run(140);
    assert!(before != bytes(&dir), "not sealed");
}
