// SPDX-License-Identifier: Apache-2.0

//! A node on a host's two clocks (karyos#1723): three
//! shipped nodes on the custom core, over real logs, driven in
//! nanoseconds. Each server's monotonic clock has its own origin, and its
//! event time its own error. What a leader takes while it is behind is in
//! `backlog`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

mod backlog;
mod outcomes;
mod room;

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::backlog::BacklogLimits;
use crate::consensus::{
    ConfigError as CoreConfigError, LAN_DEDICATED, LAN_SHARED, SAME_HOST, TimeoutProfile,
};
use crate::custom::{Custom, StartError};
use crate::driver::{ConsensusCore, Limit, Limits, LogView, NodeId, Refused};
use crate::guards::Lease;
use crate::node::{
    APPLY_BYTES, APPLY_ENTRIES, Answer, ApplyBudget, ClusterNode, Delivery, NodeError, Outbox,
    Proposer, Storage, TimedConfig, TimedMessage, TimedNode,
};
use crate::peer_codec::{LARGEST_FRAME, LEAST_LARGEST_FRAME, MAX_ENTRY_PAYLOAD};
use crate::service::{ClusteredService, ContainerConfig, Context, CoreRefused, Envelope};
use crate::service::{Propose, ServiceSnapshot};
use crate::snapshot::SnapshotConfig;
use crate::timed::{ClockError, ClockSample, TimedCore};
use crate::{DedupConfig, Entry, HardState, RaftLog, Request};
use karyos_archive::disk::{Disk, EntryKind, StdDisk};
use karyos_archive::segment::Geometry;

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

/// Records the log time of every command and firing, and the timer of each
/// firing. A command of eight bytes schedules timer 1 for that log time. One
/// of sixteen bytes has the timer too, and cancels it for a time of 0. A
/// timer from `AGAIN` on schedules itself again when it fires, for a time
/// that is long past.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Journal {
    commands: Vec<u64>,
    fired: Vec<u64>,
    timers: Vec<u64>,
}

const AGAIN: u64 = 1 << 32;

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
        } else if command.len() == 16 {
            let part = |at: usize| u64::from_le_bytes(command[at..at + 8].try_into().unwrap());
            match (part(0), part(8)) {
                // It may have fired.
                (timer, 0) => {
                    let _ = context.cancel(timer);
                }
                (timer, deadline) => context.schedule(timer, deadline).unwrap(),
            }
        }
        Some(0)
    }

    fn on_timer(&mut self, context: &mut Context<'_>, timer: u64) {
        self.fired.push(context.log_time());
        self.timers.push(timer);
        if timer >= AGAIN {
            context.schedule(timer, 1).unwrap();
        }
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

    fn timed(&mut self) -> &mut TimedNode<Journal, StdDisk> {
        match self {
            Self::Timed(node) => node,
            Self::Harness(_) => panic!("a node on one clock"),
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
    let container = ContainerConfig::default().with_dedup(DedupConfig::default().with_sessions(4));
    TimedConfig {
        profile,
        limits: Limits::W2,
        largest_frame: LARGEST_FRAME,
        container,
        backlog: BacklogLimits::of(&container),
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

fn open(root: &Root, id: NodeId, config: &TimedConfig) -> TimedNode<Journal, StdDisk> {
    TimedNode::open(
        id,
        vec![0, 1, 2],
        (StdDisk, &root.server(id)),
        geometry(),
        Journal::default(),
        config,
        Storage::default(),
    )
    .unwrap()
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
    /// Steps leave the event time where it is.
    event_stands: bool,
    queue: VecDeque<(NodeId, NodeId, TimedMessage)>,
    received: Vec<TimedMessage>,
    down: Option<NodeId>,
    leader_changes: u32,
    last_leader: Option<NodeId>,
    sequence: u64,
    /// The most entries of an append that was delivered, and to whom: of two
    /// as long, the highest server.
    longest_append: (usize, NodeId),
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
            event_stands: false,
            queue: VecDeque::new(),
            received: Vec::new(),
            down: None,
            leader_changes: 0,
            last_leader: None,
            sequence: 0,
            longest_append: (0, 0),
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
        if let Delivery::Core(core) = &message {
            self.longest_append = self.longest_append.max((core.entries.len(), to));
        }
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
            if !self.event_stands {
                self.event[id as usize] += ns;
            }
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

    fn lease(&self, id: NodeId) -> u64 {
        match self.read(id).container().guards().lease() {
            Lease::Active { issued, .. } => issued,
            other => panic!("no lease: {other:?}"),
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
    // One below each least limit, and one past each end of the frame.
    for (limit, least, set) in LEAST {
        let mut low = smallest();
        set(&mut low, least - 1);
        assert!(matches!(
            refused(&low, vec![0, 1, 2]),
            NodeError::Core(StartError::Below { limit: found, least: named })
                if found == limit && named == least
        ));
    }
    for frame in [0, LEAST_LARGEST_FRAME - 1, LARGEST_FRAME + 1, usize::MAX] {
        let mut config = smallest();
        config.largest_frame = frame;
        assert!(matches!(
            refused(&config, vec![0, 1, 2]),
            NodeError::Core(StartError::Frame(found)) if found == frame
        ));
    }
}

/// The least value of each limit: the longest entry is 65,581 bytes, and
/// the log reads it in a frame of 36 more.
type Least = (Limit, u64, fn(&mut TimedConfig, u64));
const LEAST: [Least; 4] = [
    (Limit::InFlightEntries, 1, |config, value| {
        config.limits.in_flight_entries = value;
    }),
    (Limit::InFlightBytes, 65_581, |config, value| {
        config.limits.in_flight_bytes = value;
    }),
    (Limit::Queue, 1, |config, value| config.limits.queue = value),
    (Limit::LogRead, 65_617, |config, value| {
        config.limits.log_read_bytes = value;
    }),
];

/// The smallest configuration that a start takes.
fn smallest() -> TimedConfig {
    let mut config = config(SAME_HOST);
    config.largest_frame = LEAST_LARGEST_FRAME;
    for (_, least, set) in LEAST {
        set(&mut config, least);
    }
    config
}

#[test]
fn the_longest_command_commits_under_the_smallest_configuration() {
    let mut cluster = Cluster::new(&smallest(), Order::AfterAllTick);
    let (leader, epoch) = cluster.register();
    let command = vec![7; crate::service::MAX_COMMAND];
    for _ in 0..3 {
        assert_eq!(cluster.command(leader, epoch, &command), APPLIED);
        cluster.run(40);
    }
    // A follower that comes back gets them from the leader's log.
    let away = (leader + 1) % 3;
    cluster.down = Some(away);
    for _ in 0..3 {
        assert_eq!(cluster.command(leader, epoch, &command), APPLIED);
        cluster.run(40);
    }
    cluster.down = None;
    cluster.run(400);
    for id in 0..3 {
        assert_eq!(cluster.service(id).commands.len(), 6, "server {id}");
    }
}

/// A server's window and queue bound what it sends and proposes. One with a
/// window of one takes the appends of a leader with another.
#[test]
fn an_append_of_64_entries_is_taken_whatever_the_window_of_its_receiver() {
    let root = Root::new();
    let nodes = (0..3)
        .map(|id| {
            let config = if id == 0 {
                smallest()
            } else {
                config(SAME_HOST)
            };
            Node::Timed(create(&root, id, &config).unwrap())
        })
        .collect();
    let mut cluster = Cluster::of(root, nodes, Order::AfterAllTick);
    cluster.down = Some(0);
    let (leader, epoch) = cluster.register();
    for _ in 0..200 {
        assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
    }
    cluster.down = None;
    cluster.longest_append = (0, 0);
    cluster.run(600);
    // To the server with the window of one, and to no other.
    assert_eq!(cluster.longest_append, (64, 0));
    assert_eq!(cluster.leader(), Some(leader));
    assert_eq!(cluster.service(0), cluster.service(leader));
    assert_eq!(cluster.service(0).commands.len(), 200);
}

/// An entry that no server can send to another is refused as that, and not
/// as a leader's lack of room; the node stays as it was.
#[test]
fn an_entry_too_long_to_send_is_refused_for_good() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterAllTick);
    let (leader, epoch) = cluster.register();
    let node = &mut cluster.nodes[leader as usize].timed().node;
    let base = node.base;
    let (core, log) = node.running.as_mut().unwrap();
    let before = core.received();
    let mut view = LogView::new(log).with_base(base);
    let long = vec![0; MAX_ENTRY_PAYLOAD + 1];
    assert_eq!(core.propose_slice(&long, &mut view), Err(Refused::TooLarge));
    assert_eq!(
        Proposer::new(core, &mut view).propose_slice(&long),
        Err(CoreRefused::TooLarge)
    );
    assert_eq!(core.received(), before);
    assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
}

/// A profile whose tick is not a millisecond: the ticks are its own, and
/// so are the elections and the commits.
#[test]
fn a_profile_with_another_tick_elects_at_its_own_pace() {
    for tick_us in [250, 7_000] {
        let profile = TimeoutProfile {
            tick_us,
            ..SAME_HOST
        };
        let root = Root::new();
        let mut node = create(&root, 0, &config(profile)).unwrap();
        let tick = tick_us * 1_000;
        let mut out = Vec::new();
        let mut elapsed = 0;
        while out.is_empty() {
            node.tick(
                ClockSample {
                    monotonic_ns: 11 + elapsed,
                    event_time_ns: EPOCH,
                },
                &mut out,
            );
            elapsed += tick / 5;
        }
        let ticks = (elapsed - tick / 5) / tick;
        assert!(
            (u64::from(profile.election_min)..u64::from(profile.election_max)).contains(&ticks),
            "{tick_us} us: {ticks}"
        );

        let mut cluster = Cluster::new(&config(profile), Order::AfterEachTick);
        for _ in 0..600 {
            cluster.step(tick);
        }
        assert_eq!(cluster.leader_changes, 1, "{tick_us} us");
        let leader = cluster.leader().unwrap();
        cluster.deliver(CLIENT, leader, Delivery::Register);
        cluster.pump();
        assert!(matches!(
            cluster.received.pop(),
            Some(Delivery::Registered { .. })
        ));
    }
}

/// A leader sends one heartbeat to each follower every `heartbeat` ticks.
/// The first call after a pause sends them at once, for the ticks that it
/// runs and no more, and the pace is then the same.
#[test]
fn heartbeats_keep_their_pace_after_a_pause() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    let leader = cluster.elect();
    let at = leader as usize;
    let heartbeat = u64::from(SAME_HOST.heartbeat);
    // What the leader alone sends to one follower as `ns` pass, in steps.
    let mut sent = |steps: u64, ns: u64| {
        let mut count = 0;
        for _ in 0..steps {
            cluster.monotonic[at] += ns;
            cluster.event[at] += ns;
            cluster.sample(leader);
            let to = (leader + 1) % 3;
            count += cluster
                .queue
                .iter()
                .filter(|(from, next, _)| (*from, *next) == (leader, to))
                .count() as u64;
            cluster.pump();
        }
        count
    };
    assert_eq!(sent(10 * heartbeat, MS), 10);
    let most = u64::from(SAME_HOST.election_min - 1).div_ceil(heartbeat);
    let after = sent(1, 3_600 * SECOND);
    assert!((1..=most).contains(&after), "{after}");
    assert_eq!(sent(10 * heartbeat, MS), 10);
    assert_eq!(cluster.leader(), Some(leader));
}

/// The ends of the event time: at 0 and near `u64::MAX` a leader proposes
/// no renewal, since that entry would be none or would stop every replica.
/// It goes on with everything else. A session whose time to live would end
/// past `u64::MAX` never expires, and a timer for the last moment fires.
#[test]
fn an_extreme_event_time_stops_no_replica() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    cluster.event = [0; 3];
    cluster.event_stands = true;
    let leader = cluster.elect();
    cluster.run(600);
    assert_eq!(cluster.leader(), Some(leader));
    for id in 0..3 {
        let container = cluster.read(id).container();
        assert!(container.guards().bounds_logged());
        assert_eq!(container.guards().lease(), Lease::NeverGranted);
    }
    // The last `issued` whose lease fits, then the first that does not.
    let lifetime = cluster.read(leader).container().guards().bounds().lifetime;
    let last = u64::MAX - lifetime;
    cluster.event = [last; 3];
    let (leader, epoch) = cluster.register();
    for event in [last, last + 1, u64::MAX] {
        cluster.event = [event; 3];
        cluster.run(600);
        assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
        // Nothing past `last` extends the lease.
        let expected = Lease::Active {
            issued: last,
            until: u64::MAX,
        };
        assert_eq!(
            cluster.read(leader).container().guards().lease(),
            expected,
            "{event}"
        );
    }
    let deadline = u64::MAX.to_le_bytes();
    assert_eq!(cluster.command(leader, epoch, &deadline), APPLIED);
    cluster.run(600);
    assert_eq!(cluster.leader(), Some(leader));
    for id in 0..3 {
        assert_eq!(cluster.service(id).fired, [u64::MAX]);
        assert_eq!(cluster.read(id).halted(), None);
    }
}

/// The real disk, whose read number `fail` from now fails, once. Each write
/// fails while it is `full`.
#[derive(Debug, Clone)]
struct Faulty {
    left: Arc<AtomicU64>,
    full: Arc<AtomicBool>,
}

impl Faulty {
    fn new() -> Self {
        Self {
            left: Arc::new(AtomicU64::new(u64::MAX)),
            full: Arc::default(),
        }
    }

    /// Whether the fault was reached.
    fn fired(&self) -> bool {
        self.left.swap(u64::MAX, Ordering::Relaxed) == u64::MAX
    }
}

impl Disk for Faulty {
    type File = <StdDisk as Disk>::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.create(path)
    }
    fn create_new(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.create_new(path)
    }
    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open(path)
    }
    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open_read(path)
    }
    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        if self.full.load(Ordering::Relaxed) {
            return Err(io::Error::other("an injected write failure"));
        }
        StdDisk.write_at(file, offset, bytes)
    }
    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        match self.left.load(Ordering::Relaxed) {
            u64::MAX => {}
            0 => {
                self.left.store(u64::MAX, Ordering::Relaxed);
                return Err(io::Error::other("an injected read failure"));
            }
            left => self.left.store(left - 1, Ordering::Relaxed),
        }
        StdDisk.read_at(file, offset, buf)
    }
    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        StdDisk.len(file)
    }
    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        StdDisk.set_len(file, len)
    }
    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        StdDisk.sync(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        StdDisk.sync_dir(dir)
    }
    fn create_dir(&mut self, path: &Path) -> io::Result<()> {
        StdDisk.create_dir(path)
    }
    fn entries(&mut self, dir: &Path) -> io::Result<Vec<(OsString, EntryKind)>> {
        StdDisk.entries(dir)
    }
    fn kind(&mut self, path: &Path) -> io::Result<EntryKind> {
        StdDisk.kind(path)
    }
    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        StdDisk.list(dir)
    }
    fn remove(&mut self, path: &Path) -> io::Result<()> {
        StdDisk.remove(path)
    }
    fn modified(&mut self, path: &Path) -> io::Result<u64> {
        StdDisk.modified(path)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        StdDisk.rename(from, to)
    }
    fn lock(&mut self, file: &Self::File) -> io::Result<()> {
        StdDisk.lock(file)
    }
    fn immutable(&mut self, path: &Path) -> io::Result<Option<bool>> {
        StdDisk.immutable(path)
    }
}

/// Every read of a restart fails once, in turn, over a log with a snapshot:
/// the node says so and stays down, and the next restart has the whole
/// state. In particular it never starts without its snapshot or with a
/// watermark below its log's.
#[test]
fn a_restart_that_cannot_read_stays_down_and_the_next_one_works() {
    let snapshots = || {
        (
            SnapshotConfig::default()
                .with_every_entries(4)
                .with_allowance(0),
            ServiceSnapshot::new(1 << 16, 8),
        )
    };
    let config = config(SAME_HOST);
    let root = Root::new();
    let nodes = (0..3)
        .map(|id| {
            let store = root.server(id).join("snapshots");
            std::fs::create_dir_all(&store).unwrap();
            let log = root.server(id).join("log");
            std::fs::create_dir_all(&log).unwrap();
            let (policy, parts) = snapshots();
            Node::Timed(
                TimedNode::create(
                    id,
                    vec![0, 1, 2],
                    (StdDisk, &log),
                    geometry(),
                    Journal::default(),
                    &config,
                )
                .unwrap()
                .with_snapshots(&store, policy, parts)
                .unwrap(),
            )
        })
        .collect();
    let mut cluster = Cluster::of(root, nodes, Order::AfterEachTick);
    let (leader, epoch) = cluster.register();
    for _ in 0..11 {
        assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
        cluster.step(MS);
    }
    let base = cluster.read(leader).base().unwrap();
    let last = cluster.read(leader).container().applied().unwrap();
    assert!(base.index < last);
    let watermark = *cluster.service(leader).commands.last().unwrap();
    cluster.nodes[leader as usize]
        .timed()
        .shutdown(&mut Vec::new())
        .unwrap();

    let disk = Faulty::new();
    let dir = cluster.root.server(leader);
    let (policy, parts) = snapshots();
    let mut node = TimedNode::open(
        leader,
        vec![0, 1, 2],
        (disk.clone(), &dir.join("log")),
        geometry(),
        Journal::default(),
        &config,
        Storage {
            snapshots: Some((&dir.join("snapshots"), policy, parts)),
            hold: None,
        },
    )
    .unwrap();
    // Its own clock is far behind the log's.
    let check = |node: &mut TimedNode<Journal, Faulty>, reads: u64| {
        assert_eq!(node.node().base(), Some(base), "read {reads}");
        assert_eq!(node.node().container().applied(), Some(base.index));
        node.tick(
            ClockSample {
                monotonic_ns: 1,
                event_time_ns: 5,
            },
            &mut Vec::new(),
        );
        let (core, _) = node.node.running.as_ref().unwrap();
        assert_eq!(core.event_time(), watermark, "read {reads}");
    };
    check(&mut node, 0);
    let (mut snapshot, mut unread) = (0, 0);
    for reads in 0.. {
        disk.left.store(reads, Ordering::Relaxed);
        let restarted = node.restart(disk.clone());
        if !disk.fired() {
            // The restart has no more reads than this.
            restarted.unwrap();
            check(&mut node, reads);
            break;
        }
        match restarted {
            Ok(()) => panic!("read {reads} failed and the node started"),
            Err(NodeError::Snapshot(_)) => snapshot += 1,
            Err(NodeError::Core(StartError::Unread)) => unread += 1,
            Err(_) => {}
        }
        assert!(!node.node().is_up());
        node.restart(disk.clone()).unwrap();
        check(&mut node, reads);
    }
    assert!(snapshot > 0 && unread > 1, "{snapshot} {unread}");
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

/// Runs `node` in steps of 1 ms from `monotonic` until it asks for votes:
/// the ticks it took.
fn ticks_to_campaign(node: &mut TimedNode<Journal, StdDisk>, mut monotonic: u64) -> u32 {
    let mut out = Vec::new();
    for ticks in 0..1_000 {
        node.tick(
            ClockSample {
                monotonic_ns: monotonic,
                event_time_ns: EPOCH,
            },
            &mut out,
        );
        if !out.is_empty() {
            return ticks;
        }
        monotonic += MS;
    }
    panic!("no campaign");
}

/// The profile holds for a new node, after a restart and in a new process,
/// and each start takes its first sample as the baseline, whatever the
/// monotonic origin is.
#[test]
fn every_start_keeps_the_profile_and_takes_a_new_baseline() {
    let root = Root::new();
    let config = config(LAN_SHARED);
    let range = LAN_SHARED.election_min..LAN_SHARED.election_max;
    let mut node = create(&root, 0, &config).unwrap();
    assert!(range.contains(&ticks_to_campaign(&mut node, 5_000 * SECOND)));
    // A host that started again: its monotonic clock is far below.
    node.restart(StdDisk).unwrap();
    assert!(range.contains(&ticks_to_campaign(&mut node, 3)));
    assert_eq!(node.clock_backwards(), 0);
    node.crash();
    // And far above.
    node.restart(StdDisk).unwrap();
    assert!(range.contains(&ticks_to_campaign(&mut node, 9_000 * SECOND)));
    node.shutdown(&mut Vec::new()).unwrap();
    let mut node = open(&root, 0, &config);
    assert!(range.contains(&ticks_to_campaign(&mut node, 40 * SECOND)));
}

/// A long pause runs no whole election timeout at once and leaves no debt.
#[test]
fn a_long_pause_starts_no_election_by_itself() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    let leader = cluster.elect();
    let term = |cluster: &Cluster| cluster.read(leader).core().unwrap().term();
    let before = term(&cluster);
    // Every server stops for an hour, as a suspended host does.
    cluster.step(3_600 * SECOND);
    cluster.run(200);
    assert_eq!(cluster.leader(), Some(leader));
    assert_eq!(term(&cluster), before);
}

/// A restart says why it fails, leaves the node down, and works once the
/// cause is gone.
#[test]
fn a_restart_that_fails_says_so_and_can_be_repeated() {
    let root = Root::new();
    let mut node = create(&root, 0, &config(SAME_HOST)).unwrap();
    node.shutdown(&mut Vec::new()).unwrap();
    let (dir, away) = (root.server(0), root.0.join("away"));
    std::fs::rename(&dir, &away).unwrap();
    assert!(matches!(node.restart(StdDisk), Err(NodeError::Log(_))));
    assert!(!node.node().is_up());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::rename(&away, &dir).unwrap();
    node.restart(StdDisk).unwrap();
    assert!(node.node().is_up());
}

/// The whole cluster starts again with other monotonic origins: it elects,
/// commits, and its event time goes on.
#[test]
fn a_restarted_cluster_commits_on_other_monotonic_origins() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    let (leader, epoch) = cluster.register();
    assert_eq!(cluster.command(leader, epoch, b"before"), APPLIED);
    cluster.run(40);
    let before = cluster.service(0).commands.clone();
    for id in 0..3 {
        cluster.nodes[id].timed().restart(StdDisk).unwrap();
    }
    cluster.monotonic = [0, 5, 7 * SECOND];
    cluster.queue.clear();
    let leader = cluster.elect();
    assert_eq!(cluster.command(leader, epoch, b"after"), APPLIED);
    cluster.run(40);
    for id in 0..3 {
        let commands = &cluster.service(id).commands;
        assert_eq!(commands[..1], before);
        assert_eq!(commands.len(), 2);
        assert!(commands[1] > before[0] && commands[1] < before[0] + SECOND);
    }
}

/// A session lives its configured time in nanoseconds of event time, and
/// not one more.
#[test]
fn a_session_expires_after_its_nanoseconds_of_event_time() {
    let ttl = DedupConfig::default().ttl;
    assert_eq!(ttl, 60 * SECOND);
    for (idle, answer) in [(ttl - 1, APPLIED), (ttl, Answer::SessionExpired)] {
        let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
        let (leader, epoch) = cluster.register();
        assert_eq!(cluster.command(leader, epoch, b"first"), APPLIED);
        // Only the event time moves: the expiry has nothing to do with the
        // monotonic clock.
        cluster.event[leader as usize] += idle;
        cluster.sample(leader);
        assert_eq!(cluster.command(leader, epoch, b"later"), answer, "{idle}");
    }
}

/// The last sample stamps an entry between two samples, also when it ran
/// no tick and went back: a higher sample that stamped nothing leaves no
/// trace, in an entry, a due timer or a lease.
#[test]
fn a_lower_sample_replaces_a_higher_one_that_stamped_nothing() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    let (leader, epoch) = cluster.register();
    let at = leader as usize;
    let start = cluster.event[at];
    let deadline = start + 20 * SECOND;
    assert_eq!(
        cluster.command(leader, epoch, &deadline.to_le_bytes()),
        APPLIED
    );
    cluster.event[at] = start + 10 * SECOND;
    cluster.sample(leader);
    cluster.event[at] = start + SECOND;
    cluster.sample(leader);
    assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
    assert_eq!(cluster.service(leader).commands, [start, start + SECOND]);
    // The next renewal is due on the monotonic clock.
    cluster.run(600);
    let issued = cluster.lease(leader);
    assert!(issued > start + SECOND && issued <= start + SECOND + 600 * MS);
    // The timer waits for its own time, and fires once.
    cluster.event[at] = deadline - 1;
    cluster.sample(leader);
    cluster.pump();
    assert!(cluster.service(leader).fired.is_empty());
    cluster.event[at] = deadline;
    cluster.sample(leader);
    cluster.pump();
    cluster.run(40);
    assert_eq!(cluster.service(leader).fired, [deadline]);
    assert_eq!(cluster.leader(), Some(leader));
}

/// A clock that goes back: the monotonic one is counted and gives no time,
/// and the event time never takes a stamp below the log's.
#[test]
fn clocks_that_go_back_cost_no_leader_and_no_order() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    let (leader, epoch) = cluster.register();
    let at = leader as usize;
    let start = cluster.event[at];
    let deadline = start + 2 * SECOND;
    assert_eq!(
        cluster.command(leader, epoch, &deadline.to_le_bytes()),
        APPLIED
    );
    cluster.monotonic[at] -= 10 * MS;
    cluster.event[at] -= 3_600 * SECOND;
    cluster.run(9);
    assert_eq!(cluster.nodes[at].timed().clock_backwards(), 9);
    cluster.run(200);
    assert_eq!(cluster.nodes[at].timed().clock_backwards(), 9);
    assert_eq!(cluster.leader(), Some(leader));
    assert_eq!(cluster.command(leader, epoch, b"x"), APPLIED);
    assert_eq!(cluster.service(leader).commands, [start, start]);
    assert!(cluster.service(leader).fired.is_empty());
    // The clock is right again.
    cluster.event[at] = deadline;
    cluster.sample(leader);
    cluster.pump();
    cluster.run(40);
    assert_eq!(cluster.service(leader).fired, [deadline]);
}

/// A new leader whose clock is behind the log's time: it fires what is due
/// by the log's time and renews the lease at it, not at its own reading.
#[test]
fn a_leader_behind_the_log_uses_the_logs_time() {
    let mut cluster = Cluster::new(&config(SAME_HOST), Order::AfterEachTick);
    let (leader, epoch) = cluster.register();
    let at = leader as usize;
    let start = cluster.event[at];
    let ahead = start + 3 * SECOND;
    // Its clock runs ahead and stamps an entry, then it goes down before
    // its next sample, so it does not fire the timer.
    cluster.event[at] = ahead;
    cluster.sample(leader);
    let deadline = start + 2 * SECOND;
    assert_eq!(
        cluster.command(leader, epoch, &deadline.to_le_bytes()),
        APPLIED
    );
    cluster.down = Some(leader);
    cluster.last_leader = None;
    let next = cluster.elect();
    assert_ne!(next, leader);
    cluster.run(600);
    assert!(cluster.event[next as usize] < deadline);
    assert_eq!(cluster.service(next).fired, [ahead]);
    assert_eq!(cluster.lease(next), ahead);
}

/// Appends to the log in `dir`, committed: `rounds` times a command of the
/// session `epoch` that schedules timer 1, an empty entry and the timer's
/// firing, then one command more, whose timer has not fired. Every deadline
/// is long past. The log's last index.
fn history(dir: &Path, epoch: u64, rounds: u64) -> u64 {
    let mut log = RaftLog::open(StdDisk, dir, geometry()).unwrap().log;
    let state = log.hard_state().unwrap();
    let last = log.last_index().unwrap();
    let mut time = log.entries(last..last + 1, u64::MAX).unwrap()[0].event_time;
    let mut entries = Vec::new();
    for round in 0..=rounds {
        time += 1;
        let request = Request::new(u64::from(CLIENT), epoch, round, round);
        let command = &time.to_le_bytes();
        let (timer, deadline) = (1, time);
        let payloads = [
            Envelope::Request { request, command }.to_vec().unwrap(),
            Vec::new(),
            Envelope::TimerFired { timer, deadline }.to_vec().unwrap(),
        ];
        let kept = if round < rounds { 3 } else { 1 };
        for payload in payloads.into_iter().take(kept) {
            entries.push(Entry {
                index: last + 1 + entries.len() as u64,
                term: state.current_term,
                event_time: time,
                payload,
            });
        }
    }
    let _ = log.append(&entries).unwrap();
    let _ = log.sync().unwrap();
    let last = log.last_index().unwrap();
    log.save_hard_state(HardState {
        commit: Some(last),
        ..state
    })
    .unwrap();
    log.close().unwrap();
    last
}

/// A server is elected in the middle of a long replay and keeps its term to
/// the end of it: votes, appends and heartbeats do not wait for the entries.
/// It takes a registration meanwhile, and answers it once it applied. And it
/// proposes no firing for a timer that a later entry of the log fires: only
/// the one that is due at the end, once.
#[test]
fn a_leader_elected_during_a_long_replay_keeps_its_term() {
    const ROUNDS: u64 = 20_000;
    let mut config = config(SAME_HOST);
    // The registration enters behind all of it.
    config.backlog.unapplied_entries = 1 << 20;
    let root = Root::new();
    let nodes = (0..3)
        .map(|id| Node::Timed(create(&root, id, &config).unwrap()))
        .collect();
    let mut cluster = Cluster::of(root, nodes, Order::AfterEachTick);
    let (_, epoch) = cluster.register();
    cluster.run(100);
    for id in 0..3 {
        cluster.nodes[id as usize]
            .timed()
            .shutdown(&mut Vec::new())
            .unwrap();
        let _ = history(&cluster.root.server(id), epoch, ROUNDS);
        cluster.nodes[id as usize] = Node::Timed(open(&cluster.root, id, &config).with_records());
    }
    cluster.queue.clear();
    cluster.last_leader = None;
    cluster.leader_changes = 0;
    for _ in 0..20 {
        if cluster.leader().is_none() {
            cluster.step(15 * MS);
        }
    }
    let leader = cluster.leader().unwrap();
    let term = cluster.read(leader).core().unwrap().term();
    let left: Vec<u64> = (0..3).map(|id| cluster.read(id).behind()).collect();
    assert!(left.iter().all(|&left| left > 10_000), "{left:?}");
    cluster.deliver(CLIENT, leader, Delivery::Register);
    while cluster.read(leader).behind() > 0 {
        assert!(cluster.received.is_empty(), "{:?}", cluster.received);
        cluster.step(15 * MS);
    }
    cluster.run(40);
    assert!(matches!(
        cluster.received[..],
        [Delivery::Registered { .. }]
    ));
    assert_eq!(
        (cluster.leader(), cluster.leader_changes),
        (Some(leader), 1)
    );
    assert_eq!(cluster.read(leader).core().unwrap().term(), term);
    for id in 0..3 {
        let kinds = cluster.read(id).kinds();
        let firings = kinds.iter().filter(|(_, kind)| *kind == "timer").count();
        assert_eq!(firings as u64, ROUNDS + 1, "server {id}");
        assert_eq!(cluster.service(id).fired.len() as u64, ROUNDS + 1);
        assert_eq!(cluster.service(id).commands.len() as u64, ROUNDS + 1);
    }
}

/// A snapshot that is installed over a backlog moves the cursor to its base:
/// none of the entries that waited applies any more, and a restart begins
/// there too.
#[test]
fn a_snapshot_installed_over_a_backlog_moves_the_cursor_to_its_base() {
    let config = config(SAME_HOST);
    let mut cluster = Cluster::new(&config, Order::AfterEachTick);
    let (_, epoch) = cluster.register();
    cluster.run(100);
    let over = |cluster: &Cluster, id: NodeId| {
        let store = cluster.root.server(id).join("snapshots");
        std::fs::create_dir_all(&store).unwrap();
        let policy = SnapshotConfig::default()
            .with_every_entries(500)
            .with_allowance(0);
        TimedNode::open(
            id,
            vec![0, 1, 2],
            (StdDisk, &cluster.root.server(id)),
            geometry(),
            Journal::default(),
            &config,
            Storage {
                snapshots: Some((&store, policy, ServiceSnapshot::new(1 << 16, 8))),
                hold: None,
            },
        )
        .unwrap()
    };
    let sample = ClockSample {
        monotonic_ns: 1,
        event_time_ns: EPOCH,
    };
    for id in 0..3 {
        cluster.nodes[id as usize]
            .timed()
            .shutdown(&mut Vec::new())
            .unwrap();
    }
    let longest = history(&cluster.root.server(0), epoch, 2_000);
    let mut ahead = over(&cluster, 0);
    while ahead.node().behind() > 0 {
        ahead.tick(sample, &mut Vec::new());
    }
    let (base, sections) = ahead.node().latest_snapshot().unwrap();
    assert_eq!(base.index, longest);

    let held = history(&cluster.root.server(1), epoch, 1_000);
    let mut node = over(&cluster, 1);
    node.tick(sample, &mut Vec::new());
    let applied = node.node().container().applied().unwrap();
    assert!(applied < held && held < base.index);
    assert_eq!(node.node().behind(), held - applied);
    node.deliver(0, Delivery::Snapshot { base, sections }, &mut Vec::new());
    for restarted in [false, true] {
        if restarted {
            node.restart(StdDisk).unwrap();
        }
        for _ in 0..3 {
            assert!(node.node().is_up());
            assert_eq!(node.node().container().applied(), Some(base.index));
            assert_eq!((node.node().base(), node.node().behind()), (Some(base), 0));
            // This service restores nothing, so what it has it applied.
            assert_eq!(node.node().container().service(), &Journal::default());
            node.tick(sample, &mut Vec::new());
        }
    }
    let sessions = |node: &TimedNode<Journal, StdDisk>| node.node().container().sessions().clone();
    assert_eq!(sessions(&node), sessions(&ahead));
}

/// The first entry of a call is taken whatever its length; every other one
/// only within what is left of both bounds, to the byte and to the entry.
#[test]
fn the_budget_of_a_call_takes_its_first_entry_and_then_what_fits() {
    let mut budget = ApplyBudget::default();
    assert!(budget.take(APPLY_BYTES + 1));
    assert!(!budget.take(0));
    let mut budget = ApplyBudget::default();
    assert!(budget.take(1) && budget.take(APPLY_BYTES - 2));
    assert!(!budget.take(2) && budget.take(1) && !budget.take(1));
    let mut budget = ApplyBudget::default();
    assert!((0..APPLY_ENTRIES).all(|_| budget.take(1)));
    assert!(!budget.take(1));
}
