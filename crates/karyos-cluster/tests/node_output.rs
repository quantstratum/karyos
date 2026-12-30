// SPDX-License-Identifier: Apache-2.0

//! What a node sends to the other servers, in outputs with little room
//! (karyos#1717, ADR-0152 sections 5 and 7): three nodes on real files that
//! have nothing from each other but frames. An append without room comes
//! back, whoever clears when, and a frame that is refused changes nothing.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

mod frames;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::cluster_identity::ClusterId;
use karyos_cluster::consensus::{AppendOutcome, Exhausted, LAN_DEDICATED, Message as CoreMessage};
use karyos_cluster::custom::Message;
use karyos_cluster::driver::{ConsensusCore as _, Limits, NodeId};
use karyos_cluster::node::{Delivery, Outbox, TimedConfig, TimedMessage, TimedNode};
use karyos_cluster::output::{Lost, NodeOutput, OutputSizes};
use karyos_cluster::peer_codec::{ForwardRegister, PeerMessage, encode_frame};
use karyos_cluster::peer_codec::{
    FrameError, LARGEST_FRAME, LEAST_LARGEST_FRAME, MAX_ENTRIES, MAX_TAIL, Token,
};
use karyos_cluster::persistent::{
    DeliverError, OutputTooSmall, PersistentConfig, PersistentNode, ReceiveError, Refused,
};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context};
use karyos_cluster::snapshot::SnapshotConfig;
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{DedupConfig, HardState, RaftLog, Request};

use frames::{CLUSTER, Values as _, frame, message, server};

const MS: u64 = 1_000_000;
const CLIENT: NodeId = 9;
/// Of the entries that make the largest batch: 64 of them are 1 MiB.
const COMMAND: usize = MAX_TAIL / MAX_ENTRIES - 45;

#[derive(Debug, Clone)]
struct Nothing;

impl ClusteredService for Nothing {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

type Node = PersistentNode<Nothing, StdDisk>;

/// A directory of its own, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "karyos-node-output-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn geometry() -> Geometry {
    Geometry::with_default_length(1 << 26).unwrap()
}

/// With the least output for `largest_frame`.
fn config(id: NodeId, largest_frame: usize) -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_response_bytes(16),
    );
    PersistentConfig {
        id,
        voters: vec![1, 2, 3],
        identity: CLUSTER,
        geometry: geometry(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            // Of the log too, so that 64 entries and 1 MiB leave at once.
            limits: Limits {
                log_read_bytes: 1 << 21,
                ..Limits::W2
            },
            largest_frame,
            container,
            backlog: BacklogLimits {
                unapplied_bytes: 1 << 26,
                ..BacklogLimits::of(&container)
            },
        },
        snapshots: SnapshotConfig::default().with_every_entries(1 << 40),
        part_bytes: 64,
        parts: 1,
        output: OutputSizes::least(3, largest_frame).unwrap(),
    }
}

fn create(dir: &Path, config: &PersistentConfig) -> Node {
    Node::create((StdDisk, dir), Nothing, config).unwrap()
}

fn sample(now: u64) -> ClockSample {
    ClockSample {
        monotonic_ns: now,
        event_time_ns: now,
    }
}

/// One server: its node, the output of its calls and another one.
struct Server {
    node: Node,
    output: NodeOutput,
    other: NodeOutput,
    /// The frames of `output` that are on their way already.
    sent: usize,
    clients: Outbox<TimedMessage>,
}

/// Three servers on a network that delivers at once. A server's output is
/// cleared as soon as its frames are out, but for `slow`'s.
struct Net {
    servers: Vec<Server>,
    now: u64,
    slow: Option<NodeId>,
    /// No frame to it arrives.
    away: Option<NodeId>,
    /// Of 256 frames, how many are lost.
    losses: u32,
    rng: u32,
    sequence: u64,
    /// Heads and appends with entries to each server.
    appends: [[u64; 2]; 4],
    root: Root,
}

impl Net {
    fn new(largest_frame: usize) -> Self {
        let root = Root::new();
        let servers = (1..=3)
            .map(|id| {
                let config = config(id, largest_frame);
                let output = || NodeOutput::try_new(config.output).unwrap();
                Server {
                    node: create(&root.dir(&id.to_string()), &config),
                    output: output(),
                    other: output(),
                    sent: 0,
                    clients: Vec::new(),
                }
            })
            .collect();
        Self {
            servers,
            now: 0,
            slow: None,
            away: None,
            losses: 0,
            rng: 1,
            sequence: 0,
            appends: [[0; 2]; 4],
            root,
        }
    }

    fn server(&mut self, id: NodeId) -> &mut Server {
        &mut self.servers[id as usize - 1]
    }

    fn entries(&self, id: NodeId) -> u64 {
        self.servers[id as usize - 1].node.log_extent().entries
    }

    fn lost(&self, id: NodeId, to: NodeId) -> Lost {
        self.servers[id as usize - 1].node.lost(server(to)).unwrap()
    }

    fn leader(&self) -> Option<NodeId> {
        self.servers
            .iter()
            .position(|server| server.node.node().core().is_some_and(|core| core.leads()))
            .map(|at| at as NodeId + 1)
    }

    fn clear(&mut self, id: NodeId) {
        let server = self.server(id);
        server.output.clear_peers();
        server.sent = 0;
    }

    /// The next calls of `id` get its other output, cleared.
    fn turn(&mut self, id: NodeId) {
        let server = self.server(id);
        std::mem::swap(&mut server.output, &mut server.other);
        self.clear(id);
    }

    fn drops(&mut self) -> bool {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 17;
        self.rng ^= self.rng << 5;
        self.rng % 256 < self.losses
    }

    /// Delivers until no server has a new frame.
    fn pump(&mut self) {
        loop {
            let mut found = false;
            for from in 1..=3 {
                let sent = self.server(from).sent;
                let new: Vec<(NodeId, Vec<u8>)> = self
                    .server(from)
                    .output
                    .peers()
                    .skip(sent)
                    .map(|(to, frame)| (to.get(), frame.to_vec()))
                    .collect();
                self.server(from).sent += new.len();
                if self.slow != Some(from) {
                    self.clear(from);
                }
                for (to, frame) in new {
                    found = true;
                    if frame[50] == 5 {
                        let entries = usize::from(frame.len() > 104);
                        self.appends[to as usize][entries] += 1;
                    }
                    if self.away == Some(to) || self.drops() {
                        continue;
                    }
                    self.give(from, to, &frame).unwrap();
                }
            }
            if !found {
                return;
            }
        }
    }

    fn give(&mut self, from: NodeId, to: NodeId, frame: &[u8]) -> Result<(), ReceiveError> {
        let to = self.server(to);
        to.node
            .receive(server(from), frame, &mut to.output, &mut to.clients)
    }

    fn tick(&mut self) {
        self.now += MS;
        let now = self.now;
        for server in &mut self.servers {
            server
                .node
                .tick(sample(now), &mut server.output, &mut server.clients)
                .unwrap();
            server.clients.clear();
        }
    }

    fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.tick();
            self.pump();
        }
    }

    fn elect(&mut self) -> NodeId {
        for _ in 0..1_000 {
            self.run(1);
            if let Some(leader) = self.leader() {
                self.run(20);
                if self.leader() == Some(leader) {
                    return leader;
                }
            }
        }
        panic!("no server leads");
    }

    /// A request of a session that nobody opened: it is an entry all the
    /// same.
    fn propose(&mut self, id: NodeId, command: usize) {
        self.sequence += 1;
        let request = Request::new(u64::from(CLIENT), 1, self.sequence, 0);
        let command = vec![7; command];
        let before = self.entries(id);
        let to = self.server(id);
        to.node
            .deliver(
                CLIENT,
                Delivery::Request { request, command },
                &mut to.output,
                &mut to.clients,
            )
            .unwrap();
        assert_eq!(self.entries(id), before + 1);
    }

    /// The leader, a follower that lacks `entries` long ones, and the other.
    fn behind(&mut self, entries: usize) -> (NodeId, NodeId) {
        let leader = self.elect();
        let follower = leader % 3 + 1;
        self.away = Some(follower);
        for _ in 0..entries {
            self.propose(leader, COMMAND);
            self.pump();
        }
        self.run(10);
        assert_eq!(self.leader(), Some(leader));
        self.away = None;
        (leader, follower)
    }
}

/// A follower catches up through the least output with the largest batches,
/// while its leader gets a new entry between any two heartbeats and its
/// output is cleared more seldom than those: with the same output or with
/// two in turn, on a network that loses nothing, or heads, refusals and all
/// else.
#[test]
fn a_follower_catches_up_through_the_least_output() {
    for (largest_frame, entries, turns, losses) in [
        (LARGEST_FRAME, 2 * MAX_ENTRIES, false, 0),
        (LARGEST_FRAME, 2 * MAX_ENTRIES, true, 0),
        (LARGEST_FRAME, 2 * MAX_ENTRIES, false, 60),
        (LEAST_LARGEST_FRAME, 24, false, 0),
        (LEAST_LARGEST_FRAME, 24, true, 0),
    ] {
        let at = format!("{largest_frame} {turns} {losses}");
        let mut net = Net::new(largest_frame);
        let (leader, follower) = net.behind(entries);
        assert!(net.entries(leader) - net.entries(follower) >= entries as u64);
        net.slow = Some(leader);
        net.losses = losses;
        let lost = net.lost(leader, follower).appends;
        let mut reached = None;
        for round in 1..=3_000_u64 {
            if round % 7 == 0 {
                if turns {
                    net.turn(leader);
                } else {
                    net.clear(leader);
                }
            }
            net.propose(leader, 20);
            net.run(1);
            assert_eq!(net.leader(), Some(leader), "{at}");
            // No more than what one clear brings.
            if net.entries(leader) - net.entries(follower) <= 16 {
                reached = Some(round);
                break;
            }
        }
        assert!(reached.is_some(), "{at}: {:?}", net.entries(follower));
        // And to the very end, once no new entry comes.
        for round in 1..=1_000 {
            if net.entries(follower) == net.entries(leader) {
                break;
            }
            if round % 7 == 0 {
                net.turn(leader);
            }
            net.run(1);
        }
        assert_eq!(net.leader(), Some(leader), "{at}");
        assert_eq!(net.entries(follower), net.entries(leader), "{at}");
        // It was no matter of room alone.
        assert!(net.lost(leader, follower).appends > lost, "{at}");
    }
}

/// A leader whose window is full of appends that had no room, and which
/// gets no request more: its heartbeats alone bring them back.
#[test]
fn heartbeats_alone_bring_a_full_window_back() {
    let mut net = Net::new(LEAST_LARGEST_FRAME);
    let leader = net.elect();
    net.slow = Some(leader);
    net.clear(leader);
    // None of its frames arrives, and its share fills.
    net.losses = 256;
    for _ in 0..MAX_ENTRIES {
        net.propose(leader, COMMAND);
        net.pump();
    }
    let end = net.entries(leader);
    net.losses = 0;
    for follower in (1..=3).filter(|&id| id != leader) {
        assert!(net.lost(leader, follower).appends > 0);
        assert!(net.entries(follower) < end);
    }
    for round in 1..=1_000 {
        if round % 7 == 0 {
            net.clear(leader);
        }
        net.run(1);
    }
    assert_eq!(net.leader(), Some(leader));
    for id in 1..=3 {
        assert_eq!(net.entries(id), end);
    }
}

/// An output that nobody clears: what does not fit is counted, nothing
/// grows, and nothing that was taken is forgotten.
#[test]
fn an_output_that_is_never_cleared_forgets_nothing() {
    let mut net = Net::new(LEAST_LARGEST_FRAME);
    let leader = net.elect();
    net.slow = Some(leader);
    net.clear(leader);
    // Until its followers, who get nothing any more, no longer keep it.
    for _ in 0..40 {
        if net.leader() == Some(leader) {
            net.propose(leader, COMMAND);
            net.propose(leader, COMMAND);
        }
        net.tick();
        net.pump();
    }
    let bytes: usize = {
        let output = &net.server(leader).output;
        output.peers().map(|(_, frame)| frame.len() + 8).sum()
    };
    assert!(bytes <= config(1, LEAST_LARGEST_FRAME).output.peers);
    for follower in (1..=3).filter(|&id| id != leader) {
        let lost = net.lost(leader, follower);
        assert!(lost.appends > 0 && lost.messages > 0, "{lost:?}");
    }
    let end = net.entries(leader);
    net.slow = None;
    net.run(400);
    // Another one may lead by now, with an entry of its own.
    let leader = net.elect();
    assert!(net.entries(leader) >= end);
    for id in 1..=3 {
        assert_eq!(net.entries(id), net.entries(leader));
        assert_eq!(net.server(id).node.node().behind(), 0);
    }
}

/// The least output is enough and one byte less is refused, by each call,
/// before anything happens.
#[test]
fn an_output_that_is_too_small_is_refused_by_each_call() {
    let least = OutputSizes::least(3, LEAST_LARGEST_FRAME).unwrap();
    assert_eq!(least.peers, 199_199);
    assert_eq!(
        OutputSizes::least(5, LEAST_LARGEST_FRAME).unwrap().peers,
        332_681
    );
    assert_eq!(OutputSizes::least(5, usize::MAX / 5), None);
    let root = Root::new();
    let mut node = create(&root.dir("1"), &config(1, LEAST_LARGEST_FRAME));
    let refused = OutputTooSmall {
        bytes: least.peers - 1,
        least: least.peers,
    };
    let mut small = NodeOutput::try_new(OutputSizes {
        peers: least.peers - 1,
    })
    .unwrap();
    let mut clients = Vec::new();
    for now in 0..100 {
        assert_eq!(
            node.tick(sample(now * MS), &mut small, &mut clients),
            Err(refused)
        );
    }
    assert_eq!(
        node.receive(server(2), &[], &mut small, &mut clients),
        Err(ReceiveError::Output(refused))
    );
    assert_eq!(
        node.deliver(CLIENT, Delivery::Register, &mut small, &mut clients),
        Err(DeliverError::Output(refused))
    );
    assert_eq!(node.refused(), Refused::default());
    assert!(small.peers().next().is_none() && clients.is_empty());
    // No time has passed: the next sample is the first.
    let mut output = NodeOutput::try_new(least).unwrap();
    node.tick(sample(100 * MS), &mut output, &mut clients)
        .unwrap();
    assert!(output.peers().next().is_none());
    for now in 101..120 {
        node.tick(sample(now * MS), &mut output, &mut clients)
            .unwrap();
    }
    assert!(output.peers().next().is_some());
}

/// What each call of a node leaves in frames is what a bare node leaves as
/// values after the same calls.
#[test]
fn the_frames_are_the_messages_of_a_bare_node() {
    let root = Root::new();
    let mut net = Net::new(LARGEST_FRAME);
    let bare_config = config(1, LARGEST_FRAME).timed;
    let mut bare = TimedNode::create(
        1,
        vec![1, 2, 3],
        (StdDisk, &root.dir("bare")),
        geometry(),
        Nothing,
        &bare_config,
    )
    .unwrap();
    let sorted = |mut out: Outbox<TimedMessage>| {
        out.sort_by_key(|(to, message)| format!("{to} {message:?}"));
        out
    };
    let mut kinds = [false; 7];
    let mut compared = 0;
    let mut count = |values: &Outbox<TimedMessage>| {
        for (_, value) in values {
            let Delivery::Core(core) = value else {
                continue;
            };
            let kind = match core.core {
                CoreMessage::PreVote { .. } => 0,
                CoreMessage::PreVoteReply { .. } => 1,
                CoreMessage::Vote { .. } => 2,
                CoreMessage::VoteReply { .. } => 3,
                CoreMessage::Append { entries: 0, .. } => 4,
                CoreMessage::Append { .. } => 5,
                CoreMessage::AppendReply { .. } => 6,
            };
            kinds[kind] = true;
            compared += 1;
        }
    };
    let mut waiting: Vec<(NodeId, NodeId, TimedMessage)> = Vec::new();
    for step in 0..600_u64 {
        let mut inputs = std::mem::take(&mut waiting);
        inputs.push((0, 1, Delivery::Register));
        if step % 3 == 0 {
            let request = Request::new(u64::from(CLIENT), 1, step, 0);
            let command = vec![1; (step as usize * 37) % 3_000];
            inputs.push((CLIENT, 1, Delivery::Request { request, command }));
        }
        // The leader is away for some time.
        let away = (200..300).contains(&step);
        for (from, to, message) in inputs {
            if away && (to == 2 || from == 2) {
                continue;
            }
            let mut out = Vec::new();
            let node = &mut net.server(to).node;
            if from == 0 {
                // Not all of them always, so that this one both follows and
                // leads.
                let ticked: &[NodeId] = match step {
                    0..100 => &[2],
                    210..300 => &[1, 2],
                    _ => &[1, 2, 3],
                };
                for &id in ticked {
                    let mut out = Vec::new();
                    let now = sample(step * MS);
                    net.server(id).node.tick_values(now, &mut out);
                    if id == 1 {
                        let mut values = Vec::new();
                        bare.tick(now, &mut values);
                        let values = sorted(values);
                        assert_eq!(values, sorted(out.clone()), "{step}");
                        count(&values);
                    }
                    waiting.extend(out.into_iter().map(|(to, message)| (id, to, message)));
                }
                continue;
            }
            node.deliver_values(from, message.clone(), &mut out);
            if to == 1 {
                let mut values = Vec::new();
                bare.deliver(from, message, &mut values);
                let values = sorted(values);
                assert_eq!(values, sorted(out.clone()), "{step}");
                count(&values);
            }
            waiting.extend(
                out.into_iter()
                    .filter(|(next, _)| *next != CLIENT)
                    .map(|(next, message)| (to, next, message)),
            );
        }
    }
    assert!(compared > 400, "{compared}");
    assert!(kinds.iter().all(|&seen| seen), "{kinds:?}");
    let core = bare.node().core().unwrap();
    assert_eq!(
        core.received(),
        net.server(1).node.node().core().unwrap().received()
    );
}

/// The reply of `from` that accepts `index` in `term`.
fn accepts(from: NodeId, term: u64, index: u64) -> Vec<u8> {
    let core = CoreMessage::AppendReply {
        term,
        outcome: AppendOutcome::Accepted { index },
        epoch: 1,
    };
    let entries = Vec::new();
    frame(from, &Message { core, entries })
}

/// A reply that accepts more than the leader has is neither progress nor
/// contact: with nothing else, the leader steps down.
#[test]
fn a_reply_beyond_the_last_entry_counts_for_nothing() {
    let mut net = Net::new(LEAST_LARGEST_FRAME);
    let leader = net.elect();
    let last = net.entries(leader);
    let term = net.server(leader).node.node().core().unwrap().term();
    let committed = net.server(leader).node.node().core().unwrap().committed();
    net.losses = 256;
    let mut refused = 0;
    for _ in 0..20 {
        for from in (1..=3).filter(|&id| id != leader) {
            if net.leader() != Some(leader) {
                break;
            }
            for index in [last + 1, u64::MAX - 1] {
                assert_eq!(
                    net.give(from, leader, &accepts(from, term, index)),
                    Err(ReceiveError::Beyond { index, last })
                );
                refused += 1;
            }
        }
        net.run(1);
    }
    assert_ne!(net.leader(), Some(leader));
    let node = &net.server(leader).node;
    assert_eq!(node.refused().beyond, refused);
    assert_eq!(node.node().core().unwrap().committed(), committed);
}

/// Frames that are refused, each typed and counted, and the next good one of
/// the same server, which is taken.
#[test]
fn a_refused_frame_changes_nothing_and_the_next_is_taken() {
    let root = Root::new();
    let mut node = create(&root.dir("1"), &config(1, LEAST_LARGEST_FRAME));
    let mut output = NodeOutput::try_new(config(1, LEAST_LARGEST_FRAME).output).unwrap();
    let mut clients = Vec::new();
    let vote = |term| Message {
        core: CoreMessage::Vote {
            term,
            last_index: 0,
            last_term: 0,
        },
        entries: Vec::new(),
    };
    let good = frame(2, &vote(1));
    let changed = |at: usize| {
        let mut frame = good.clone();
        frame[at] ^= 2;
        frame
    };
    let mut register = vec![0; 200];
    let length = encode_frame(
        CLUSTER,
        server(2),
        &PeerMessage::ForwardRegister(ForwardRegister {
            client: 9,
            token: Token([1; 16]),
        }),
        &mut register,
    )
    .unwrap();
    register.truncate(length);
    let mut seen = Refused::default();
    let mut receive = |seen_at: NodeId, frame: &[u8], expect: Refused| {
        let result = node.receive(server(seen_at), frame, &mut output, &mut clients);
        assert_eq!(node.refused(), expect);
        assert!(result.is_err());
        result.unwrap_err()
    };
    // From itself, and from no voter.
    for from in [1, 4] {
        seen.peers += 1;
        let peer = receive(from, &frame(from, &vote(9)), seen);
        assert_eq!(peer, ReceiveError::Peer(server(from)));
    }
    // The version of the header, then of the schema: the message's envelope
    // is after the header's 48 bytes.
    seen.headers += 1;
    assert_eq!(
        receive(2, &changed(4), seen),
        ReceiveError::Frame(FrameError::Header)
    );
    for at in [52, 54] {
        seen.schemas += 1;
        assert!(matches!(
            receive(2, &changed(at), seen),
            ReceiveError::Frame(FrameError::Message(_))
        ));
    }
    // Another sender than the transport saw, and a part of a frame.
    seen.malformed += 1;
    assert!(matches!(
        receive(3, &good, seen),
        ReceiveError::Frame(FrameError::Sender { .. })
    ));
    seen.malformed += 1;
    let _ = receive(2, &good[..20], seen);
    seen.unserved += 1;
    assert_eq!(receive(2, &register, seen), ReceiveError::Unserved);
    assert!(output.peers().next().is_none() && clients.is_empty());
    assert_eq!(node.node().core().unwrap().term(), 0);

    node.receive(server(2), &good, &mut output, &mut clients)
        .unwrap();
    let mut answers = output.peers();
    let (to, answer) = answers.next().unwrap();
    assert_eq!(to, server(2));
    assert_eq!(
        message(1, answer).core,
        CoreMessage::VoteReply {
            term: 1,
            granted: true
        }
    );
    assert!(answers.next().is_none());
    assert_eq!(node.refused(), seen);
    // A core's message as a value is not taken any more.
    assert_eq!(
        node.deliver(2, Delivery::Core(vote(2)), &mut output, &mut clients),
        Err(DeliverError::Core)
    );
    assert_eq!(node.node().core().unwrap().term(), 1);
}

/// Each server with each other identity is reported once, the first 64. The
/// rest are counted.
#[test]
fn other_clusters_are_reported_once_and_at_most_64() {
    let root = Root::new();
    let mut node = create(&root.dir("1"), &config(1, LEAST_LARGEST_FRAME));
    let mut output = NodeOutput::try_new(config(1, LEAST_LARGEST_FRAME).output).unwrap();
    let mut frame = accepts(2, 1, 1);
    let mut reports = 0;
    for round in 0..2 {
        for other in 0..33_u8 {
            for (seen, again) in [(2, false), (2, true), (3, false), (3, true)] {
                let received = ClusterId([other + 100; 32]);
                frame[8..40].copy_from_slice(&received.0);
                let refused = node
                    .receive(server(seen), &frame, &mut output, &mut Vec::new())
                    .unwrap_err();
                let first = round == 0 && other < 32 && !again;
                reports += u32::from(first);
                assert_eq!(
                    refused,
                    ReceiveError::Foreign {
                        received,
                        seen: server(seen),
                        first
                    }
                );
            }
        }
    }
    assert_eq!((reports, node.refused().foreign), (64, 264));
}

/// A leader that cannot read back what it has to send sends a head instead,
/// stays a leader, and sends the entries once they can be read.
#[test]
fn an_append_that_cannot_be_read_leaves_as_its_head() {
    use std::os::unix::fs::FileExt as _;
    let mut net = Net::new(LARGEST_FRAME);
    // The first time leaves entries of the same lengths in the leader's
    // memory: none of those may leave in place of what it cannot read.
    let first = net.behind(MAX_ENTRIES);
    net.run(50);
    let (leader, follower) = net.behind(MAX_ENTRIES);
    assert_eq!((leader, follower), first);
    let mark = [7; COMMAND];
    let mut damaged = Vec::new();
    for file in std::fs::read_dir(net.root.dir(&leader.to_string())).unwrap() {
        let path = file.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let found = bytes.windows(COMMAND).rposition(|part| part == mark);
        let options = std::fs::OpenOptions::new().write(true).open(&path);
        if let (Some(at), Ok(file)) = (found, options) {
            // In place: the node has the file open.
            file.write_all_at(&[8], at as u64).unwrap();
            damaged.push((file, at as u64));
        }
    }
    assert_eq!(damaged.len(), 1);
    let lost = net.lost(leader, follower);
    let heads = net.appends[follower as usize][0];
    net.run(50);
    assert_eq!(net.leader(), Some(leader));
    // All but the last one, which is damaged.
    assert_eq!(net.entries(follower), net.entries(leader) - 1);
    assert!(net.lost(leader, follower).appends > lost.appends);
    assert_eq!(net.lost(leader, follower).messages, lost.messages);
    assert!(net.appends[follower as usize][0] > heads);
    for (file, at) in damaged {
        file.write_all_at(&[7], at).unwrap();
    }
    net.run(50);
    assert_eq!(net.leader(), Some(leader));
    assert_eq!(net.entries(follower), net.entries(leader));
}

/// A node whose term is the last one stays up, asks for no vote and says so.
#[test]
fn a_node_without_a_next_term_stays_a_follower() {
    let root = Root::new();
    let dir = root.dir("1");
    let config = config(1, LEAST_LARGEST_FRAME);
    let mut output = NodeOutput::try_new(config.output).unwrap();
    drop(create(&dir, &config));
    for (term, exhausted) in [(u64::MAX - 2, None), (u64::MAX - 1, Some(Exhausted::Term))] {
        save(&dir, term);
        let mut node = Node::open((StdDisk, &dir), Nothing, &config).unwrap();
        assert_eq!(node.exhausted(), exhausted);
        output.clear_peers();
        for now in 0..100 {
            node.tick(sample(now * MS), &mut output, &mut Vec::new())
                .unwrap();
        }
        assert!(node.node().is_up());
        assert_eq!(output.peers().next().is_none(), exhausted.is_some());
        assert_eq!(node.node().core().unwrap().term(), term);
    }
}

fn save(dir: &Path, term: u64) {
    let mut log = RaftLog::open(StdDisk, dir, geometry()).unwrap().log;
    log.save_hard_state(HardState {
        current_term: term,
        voted_for: None,
        commit: None,
    })
    .unwrap();
    log.close().unwrap();
}

/// The first copies of what a leader lost as it sent it again can still
/// arrive. Their answer ends the gap when it covers all of it: the next
/// entries leave at once. When the gap has grown by an entry that never left,
/// heads go on until a refusal, and then all that lacks leaves again.
#[test]
fn an_answer_to_a_late_copy_ends_the_gap_that_it_covers() {
    for grows in [false, true] {
        late_copy(grows);
    }
}

fn late_copy(grows: bool) {
    let root = Root::new();
    let config = config(1, LEAST_LARGEST_FRAME);
    let mut node = create(&root.dir("1"), &config);
    let mut output = NodeOutput::try_new(config.output).unwrap();
    let mut clients = Vec::new();
    // What each append to server 2 has: its previous index, its entries and
    // its epoch.
    let sent = |output: &NodeOutput| -> Vec<(u64, u64, u64)> {
        let to_two = output.peers().filter(|(to, _)| *to == server(2));
        to_two
            .filter_map(|(_, frame)| match message(1, frame).core {
                CoreMessage::Append {
                    prev_index,
                    entries,
                    epoch,
                    ..
                } => Some((prev_index, entries, epoch)),
                _ => None,
            })
            .collect()
    };
    let reply = |core| {
        let entries = Vec::new();
        frame(2, &Message { core, entries })
    };
    for now in 0..1_000 {
        node.tick(sample(now * MS), &mut output, &mut clients)
            .unwrap();
        for _ in 0..2 {
            let asked: Vec<Vec<u8>> = output
                .peers()
                .filter(|(to, _)| *to == server(2))
                .filter_map(|(_, frame)| match message(1, frame).core {
                    CoreMessage::PreVote { term, round, .. } => {
                        Some(reply(CoreMessage::PreVoteReply {
                            term,
                            round,
                            granted: true,
                        }))
                    }
                    CoreMessage::Vote { term, .. } => Some(reply(CoreMessage::VoteReply {
                        term,
                        granted: true,
                    })),
                    _ => None,
                })
                .collect();
            if !asked.is_empty() {
                output.clear_peers();
            }
            for frame in asked {
                node.receive(server(2), &frame, &mut output, &mut clients)
                    .unwrap();
            }
        }
        if node.node().core().unwrap().leads() {
            break;
        }
    }
    let term = node.node().core().unwrap().term();
    let answer = |outcome, epoch| {
        reply(CoreMessage::AppendReply {
            term,
            outcome,
            epoch,
        })
    };
    let propose = |node: &mut Node, output: &mut NodeOutput, command| {
        let request = Request::new(u64::from(CLIENT), 1, 1, 0);
        let command = vec![7; command];
        let message = Delivery::Request { request, command };
        node.deliver(CLIENT, message, output, &mut Vec::new())
            .unwrap();
    };
    node.tick(sample(2_000 * MS), &mut output, &mut clients)
        .unwrap();
    let epoch = sent(&output).last().unwrap().2;
    let accepted = |index| AppendOutcome::Accepted { index };
    node.receive(
        server(2),
        &answer(accepted(1), epoch),
        &mut output,
        &mut clients,
    )
    .unwrap();
    output.clear_peers();
    // Entry 3 takes the share, so the two cannot leave again.
    propose(&mut node, &mut output, 20);
    propose(
        &mut node,
        &mut output,
        karyos_cluster::service::MAX_COMMAND - 400,
    );
    assert_eq!(sent(&output), [(1, 1, epoch), (2, 1, epoch)]);
    let refused = AppendOutcome::Rejected { probe: 3, hint: 1 };
    node.receive(
        server(2),
        &answer(refused, epoch),
        &mut output,
        &mut clients,
    )
    .unwrap();
    let again = sent(&output).last().unwrap().2;
    assert_ne!(again, epoch);
    assert!(node.lost(server(2)).unwrap().appends > 0);
    output.clear_peers();
    if grows {
        // Entry 4 has room, and does not leave: 2 and 3 did not.
        propose(&mut node, &mut output, 20);
        assert_eq!(sent(&output), [(3, 0, again)]);
        output.clear_peers();
    }
    // The first copies of 2 and 3 arrive, of the epoch before.
    node.receive(
        server(2),
        &answer(accepted(3), epoch),
        &mut output,
        &mut clients,
    )
    .unwrap();
    output.clear_peers();
    propose(&mut node, &mut output, 20);
    if !grows {
        assert_eq!(sent(&output), [(3, 1, again)]);
        return;
    }
    // Entry 5 does not leave either.
    assert_eq!(sent(&output), [(4, 0, again)]);
    output.clear_peers();
    let refused = AppendOutcome::Rejected { probe: 4, hint: 3 };
    node.receive(
        server(2),
        &answer(refused, again),
        &mut output,
        &mut clients,
    )
    .unwrap();
    let sent = sent(&output);
    assert!(
        matches!(sent[..], [(3, 2, last)] if last != again),
        "{sent:?}"
    );
}
