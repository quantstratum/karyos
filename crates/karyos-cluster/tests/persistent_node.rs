// SPDX-License-Identifier: Apache-2.0

//! A node with a directory of its own and a fixed membership (karyos#1717,
//! ADR-0152 section 2) on real files: its lock, what it refuses, the
//! memberships that can come in, its whole log and its terminal faults.
//! The crashes of a creation are in `karyos-cluster-sim`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

mod frames;

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use karyos_archive::disk::{Disk, EntryKind, StdDisk};
use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::cluster_identity::{ClusterId, IdentityRecord};
use karyos_cluster::cluster_members;
use karyos_cluster::consensus::{LAN_DEDICATED, Message as CoreMessage};
use karyos_cluster::custom::Message;
use karyos_cluster::driver::{ConsensusCore as _, Limits, NodeId};
use karyos_cluster::fixed::{MembershipFault, SectionProblem};
use karyos_cluster::membership::{Membership, MembershipEntry};
use karyos_cluster::node::{
    CONSENSUS_SECTION_VERSION, Delivery, NodeError, NodeFault, Outbox, TimedConfig, TimedMessage,
};
use karyos_cluster::output::{NodeOutput, OutputSizes};
use karyos_cluster::peer_codec::{LARGEST_FRAME, PeerMessage, SnapshotPart, encode_frame};
use karyos_cluster::persistent::{
    LOCK_FILE, PersistentConfig, PersistentError, PersistentNode, ReceiveError, Record,
    SNAPSHOTS_DIR,
};
use karyos_cluster::service::{
    ClusteredService, ContainerConfig, Context, Envelope, MAX_COMMAND, RestoreRefused, ServicePart,
    ServiceSnapshot, SnapshotFull,
};
use karyos_cluster::snapshot::{Section, SectionKind, SectionRead, SnapshotConfig, SnapshotStore};
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{DedupConfig, Entry, HardState, RaftLog, Request};

use frames::Values as _;

const MS: u64 = 1_000_000;
const EPOCH: u64 = 1_800_000_000_000 * MS;
const CLIENT: NodeId = 9;
const PART_BYTES: usize = 64;

/// Its state is as many bytes as the last command says.
#[derive(Debug, Clone, Default)]
struct Sized {
    bytes: usize,
    commands: u64,
    /// The restores of every clone.
    restores: Arc<AtomicUsize>,
}

impl ClusteredService for Sized {
    fn on_command(
        &mut self,
        _: &mut Context<'_>,
        _: u64,
        command: &[u8],
        _: &mut [u8],
    ) -> Option<usize> {
        self.bytes = usize::from(command[0]);
        self.commands += 1;
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn snapshot(&self, parts: &mut ServiceSnapshot) -> Result<(), SnapshotFull> {
        parts.part(1, 1, &self.commands.to_le_bytes())?;
        parts.part(2, 1, &vec![7; self.bytes])
    }

    fn restore(&mut self, parts: &[ServicePart<'_>]) -> Result<(), RestoreRefused> {
        let _ = self.restores.fetch_add(1, Ordering::Relaxed);
        self.commands = u64::from_le_bytes(parts[0].bytes.try_into().unwrap());
        self.bytes = parts[1].bytes.len();
        Ok(())
    }
}

type Node = PersistentNode<Sized, StdDisk>;

/// A directory of its own, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "karyos-persistent-node-{}-{}",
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
    Geometry::new(1 << 16, 1 << 20).unwrap()
}

fn config(id: NodeId) -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_response_bytes(16),
    );
    PersistentConfig {
        id,
        voters: vec![3, 1, 2],
        identity: ClusterId([7; 32]),
        geometry: geometry(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits::W2,
            largest_frame: LARGEST_FRAME,
            container,
            backlog: BacklogLimits::of(&container),
        },
        // As little log as the policy can ask for.
        snapshots: SnapshotConfig::default()
            .with_every_entries(5)
            .with_keep(1)
            .with_allowance(0),
        part_bytes: PART_BYTES,
        parts: 2,
        largest_snapshot: 1 << 30,
        output: OutputSizes::least(3, LARGEST_FRAME).unwrap(),
    }
}

/// The voters 1, 2 and 3 as the core has them.
fn own() -> Membership {
    Membership::new(&[2, 3, 4], &[]).unwrap()
}

fn other() -> Membership {
    Membership::new(&[2, 3, 5], &[]).unwrap()
}

fn create(dir: &Path) -> Result<Node, PersistentError> {
    Node::create((StdDisk, dir), Sized::default(), &config(1))
}

fn open(dir: &Path) -> Result<Node, PersistentError> {
    Node::open((StdDisk, dir), Sized::default(), &config(1))
}

/// The error of a call that gives no node.
fn refusal(result: Result<Node, PersistentError>) -> PersistentError {
    match result {
        Ok(_) => panic!("a node"),
        Err(error) => error,
    }
}

/// Every file under `dir` but the lock, with its bytes.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else if path.file_name().unwrap() != LOCK_FILE {
            let bytes = std::fs::read(&path).unwrap();
            let _ = found.insert(path, bytes);
        }
    }
    found
}

struct Cluster {
    root: Root,
    /// By number, so the first is never one.
    nodes: Vec<Option<Node>>,
    now: u64,
    queue: VecDeque<(NodeId, NodeId, TimedMessage)>,
    /// The last append with entries to each server.
    appends: BTreeMap<NodeId, (NodeId, TimedMessage)>,
    received: Vec<TimedMessage>,
    snapshots_sent: usize,
    session: Option<(u64, u64)>,
}

impl Cluster {
    fn new() -> Self {
        let root = Root::new();
        let nodes = (0..4)
            .map(|id| {
                if id == 0 {
                    return None;
                }
                let dir = root.dir(&id.to_string());
                Some(Node::create((StdDisk, &dir), Sized::default(), &config(id)).unwrap())
            })
            .collect();
        Self {
            root,
            nodes,
            now: 0,
            queue: VecDeque::new(),
            appends: BTreeMap::new(),
            received: Vec::new(),
            snapshots_sent: 0,
            session: None,
        }
    }

    fn dir(&self, id: NodeId) -> PathBuf {
        self.root.dir(&id.to_string())
    }

    fn node(&self, id: NodeId) -> &Node {
        self.nodes[id as usize].as_ref().unwrap()
    }

    fn close(&mut self, id: NodeId) {
        self.nodes[id as usize]
            .take()
            .unwrap()
            .close()
            .finish()
            .unwrap();
    }

    fn open(&mut self, id: NodeId) {
        let dir = self.dir(id);
        self.nodes[id as usize] =
            Some(Node::open((StdDisk, &dir), Sized::default(), &config(id)).unwrap());
    }

    fn pump(&mut self) {
        while let Some((from, to, message)) = self.queue.pop_front() {
            if to == CLIENT {
                self.received.push(message);
                continue;
            }
            match &message {
                Delivery::Snapshot { .. } => self.snapshots_sent += 1,
                Delivery::Core(core) if !core.entries.is_empty() => {
                    let _ = self.appends.insert(to, (from, message.clone()));
                }
                _ => {}
            }
            self.deliver(from, to, message);
        }
    }

    fn deliver(&mut self, from: NodeId, to: NodeId, message: TimedMessage) {
        let mut out = Vec::new();
        if let Some(node) = self.nodes[to as usize].as_mut() {
            node.deliver_values(from, message, &mut out);
        }
        self.queue
            .extend(out.into_iter().map(|(next, message)| (to, next, message)));
    }

    fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.now += MS;
            for id in 1..=3 {
                let mut out = Vec::new();
                if let Some(node) = self.nodes[id as usize].as_mut() {
                    node.tick_values(sample(self.now), &mut out);
                }
                self.queue
                    .extend(out.into_iter().map(|(to, message)| (id, to, message)));
            }
            self.pump();
        }
    }

    fn leader(&self) -> Option<NodeId> {
        (1..=3).find(|&id| {
            self.nodes[id as usize]
                .as_ref()
                .and_then(|node| node.node().core())
                .is_some_and(|core| core.leads())
        })
    }

    fn elect(&mut self) -> NodeId {
        for _ in 0..5_000 {
            self.run(1);
            if self.leader().is_some() {
                self.run(40);
                if let Some(leader) = self.leader() {
                    return leader;
                }
            }
        }
        panic!("no server leads");
    }

    /// A command that leaves `bytes` of state, committed.
    fn command(&mut self, bytes: u8) {
        let leader = self.elect();
        let (epoch, sequence) = match self.session {
            Some(session) => session,
            None => {
                self.deliver(CLIENT, leader, Delivery::Register);
                self.run(40);
                match self.received.pop() {
                    Some(Delivery::Registered { epoch }) => (epoch, 0),
                    other => panic!("not registered: {other:?}"),
                }
            }
        };
        let request = Request::new(u64::from(CLIENT), epoch, sequence, sequence);
        self.deliver(
            CLIENT,
            leader,
            Delivery::Request {
                request,
                command: vec![bytes],
            },
        );
        self.run(40);
        assert!(matches!(self.received.pop(), Some(Delivery::Answer { .. })));
        self.session = Some((epoch, sequence + 1));
    }

    fn base(&self, id: NodeId) -> Option<u64> {
        self.node(id).node().base().map(|base| base.index)
    }

    fn commands(&self, id: NodeId) -> u64 {
        self.node(id).node().container().service().commands
    }
}

fn sample(now: u64) -> ClockSample {
    ClockSample {
        monotonic_ns: now,
        event_time_ns: EPOCH + now,
    }
}

fn sections_of(node: &Node) -> Vec<SectionRead> {
    node.node().latest_snapshot().unwrap().1
}

/// A server that ran and took snapshots, closed: its directory, the base
/// of its last snapshot and that snapshot's sections.
fn recorded() -> (Cluster, PathBuf, (u64, u64), Vec<SectionRead>) {
    let mut cluster = Cluster::new();
    for _ in 0..8 {
        cluster.command(3);
    }
    let base = cluster.node(1).node().base().unwrap();
    let sections = sections_of(cluster.node(1));
    cluster.close(1);
    let dir = cluster.dir(1);
    (cluster, dir, (base.index, base.term), sections)
}

/// Appends an entry with `payload` to the log in `dir`, committed or not.
fn append(dir: &Path, payload: Vec<u8>, commit: bool) -> (u64, u64) {
    let mut log = RaftLog::open(StdDisk, dir, geometry()).unwrap().log;
    let index = log.next_index().unwrap();
    let state = log.hard_state().unwrap();
    let entry = Entry {
        index,
        term: state.current_term,
        event_time: EPOCH,
        payload,
    };
    let _ = log.append(&[entry]).unwrap();
    let _ = log.sync().unwrap();
    if commit {
        log.save_hard_state(HardState {
            commit: Some(index),
            ..state
        })
        .unwrap();
    }
    log.close().unwrap();
    (index, state.current_term)
}

/// Replaces the snapshots of `dir` with one of `sections` at `base`.
fn replace_snapshot(dir: &Path, base: (u64, u64), sections: &[SectionRead]) {
    let snapshots = dir.join(SNAPSHOTS_DIR);
    std::fs::remove_dir_all(&snapshots).unwrap();
    std::fs::create_dir(&snapshots).unwrap();
    let written: Vec<Section<'_>> = sections
        .iter()
        .map(|section| Section::new(section.kind, section.version, &section.bytes))
        .collect();
    let _ = SnapshotStore::open(StdDisk, &snapshots, geometry(), config(1).snapshots)
        .unwrap()
        .store
        .write(base.0, base.1, &written)
        .unwrap();
}

/// Opens `dir`, which gives no node, and the service saw nothing.
fn refused_unseen(dir: &Path) -> NodeError {
    let service = Sized::default();
    let restores = Arc::clone(&service.restores);
    let error = refusal(Node::open((StdDisk, dir), service, &config(1)));
    assert_eq!(restores.load(Ordering::Relaxed), 0, "the service saw it");
    match error {
        PersistentError::Node(error) => error,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_server_that_was_away_over_several_snapshots_catches_up_by_appends() {
    let mut cluster = Cluster::new();
    let _ = cluster.elect();
    cluster.command(1);
    let leader = cluster.leader().unwrap();
    let away = leader % 3 + 1;
    let stays = 6 - leader - away;
    cluster.close(away);
    let mut bases = Vec::new();
    for _ in 0..20 {
        cluster.command(2);
        bases.push(cluster.base(leader));
    }
    bases.dedup();
    assert!(bases.len() > 3, "{bases:?}");
    // Every server that has the entries starts again from its disk.
    cluster.close(leader);
    cluster.close(stays);
    cluster.open(leader);
    cluster.open(stays);
    let _ = cluster.elect();
    cluster.open(away);
    let _ = cluster.elect();
    cluster.command(3);
    cluster.run(200);

    assert_eq!(cluster.snapshots_sent, 0);
    let entries = cluster.node(1).log_extent().entries;
    for id in 1..=3 {
        let node = cluster.node(id);
        assert_eq!(cluster.commands(id), 22);
        let extent = node.log_extent();
        assert_eq!((extent.first_index, extent.entries), (1, entries));
        assert!(extent.bytes > 0);
        assert!(cluster.base(id).is_some_and(|base| base > 20));
        // Each snapshot names the voters, first.
        let section = &sections_of(node)[0];
        assert_eq!(section.kind, SectionKind::Consensus);
        assert_eq!(section.bytes, MembershipEntry(own()).to_vec());
    }
}

/// `message` with one entry more, `payload`, at the end.
fn with_entry(message: &TimedMessage, payload: Vec<u8>) -> (TimedMessage, u64) {
    let Delivery::Core(core) = message else {
        panic!("not the core's");
    };
    let mut core = core.clone();
    let last = core.entries.last().unwrap().clone();
    let index = last.index + 1;
    core.entries.push(Entry {
        index,
        payload,
        ..last
    });
    if let CoreMessage::Append { entries, .. } = &mut core.core {
        *entries += 1;
    }
    (Delivery::Core(core), index)
}

/// Puts the answer to a pre-vote of server `from` in `output`, which writes
/// nothing: the frames that are there then.
fn answered<D: Disk + Clone>(
    node: &mut PersistentNode<Sized, D>,
    from: NodeId,
    output: &mut NodeOutput,
) -> Vec<Vec<u8>> {
    let vote = Message {
        core: CoreMessage::PreVote {
            term: 1_000,
            last_index: 0,
            last_term: 0,
            round: 1,
        },
        entries: Vec::new(),
    };
    let frame = frames::frame(from, &vote);
    let _ = node.receive(frames::server(from), &frame, output).unwrap();
    let there = in_output(output);
    assert_eq!(there.len(), 1);
    there
}

fn in_output(output: &NodeOutput) -> Vec<Vec<u8>> {
    output.peers().map(|(_, frame)| frame.to_vec()).collect()
}

fn core_term(message: &Message) -> u64 {
    match message.core {
        CoreMessage::Append { term, .. } => term,
        _ => panic!("no append"),
    }
}

fn malformed() -> Vec<u8> {
    let mut payload = MembershipEntry(own()).to_vec();
    // The count of voters.
    payload[14] = 0;
    payload
}

/// A follower whose core has none of the append it was last sent, with
/// that append.
fn behind() -> (Cluster, NodeId, NodeId, TimedMessage) {
    let mut cluster = Cluster::new();
    let leader = cluster.elect();
    let follower = leader % 3 + 1;
    cluster.command(1);
    cluster.close(follower);
    cluster.command(2);
    let (from, append) = cluster.appends[&follower].clone();
    assert_eq!(from, leader);
    cluster.open(follower);
    (cluster, leader, follower, append)
}

#[test]
fn an_append_with_another_membership_stops_the_node_before_its_core() {
    for payload in [MembershipEntry(other()).to_vec(), malformed()] {
        let (mut cluster, leader, follower, append) = behind();
        let (bad, index) = with_entry(&append, payload.clone());
        let before = cluster.node(follower).log_extent();
        let on_disk = files(&cluster.dir(follower));
        let Delivery::Core(bad) = &bad else {
            panic!("not the core's");
        };
        let node = cluster.nodes[follower as usize].as_mut().unwrap();
        let mut output = NodeOutput::try_new(config(1).output).unwrap();
        let there = answered(node, leader, &mut output);
        let frame = frames::frame(leader, bad);
        let _ = node
            .receive(frames::server(leader), &frame, &mut output)
            .unwrap();
        // The caller has its output back, and nothing more in it.
        assert_eq!(in_output(&output), there);
        assert!(output.clients().next().is_none());
        match node.stopped() {
            Some(NodeFault::Membership(MembershipFault::Other {
                index: at,
                expected,
                found,
            })) => assert_eq!((*at, **expected, **found), (index, own(), other())),
            Some(NodeFault::Membership(MembershipFault::Malformed {
                index: at,
                expected,
                ..
            })) => {
                assert_eq!((*at, **expected), (index, own()));
                assert_eq!(payload, malformed());
            }
            fault => panic!("{fault:?}"),
        }
        // Nothing of the batch, its good entries included.
        assert_eq!(node.log_extent(), before);
        assert_eq!(files(&cluster.root.dir(&follower.to_string())), on_disk);
        // Down for good, and readable.
        let mut out: Outbox<TimedMessage> = Vec::new();
        node.deliver_values(leader, append, &mut out);
        node.tick_values(sample(cluster.now + 60_000 * MS), &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert!(!node.node().is_up());
        assert!(node.stopped().is_some());

        // Only an open goes on.
        drop(cluster.nodes[follower as usize].take());
        cluster.open(follower);
        cluster.command(3);
        cluster.run(200);
        assert_eq!(cluster.commands(follower), 3);
        assert!(cluster.node(follower).stopped().is_none());
    }
}

/// A frame is checked before what it holds: a broken one is as lost, also with
/// another membership in it, and the next good one is taken.
#[test]
fn a_broken_append_does_not_stop_it_whatever_it_holds() {
    let (mut cluster, leader, follower, append) = behind();
    let before = cluster.node(follower).log_extent();
    let (bad, _) = with_entry(&append, MembershipEntry(other()).to_vec());
    let Delivery::Core(bad) = &bad else {
        panic!("not the core's");
    };
    let good = frames::frame(leader, bad);
    let mut longer = good.clone();
    longer.push(0);
    // One entry more than there are, and 65: the count is after the fixed
    // fields, the length of an entry before it.
    let count = 48 + 12 + 40 + 2;
    let counted = |more: u16| {
        let mut frame = good.clone();
        let (at, end) = (count, count + 2);
        let held = u16::from_le_bytes(frame[at..end].try_into().unwrap());
        assert_eq!(usize::from(held), bad.entries.len());
        frame[at..end].copy_from_slice(&more.to_le_bytes());
        frame
    };
    let held = u16::try_from(bad.entries.len()).unwrap();
    let mut output = NodeOutput::try_new(config(1).output).unwrap();
    let mut refused = 0;
    for frame in [
        good[..good.len() - 1].to_vec(),
        longer,
        counted(held + 1),
        counted(65),
    ] {
        let node = cluster.nodes[follower as usize].as_mut().unwrap();
        let taken = node.receive(frames::server(leader), &frame, &mut output);
        assert!(matches!(taken, Err(ReceiveError::Frame(_))), "{taken:?}");
        refused += 1;
        assert_eq!(node.refused().malformed, refused);
        assert!(node.stopped().is_none());
        assert_eq!(node.log_extent(), before);
    }
    assert!(output.peers().next().is_none() && output.clients().next().is_none());
    cluster.deliver(leader, follower, append);
    assert!(cluster.node(follower).log_extent().entries > before.entries);
}

#[test]
fn an_append_of_an_earlier_term_and_one_with_its_own_membership_do_not_stop_it() {
    let (mut cluster, leader, follower, append) = behind();
    let (stale, _) = with_entry(&append, MembershipEntry(other()).to_vec());
    let Delivery::Core(core) = &stale else {
        panic!("not the core's");
    };
    let later = core_term(core) + 1;
    // It learns a later term first.
    let vote = Message {
        core: CoreMessage::Vote {
            term: later,
            last_index: 0,
            last_term: 0,
        },
        entries: Vec::new(),
    };
    let node = cluster.nodes[follower as usize].as_mut().unwrap();
    node.deliver_values(leader, Delivery::Core(vote), &mut Vec::new());
    assert_eq!(node.node().core().unwrap().term(), later);
    let before = cluster.node(follower).log_extent();
    cluster.deliver(leader, follower, stale);
    assert!(cluster.node(follower).stopped().is_none());
    assert_eq!(cluster.node(follower).log_extent(), before);

    let (mut same, index) = with_entry(&append, MembershipEntry(own()).to_vec());
    if let Delivery::Core(core) = &mut same
        && let CoreMessage::Append { term, .. } = &mut core.core
    {
        *term = later;
    }
    cluster.deliver(leader, follower, same);
    assert!(cluster.node(follower).stopped().is_none());
    let extent = cluster.node(follower).log_extent();
    assert!(extent.entries <= index);
}

#[test]
fn a_part_of_a_snapshot_is_not_taken() {
    let mut cluster = Cluster::new();
    let leader = cluster.elect();
    let follower = leader % 3 + 1;
    for _ in 0..8 {
        cluster.command(1);
    }
    let base = cluster.base(leader).unwrap();
    let stands = cluster.base(follower);
    let part = PeerMessage::SnapshotPart(SnapshotPart {
        transfer: 1,
        term: 1,
        base_index: base,
        base_term: 1,
        total: 8,
        offset: 0,
        digest: 1,
        part_crc: 1,
        bytes: &[1; 8],
    });
    let mut frame = [0; 256];
    let from = frames::server(leader);
    let length = encode_frame(frames::CLUSTER, from, &part, &mut frame).unwrap();
    let mut output = NodeOutput::try_new(config(1).output).unwrap();
    let node = cluster.nodes[follower as usize].as_mut().unwrap();
    assert_eq!(
        node.receive(from, &frame[..length], &mut output),
        Err(ReceiveError::Unserved)
    );
    assert_eq!(cluster.base(follower), stands);
    assert!(cluster.node(follower).stopped().is_none());
}

#[test]
fn another_membership_in_the_log_is_refused_before_anything_is_repaired_or_restored() {
    for commit in [false, true] {
        let (_cluster, dir, _, _) = recorded();
        let (index, _) = append(&dir, MembershipEntry(other()).to_vec(), commit);
        let before = files(&dir);
        assert!(matches!(
            refused_unseen(&dir),
            NodeError::Membership(MembershipFault::Other { index: at, found, .. })
                if at == index && *found == other()
        ));
        assert_eq!(files(&dir), before, "repaired");
    }
    let (_cluster, dir, _, _) = recorded();
    let (index, _) = append(&dir, malformed(), false);
    assert!(matches!(
        refused_unseen(&dir),
        NodeError::Membership(MembershipFault::Malformed { index: at, .. }) if at == index
    ));
    // Its own is no other, whatever wrote it.
    let (_cluster, dir, _, _) = recorded();
    let _ = append(&dir, MembershipEntry(own()).to_vec(), true);
    assert!(open(&dir).is_ok());
}

#[test]
fn another_membership_below_the_snapshot_is_found_too() {
    let (_cluster, dir, _, sections) = recorded();
    let base = append(&dir, MembershipEntry(other()).to_vec(), true);
    let _ = append(&dir, Vec::new(), true);
    replace_snapshot(&dir, base, &sections);
    assert!(matches!(
        refused_unseen(&dir),
        NodeError::Membership(MembershipFault::Other { index, .. }) if index == base.0
    ));
}

#[test]
fn the_snapshot_holds_exactly_one_section_with_the_nodes_membership() {
    let (_cluster, dir, base, sections) = recorded();
    assert_eq!(sections[0].kind, SectionKind::Consensus);
    let with = |change: &dyn Fn(&mut Vec<SectionRead>)| {
        let mut changed = sections.clone();
        change(&mut changed);
        replace_snapshot(&dir, base, &changed);
        refused_unseen(&dir)
    };
    let problem = |error: NodeError| match error {
        NodeError::Section { index, problem } => {
            assert_eq!(index, base.0);
            problem
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        problem(with(&|sections| drop(sections.remove(0)))),
        SectionProblem::Missing
    );
    assert_eq!(
        problem(with(&|sections| {
            let again = sections[0].clone();
            sections.push(again);
        })),
        SectionProblem::Repeated
    );
    assert_eq!(
        problem(with(&|sections| {
            sections[0].version = CONSENSUS_SECTION_VERSION + 1;
        })),
        SectionProblem::Version(CONSENSUS_SECTION_VERSION + 1)
    );
    assert_eq!(
        problem(with(&|sections| sections[0].bytes.clear())),
        SectionProblem::Length(0)
    );
    // The schema version of the message.
    assert_eq!(
        problem(with(&|sections| sections[0].bytes[4] = 1)),
        SectionProblem::Schema(1)
    );
    assert!(matches!(
        problem(with(&|sections| sections[0].bytes = malformed())),
        SectionProblem::Entry(_)
    ));
    assert!(matches!(
        with(&|sections| sections[0].bytes = MembershipEntry(other()).to_vec()),
        NodeError::Membership(MembershipFault::Other { index, found, .. })
            if index == base.0 && *found == other()
    ));

    // The section last, as an earlier build wrote it, is read.
    let mut earlier = sections.clone();
    earlier.rotate_left(1);
    replace_snapshot(&dir, base, &earlier);
    let node = open(&dir).unwrap();
    assert_eq!(node.node().base().map(|base| base.index), Some(base.0));
    let service = node.node().container().service();
    assert_eq!(service.restores.load(Ordering::Relaxed), 1);
    assert_eq!(service.bytes, 3);
}

#[test]
fn a_service_that_outgrows_its_snapshot_is_reported_and_does_not_stop_the_node() {
    let mut cluster = Cluster::new();
    for _ in 0..8 {
        cluster.command(1);
    }
    let base = cluster.base(1).unwrap();
    // 8 bytes of the first part, and more than what is left.
    for _ in 0..12 {
        cluster.command(200);
    }
    let node = cluster.node(1);
    let refused = node.node().snapshot_refused().unwrap();
    assert_eq!(refused.asked, 208);
    assert!(refused.index > base);
    assert!(node.stopped().is_none());
    let kept = cluster.base(1).unwrap();
    assert!(kept < refused.index);
    assert_eq!(cluster.commands(1), 20);
    // It fits again: the next one due is taken.
    for _ in 0..12 {
        cluster.command(1);
    }
    assert!(cluster.node(1).node().snapshot_refused().is_none());
    assert!(cluster.base(1).unwrap() > kept);
    cluster.close(1);
    cluster.open(1);
    assert_eq!(cluster.node(1).log_extent().first_index, 1);
}

#[test]
fn a_snapshot_that_cannot_be_written_stops_the_node() {
    let mut cluster = Cluster::new();
    let leader = cluster.elect();
    let follower = leader % 3 + 1;
    cluster.command(1);
    std::fs::remove_dir_all(cluster.dir(follower).join(SNAPSHOTS_DIR)).unwrap();
    for _ in 0..8 {
        cluster.command(1);
    }
    let node = cluster.node(follower);
    assert!(matches!(node.stopped(), Some(NodeFault::Snapshot(_))));
    assert!(!node.node().is_up());
    // The last values of a node that is down.
    assert_eq!(node.log_extent().first_index, 1);
    assert!(node.log_extent().entries > 0);
    drop(cluster.nodes[follower as usize].take());
    cluster.open(follower);
    cluster.command(1);
    cluster.run(200);
    assert_eq!(cluster.commands(follower), 10);
}

#[test]
fn a_configuration_that_is_refused_touches_nothing() {
    let root = Root::new();
    let refuses = |change: &dyn Fn(&mut PersistentConfig)| {
        let mut config = config(1);
        change(&mut config);
        for call in [Node::create, Node::open] {
            let error = refusal(call((StdDisk, &root.0), Sized::default(), &config));
            assert!(
                matches!(
                    error,
                    PersistentError::Config(_)
                        | PersistentError::NotAVoter(_)
                        | PersistentError::Parts { .. }
                        | PersistentError::PartBytes { .. }
                        | PersistentError::LargestSnapshot(_)
                        | PersistentError::VoterZero
                        | PersistentError::Timers { .. }
                        | PersistentError::Output(_)
                ),
                "{error:?}"
            );
        }
        assert_eq!(std::fs::read_dir(&root.0).unwrap().count(), 0);
    };
    refuses(&|config| config.id = 4);
    refuses(&|config| config.voters = vec![1, 2]);
    refuses(&|config| config.voters = vec![1, 2, 3, 4]);
    refuses(&|config| config.voters = vec![1, 2, 2]);
    refuses(&|config| config.voters = vec![0, 1, 2]);
    refuses(&|config| config.timed.container = config.timed.container.with_timers(1_023));
    refuses(&|config| config.output.peers -= 1);
    refuses(&|config| config.timed.profile.tick_us = 0);
    refuses(&|config| config.snapshots = config.snapshots.with_keep(0));
    refuses(&|config| config.timed.limits.in_flight_entries = 0);
    refuses(&|config| config.timed.limits.log_read_bytes = 65_616);
    refuses(&|config| config.timed.largest_frame -= 65_536 * 16);
    refuses(&|config| config.timed.largest_frame += 1);
    refuses(&|config| {
        config.timed.container =
            ContainerConfig::default().with_dedup(DedupConfig::default().with_sessions(0));
    });
    refuses(&|config| config.parts = 0);
    refuses(&|config| config.parts = usize::MAX);
    refuses(&|config| config.part_bytes = usize::MAX);
    // A limit that allows them does not give the memory for them.
    let mut most = config(1);
    (most.part_bytes, most.largest_snapshot) = (usize::MAX / 2, u64::MAX);
    refuses(&|config| *config = most.clone());
    for call in [Node::create, Node::open] {
        let error = refusal(call((StdDisk, &root.0), Sized::default(), &most));
        assert!(
            matches!(error, PersistentError::PartBytes { .. }),
            "{error:?}"
        );
    }
}

/// A directory that an earlier build made for the voters 0, 1 and 2: with
/// them, and with numbers that a node takes, both calls refuse it, and it
/// stays as it is.
#[test]
fn a_directory_with_a_voter_0_never_opens_again() {
    let root = Root::new();
    drop(create(&root.0).unwrap());
    let voters = Membership::new(&[1, 2, 3], &[]).unwrap();
    std::fs::write(
        root.0.join(cluster_members::CLUSTER_MEMBERS_FILE),
        cluster_members::encode(voters),
    )
    .unwrap();
    let before = files(&root.0);
    let mut old = config(1);
    old.voters = vec![0, 1, 2];
    for call in [Node::create, Node::open] {
        assert!(matches!(
            refusal(call((StdDisk, &root.0), Sized::default(), &old)),
            PersistentError::VoterZero
        ));
        assert!(matches!(
            refusal(call((StdDisk, &root.0), Sized::default(), &config(1))),
            PersistentError::OtherVoters { found, .. } if *found == voters
        ));
        assert_eq!(files(&root.0), before);
    }
}

#[test]
fn a_node_of_another_cluster_or_other_voters_is_refused() {
    let root = Root::new();
    drop(create(&root.0).unwrap());
    let before = files(&root.0);
    let mut voters = config(1);
    voters.voters = vec![1, 2, 4];
    let mut identity = config(1);
    identity.identity = ClusterId([8; 32]);
    for call in [Node::create, Node::open] {
        assert!(matches!(
            refusal(call((StdDisk, &root.0), Sized::default(), &voters)),
            PersistentError::OtherVoters { expected, found } if *expected == other() && *found == own()
        ));
        assert!(matches!(
            refusal(call((StdDisk, &root.0), Sized::default(), &identity)),
            PersistentError::OtherIdentity { .. }
        ));
    }
    assert!(matches!(refusal(create(&root.0)), PersistentError::Exists));
    assert_eq!(files(&root.0), before);
    assert!(open(&root.0).is_ok());
}

#[test]
fn a_record_that_is_damaged_or_lost_or_isolated_is_refused_by_both() {
    let both = |dir: &Path| {
        let before = files(dir);
        let errors = [refusal(create(dir)), refusal(open(dir))];
        assert_eq!(files(dir), before);
        errors
    };
    for (name, record) in [
        ("cluster-members", Record::Voters),
        ("cluster-identity", Record::Identity),
    ] {
        let root = Root::new();
        drop(create(&root.0).unwrap());
        let path = root.0.join(name);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[30] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        for error in both(&root.0) {
            assert!(
                match record {
                    Record::Voters => matches!(error, PersistentError::Voters(_)),
                    Record::Identity => matches!(error, PersistentError::Identity(_)),
                },
                "{error:?}"
            );
        }
        std::fs::remove_file(&path).unwrap();
        for error in both(&root.0) {
            assert!(
                matches!(error, PersistentError::Missing(missing) if missing == record),
                "{error:?}"
            );
        }
    }

    let root = Root::new();
    drop(create(&root.0).unwrap());
    let isolated = IdentityRecord {
        identity: ClusterId([7; 32]),
        isolated_from: Some(ClusterId([6; 32])),
    };
    std::fs::write(root.0.join("cluster-identity"), isolated.encode()).unwrap();
    for error in both(&root.0) {
        assert!(matches!(error, PersistentError::Isolated), "{error:?}");
    }
}

#[test]
fn a_directory_of_another_origin_is_never_taken() {
    // Without records: a log, or what is left of one, in this layout and in
    // the ones with directories beside each other.
    for name in [
        "hard-state",
        "first-index",
        "log-origin",
        "durable-mark",
        "integrity.journal",
        "0000000000000001-0000000000000000.seg",
        "snapshot-manifest",
        "something",
        "log/",
        "snap/",
        "snapshots/",
    ] {
        let root = Root::new();
        match name.strip_suffix('/') {
            Some(dir) => std::fs::create_dir(root.0.join(dir)).unwrap(),
            None => std::fs::write(root.0.join(name), b"state").unwrap(),
        }
        let missing = |error: PersistentError| {
            assert!(
                matches!(error, PersistentError::Missing(Record::Voters)),
                "{name}: {error:?}"
            );
        };
        missing(refusal(create(&root.0)));
        missing(refusal(open(&root.0)));

        // With both records it is no unfinished creation either.
        std::fs::write(
            root.0.join("cluster-members"),
            cluster_members::encode(own()),
        )
        .unwrap();
        let identity = IdentityRecord {
            identity: ClusterId([7; 32]),
            isolated_from: None,
        };
        std::fs::write(root.0.join("cluster-identity"), identity.encode()).unwrap();
        let before = files(&root.0);
        let error = refusal(create(&root.0));
        if name == "first-index" {
            assert!(matches!(error, PersistentError::Exists), "{error:?}");
        } else {
            let expected = name.trim_end_matches('/');
            assert!(
                matches!(&error, PersistentError::Foreign(found) if found == expected),
                "{name}: {error:?}"
            );
        }
        assert!(matches!(refusal(open(&root.0)), PersistentError::Node(_)));
        assert_eq!(files(&root.0), before);
    }
    // An identity alone, as an earlier build leaves it.
    let root = Root::new();
    let identity = IdentityRecord {
        identity: ClusterId([7; 32]),
        isolated_from: None,
    };
    std::fs::write(root.0.join("cluster-identity"), identity.encode()).unwrap();
    for result in [create(&root.0), open(&root.0)] {
        assert!(matches!(
            refusal(result),
            PersistentError::Missing(Record::Voters)
        ));
    }
}

#[test]
fn a_watermark_whose_first_write_was_cut_short_is_an_unfinished_creation() {
    let root = Root::new();
    drop(create(&root.0).unwrap());
    let mark = std::fs::read(root.0.join("durable-mark")).unwrap();
    let records = ["cluster-members", "cluster-identity"]
        .map(|name| (name, std::fs::read(root.0.join(name)).unwrap()));
    for cut in [0, 5, 20, 31, 64] {
        let root = Root::new();
        for (name, bytes) in &records {
            std::fs::write(root.0.join(name), bytes).unwrap();
        }
        let mut torn = mark.clone();
        torn[cut..].fill(0);
        std::fs::write(root.0.join("durable-mark"), torn).unwrap();
        assert!(matches!(
            refusal(open(&root.0)),
            PersistentError::NotCreated
        ));
        drop(create(&root.0).unwrap());
        assert!(open(&root.0).is_ok());
    }
    // One that was set is a log's.
    let (_cluster, dir, _, _) = recorded();
    std::fs::remove_file(dir.join("first-index")).unwrap();
    assert!(matches!(refusal(create(&dir)), PersistentError::Foreign(_)));
    assert!(matches!(refusal(open(&dir)), PersistentError::Node(_)));
}

#[test]
fn a_log_that_lost_its_beginning_is_refused() {
    let (_cluster, dir, _, _) = recorded();
    let snapshots = SnapshotStore::open(
        StdDisk,
        &dir.join(SNAPSHOTS_DIR),
        geometry(),
        config(1).snapshots,
    )
    .unwrap()
    .store;
    let mut log = RaftLog::open(StdDisk, &dir, geometry()).unwrap().log;
    let last = log.last_index().unwrap();
    let base = last + 10;
    let mut snapshots = snapshots;
    let _ = snapshots
        .write(base, 9, &[Section::new(SectionKind::Service, 1, b"state")])
        .unwrap();
    log.install(base, 9, &snapshots).unwrap();
    drop(log);
    drop(snapshots);
    let before = files(&dir);
    assert!(matches!(
        refused_unseen(&dir),
        NodeError::NotWhole { first_index } if first_index == base + 1
    ));
    assert_eq!(files(&dir), before);
}

#[test]
fn a_log_with_a_purged_prefix_is_refused() {
    let (_cluster, dir, base, _) = recorded();
    let mut log = RaftLog::open(StdDisk, &dir, geometry()).unwrap().log;
    let first = log.purge_prefix(base.0).unwrap();
    drop(log);
    assert!(first > 1, "{first}");
    let before = files(&dir);
    assert!(matches!(
        refused_unseen(&dir),
        NodeError::NotWhole { first_index } if first_index == first
    ));
    assert_eq!(files(&dir), before);
}

#[test]
fn one_node_has_the_directory_and_a_failed_call_leaves_it() {
    let root = Root::new();
    let node = create(&root.0).unwrap();
    for result in [create(&root.0), open(&root.0)] {
        assert!(matches!(refusal(result), PersistentError::Busy));
    }
    node.close().finish().unwrap();
    // A call that fails under the lock gives it back.
    assert!(matches!(refusal(create(&root.0)), PersistentError::Exists));
    let node = open(&root.0).unwrap();
    assert!(matches!(refusal(open(&root.0)), PersistentError::Busy));
    drop(node);
    assert!(open(&root.0).is_ok());
    // The file is empty, and stays when a node goes.
    assert_eq!(std::fs::read(root.0.join(LOCK_FILE)).unwrap(), b"");
}

#[test]
fn of_many_first_creations_at_once_one_has_the_directory() {
    for _ in 0..20 {
        let root = Root::new();
        let start = Barrier::new(4);
        // Each keeps what it got until all have tried.
        let end = Barrier::new(4);
        let made: usize = std::thread::scope(|scope| {
            let tries: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let _ = start.wait();
                        let result = create(&root.0);
                        let _ = end.wait();
                        match result {
                            Ok(_) => 1,
                            Err(PersistentError::Busy) => 0,
                            Err(error) => panic!("{error:?}"),
                        }
                    })
                })
                .collect();
            tries.into_iter().map(|one| one.join().unwrap()).sum()
        });
        assert_eq!(made, 1);
        assert!(open(&root.0).is_ok());
    }
}

/// Real files whose writes and syncs all fail while `failing`.
#[derive(Debug, Clone, Default)]
struct Failing {
    failing: Arc<AtomicBool>,
    refused: Arc<AtomicUsize>,
}

impl Failing {
    fn pass(&self) -> io::Result<()> {
        if self.failing.load(Ordering::Relaxed) {
            let _ = self.refused.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::other("an injected failure"));
        }
        Ok(())
    }
}

impl Disk for Failing {
    type File = <StdDisk as Disk>::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        self.pass()?;
        StdDisk.create(path)
    }
    fn create_new(&mut self, path: &Path) -> io::Result<Self::File> {
        self.pass()?;
        StdDisk.create_new(path)
    }
    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open(path)
    }
    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open_read(path)
    }
    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.pass()?;
        StdDisk.write_at(file, offset, bytes)
    }
    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        StdDisk.read_at(file, offset, buf)
    }
    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        StdDisk.len(file)
    }
    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        self.pass()?;
        StdDisk.set_len(file, len)
    }
    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        self.pass()?;
        StdDisk.sync(file)
    }
    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        self.pass()?;
        StdDisk.sync_dir(dir)
    }
    fn create_dir(&mut self, path: &Path) -> io::Result<()> {
        self.pass()?;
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
        self.pass()?;
        StdDisk.remove(path)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.pass()?;
        StdDisk.rename(from, to)
    }
    fn lock(&mut self, file: &Self::File) -> io::Result<()> {
        StdDisk.lock(file)
    }
}

#[test]
fn a_failed_periodic_seal_stops_the_node_with_no_later_write() {
    let mut cluster = Cluster::new();
    let leader = cluster.elect();
    let follower = leader % 3 + 1;
    cluster.command(1);
    // As a crash does: a committed tail that no seal covers.
    drop(cluster.nodes[follower as usize].take());
    let dir = cluster.dir(follower);
    let disk = Failing::default();
    let mut node =
        PersistentNode::open((disk.clone(), &dir), Sized::default(), &config(follower)).unwrap();
    let mut out: Outbox<TimedMessage> = Vec::new();
    node.tick_values(sample(cluster.now), &mut out);
    node.tick_values(sample(cluster.now + MS), &mut out);
    let extent = node.log_extent();
    let mut output = NodeOutput::try_new(config(follower).output).unwrap();
    let there = answered(&mut node, leader, &mut output);
    disk.failing.store(true, Ordering::Relaxed);
    // One call never runs a whole election timeout: the seal is all there
    // is to write.
    let late = sample(cluster.now + 2_000 * MS);
    let _ = node.tick(late, &mut output).unwrap();
    assert_eq!(in_output(&output), there);
    let fault = format!("{:?}", node.stopped());
    assert!(
        matches!(node.stopped(), Some(NodeFault::Storage(_))),
        "{fault}"
    );
    assert!(fault.contains("an injected failure"), "{fault}");
    assert!(!node.node().is_up());
    assert_eq!(disk.refused.load(Ordering::Relaxed), 1);
    assert_eq!(node.log_extent(), extent);
    // The disk works again, and still only an open goes on.
    disk.failing.store(false, Ordering::Relaxed);
    node.tick_values(sample(cluster.now + 9_000 * MS), &mut out);
    assert!(!node.node().is_up());
    assert!(out.is_empty(), "{out:?}");
    drop(node);
    cluster.open(follower);
}

#[test]
fn a_part_that_is_refused_counts_in_the_size_that_was_asked_for() {
    let mut slots = ServiceSnapshot::new(1_000, 1);
    slots.part(1, 1, &[0; 10]).unwrap();
    assert!(matches!(
        slots.part(2, 1, &[0; 100]),
        Err(SnapshotFull::Parts { .. })
    ));
    assert_eq!(slots.asked(), 110);
    let mut bytes = ServiceSnapshot::new(50, 4);
    bytes.part(1, 1, &[0; 10]).unwrap();
    assert!(matches!(
        bytes.part(2, 1, &[0; 100]),
        Err(SnapshotFull::Bytes { .. })
    ));
    assert_eq!(bytes.asked(), 110);
}

#[test]
fn a_link_is_refused_before_anything_is_written_or_removed() {
    use std::os::unix::fs::symlink;
    // In place of the snapshots: the node's own log, and another node's
    // snapshots, both of which a clean up would take for unfinished ones.
    let (_cluster, dir, _, _) = recorded();
    let snapshots = dir.join(SNAPSHOTS_DIR);
    let elsewhere = Root::new();
    let others = elsewhere.0.join("others");
    std::fs::rename(&snapshots, &others).unwrap();
    std::fs::remove_file(others.join("snapshot-manifest")).unwrap();
    let theirs = files(&others);
    assert!(!theirs.is_empty());
    for target in [Path::new("."), &others] {
        symlink(target, &snapshots).unwrap();
        let root: Vec<_> = root_files(&dir);
        assert!(root.iter().any(|(name, _)| {
            Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "seg")
        }));
        for result in [open(&dir), create(&dir)] {
            assert!(matches!(
                refusal(result),
                PersistentError::Foreign(name) if name == SNAPSHOTS_DIR
            ));
        }
        assert_eq!(root_files(&dir), root);
        assert_eq!(files(&others), theirs);
        std::fs::remove_file(&snapshots).unwrap();
        // The disk itself takes no link for the directory either.
        symlink(target, &snapshots).unwrap();
        assert!(StdDisk.create_dir(&snapshots).is_err());
        std::fs::remove_file(&snapshots).unwrap();
    }

    // In place of a temporary file, or inside the snapshots.
    let victim = elsewhere.0.join("victim");
    std::fs::write(&victim, b"another node's").unwrap();
    for name in [
        "cluster-members.tmp",
        "cluster-identity.tmp",
        "log-origin.tmp",
        "first-index.tmp",
        "durable-mark",
        "cluster-lock",
    ] {
        let root = Root::new();
        symlink(&victim, root.0.join(name)).unwrap();
        assert!(
            matches!(
                refusal(create(&root.0)),
                PersistentError::Foreign(found) if found == name
            ),
            "{name}"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"another node's");
    }
    let root = Root::new();
    drop(create(&root.0).unwrap());
    symlink(
        &victim,
        root.0.join(SNAPSHOTS_DIR).join("snapshot-manifest.tmp"),
    )
    .unwrap();
    assert!(matches!(
        refusal(open(&root.0)),
        PersistentError::Foreign(_)
    ));
    assert_eq!(std::fs::read(&victim).unwrap(), b"another node's");
}

#[test]
fn a_lock_that_is_no_regular_file_is_never_opened() {
    use std::os::unix::fs::symlink;
    let held = Root::new();
    let _node = create(&held.0).unwrap();
    let nowhere = held.0.join("nowhere");
    for target in [held.0.join(LOCK_FILE), nowhere.clone()] {
        let root = Root::new();
        symlink(&target, root.0.join(LOCK_FILE)).unwrap();
        for result in [create(&root.0), open(&root.0)] {
            let error = refusal(result);
            assert!(
                matches!(&error, PersistentError::Foreign(name) if name == LOCK_FILE),
                "{error:?}"
            );
        }
    }
    assert!(!nowhere.exists());
    let root = Root::new();
    std::fs::create_dir(root.0.join(LOCK_FILE)).unwrap();
    assert!(matches!(
        refusal(create(&root.0)),
        PersistentError::Foreign(name) if name == LOCK_FILE
    ));
}

/// Where the file system ignores case; elsewhere the store is another one.
#[test]
fn the_snapshots_are_looked_at_by_the_path_that_is_used() {
    use std::os::unix::fs::symlink;
    let root = Root::new();
    drop(create(&root.0).unwrap());
    let listed = root.0.join("Snapshots");
    std::fs::rename(root.0.join(SNAPSHOTS_DIR), &listed).unwrap();
    if !root.0.join(SNAPSHOTS_DIR).exists() {
        return;
    }
    let victim = root.dir("elsewhere").join("victim");
    std::fs::write(&victim, b"another node's").unwrap();
    symlink(&victim, listed.join("snapshot-manifest.tmp")).unwrap();
    assert!(matches!(
        refusal(open(&root.0)),
        PersistentError::Foreign(_)
    ));
    assert_eq!(std::fs::read(&victim).unwrap(), b"another node's");
}

/// The files of `dir` itself, without the lock.
fn root_files(dir: &Path) -> Vec<(OsString, Vec<u8>)> {
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(Result::unwrap)
        .filter(|entry| entry.file_type().unwrap().is_file() && entry.file_name() != LOCK_FILE)
        .map(|entry| (entry.file_name(), std::fs::read(entry.path()).unwrap()))
        .collect();
    found.sort_unstable();
    found
}

/// Linux only: other systems refuse such a name themselves.
#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_utf8_makes_a_creation_refuse() {
    use std::os::unix::ffi::OsStringExt as _;
    let root = Root::new();
    let name = OsString::from_vec(vec![b'l', 0xff, b'g']);
    std::fs::write(root.0.join(&name), b"state").unwrap();
    assert!(matches!(
        refusal(create(&root.0)),
        PersistentError::Missing(Record::Voters)
    ));
    std::fs::remove_file(root.0.join(&name)).unwrap();
    std::fs::write(
        root.0.join("cluster-members"),
        cluster_members::encode(own()),
    )
    .unwrap();
    let identity = IdentityRecord {
        identity: ClusterId([7; 32]),
        isolated_from: None,
    };
    std::fs::write(root.0.join("cluster-identity"), identity.encode()).unwrap();
    std::fs::write(root.0.join(&name), b"state").unwrap();
    assert!(matches!(
        refusal(create(&root.0)),
        PersistentError::Foreign(_)
    ));
    assert!(!root.0.join("first-index").exists());
}

#[test]
fn a_refused_open_may_clean_its_snapshots_and_leaves_its_log() {
    let (_cluster, dir, _, _) = recorded();
    let (index, _) = append(&dir, MembershipEntry(other()).to_vec(), false);
    // What a crash leaves of a snapshot that was never published.
    let snapshots = dir.join(SNAPSHOTS_DIR);
    let published = files(&snapshots);
    let mut orphans = 0;
    for path in published.keys() {
        let name = path.file_name().unwrap().to_str().unwrap();
        if let Some((_, rest)) = name.split_once('-').filter(|(id, _)| id.len() == 16) {
            std::fs::copy(path, snapshots.join(format!("{:016x}-{rest}", 0xff))).unwrap();
            orphans += 1;
        }
    }
    assert!(orphans > 0);
    let log = root_files(&dir);
    assert!(matches!(
        refused_unseen(&dir),
        NodeError::Membership(MembershipFault::Other { index: at, .. }) if at == index
    ));
    assert_eq!(root_files(&dir), log);
    assert_eq!(files(&snapshots), published);
}

/// Appends `payloads` to the log in `dir`, one entry each, and
/// commits all but the last `left`: the log's last index.
fn extend(dir: &Path, payloads: impl IntoIterator<Item = Vec<u8>>, left: u64) -> u64 {
    let mut log = RaftLog::open(StdDisk, dir, geometry()).unwrap().log;
    let state = log.hard_state().unwrap();
    let entries: Vec<Entry> = (log.next_index().unwrap()..)
        .zip(payloads)
        .map(|(index, payload)| Entry {
            index,
            term: state.current_term,
            event_time: EPOCH,
            payload,
        })
        .collect();
    let _ = log.append(&entries).unwrap();
    let _ = log.sync().unwrap();
    let last = log.last_index().unwrap();
    log.save_hard_state(HardState {
        commit: Some(last - left),
        ..state
    })
    .unwrap();
    log.close().unwrap();
    last
}

/// Appends empty entries, a leader's own, until the log in `dir` holds
/// `total`, all committed.
fn lengthen(dir: &Path, total: u64) {
    let held = RaftLog::open(StdDisk, dir, geometry()).unwrap().log;
    let next = held.next_index().unwrap();
    held.close().unwrap();
    assert_eq!(extend(dir, (next..=total).map(|_| Vec::new()), 0), total);
}

/// The commands of `cluster`'s session after the ones it sent.
fn requests(
    cluster: &Cluster,
    commands: impl IntoIterator<Item = Vec<u8>>,
) -> impl Iterator<Item = Vec<u8>> {
    let (epoch, next) = cluster.session.unwrap();
    (next..).zip(commands).map(move |(sequence, command)| {
        let request = Request::new(u64::from(CLIENT), epoch, sequence, sequence);
        let command = &command;
        Envelope::Request { request, command }.to_vec().unwrap()
    })
}

/// One tick of `node` alone: what it applied, and what it has left.
fn ticked(node: &mut Node, now: u64) -> (u64, u64) {
    node.tick_values(sample(now), &mut Vec::new());
    assert!(node.node().is_up(), "{:?}", node.stopped());
    let applied = node.node().container().applied().unwrap();
    (applied, node.node().behind())
}

/// The entries and the bytes of frames that one call applies at most.
const CALL_ENTRIES: u64 = 1_024;
const CALL_BYTES: u64 = 1 << 20;

/// A log of any length opens again: each call applies its share, in order,
/// and leaves the rest. More entries than 64 Readys can hold are no fault.
#[test]
fn a_log_longer_than_64_readies_is_replayed_in_shares() {
    for (window, total, over) in [
        (64, 4_097, None),
        (64, 9_000, None),
        (64, 4_097, Some(4_000)),
        (1, 200, None),
    ] {
        let (_cluster, dir, _, _) = recorded();
        let mut config = config(1);
        config.timed.limits.in_flight_entries = window;
        if window == 1 {
            config.timed.limits.in_flight_bytes = 65_581;
        }
        if let Some(over) = over {
            lengthen(&dir, over);
            let mut node = open(&dir).unwrap();
            while ticked(&mut node, MS).1 > 0 {}
            assert_eq!(node.node().base().unwrap().index, over);
            node.close().finish().unwrap();
        }
        lengthen(&dir, total);
        for round in 0..2 {
            let mut node = Node::open((StdDisk, &dir), Sized::default(), &config).unwrap();
            let mut applied = node.node().base().unwrap().index;
            assert_eq!(node.node().container().applied(), Some(applied));
            assert_eq!(node.node().behind(), total - applied);
            assert!(over.is_none() || round > 0 || applied == over.unwrap());
            loop {
                let share = CALL_ENTRIES.min(total - applied);
                applied += share;
                assert_eq!(
                    ticked(&mut node, MS),
                    (applied, total - applied),
                    "{window} {total} {over:?} {round}"
                );
                if applied == total {
                    break;
                }
            }
            assert_eq!(node.log_extent().first_index, 1);
            node.close().finish().unwrap();
        }
    }
}

/// The bytes of a call bound it too: as many of the longest commands as
/// 1 MiB of frames holds, and the session's answers stay whole.
#[test]
fn the_bytes_of_a_call_bound_the_longest_commands() {
    let (cluster, dir, _, _) = recorded();
    let before = RaftLog::open(StdDisk, &dir, geometry()).unwrap().log;
    let (short, first) = (before.written(), before.last_index().unwrap());
    before.close().unwrap();
    let total = extend(&dir, requests(&cluster, vec![vec![9; MAX_COMMAND]; 40]), 0);
    let log = RaftLog::open(StdDisk, &dir, geometry()).unwrap().log;
    let span = log.frame_span(first + 2).unwrap();
    assert!(log.written() - short > 2 * CALL_BYTES);
    log.close().unwrap();
    let mut node = open(&dir).unwrap();
    // The short entries before them, with the first long ones.
    let (mut applied, _) = ticked(&mut node, MS);
    assert!(applied < first + 40);
    while applied < total {
        let next = ticked(&mut node, MS).0;
        assert_eq!(next - applied, (CALL_BYTES / span).min(total - applied));
        applied = next;
    }
    assert_eq!(node.node().container().service().commands, 48);
    assert_eq!(node.node().container().service().bytes, 9);
}

/// Snapshots between two shares, with a crash and a restart from each: the
/// whole state is the one of a node that replayed from the first entry with
/// neither. The snapshot has the service, the sessions with their answers,
/// the timers and the versions.
#[test]
fn a_replay_over_its_own_snapshots_ends_in_the_state_of_one_from_the_start() {
    let (cluster, dir, (base, _), _) = recorded();
    let commands = (0..3_000u32).map(|at| vec![u8::try_from(at % 50).unwrap()]);
    let total = extend(&dir, requests(&cluster, commands), 0);

    let whole = cluster.root.0.join("whole");
    copy(&dir, &whole);
    let snapshots = whole.join(SNAPSHOTS_DIR);
    std::fs::remove_dir_all(&snapshots).unwrap();
    std::fs::create_dir(&snapshots).unwrap();
    let mut once = config(1);
    once.snapshots = once.snapshots.with_every_entries(total);
    let mut reference = Node::open((StdDisk, &whole), Sized::default(), &once).unwrap();
    assert_eq!(reference.node().container().applied(), None);
    while ticked(&mut reference, MS).1 > 0 {
        assert_eq!(reference.node().base(), None);
    }

    let mut applied = base;
    let mut restores = 0;
    while applied < total {
        let service = Sized::default();
        let seen = Arc::clone(&service.restores);
        let mut node = Node::open((StdDisk, &dir), service, &config(1)).unwrap();
        assert_eq!(node.node().container().applied(), Some(applied));
        restores += seen.load(Ordering::Relaxed);
        applied = ticked(&mut node, MS).0;
        assert_eq!(node.node().base().unwrap().index, applied);
        if applied == total {
            assert_eq!(node.node().container().service().commands, 3_008);
            assert_eq!(node.node().container().service().bytes, 2_999 % 50);
            assert_eq!(sections_of(&node), sections_of(&reference));
        }
        // As a crash does.
        drop(node);
    }
    assert_eq!(restores, 3);
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let copied = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy(&path, &copied);
        } else {
            let _ = std::fs::copy(&path, &copied).unwrap();
        }
    }
}

/// Entries past the commit are read by nobody and change nothing.
#[test]
fn an_entry_that_is_not_committed_waits() {
    let (_cluster, dir, _, _) = recorded();
    let last = extend(&dir, vec![Vec::new(); 1_500], 200);
    let mut node = open(&dir).unwrap();
    while ticked(&mut node, MS).1 > 0 {}
    for _ in 0..3 {
        assert_eq!(ticked(&mut node, MS), (last - 200, 0));
    }
    assert_eq!(node.log_extent().entries, last);
}

/// The bytes of an entry that no service can take, easy to find in a file.
const MARKED: &[u8] = b"an entry that is no envelope of schema 2";

/// A log with `MARKED` in the middle of a long backlog, and its index.
fn marked() -> (Cluster, PathBuf, u64) {
    let (cluster, dir, _, _) = recorded();
    let mut payloads = vec![Vec::new(); 4_000];
    payloads[2_000] = MARKED.to_vec();
    let last = extend(&dir, payloads, 0);
    (cluster, dir, last - 1_999)
}

/// A container that stops ends the share there, and nothing after it
/// applies, in that call or in a later one. The node stays up.
#[test]
fn a_container_that_stops_ends_the_replay_at_its_entry() {
    let (_cluster, dir, at) = marked();
    let mut node = open(&dir).unwrap();
    for _ in 0..4 {
        let _ = ticked(&mut node, MS);
    }
    assert!(node.node().halted().is_some());
    for _ in 0..3 {
        assert_eq!(ticked(&mut node, MS), (at - 1, 0));
    }
}

/// A committed entry that can no longer be read back stops the node with
/// the cause. Nothing at or after it applies.
#[test]
fn an_entry_that_cannot_be_read_back_stops_the_node() {
    let (_cluster, dir, at) = marked();
    let mut node = open(&dir).unwrap();
    let first = ticked(&mut node, MS).0;
    assert!(first < at);
    let mut damaged = 0;
    for (path, mut bytes) in files(&dir) {
        if let Some(found) = bytes.windows(MARKED.len()).position(|part| part == MARKED) {
            bytes[found] ^= 1;
            // In place: the node has the file open.
            let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            std::os::unix::fs::FileExt::write_all_at(&file, &bytes, 0).unwrap();
            damaged += 1;
        }
    }
    assert_eq!(damaged, 1);
    for _ in 0..4 {
        node.tick_values(sample(MS), &mut Vec::new());
    }
    assert!(!node.node().is_up());
    let fault = format!("{:?}", node.stopped());
    assert!(
        matches!(node.stopped(), Some(NodeFault::Storage(_))) && fault.contains("Chain"),
        "{fault}"
    );
    let applied = node.node().container().applied().unwrap();
    assert!((first..at).contains(&applied), "{applied} {at}");
    assert_eq!(node.node().halted(), None);
    assert_eq!(node.node().behind(), 0);
}

/// After a write that fails, nothing more of the backlog applies. An open
/// goes on from what is durable.
#[test]
fn a_failed_write_ends_a_replay() {
    let (_cluster, dir, _, _) = recorded();
    let total = extend(&dir, vec![Vec::new(); 5_000], 0);
    let disk = Failing::default();
    let mut config = config(1);
    // No snapshot: the vote is all there is to write.
    config.snapshots = config.snapshots.with_every_entries(1 << 40);
    let mut node = PersistentNode::open((disk.clone(), &dir), Sized::default(), &config).unwrap();
    node.tick_values(sample(MS), &mut Vec::new());
    let applied = node.node().container().applied();
    assert!(node.node().behind() > 0);
    disk.failing.store(true, Ordering::Relaxed);
    let term = node.node().core().unwrap().term();
    let vote = Message {
        core: CoreMessage::Vote {
            term: term + 1,
            last_index: total,
            last_term: term,
        },
        entries: Vec::new(),
    };
    let mut out = Vec::new();
    node.deliver_values(2, Delivery::Core(vote), &mut out);
    assert!(matches!(node.stopped(), Some(NodeFault::Storage(_))));
    assert_eq!(node.node().container().applied(), applied);
    assert!(out.is_empty(), "{out:?}");
    drop(node);
    let mut node = open(&dir).unwrap();
    while ticked(&mut node, MS).1 > 0 {}
    assert_eq!(node.node().container().applied(), Some(total));
}

/// A tail that was never committed is replaced while the committed entries
/// before it still wait: the new entries apply in its place, once each.
#[test]
fn a_tail_that_is_replaced_during_a_replay_applies_as_replaced() {
    let (cluster, dir, _, _) = recorded();
    let mut payloads = vec![Vec::new(); 3_000];
    payloads.extend(requests(&cluster, vec![vec![1]; 200]));
    let old = extend(&dir, payloads, 200);
    let committed = old - 200;
    let mut node = open(&dir).unwrap();
    assert!(ticked(&mut node, MS).1 > 1_024);
    let term = node.node().core().unwrap().term();
    let entries: Vec<Entry> = (committed + 1..)
        .zip(requests(&cluster, vec![vec![2]; 3]))
        .map(|(index, payload)| Entry {
            index,
            term: term + 1,
            event_time: EPOCH,
            payload,
        })
        .collect();
    let last = committed + 3;
    let append = Message {
        core: CoreMessage::Append {
            term: term + 1,
            prev_index: committed,
            prev_term: term,
            entries: 3,
            commit: last,
            epoch: 1,
        },
        entries,
    };
    node.deliver_values(2, Delivery::Core(append), &mut Vec::new());
    assert_eq!(node.log_extent().entries, last);
    assert!(node.node().behind() > 0);
    while ticked(&mut node, MS).1 > 0 {}
    let container = node.node().container();
    assert_eq!(container.applied(), Some(last));
    assert_eq!(container.service().commands, 8 + 3);
    assert_eq!(container.service().bytes, 2);
}
