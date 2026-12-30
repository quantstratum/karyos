// SPDX-License-Identifier: Apache-2.0

//! The directories that earlier releases wrote, opened by this build
//! (ADR-0152 section 8, karyos#1717): the logs and the snapshots of three
//! servers, and what has to come out of them. `tests/directories/README.md`
//! says how a release writes its file, which holds all that the check needs
//! but the service and the configuration below.
//!
//! **The service and the configuration are frozen.** Every file was written
//! with them: a change makes the files of the releases before unreadable, and
//! that is no fault of the node. What a later release has to record beyond
//! them gets a second format beside this one.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

mod frames;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use karyos_archive::crc32c::crc32c;
use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::consensus::LAN_DEDICATED;
use karyos_cluster::driver::{ConsensusCore as _, Limits, NodeId};
use karyos_cluster::node::{Answer, Delivery, TimedConfig, TimedMessage};
use karyos_cluster::output::OutputSizes;
use karyos_cluster::peer_codec::LARGEST_FRAME;
use karyos_cluster::persistent::{PersistentConfig, PersistentNode};
use karyos_cluster::service::{
    ClusteredService, ContainerConfig, Context, Envelope, RestoreRefused, ServicePart,
    ServiceSnapshot, SnapshotFull,
};
use karyos_cluster::snapshot::SnapshotConfig;
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{DedupConfig, HardState, RaftLog, Request};

use frames::{CLIENT, CLUSTER, Values as _};

/// The first line of a file.
const FORMAT: &str = "karyos-cluster directories, format 1";
/// The first release with a node that has a directory of its own, as the
/// number of its alpha.
const FIRST: u64 = 11;

const MS: u64 = 1_000_000;
const SECOND: u64 = 1_000 * MS;
const EPOCH: u64 = 1_800_000_000 * SECOND;
const SERVERS: std::ops::RangeInclusive<NodeId> = 1..=3;

/// The commands of the service. Any other first byte only counts.
const SCHEDULE: u8 = 1;
const CANCEL: u8 = 2;
const LONG_REPLY: u8 = 3;

/// A service with all that a snapshot can hold of one: numbers, a list that
/// grows, an empty part and timers. Frozen.
#[derive(Debug, Clone, Default)]
struct Recorded {
    commands: u64,
    bytes: u64,
    /// Over what ran before and the command or the timer.
    digest: u32,
    fired: Vec<u64>,
}

impl Recorded {
    fn note(&mut self, tag: u64, bytes: &[u8]) {
        let mut all = self.digest.to_le_bytes().to_vec();
        all.extend_from_slice(&tag.to_le_bytes());
        all.extend_from_slice(bytes);
        self.digest = crc32c(&all);
    }

    fn state(&self) -> String {
        let Self {
            commands,
            bytes,
            digest,
            fired,
        } = self;
        format!("commands {commands} bytes {bytes} digest {digest:08x} fired {fired:?}")
    }
}

impl ClusteredService for Recorded {
    fn on_command(
        &mut self,
        context: &mut Context<'_>,
        client: u64,
        command: &[u8],
        reply: &mut [u8],
    ) -> Option<usize> {
        self.commands += 1;
        self.bytes += command.len() as u64;
        self.note(client, command);
        match *command {
            [SCHEDULE, timer, seconds] => {
                let deadline = context.log_time() + u64::from(seconds) * SECOND;
                context.schedule(u64::from(timer), deadline).unwrap();
            }
            [CANCEL, timer] => assert!(context.cancel(u64::from(timer))),
            [LONG_REPLY, ..] => return None,
            _ => {}
        }
        reply[..8].copy_from_slice(&self.commands.to_le_bytes());
        reply[8..12].copy_from_slice(&self.digest.to_le_bytes());
        Some(12)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, timer: u64) {
        self.fired.push(timer);
        self.note(timer, b"timer");
    }

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn snapshot(&self, parts: &mut ServiceSnapshot) -> Result<(), SnapshotFull> {
        let mut numbers = self.commands.to_le_bytes().to_vec();
        numbers.extend_from_slice(&self.bytes.to_le_bytes());
        numbers.extend_from_slice(&self.digest.to_le_bytes());
        let fired: Vec<u8> = self.fired.iter().flat_map(|id| id.to_le_bytes()).collect();
        parts.part(1, 1, &numbers)?;
        parts.part(2, 3, &fired)?;
        parts.part(u16::MAX, 1, &[])
    }

    fn restore(&mut self, parts: &[ServicePart<'_>]) -> Result<(), RestoreRefused> {
        let ids: Vec<_> = parts.iter().map(|part| (part.id, part.version)).collect();
        assert_eq!(ids, [(1, 1), (2, 3), (u16::MAX, 1)]);
        let numbers = parts[0].bytes;
        assert_eq!((numbers.len(), parts[2].bytes.len()), (20, 0));
        self.commands = u64::from_le_bytes(numbers[..8].try_into().unwrap());
        self.bytes = u64::from_le_bytes(numbers[8..16].try_into().unwrap());
        self.digest = u32::from_le_bytes(numbers[16..].try_into().unwrap());
        let fired = parts[1].bytes.chunks(8);
        self.fired = fired
            .map(|id| u64::from_le_bytes(id.try_into().unwrap()))
            .collect();
        Ok(())
    }
}

type Node = PersistentNode<Recorded, StdDisk>;

/// Frozen where it says what is in a directory: the voters, the identity, the
/// geometry, the session bounds and the parts.
fn config(id: NodeId) -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_window(4)
            .with_response_bytes(16)
            .with_ttl(600 * SECOND),
    );
    PersistentConfig {
        id,
        voters: SERVERS.collect(),
        identity: CLUSTER,
        geometry: Geometry::new(1 << 16, 1 << 18).unwrap(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits::W2,
            largest_frame: LARGEST_FRAME,
            container,
            backlog: BacklogLimits::of(&container),
        },
        snapshots: SnapshotConfig::default().with_every_entries(8).with_keep(2),
        part_bytes: 256,
        parts: 3,
        largest_snapshot: 1 << 30,
        output: OutputSizes::least(3, LARGEST_FRAME).unwrap(),
    }
}

/// A directory of its own, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "karyos-release-directories-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn server(&self, id: NodeId) -> PathBuf {
        self.0.join(id.to_string())
    }

    fn open(&self, id: NodeId) -> Node {
        let dir = self.server(id);
        Node::open((StdDisk, &dir), Recorded::default(), &config(id))
            .unwrap_or_else(|error| panic!("server {id} does not open: {error}"))
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a client asks, and the outcome that it gets.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// The time that passes with every server up.
    Wait { seconds: u64 },
    Ask {
        request: Request,
        command: Vec<u8>,
        outcome: String,
    },
}

/// The three servers in one thread, with a clock that the test moves.
struct Cluster {
    root: Root,
    nodes: BTreeMap<NodeId, Node>,
    now: u64,
    queue: VecDeque<(NodeId, NodeId, TimedMessage)>,
    /// Takes nothing from the others, nor they from it.
    apart: Option<NodeId>,
    received: Vec<(NodeId, TimedMessage)>,
}

impl Cluster {
    fn new(root: Root, now: u64, node: impl Fn(&Root, NodeId) -> Node) -> Self {
        let nodes = SERVERS.map(|id| (id, node(&root, id))).collect();
        Self {
            root,
            nodes,
            now,
            queue: VecDeque::new(),
            apart: None,
            received: Vec::new(),
        }
    }

    fn deliver(&mut self, from: NodeId, to: NodeId, message: TimedMessage) {
        let mut out = Vec::new();
        let node = self.nodes.get_mut(&to).unwrap();
        node.deliver_values(from, message, &mut out);
        assert!(node.stopped().is_none(), "{to}: {:?}", node.stopped());
        self.queue
            .extend(out.into_iter().map(|(next, message)| (to, next, message)));
    }

    /// A millisecond passes, and every message arrives.
    fn step(&mut self) {
        self.now += MS;
        for (&id, node) in &mut self.nodes {
            let mut out = Vec::new();
            node.tick_values(sample(self.now), &mut out);
            assert!(node.stopped().is_none(), "{id}: {:?}", node.stopped());
            self.queue
                .extend(out.into_iter().map(|(to, message)| (id, to, message)));
        }
        while let Some((from, to, message)) = self.queue.pop_front() {
            if !SERVERS.contains(&to) {
                self.received.push((to, message));
            } else if self.apart != Some(from) && self.apart != Some(to) {
                self.deliver(from, to, message);
            }
        }
    }

    fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.step();
        }
    }

    fn leader(&self) -> Option<NodeId> {
        let leads = |node: &Node| node.node().core().is_some_and(|core| core.leads());
        let mut reached = self.nodes.iter().filter(|(id, _)| self.apart != Some(**id));
        reached.find(|(_, node)| leads(node)).map(|(id, _)| *id)
    }

    /// The server that leads, and has for a while.
    fn elect(&mut self) -> NodeId {
        for _ in 0..5_000 {
            self.step();
            if let Some(leader) = self.leader() {
                self.run(40);
                if self.leader() == Some(leader) {
                    return leader;
                }
            }
        }
        panic!("no server leads");
    }

    /// Sends `message` of `client` to the leader through another server,
    /// which has its answer too.
    fn ask(&mut self, client: NodeId, message: TimedMessage) -> TimedMessage {
        let leader = self.elect();
        let mut others = SERVERS.filter(|id| *id != leader && self.apart != Some(*id));
        let through = others.next().unwrap();
        self.received.clear();
        let message = Box::new(message);
        self.deliver(through, leader, Delivery::Forward { client, message });
        for _ in 0..1_000 {
            self.step();
            if let Some((to, answer)) = self.received.pop() {
                assert_eq!((to, self.received.len()), (client, 0));
                return answer;
            }
        }
        panic!("no answer");
    }

    fn register(&mut self, client: NodeId) -> u64 {
        match self.ask(client, Delivery::Register) {
            Delivery::Registered { epoch } => epoch,
            other => panic!("not registered: {other:?}"),
        }
    }

    fn request(&mut self, request: Request, command: &[u8]) -> String {
        let client = NodeId::try_from(request.client).unwrap();
        let command = command.to_vec();
        let answer = match self.ask(client, Delivery::Request { request, command }) {
            Delivery::Answer {
                request: of,
                answer,
            } => {
                assert_eq!((of.epoch, of.sequence), (request.epoch, request.sequence));
                answer
            }
            other => panic!("no answer: {other:?}"),
        };
        match &answer {
            Answer::Applied(reply) => format!("applied {}", hex(reply)),
            Answer::Retained(reply) => format!("applied-before {}", hex(reply)),
            Answer::Duplicate => "reply-gone".to_owned(),
            Answer::ReplyTooLarge => "reply-too-large".to_owned(),
            Answer::SessionExpired => "session-expired".to_owned(),
            Answer::WindowFull => "window-full".to_owned(),
            Answer::PayloadMismatch => "other-command".to_owned(),
            other => panic!("nothing that a file expects: {other:?}"),
        }
    }

    fn state(&self, id: NodeId) -> String {
        self.nodes[&id].node().container().service().state()
    }

    /// Closes every server, as a stop of the cluster does.
    fn close(mut self) -> Root {
        while let Some((_, node)) = self.nodes.pop_first() {
            node.close_values(&mut Vec::new()).unwrap();
        }
        self.root
    }
}

fn sample(now: u64) -> ClockSample {
    ClockSample {
        monotonic_ns: now,
        event_time_ns: EPOCH + now,
    }
}

/// The three directories after a run with a snapshot, a log beyond it, a
/// segment that is full, a change of the leader and an entry of the old leader
/// that no other server has. With the clock then, and what clients ask next,
/// without the outcomes.
fn record() -> (Root, u64, Vec<Step>) {
    let mut cluster = Cluster::new(Root::new(), 0, |root, id| {
        let dir = root.server(id);
        std::fs::create_dir(&dir).unwrap();
        Node::create((StdDisk, &dir), Recorded::default(), &config(id)).unwrap()
    });
    let applied = |outcome: &str| assert!(outcome.starts_with("applied "), "{outcome}");
    let [one, two, three] = [CLIENT, CLIENT + 1, CLIENT + 2].map(u64::from);
    let early = cluster.register(CLIENT);
    applied(&cluster.request(Request::new(one, early, 0, 0), b"of the first session"));
    // The same client again: both of its sessions live, and the table is full.
    let first = cluster.register(CLIENT);
    let second = cluster.register(CLIENT + 1);
    let idle = cluster.register(CLIENT + 2);

    // One timer that fires here, one that goes, and one that waits in the
    // snapshot.
    for (sequence, command) in [
        &[SCHEDULE, 1, 1][..],
        &[SCHEDULE, 2, 200],
        &[SCHEDULE, 3, 200],
        &[CANCEL, 2],
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = sequence as u64;
        applied(&cluster.request(Request::new(one, first, sequence, sequence), command));
    }
    cluster.run(1_500);
    // More than a segment, in the longest commands and short ones.
    for sequence in 0..6 {
        let command = vec![0xa0 + u8::try_from(sequence).unwrap(); 65_535];
        applied(&cluster.request(Request::new(two, second, sequence, sequence), &command));
    }
    // A reply that did not fit, and a hole below a reply that is kept.
    let long = [LONG_REPLY, 9];
    let outcome = cluster.request(Request::new(two, second, 6, 5), &long);
    assert_eq!(outcome, "reply-too-large");
    applied(&cluster.request(Request::new(two, second, 8, 5), b"over a hole"));
    for sequence in 4..12 {
        let command = format!("command {sequence}");
        let request = Request::new(one, first, sequence, sequence - 1);
        applied(&cluster.request(request, command.as_bytes()));
    }

    // The leader takes a command that reaches nobody, and the others go on
    // without it.
    let old = cluster.elect();
    cluster.apart = Some(old);
    let lost = Request::new(three, idle, 0, 0);
    let command = b"of the old leader alone".to_vec();
    let before = cluster.nodes[&old].log_extent().entries;
    let message = Box::new(Delivery::Request {
        request: lost,
        command,
    });
    let client = CLIENT + 2;
    let through = old % 3 + 1;
    cluster.deliver(through, old, Delivery::Forward { client, message });
    cluster.run(5);
    assert_eq!(cluster.nodes[&old].log_extent().entries, before + 1);
    // After the last snapshot, and one timer more.
    applied(&cluster.request(Request::new(one, first, 12, 11), &[SCHEDULE, 4, 201]));
    applied(&cluster.request(Request::new(one, first, 13, 11), b"the last one"));
    cluster.run(200);
    let behind = cluster.state(old);
    let others: BTreeSet<_> = SERVERS
        .filter(|id| *id != old)
        .map(|id| cluster.state(id))
        .collect();
    assert!(others.len() == 1 && !others.contains(&behind));

    let ask = |client, epoch, sequence, lowest, command: &[u8]| Step::Ask {
        request: Request::new(client, epoch, sequence, lowest),
        command: command.to_vec(),
        outcome: String::new(),
    };
    let steps = vec![
        // Kept replies, of an entry after the snapshot and of one below it.
        ask(one, first, 13, 11, b"the last one"),
        ask(one, first, 11, 11, b"command 11"),
        ask(one, first, 11, 11, b"command 12"),
        ask(one, first, 3, 3, &[CANCEL, 2]),
        // Of the longest command.
        ask(two, second, 5, 5, &[0xa5; 65_535]),
        ask(two, second, 6, 5, &long),
        ask(two, second, 6, 5, &[LONG_REPLY, 8]),
        ask(two, second, 8, 5, b"over a hole"),
        ask(two, second, 7, 5, b"in the hole"),
        ask(two, second, 9, 5, b"past the window"),
        ask(one, early, 0, 0, b"of the first session"),
        // Never committed, so it runs now, once.
        ask(three, idle, 0, 0, b"of the old leader alone"),
        ask(three, idle, 0, 0, b"of the old leader alone"),
        // The timers of the snapshot and of the log.
        Step::Wait { seconds: 300 },
        ask(one, first, 14, 14, b"after the timers"),
        // Every session ends but the one that is used on the way.
        Step::Wait { seconds: 400 },
        ask(one, first, 15, 15, b"still there"),
        ask(three, idle, 1, 0, b"too late"),
        Step::Wait { seconds: 601 },
        ask(one, first, 16, 16, b"too late"),
    ];
    let now = cluster.now;
    (cluster.close(), now, steps)
}

/// What the node of each directory in `files` is as it opens, before any time
/// passes, and once it has applied its log. The first line of each server is
/// what its log says of elections.
fn opened(files: &Files, now: u64) -> Vec<String> {
    let root = files.restore();
    // Read apart: a node does not show its vote.
    let logs = files.restore();
    let mut found = Vec::new();
    for id in SERVERS {
        let mut line = |what: String| found.push(format!("server {id} {what}"));
        let log = RaftLog::open(StdDisk, &logs.server(id), config(id).geometry).unwrap();
        let HardState {
            current_term,
            voted_for,
            commit,
            ..
        } = log.log.hard_state().unwrap();
        line(format!(
            "stored term {current_term} vote {voted_for:?} commit {commit:?}"
        ));

        let mut node = root.open(id);
        let extent = node.log_extent();
        let base = node.node().base().unwrap();
        let core = node.node().core().unwrap();
        line(format!(
            "log {} {} snapshot {} {} term {} commit {:?}",
            extent.first_index,
            extent.entries,
            base.index,
            base.term,
            core.term(),
            core.committed(),
        ));
        container(&node).into_iter().for_each(&mut line);
        for _ in 0..100 {
            if node.node().behind() == 0 {
                break;
            }
            node.tick_values(sample(now), &mut Vec::new());
            assert!(node.stopped().is_none(), "{id}: {:?}", node.stopped());
        }
        assert_eq!(node.node().behind(), 0);
        container(&node).into_iter().for_each(&mut line);
        node.close_values(&mut Vec::new()).unwrap();
    }
    found
}

/// All that the container of `node` holds, a line for each thing.
fn container(node: &Node) -> Vec<String> {
    let container = node.node().container();
    let version = container.active_version();
    let mut lines = vec![format!(
        "applied {} version {} {} bounds-logged {} {}",
        container.applied().unwrap(),
        version.service,
        version.schema,
        container.bounds_logged(),
        container.service().state(),
    )];
    // Every timer is due at the end of time.
    lines.extend(container.due(u64::MAX).map(|due| match due {
        Envelope::TimerFired { timer, deadline } => format!("timer {timer} at {deadline}"),
        other => panic!("no timer: {other:?}"),
    }));
    lines.extend(sessions(&container.sessions().encode()));
    lines
}

/// The session table that `bytes` are, a line for the table, one for each
/// session and one for each sequence in its window. It reads the encoding of
/// this build: one that changes it changes this reader, and the lines stay.
fn sessions(bytes: &[u8]) -> Vec<String> {
    let mut rest = bytes;
    let mut take = |length: usize| {
        let (head, tail) = rest.split_at(length);
        rest = tail;
        head
    };
    let word = |bytes: &[u8]| bytes.iter().rfold(0, |word, b| word << 8 | u64::from(*b));
    assert_eq!((take(4), word(take(4))), (&b"KRDT"[..], 2));
    let [sessions, window, response] = [(); 3].map(|()| word(take(4)));
    let [ttl, time] = [(); 2].map(|()| word(take(8)));
    let registered = (take(1)[0], word(take(8)));
    let exact = take(1)[0];
    let live = word(take(4));
    let mut lines = vec![format!(
        "sessions {live} of {sessions} window {window} reply {response} ttl {ttl} time {time} \
         registered {registered:?} exact {exact}"
    )];
    for _ in 0..live {
        let slot = word(take(4));
        let [client, epoch, activity, base, next] = [(); 5].map(|()| word(take(8)));
        lines.push(format!(
            "session {client} {epoch} slot {slot} activity {activity} from {base} to {next}"
        ));
        for sequence in base..next {
            let kept = match take(1)[0] {
                0 => "nothing".to_owned(),
                1 => {
                    let length = word(take(4));
                    let reply = hex(take(length.try_into().unwrap()));
                    format!("{reply} of {:016x}", word(take(8)))
                }
                2 => format!("too-large of {:016x}", word(take(8))),
                other => panic!("{other}"),
            };
            lines.push(format!("kept {client} {epoch} {sequence} {kept}"));
        }
    }
    assert!(rest.is_empty());
    lines
}

/// The steps with the outcomes that a cluster on the directories in `files`
/// gives, and the state in which its servers end, all of them.
fn answered(files: &Files, now: u64, steps: &[Step]) -> (Vec<Step>, String) {
    let mut cluster = Cluster::new(files.restore(), now, Root::open);
    let mut found = Vec::new();
    for step in steps {
        found.push(match step {
            Step::Wait { seconds } => {
                cluster.now += seconds * SECOND;
                let _ = cluster.elect();
                step.clone()
            }
            Step::Ask {
                request, command, ..
            } => Step::Ask {
                request: *request,
                command: command.clone(),
                outcome: cluster.request(*request, command),
            },
        });
    }
    let _ = cluster.elect();
    cluster.run(200);
    let states: BTreeSet<_> = SERVERS.map(|id| cluster.state(id)).collect();
    assert_eq!(states.len(), 1, "{states:?}");
    let _ = cluster.close();
    (found, states.into_iter().next().unwrap())
}

/// Every file and directory under a root, by its path with `/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Files {
    directories: BTreeSet<String>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Files {
    fn of(root: &Root) -> Self {
        let mut found = Self::default();
        found.add(&root.0, "");
        found
    }

    fn add(&mut self, dir: &Path, prefix: &str) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            let name = format!("{prefix}{name}");
            if path.is_dir() {
                self.add(&path, &format!("{name}/"));
                let _ = self.directories.insert(name);
            } else {
                let _ = self.files.insert(name, std::fs::read(&path).unwrap());
            }
        }
    }

    fn restore(&self) -> Root {
        let root = Root::new();
        for name in &self.directories {
            std::fs::create_dir_all(root.0.join(name)).unwrap();
        }
        for (name, bytes) in &self.files {
            std::fs::write(root.0.join(name), bytes).unwrap();
        }
        root
    }
}

/// The file of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    version: String,
    now: u64,
    files: Files,
    opened: Vec<String>,
    steps: Vec<Step>,
    end: String,
}

impl Release {
    /// What this build writes, with what it makes of it itself.
    fn written(version: &str) -> Self {
        let (root, now, steps) = record();
        let files = Files::of(&root);
        let (steps, end) = answered(&files, now, &steps);
        Self {
            version: version.to_owned(),
            now,
            opened: opened(&files, now),
            files,
            steps,
            end,
        }
    }

    /// This build makes of the directories what the release did.
    fn check(&self) {
        let version = &self.version;
        assert_eq!(opened(&self.files, self.now), self.opened, "{version}");
        let (steps, end) = answered(&self.files, self.now, &self.steps);
        for (step, expected) in steps.iter().zip(&self.steps) {
            assert_eq!(step, expected, "{version}");
        }
        assert_eq!(end, self.end, "{version}");
    }

    fn text(&self) -> String {
        let mut out = format!("{FORMAT}\nversion {}\nclock {}\n", self.version, self.now);
        for name in &self.files.directories {
            writeln!(out, "directory {name}").unwrap();
        }
        for (name, bytes) in &self.files.files {
            writeln!(out, "file {name} {}", bytes.len()).unwrap();
            pieces(bytes, &mut out);
        }
        for line in &self.opened {
            writeln!(out, "opened {line}").unwrap();
        }
        for step in &self.steps {
            match step {
                Step::Wait { seconds } => writeln!(out, "wait {seconds}").unwrap(),
                Step::Ask {
                    request,
                    command,
                    outcome,
                } => {
                    let Request {
                        client,
                        epoch,
                        sequence,
                        lowest_unanswered,
                        ..
                    } = request;
                    let command = match command[..] {
                        [first, ..]
                            if command.len() >= MANY && command.iter().all(|b| *b == first) =>
                        {
                            format!("{first:02x}*{}", command.len())
                        }
                        _ => hex(command),
                    };
                    writeln!(
                        out,
                        "ask {client} {epoch} {sequence} {lowest_unanswered} {command} {outcome}"
                    )
                    .unwrap();
                }
            }
        }
        writeln!(out, "end {}", self.end).unwrap();
        out
    }

    fn parse(text: &str) -> Self {
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(FORMAT));
        let mut release = Self {
            version: String::new(),
            now: 0,
            files: Files::default(),
            opened: Vec::new(),
            steps: Vec::new(),
            end: String::new(),
        };
        let mut file = String::new();
        for line in lines {
            let (word, rest) = line.split_once(' ').unwrap();
            match word {
                "version" => rest.clone_into(&mut release.version),
                "clock" => release.now = rest.parse().unwrap(),
                "directory" => assert!(release.files.directories.insert(rest.to_owned())),
                "file" => {
                    let (name, length) = rest.split_once(' ').unwrap();
                    name.clone_into(&mut file);
                    let bytes = vec![0; length.parse().unwrap()];
                    let before = release.files.files.insert(file.clone(), bytes);
                    assert_eq!(before, None, "{file} twice");
                }
                "at" => {
                    let (at, piece) = rest.split_once(' ').unwrap();
                    let piece = piece_of(piece);
                    let at: usize = at.parse().unwrap();
                    let bytes = release.files.files.get_mut(&file).unwrap();
                    bytes[at..at + piece.len()].copy_from_slice(&piece);
                }
                "opened" => release.opened.push(rest.to_owned()),
                "wait" => release.steps.push(Step::Wait {
                    seconds: rest.parse().unwrap(),
                }),
                "ask" => {
                    let words: Vec<&str> = rest.splitn(6, ' ').collect();
                    let number = |at: usize| words[at].parse::<u64>().unwrap();
                    release.steps.push(Step::Ask {
                        request: Request::new(number(0), number(1), number(2), number(3)),
                        command: piece_of(words[4]),
                        outcome: words[5].to_owned(),
                    });
                }
                "end" => rest.clone_into(&mut release.end),
                _ => panic!("{line}"),
            }
        }
        release
    }
}

/// So many times the same byte are written once.
const MANY: usize = 24;

/// Bytes, or one byte and how often.
fn piece_of(text: &str) -> Vec<u8> {
    let (value, times) = text.split_once('*').unwrap_or((text, "1"));
    unhex(value).repeat(times.parse().unwrap())
}

/// Writes `bytes` as lines: one byte many times, or 32 bytes at most. Many
/// bytes 0 have no line.
fn pieces(bytes: &[u8], out: &mut String) {
    let same = |at: usize| bytes[at..].iter().take_while(|b| **b == bytes[at]).count();
    let mut at = 0;
    while at < bytes.len() {
        let run = same(at);
        if run >= MANY {
            if bytes[at] != 0 {
                writeln!(out, "at {at} {:02x}*{run}", bytes[at]).unwrap();
            }
            at += run;
            continue;
        }
        let mut end = at + 1;
        while end < bytes.len() && end - at < 32 && same(end) < MANY {
            end += 1;
        }
        writeln!(out, "at {at} {}", hex(&bytes[at..end])).unwrap();
        at = end;
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "{text}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn stored() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/directories")
}

/// The number of the alpha that `version` is.
fn alpha(version: &str) -> u64 {
    let number = version.strip_prefix("0.1.0-alpha.");
    number
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| {
            panic!("{version}: say here which releases before it have a file (RELEASING.md)")
        })
}

/// The directories of every release before this one open, and give what the
/// release says. A release whose file is missing fails.
#[test]
fn this_build_opens_what_each_earlier_release_wrote() {
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(stored()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "txt") {
            continue;
        }
        let release = Release::parse(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(path.file_stem().unwrap().to_str(), Some(&*release.version));
        release.check();
        let _ = found.insert(alpha(&release.version));
    }
    for release in FIRST..alpha(env!("CARGO_PKG_VERSION")) {
        assert!(
            found.contains(&release),
            "0.1.0-alpha.{release} has no file: tests/directories/README.md says how to write it"
        );
    }
}

/// What this build would leave as its file: the same each time, it reads back,
/// and it holds each case that a later release has to go on from.
#[test]
fn what_this_build_writes_reads_back_and_has_every_case() {
    let release = Release::written("0.0.0");
    let text = release.text();
    let (again, now, _) = record();
    assert_eq!(
        (Files::of(&again), now),
        (release.files.clone(), release.now)
    );
    let read = Release::parse(&text);
    assert_eq!(read, release);
    read.check();

    let outcomes: Vec<&str> = release
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Wait { .. } => None,
            Step::Ask { outcome, .. } => outcome.split(' ').next(),
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            "applied-before",
            "applied-before",
            "other-command",
            "reply-gone",
            "applied-before",
            "reply-too-large",
            "other-command",
            "applied-before",
            "applied",
            "window-full",
            "applied-before",
            "applied",
            "applied-before",
            "applied",
            "applied",
            "session-expired",
            "session-expired",
        ]
    );
    assert!(release.end.ends_with("fired [1, 3, 4]"), "{}", release.end);
}

/// Not a test: writes the file of this version, from the tagged tree
/// (RELEASING.md, "Procedure", step 7).
#[test]
#[ignore = "writes the file of a release; run by hand on its tag"]
fn write_the_directories_of_this_release() {
    let version = env!("CARGO_PKG_VERSION");
    let path = stored().join(format!("{version}.txt"));
    assert!(!path.exists(), "{} is there already", path.display());
    let release = Release::written(version);
    release.check();
    std::fs::write(&path, release.text()).unwrap();
}
