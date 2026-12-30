// SPDX-License-Identifier: Apache-2.0

//! A node with a directory of its own allocates nothing for the frames that
//! it makes and reads (ADR-0152 section 5, karyos#1717): opened on one thread
//! and driven on another, as a leader and as a follower. What the test itself
//! makes, the other servers' frames and the clients' messages, is made
//! outside of the count.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod frames;

use std::path::PathBuf;

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::consensus::{AppendOutcome, LAN_DEDICATED, Message as CoreMessage};
use karyos_cluster::custom::Message;
use karyos_cluster::driver::{ConsensusCore as _, Limits, NodeId};
use karyos_cluster::node::{Answer, Delivery, TimedConfig, TimedMessage};
use karyos_cluster::output::{NodeOutput, OutputSizes};
use karyos_cluster::peer_codec::{LARGEST_FRAME, MAX_ENTRIES, MAX_TAIL, Token};
use karyos_cluster::peer_frame::PEER_HEADER_LEN;
use karyos_cluster::persistent::{PersistentConfig, PersistentNode, ReceiveError};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context, Envelope, MAX_COMMAND};
use karyos_cluster::snapshot::SnapshotConfig;
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{DedupConfig, Entry, Request};
use karyos_sys::alloc_count::{CountingAllocator, count_allocations};

use frames::{CLUSTER, ClientMessage, frame, frame_of, message, server};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const MS: u64 = 1_000_000;
const CLIENT: NodeId = 9;
/// Where a frame has the number of its template.
const TEMPLATE: usize = PEER_HEADER_LEN + 2;

/// Each reply is as long as it can be.
#[derive(Debug, Clone)]
struct Longest;

impl ClusteredService for Longest {
    fn on_command(
        &mut self,
        _: &mut Context<'_>,
        _: u64,
        _: &[u8],
        reply: &mut [u8],
    ) -> Option<usize> {
        reply.fill(9);
        Some(reply.len())
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

type Node = PersistentNode<Longest, StdDisk>;

/// A directory, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("karyos-wired-alloc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Server 1 of `voters`, whose log stays in one segment.
fn config(voters: NodeId) -> PersistentConfig {
    let container = ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_response_bytes(16),
    );
    PersistentConfig {
        id: 1,
        voters: (1..=voters).collect(),
        identity: CLUSTER,
        geometry: Geometry::with_default_length(1 << 28).unwrap(),
        timed: TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits {
                log_read_bytes: 1 << 21,
                ..Limits::W2
            },
            largest_frame: LARGEST_FRAME,
            container,
            backlog: BacklogLimits {
                unapplied_bytes: 1 << 26,
                ..BacklogLimits::of(&container)
            },
        },
        snapshots: SnapshotConfig::default().with_every_entries(1 << 40),
        part_bytes: 64,
        parts: 1,
        largest_snapshot: 1 << 30,
        output: OutputSizes::least(voters as usize, LARGEST_FRAME).unwrap(),
    }
}

/// Another server, as the leader sees it.
#[derive(Debug, Default, Clone)]
struct Follower {
    /// Its log is the leader's up to here.
    last: u64,
    batches: usize,
    refusals: usize,
}

struct Leader {
    node: Node,
    output: NodeOutput,
    followers: Vec<Follower>,
    now: u64,
    /// What the node's calls allocated once `counting`.
    counting: bool,
    seen: u64,
    calls: usize,
    /// The answers with the longest reply, to its own clients and others'.
    longest: usize,
}

impl Leader {
    fn new(root: &Root, voters: NodeId) -> Self {
        Self::of(root, &config(voters))
    }

    fn of(root: &Root, config: &PersistentConfig) -> Self {
        let voters = config.voters.len();
        Self {
            node: Node::create((StdDisk, &root.0), Longest, config).unwrap(),
            output: NodeOutput::try_new(config.output).unwrap(),
            followers: vec![Follower::default(); voters - 1],
            now: 0,
            counting: false,
            seen: 0,
            calls: 0,
            longest: 0,
        }
    }

    fn call(&mut self, call: impl FnOnce(&mut Node, &mut NodeOutput)) {
        let ((), seen) = count_allocations(|| call(&mut self.node, &mut self.output));
        let long = |length| usize::from(length > MAX_TAIL);
        let own = self.output.clients().map(|(_, answer)| long(answer.len()));
        self.longest += own.sum::<usize>();
        self.output.clear_clients();
        self.calls += 1;
        if self.counting {
            assert_eq!(seen, 0, "call {}", self.calls);
            self.seen += seen;
        }
    }

    fn tick(&mut self) {
        self.now += MS;
        let sample = ClockSample {
            monotonic_ns: self.now,
            event_time_ns: self.now,
        };
        self.call(|node, output| {
            let _ = node.tick(sample, output).unwrap();
        });
    }

    fn propose(&mut self, command: usize) {
        let request = Request::new(u64::from(CLIENT), 1, 0, 0);
        let command = vec![7; command];
        self.call(|node, output| {
            let _ = node
                .request(request, Token([1; 16]), &command, output)
                .unwrap();
        });
    }

    /// What `from` answers to `message`.
    fn answer(follower: &mut Follower, message: &Message) -> Option<CoreMessage> {
        Some(match message.core {
            CoreMessage::PreVote { term, round, .. } => CoreMessage::PreVoteReply {
                term,
                granted: true,
                round,
            },
            CoreMessage::Vote { term, .. } => CoreMessage::VoteReply {
                term,
                granted: true,
            },
            CoreMessage::Append {
                term,
                prev_index,
                entries,
                epoch,
                ..
            } => {
                let outcome = if prev_index > follower.last {
                    follower.refusals += 1;
                    AppendOutcome::Rejected {
                        probe: prev_index,
                        hint: follower.last,
                    }
                } else {
                    let index = prev_index + entries;
                    if entries > 0 {
                        follower.batches += 1;
                    }
                    follower.last = follower.last.max(index);
                    AppendOutcome::Accepted { index }
                };
                CoreMessage::AppendReply {
                    term,
                    outcome,
                    epoch,
                }
            }
            _ => return None,
        })
    }

    /// Sends the output, and gives the answers until there are no more. Of
    /// the appends with entries, each `nth` is lost, or none for 0.
    fn exchange(&mut self, nth: usize) {
        let mut at = 0;
        loop {
            let sent: Vec<(NodeId, Message)> = self
                .output
                .peers()
                // The answers to clients are frames of the templates 9 to 12.
                .filter(|(_, frame)| frame[TEMPLATE] < 9)
                .map(|(to, frame)| (to.get(), message(1, frame)))
                .collect();
            self.longest += self
                .output
                .peers()
                .filter(|(_, frame)| frame[TEMPLATE] == 11 && frame.len() > MAX_TAIL)
                .count();
            self.output.clear_peers();
            let mut replies = Vec::new();
            for (to, message) in sent {
                at += usize::from(!message.entries.is_empty());
                if nth > 0 && !message.entries.is_empty() && at % nth == 0 {
                    continue;
                }
                let follower = &mut self.followers[to as usize - 2];
                if let Some(core) = Self::answer(follower, &message) {
                    let entries = Vec::new();
                    replies.push((to, frame(to, &Message { core, entries })));
                }
            }
            if replies.is_empty() {
                return;
            }
            for (from, frame) in replies {
                self.call(|node, output| {
                    let _ = node.receive(server(from), &frame, output).unwrap();
                });
            }
        }
    }

    fn leads(&self) -> bool {
        self.node.node().core().is_some_and(|core| core.leads())
    }

    /// 64 entries short and long, 15 of the longest, and then losses: each
    /// second append, and each.
    fn round(&mut self) {
        for at in 0..MAX_ENTRIES {
            self.propose(if at % 8 == 0 { 9_000 } else { at });
        }
        self.tick();
        self.exchange(0);
        for _ in 0..15 {
            self.propose(MAX_COMMAND);
        }
        self.tick();
        self.exchange(0);
        for nth in [2, 1] {
            for at in 0..MAX_ENTRIES {
                self.propose(at);
            }
            self.exchange(nth);
            for _ in 0..12 {
                self.tick();
                self.exchange(0);
            }
        }
        assert!(self.leads());
        let last = self.node.log_extent().entries;
        for follower in &self.followers {
            assert_eq!(follower.last, last);
        }
    }
}

#[test]
fn a_leader_driven_on_another_thread_allocates_nothing() {
    for voters in [3, 5] {
        let root = Root::new(&format!("leader-{voters}"));
        let mut leader = Leader::new(&root, voters);
        std::thread::spawn(move || {
            while !leader.leads() {
                leader.tick();
                leader.exchange(0);
            }
            // The session bounds go first.
            while !leader.node.node().container().bounds_logged() {
                leader.tick();
                leader.exchange(0);
            }
            // The log's buffers grow to what a round needs, and its index
            // past 1,024 entries: it doubles there, and next at 2,048.
            for _ in 0..5 {
                leader.round();
            }
            let entries = leader.node.log_extent().entries;
            assert!((1_025..1_800).contains(&entries), "{entries}");
            leader.counting = true;
            let before = leader.followers.clone();
            leader.round();
            assert_eq!(leader.seen, 0);
            for (follower, before) in leader.followers.iter().zip(before) {
                assert!(follower.batches > before.batches + 4, "{follower:?}");
                assert!(follower.refusals > before.refusals, "{follower:?}");
            }
        })
        .join()
        .unwrap();
    }
}

/// The frames of server 2, a leader in term 1: an append for each shape
/// after `last`, with an entry for each length.
fn appends(last: &mut u64, shapes: &[Vec<usize>]) -> Vec<Vec<u8>> {
    let mut made = Vec::new();
    for shape in shapes {
        let prev_index = *last;
        let entries: Vec<Entry> = (prev_index + 1..)
            .zip(shape)
            .map(|(index, &command)| {
                let command = &vec![7; command][..];
                let request = Request::new(u64::from(CLIENT), 1, 0, 0);
                Entry {
                    index,
                    term: 1,
                    event_time: index,
                    payload: Envelope::Request { request, command }.to_vec().unwrap(),
                }
            })
            .collect();
        *last += entries.len() as u64;
        let core = CoreMessage::Append {
            term: 1,
            prev_index,
            prev_term: u64::from(prev_index > 0),
            entries: entries.len() as u64,
            commit: *last,
            epoch: 1,
        };
        made.push(frame(2, &Message { core, entries }));
    }
    made
}

#[test]
fn a_follower_driven_on_another_thread_allocates_nothing() {
    let root = Root::new("follower");
    let config = config(3);
    let mut node = Node::create((StdDisk, &root.0), Longest, &config).unwrap();
    let mixed = (0..MAX_ENTRIES)
        .map(|at| if at % 8 == 0 { 9_000 } else { at })
        .collect();
    let mut shapes = vec![mixed, vec![MAX_COMMAND; 15], vec![]];
    shapes.extend([15, 15, 15, 15, 4].map(|count| vec![MAX_COMMAND; count]));
    let mut last = 0;
    let mut warm = Vec::new();
    for _ in 0..4 {
        warm.extend(appends(&mut last, &shapes));
    }
    let mut measured = appends(&mut last, &shapes);
    // One whose entries it has, and one that it refuses.
    measured.push(measured[0].clone());
    measured.push(appends(&mut (last + 10), &[vec![1]]).remove(0));
    let applied = std::thread::spawn(move || {
        let mut output = NodeOutput::try_new(config.output).unwrap();
        let mut now = 0;
        let counted = warm.len();
        for (at, frame) in warm.into_iter().chain(measured).enumerate() {
            output.clear_peers();
            now += MS;
            let ((), seen) = count_allocations(|| {
                let sample = ClockSample {
                    monotonic_ns: now,
                    event_time_ns: now,
                };
                let _ = node.tick(sample, &mut output).unwrap();
                let _ = node.receive(server(2), &frame, &mut output).unwrap();
            });
            if at >= counted {
                assert_eq!(seen, 0, "{at}");
            }
            assert_eq!(output.peers().count(), 1);
        }
        node.node().container().applied()
    })
    .join()
    .unwrap();
    assert_eq!(applied, Some(last));
}

/// The frame of server 3 with `message` for or of [`CLIENT`].
fn sent(message: TimedMessage) -> Vec<u8> {
    let message = ClientMessage {
        client: u64::from(CLIENT),
        token: Token([2; 16]),
        message,
    };
    frame_of(&message, CLUSTER, server(3))
}

/// The longest replies there are, from the session table to both parts of a
/// leader's output, and refusals.
#[test]
fn the_answers_of_a_leader_allocate_nothing() {
    let root = Root::new("answers");
    let mut config = config(3);
    config.timed.container.dedup = DedupConfig::default()
        .with_sessions(1)
        .with_window(2)
        .with_response_bytes(MAX_TAIL.try_into().unwrap());
    config.timed.backlog = BacklogLimits::of(&config.timed.container);
    let mut leader = Leader::of(&root, &config);
    std::thread::spawn(move || {
        while !leader.node.node().container().bounds_logged() {
            leader.tick();
            leader.exchange(0);
        }
        let register = sent(Delivery::Register);
        let forward = |leader: &mut Leader, frame: &[u8]| {
            leader.call(|node, output| {
                let _ = node.receive(server(3), frame, output).unwrap();
            });
            leader.exchange(0);
        };
        forward(&mut leader, &register);
        let epoch = leader.node.log_extent().entries;
        // The log's index doubles past 128 entries, and next past 256.
        for sequence in 0..60 {
            leader.counting = sequence >= 35;
            let entries = leader.node.log_extent().entries;
            assert!(!leader.counting || (130..250).contains(&entries));
            let request = Request::new(u64::from(CLIENT), epoch, sequence, sequence);
            let command = vec![1; 4];
            let forwarded = sent(Delivery::Request {
                request,
                command: command.clone(),
            });
            let other = sent(Delivery::Request {
                request,
                command: vec![2; 4],
            });
            // The second and the third find the first's reply, and another
            // command. No session is left for a registration.
            leader.call(|node, output| {
                let _ = node
                    .request(request, Token([1; 16]), &command, output)
                    .unwrap();
            });
            leader.exchange(0);
            for frame in [&forwarded, &other, &register] {
                forward(&mut leader, frame);
            }
        }
        let service = leader.node.node().container();
        assert_eq!(service.applied(), Some(leader.node.log_extent().entries));
        assert_eq!(leader.longest, 2 * 60);
    })
    .join()
    .unwrap();
}

/// A follower passes the longest answers on, one after the other, forwards
/// what its clients ask and refuses what others forward.
#[test]
fn a_follower_that_passes_answers_on_allocates_nothing() {
    let root = Root::new("relays");
    let config = config(3);
    let mut node = Node::create((StdDisk, &root.0), Longest, &config).unwrap();
    let mut output = NodeOutput::try_new(config.output).unwrap();
    let opened = appends(&mut 0, &[vec![0]]).remove(0);
    let request = Request::new(u64::from(CLIENT), 1, 1, 1);
    let command = vec![1; MAX_COMMAND];
    let asked = Delivery::Request {
        request,
        command: command.clone(),
    };
    let answer = Answer::Applied(vec![9; MAX_TAIL]);
    let (asked, told) = (sent(asked), sent(Delivery::Answer { request, answer }));
    std::thread::spawn(move || {
        let _ = node.receive(server(2), &opened, &mut output).unwrap();
        for _ in 0..8 {
            output.clear_peers();
            output.clear_clients();
            let ((), seen) = count_allocations(|| {
                let _ = node.receive(server(3), &told, &mut output).unwrap();
                let full = node.receive(server(3), &told, &mut output);
                assert_eq!(full, Err(ReceiveError::Full));
                let _ = node.receive(server(3), &asked, &mut output).unwrap();
                let _ = node
                    .request(request, Token([1; 16]), &command, &mut output)
                    .unwrap();
            });
            assert_eq!(seen, 0);
            let (client, message) = output.clients().next().unwrap();
            assert_eq!(client, u64::from(CLIENT));
            assert_eq!(message, &told[PEER_HEADER_LEN..]);
            let templates = output.peers().map(|(_, frame)| frame[TEMPLATE]);
            assert_eq!(templates.collect::<Vec<_>>(), [12, 8]);
        }
    })
    .join()
    .unwrap();
}
