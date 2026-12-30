// SPDX-License-Identifier: Apache-2.0

//! The two clocks change no recorded byte (karyos#1723). A cluster on the
//! harness's clock records a log and snapshots; their bytes and the state
//! they replay to are the ones of the build before the change, and a node
//! on two clocks replays them to that same state.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::consensus::SAME_HOST;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::{ConsensusCore, Limits, NodeId};
use karyos_cluster::guards::GuardEntry;
use karyos_cluster::node::{
    Answer, ClusterNode, Delivery, Storage, TimedConfig, TimedMessage, TimedNode,
};
use karyos_cluster::service::{
    ClusteredService, ContainerConfig, Context, RestoreRefused, ServicePart, ServiceSnapshot,
    SnapshotFull,
};
use karyos_cluster::snapshot::SnapshotConfig;
use karyos_cluster::timed::ClockSample;
use karyos_cluster::{DedupConfig, Request};

const CLIENT: NodeId = 9;

type Message = Delivery<<Custom as ConsensusCore>::Message>;
type Node = ClusterNode<Custom, Journal, StdDisk>;

/// Records the index and the log time of every command, and of every
/// firing of the timer that each one schedules.
#[derive(Debug, Clone, Default)]
struct Journal {
    words: Vec<u64>,
}

impl ClusteredService for Journal {
    fn on_command(
        &mut self,
        context: &mut Context<'_>,
        _: u64,
        _: &[u8],
        _: &mut [u8],
    ) -> Option<usize> {
        self.words.extend([context.index(), context.log_time()]);
        context
            .schedule(context.index() % 4, context.log_time() + 7)
            .unwrap();
        Some(0)
    }

    fn on_timer(&mut self, context: &mut Context<'_>, timer: u64) {
        self.words
            .extend([context.index(), context.log_time(), timer]);
    }

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn snapshot(&self, parts: &mut ServiceSnapshot) -> Result<(), SnapshotFull> {
        let bytes: Vec<u8> = self.words.iter().flat_map(|w| w.to_le_bytes()).collect();
        parts.part(1, 1, &bytes)
    }

    fn restore(&mut self, parts: &[ServicePart<'_>]) -> Result<(), RestoreRefused> {
        self.words = parts[0]
            .bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect();
        Ok(())
    }
}

fn geometry() -> Geometry {
    Geometry::new(1 << 16, 1 << 20).unwrap()
}

fn container() -> ContainerConfig {
    ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_response_bytes(16),
    )
}

fn snapshots() -> (SnapshotConfig, ServiceSnapshot) {
    (
        SnapshotConfig::default()
            .with_every_entries(16)
            .with_allowance(0),
        ServiceSnapshot::new(1 << 16, 8),
    )
}

fn fnv1a(hash: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(hash, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

const SEED: u64 = 0xcbf2_9ce4_8422_2325;

/// The digest of every file under `dir`, names included.
fn files(dir: &Path) -> u64 {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut paths = Vec::new();
    walk(dir, &mut paths);
    paths.sort();
    paths.iter().fold(SEED, |hash, path| {
        let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
        fnv1a(fnv1a(hash, name.as_bytes()), &std::fs::read(path).unwrap())
    })
}

/// The replicated state: what applied, the service, its timers, the
/// sessions and the guards.
fn state(node: &Node) -> (u64, u64) {
    let container = node.container();
    let applied = container.applied().unwrap();
    let mut hash = fnv1a(SEED, &applied.to_le_bytes());
    for word in &container.service().words {
        hash = fnv1a(hash, &word.to_le_bytes());
    }
    for timer in 0..4 {
        hash = fnv1a(hash, &container.timer(timer).unwrap_or(0).to_le_bytes());
    }
    hash = fnv1a(hash, &container.sessions().encode());
    (applied, fnv1a(hash, &container.guards().section().unwrap()))
}

/// Three servers on the harness's clock, one unit for each step: a guard,
/// 40 commands with their timers, snapshots and purges, and a clean stop.
/// Each server's state as it stopped.
fn record(root: &Path) -> Vec<(u64, u64)> {
    let mut nodes: Vec<Node> = (0..3)
        .map(|id: NodeId| {
            let dir = root.join(id.to_string());
            std::fs::create_dir_all(dir.join("log")).unwrap();
            std::fs::create_dir_all(dir.join("snapshots")).unwrap();
            let (config, parts) = snapshots();
            Node::new(
                id,
                vec![0, 1, 2],
                (StdDisk, &dir.join("log")),
                geometry(),
                Journal::default(),
                container(),
            )
            .unwrap()
            .with_guards()
            .with_snapshots(&dir.join("snapshots"), config, parts)
            .unwrap()
        })
        .collect();
    let mut queue: VecDeque<(NodeId, NodeId, Message)> = VecDeque::new();
    let (mut epoch, mut sequence, mut registered) = (None, 0, false);
    for now in 1..=600 {
        for id in 0..3 {
            let mut out = Vec::new();
            nodes[id as usize].tick(now, &mut out);
            queue.extend(out.into_iter().map(|(to, message)| (id, to, message)));
        }
        if now % 10 == 0
            && now >= 100
            && let Some(leader) = (0..3).find(|&id| nodes[id as usize].core().unwrap().leads())
        {
            let message = match epoch {
                None if registered => None,
                None => {
                    registered = true;
                    let define = GuardEntry::Define {
                        guard: 5,
                        policy: 1,
                    };
                    nodes[leader as usize].propose_guard(define).unwrap();
                    Some(Delivery::Register)
                }
                Some(epoch) if sequence < 40 => {
                    let request = Request::new(u64::from(CLIENT), epoch, sequence, sequence);
                    sequence += 1;
                    let command = b"command".to_vec();
                    Some(Delivery::Request { request, command })
                }
                Some(_) => None,
            };
            queue.extend(message.map(|message| (CLIENT, leader, message)));
        }
        while let Some((from, to, message)) = queue.pop_front() {
            if to == CLIENT {
                match message {
                    Delivery::Registered { epoch: new } => epoch = Some(new),
                    Delivery::Answer { answer, .. } => {
                        assert_eq!(answer, Answer::Applied(Vec::new()));
                    }
                    other => panic!("{other:?}"),
                }
                continue;
            }
            let mut out = Vec::new();
            nodes[to as usize].deliver(from, message, &mut out);
            queue.extend(out.into_iter().map(|(next, message)| (to, next, message)));
        }
    }
    assert_eq!(sequence, 40);
    nodes
        .iter_mut()
        .map(|node| {
            assert!(node.base().is_some_and(|base| base.index < state(node).0));
            node.shutdown().unwrap();
            state(node)
        })
        .collect()
}

/// The digests of this same recording: each server's log directory and
/// the state, both as the build before the two clocks wrote them
/// (`bd71cee7`). A change of a recorded format, or of the harness's
/// schedule, changes them too.
const LOGS: [u64; 3] = [
    0x9589_3bcf_7ee8_ac91,
    0xc270_f36f_9575_4ef7,
    0xc270_f36f_9575_4ef7,
];
/// Each server's snapshot directory. These changed with the one order of a
/// snapshot's sections (karyos#1717); `section_order.rs` shows that a
/// snapshot in the earlier order restores to the same state.
const SNAPSHOTS: [u64; 3] = [0x03ff_554d_254c_97e5; 3];
const STATE: (u64, u64) = (86, 0x6849_0f8e_48b4_9e2a);

#[test]
fn a_recorded_log_and_snapshot_keep_their_bytes_and_replay_the_same() {
    let root = std::env::temp_dir().join(format!("karyos-clock-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let states = record(&root);
    let digests = |part: &str| -> Vec<u64> {
        (0..3)
            .map(|id| files(&root.join(id.to_string()).join(part)))
            .collect()
    };
    assert_eq!(
        (digests("log"), states),
        (LOGS.to_vec(), vec![STATE; 3]),
        "a recorded log and its state never change"
    );
    assert_eq!(digests("snapshots"), SNAPSHOTS);
    for id in 0..3_u32 {
        let dir = root.join(id.to_string());
        let (config, parts) = snapshots();
        let mut node = TimedNode::open(
            id,
            vec![0, 1, 2],
            (StdDisk, &dir.join("log")),
            geometry(),
            Journal::default(),
            &TimedConfig {
                profile: SAME_HOST,
                limits: Limits::W2,
                largest_frame: karyos_cluster::peer_codec::LARGEST_FRAME,
                container: container(),
                backlog: BacklogLimits::of(&container()),
            },
            Storage {
                snapshots: Some((&dir.join("snapshots"), config, parts)),
                hold: None,
            },
        )
        .unwrap();
        // From the snapshot, then the entries after it.
        let base = node.node().base().unwrap().index;
        assert_eq!(node.node().container().applied(), Some(base));
        assert!(base < STATE.0);
        let mut out: Vec<(NodeId, TimedMessage)> = Vec::new();
        node.tick(
            ClockSample {
                monotonic_ns: 1,
                event_time_ns: 1_800_000_000_000_000_000,
            },
            &mut out,
        );
        assert_eq!(state(node.node()), STATE, "server {id}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
