// SPDX-License-Identifier: Apache-2.0

//! One order of a snapshot's sections (karyos#1717): by kind, and the
//! service's parts by id. A service that writes its parts in another order
//! gets them back by id, from its own disk and from a leader, and so it
//! does from a snapshot that an earlier build wrote in the old order.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::path::{Path, PathBuf};

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::DedupConfig;
use karyos_cluster::custom::Custom;
use karyos_cluster::driver::{ConsensusCore, NodeId, SnapshotBase};
use karyos_cluster::membership::{Membership, MembershipEntry};
use karyos_cluster::node::{ClusterNode, Delivery, Storage};
use karyos_cluster::service::{
    ClusteredService, ContainerConfig, Context, RestoreRefused, ServicePart, ServiceSnapshot,
    SnapshotFull,
};
use karyos_cluster::snapshot::{Section, SectionKind, SectionRead, SnapshotConfig, SnapshotStore};

type Message = Delivery<<Custom as ConsensusCore>::Message>;
type Node = ClusterNode<Custom, Unordered, StdDisk>;

/// Writes the parts 9, 2 and 7, in that order, and keeps what it got back.
#[derive(Debug, Clone, Default)]
struct Unordered {
    restored: Vec<(u16, Vec<u8>)>,
}

impl ClusteredService for Unordered {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}

    fn snapshot(&self, parts: &mut ServiceSnapshot) -> Result<(), SnapshotFull> {
        // Versions that fall as the ids rise: only the id decides.
        parts.part(9, 1, b"nine")?;
        parts.part(2, 3, b"two")?;
        parts.part(7, 2, b"seven")
    }

    fn restore(&mut self, parts: &[ServicePart<'_>]) -> Result<(), RestoreRefused> {
        self.restored = parts
            .iter()
            .map(|part| (part.id, part.bytes.to_vec()))
            .collect();
        Ok(())
    }
}

fn by_id() -> Vec<(u16, Vec<u8>)> {
    vec![
        (2, b"two".to_vec()),
        (7, b"seven".to_vec()),
        (9, b"nine".to_vec()),
    ]
}

/// The kind of each section, and the part's id for the service's.
fn order(sections: &[SectionRead]) -> Vec<(SectionKind, u16)> {
    sections
        .iter()
        .map(|section| {
            let id = match section.kind {
                SectionKind::Service => ServicePart::of_section(section.version, &[]).unwrap().id,
                _ => 0,
            };
            (section.kind, id)
        })
        .collect()
}

const ORDER: [(SectionKind, u16); 7] = [
    (SectionKind::Consensus, 0),
    (SectionKind::Sessions, 0),
    (SectionKind::Timers, 0),
    (SectionKind::Guards, 0),
    (SectionKind::Service, 2),
    (SectionKind::Service, 7),
    (SectionKind::Service, 9),
];

/// The order of the builds before karyos#1717: the container's sections,
/// the parts as written, the consensus section last.
fn earlier(sections: &[SectionRead]) -> Vec<SectionRead> {
    let earlier: Vec<SectionRead> = [1, 2, 3, 6, 4, 5, 0]
        .iter()
        .map(|&at: &usize| sections[at].clone())
        .collect();
    assert_eq!(
        order(&earlier)[3..],
        [
            (SectionKind::Service, 9),
            (SectionKind::Service, 2),
            (SectionKind::Service, 7),
            (SectionKind::Consensus, 0),
        ]
    );
    earlier
}

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "karyos-section-order-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        Self(root)
    }

    /// An empty directory `name` under it.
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

fn container() -> ContainerConfig {
    ContainerConfig::default().with_dedup(
        DedupConfig::default()
            .with_sessions(4)
            .with_response_bytes(16),
    )
}

/// A snapshot after each applied entry, over a log that stays whole.
fn policy() -> SnapshotConfig {
    SnapshotConfig::default().with_every_entries(1)
}

fn parts() -> ServiceSnapshot {
    ServiceSnapshot::new(1 << 10, 4)
}

fn new_node(id: NodeId, log: &Path, snapshots: &Path) -> Node {
    Node::new(
        id,
        vec![0, 1, 2],
        (StdDisk, log),
        geometry(),
        Unordered::default(),
        container(),
    )
    .unwrap()
    .with_guards()
    .with_snapshots(snapshots, policy(), parts())
    .unwrap()
}

fn reopen(id: NodeId, log: &Path, snapshots: &Path) -> Node {
    Node::open(
        id,
        vec![0, 1, 2],
        (StdDisk, log),
        geometry(),
        Unordered::default(),
        container(),
        Storage {
            snapshots: Some((snapshots, policy(), parts())),
            hold: None,
        },
    )
    .unwrap()
}

/// Three servers until each has a snapshot with a guards section, then a
/// clean stop of server 0: its latest snapshot.
fn record(root: &Root) -> (SnapshotBase, Vec<SectionRead>) {
    let mut nodes: Vec<Node> = (0..3)
        .map(|id: NodeId| {
            new_node(
                id,
                &root.dir(&format!("{id}/log")),
                &root.dir(&format!("{id}/snapshots")),
            )
        })
        .collect();
    for now in 1..=600 {
        let mut queue: Vec<(NodeId, NodeId, Message)> = Vec::new();
        for id in 0..3 {
            let mut out = Vec::new();
            nodes[id as usize].tick(now, &mut out);
            queue.extend(out.into_iter().map(|(to, message)| (id, to, message)));
        }
        while !queue.is_empty() {
            for (from, to, message) in std::mem::take(&mut queue) {
                let mut out = Vec::new();
                nodes[to as usize].deliver(from, message, &mut out);
                queue.extend(out.into_iter().map(|(next, message)| (to, next, message)));
            }
        }
    }
    for node in &mut nodes {
        node.shutdown().unwrap();
    }
    nodes[0].latest_snapshot().unwrap()
}

/// What a snapshot restores, beside the service.
fn state(node: &Node) -> (Option<u64>, Vec<u8>, Option<Vec<u8>>) {
    let container = node.container();
    (
        container.applied(),
        container.sessions().encode(),
        container.guards().section(),
    )
}

#[test]
fn the_parts_come_back_by_id_from_the_disk_and_from_a_leader() {
    let root = Root::new("new");
    let (base, sections) = record(&root);
    assert_eq!(order(&sections), ORDER);

    let local = reopen(0, &root.dir("0/log"), &root.dir("0/snapshots"));
    assert_eq!(local.base(), Some(base));
    assert_eq!(local.container().service().restored, by_id());

    let mut remote = new_node(2, &root.dir("new/log"), &root.dir("new/snapshots"));
    let mut out = Vec::new();
    remote.deliver(0, Delivery::Snapshot { base, sections }, &mut out);
    assert_eq!(remote.base(), Some(base));
    assert_eq!(remote.container().service().restored, by_id());
    assert_eq!(state(&remote), state(&local));
}

#[test]
fn a_snapshot_in_the_earlier_order_restores_the_same_state() {
    let root = Root::new("old");
    let (base, sections) = record(&root);
    let expected = state(&reopen(0, &root.dir("0/log"), &root.dir("0/snapshots")));
    let old = earlier(&sections);

    // From the disk: the same log beside a store with the earlier bytes.
    let store = root.dir("0/earlier");
    let written: Vec<Section<'_>> = old
        .iter()
        .map(|section| Section::new(section.kind, section.version, &section.bytes))
        .collect();
    SnapshotStore::open(StdDisk, &store, geometry(), policy())
        .unwrap()
        .store
        .write(base.index, base.term, &written)
        .unwrap();
    let local = reopen(0, &root.dir("0/log"), &store);
    assert_eq!(local.base(), Some(base));
    assert_eq!(local.latest_snapshot().unwrap().1, old, "not rewritten");
    assert_eq!(local.container().service().restored, by_id());
    assert_eq!(state(&local), expected);

    // From a leader that still sends the earlier bytes: stored in this
    // build's order.
    let mut remote = new_node(2, &root.dir("new/log"), &root.dir("new/snapshots"));
    let mut out = Vec::new();
    let sections = old;
    remote.deliver(0, Delivery::Snapshot { base, sections }, &mut out);
    assert_eq!(remote.base(), Some(base));
    assert_eq!(order(&remote.latest_snapshot().unwrap().1), ORDER);
    assert_eq!(remote.container().service().restored, by_id());
    assert_eq!(state(&remote), expected);
}

#[test]
fn a_snapshot_with_two_consensus_sections_is_not_installed() {
    let root = Root::new("two");
    let (base, sections) = record(&root);
    let membership = |voters: &[u64]| {
        let membership = Membership::new(voters, &[]).unwrap();
        MembershipEntry(membership).to_vec()
    };
    // The order they come in and the order of a store name another one
    // first.
    let mut two = sections.clone();
    two[0].version = 2;
    two[0].bytes = membership(&[1, 2, 3, 4]);
    let mut second = sections[0].clone();
    second.bytes = membership(&[1, 2, 3]);
    two.push(second);

    let (log, snapshots) = (root.dir("new/log"), root.dir("new/snapshots"));
    let mut node = new_node(2, &log, &snapshots);
    let mut out = Vec::new();
    let refused = Delivery::Snapshot {
        base,
        sections: two,
    };
    node.deliver(0, refused, &mut out);
    assert!(node.is_up());
    assert_eq!(node.base(), None);
    assert!(node.snapshots().is_empty(), "published");
    drop(node);

    // The restart finds nothing of it, and the leader's next one installs.
    let mut node = reopen(2, &log, &snapshots);
    assert_eq!(node.base(), None);
    assert!(node.snapshots().is_empty());
    node.deliver(0, Delivery::Snapshot { base, sections }, &mut out);
    assert_eq!(node.base(), Some(base));
    drop(node);
    assert_eq!(reopen(2, &log, &snapshots).base(), Some(base));
}
