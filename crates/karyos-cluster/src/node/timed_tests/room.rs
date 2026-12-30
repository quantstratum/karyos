// SPDX-License-Identifier: Apache-2.0

//! The memory that a host's node owns: each buffer comes home, a node that
//! goes down frees them, and one that cannot reserve them writes nothing
//! (ADR-0152 section 5, karyos#1717).

use super::*;
use crate::backlog::{BacklogError, RESERVATIONS};
use crate::cluster_identity::ClusterId;
use crate::consensus::Message as CoreMessage;
use crate::custom::{Message, PoolStats, pool_stats};
use crate::driver::Change;
use crate::peer_codec::MAX_ENTRIES;
use crate::persistent::{PersistentConfig, PersistentError, PersistentNode};

/// The free buffers of a node at rest under `config`.
fn home(config: &TimedConfig) -> (usize, usize, usize) {
    let short = usize::try_from(config.limits.queue).unwrap() + 1;
    (MAX_ENTRIES, short, 0)
}

fn free<D: Disk + Clone>(node: &TimedNode<Journal, D>) -> (usize, usize, usize) {
    node.node().core().unwrap().free()
}

/// The bytes that the node itself holds, beside its core.
fn held<D: Disk + Clone>(node: &TimedNode<Journal, D>) -> [usize; 4] {
    let node = node.node();
    [
        node.committed.capacity(),
        node.spare.capacity(),
        node.window.capacity(),
        node.encoded.capacity(),
    ]
}

/// The room for the entries of a Ready on their way back, in the node and in
/// its core: a whole queue and an append.
fn way_back<D: Disk + Clone>(node: &TimedNode<Journal, D>) -> [usize; 2] {
    let node = node.node();
    [node.ready.spare_room(), node.core().unwrap().spare_room()]
}

/// The append of server 1 in `term` after `prev`, with a payload of each
/// length.
fn append(term: u64, prev: (u64, u64), lengths: &[usize], commit: u64) -> TimedMessage {
    let entries: Vec<Entry> = (prev.0 + 1..)
        .zip(lengths)
        .map(|(index, &length)| Entry {
            index,
            term,
            event_time: EPOCH,
            payload: vec![7; length],
        })
        .collect();
    Delivery::Core(Message {
        core: CoreMessage::Append {
            term,
            prev_index: prev.0,
            prev_term: prev.1,
            entries: entries.len() as u64,
            commit,
            epoch: 1,
        },
        entries,
    })
}

/// 64 entries short and long, 15 of the longest in one append, and 64 of
/// them over several; then all of it again, an append of an earlier term,
/// and another tail in place of what is there. A receiver with the least
/// limits takes them too.
#[test]
fn every_buffer_of_a_follower_comes_home() {
    for config in [config(SAME_HOST), smallest()] {
        let root = Root::new();
        let mut node = create(&root, 0, &config).unwrap();
        assert_eq!(free(&node), home(&config));
        let mixed: Vec<usize> = (0..MAX_ENTRIES)
            .map(|at| [0, 72, 73, 9_000][at % 4])
            .collect();
        let longest = [MAX_ENTRY_PAYLOAD; 15];
        let appends = [
            (2, (0, 0), &mixed[..], 64),
            (2, (64, 2), &longest, 79),
            (2, (79, 2), &longest, 94),
            (2, (94, 2), &longest, 109),
            (2, (109, 2), &longest, 124),
            (2, (124, 2), &longest[..4], 128),
            // Again, and of an earlier term.
            (2, (64, 2), &longest, 128),
            (1, (128, 2), &longest, 128),
            // Another tail.
            (3, (70, 2), &mixed, 134),
        ];
        for (term, prev, lengths, last) in appends {
            let mut out = Vec::new();
            node.deliver(1, append(term, prev, lengths, 0), &mut out);
            assert_eq!(out.is_empty(), term == 1, "{term} {prev:?}");
            assert_eq!(node.node().core().unwrap().received(), Some(last));
            assert_eq!(free(&node), home(&config), "{term} {prev:?}");
        }
        // Nothing of it was the thread's.
        assert_eq!(pool_stats(), PoolStats::default());
    }
}

/// Entries that another tail replaces before they are written.
#[test]
fn the_buffers_of_a_replaced_tail_come_home() {
    let root = Root::new();
    let config = config(SAME_HOST);
    let mut node = create(&root, 0, &config).unwrap();
    let (long, short, _) = home(&config);
    let (core, log) = node.node.running.as_mut().unwrap();
    for (term, prev, lengths, left) in [
        (
            2,
            (0, 0),
            &[MAX_ENTRY_PAYLOAD, 1, 1, MAX_ENTRY_PAYLOAD][..],
            (long - 2, short - 2),
        ),
        (3, (1, 2), &[1], (long - 1, short - 1)),
    ] {
        let Delivery::Core(message) = append(term, prev, lengths, 0) else {
            panic!("an append");
        };
        core.step(1, message, &mut LogView::new(log));
        assert_eq!(core.free(), (left.0, left.1, 0));
    }
    node.deliver(1, append(3, (2, 3), &[], 0), &mut Vec::new());
    assert_eq!(free(&node), home(&config));
}

/// A message that no server may send changes nothing.
#[test]
fn a_message_past_the_bounds_of_an_append_is_as_lost() {
    let root = Root::new();
    let config = config(SAME_HOST);
    let mut node = create(&root, 0, &config).unwrap();
    for lengths in [
        &[1; MAX_ENTRIES + 1][..],
        &[1, MAX_ENTRY_PAYLOAD + 1],
        // 1,049,296 bytes, above 1 MiB.
        &[MAX_ENTRY_PAYLOAD; 16],
    ] {
        let mut out = Vec::new();
        node.deliver(1, append(2, (0, 0), lengths, 0), &mut out);
        assert!(out.is_empty());
        assert_eq!(node.node().core().unwrap().received(), None);
        assert_eq!(free(&node), home(&config));
    }
    node.deliver(1, append(2, (0, 0), &[1; MAX_ENTRIES], 0), &mut Vec::new());
    assert_eq!(node.node().core().unwrap().received(), Some(64));
}

/// A snapshot whose base is among the entries that are not written yet: those
/// up to it come home at once, and the others once they are written.
#[test]
fn the_buffers_below_an_installed_snapshot_come_home() {
    let root = Root::new();
    let config = config(SAME_HOST);
    let with_store = |id: NodeId| {
        let store = root.server(id).join("snapshots");
        std::fs::create_dir_all(&store).unwrap();
        let policy = SnapshotConfig::default().with_every_entries(2);
        create(&root, id, &config)
            .unwrap()
            .with_snapshots(&store, policy, ServiceSnapshot::new(1 << 16, 8))
            .unwrap()
    };
    let mut ahead = with_store(1);
    ahead.deliver(2, append(2, (0, 0), &[0, 0], 2), &mut Vec::new());
    let (base, sections) = ahead.node().latest_snapshot().unwrap();
    assert_eq!((base.index, base.term), (2, 2));

    let mut node = with_store(0);
    let (long, short, _) = home(&config);
    let (core, log) = node.node.running.as_mut().unwrap();
    let lengths = [MAX_ENTRY_PAYLOAD, 1, 1, MAX_ENTRY_PAYLOAD];
    let Delivery::Core(message) = append(2, (0, 0), &lengths, 0) else {
        panic!("an append");
    };
    core.step(1, message, &mut LogView::new(log));
    assert_eq!(core.free(), (long - 2, short - 2, 0));
    node.node.install(base, &sections);
    assert_eq!(node.node().base(), Some(base));
    assert_eq!(free(&node), (long - 1, short - 1, 0));
    node.deliver(1, append(2, (4, 2), &[], 2), &mut Vec::new());
    assert!(node.node().is_up());
    assert_eq!(node.node().core().unwrap().received(), Some(4));
    assert_eq!(free(&node), home(&config));
}

/// A window without a limit sizes nothing: what a host reserves is the same.
#[test]
fn a_host_starts_with_a_window_without_a_limit() {
    let root = Root::new();
    let mut config = config(SAME_HOST);
    config.limits.in_flight_entries = u64::MAX;
    let mut node = create(&root, 0, &config).unwrap();
    node.deliver(1, append(2, (0, 0), &[1; MAX_ENTRIES], 0), &mut Vec::new());
    assert_eq!(node.node().core().unwrap().received(), Some(64));
    assert_eq!(free(&node), home(&config));
}

/// The most short entries of one call: the firings, up to the queue. And a
/// change of membership, which is short too.
#[test]
fn every_buffer_of_a_leader_comes_home() {
    let mut config = config(SAME_HOST);
    config.limits.queue = 32;
    config.container = config.container.with_timers(40);
    let root = Root::new();
    let nodes = (0..3)
        .map(|id| Node::Timed(create(&root, id, &config).unwrap()))
        .collect();
    let mut cluster = Cluster::of(root, nodes, Order::AfterEachTick);
    let (leader, epoch) = cluster.register();
    // Due together, once they have all applied.
    let due = cluster.event[leader as usize] + 500 * MS;
    for id in 1..=40_u64 {
        let timer = [id.to_le_bytes(), due.to_le_bytes()].concat();
        assert_eq!(cluster.command(leader, epoch, &timer), APPLIED);
    }
    let before = cluster.read(leader).core().unwrap().received().unwrap();
    let at = leader as usize;
    cluster.event[at] = due;
    cluster.monotonic[at] += MS;
    cluster.sample(leader);
    let after = cluster.read(leader).core().unwrap().received().unwrap();
    assert_eq!(after - before, 32);
    assert_eq!(free(cluster.nodes[at].timed()), home(&config));
    cluster.pump();
    cluster.event = [due; 3];
    cluster.run(100);
    let before = cluster.read(leader).core().unwrap().received().unwrap();
    cluster.deliver(CLIENT, leader, Delivery::Change(Change::AddLearner(3)));
    let after = cluster.read(leader).core().unwrap().received().unwrap();
    assert_eq!(after - before, 1);
    for id in 0..3 {
        assert_eq!(cluster.service(id).timers.len(), 40);
        assert_eq!(free(cluster.nodes[id as usize].timed()), home(&config));
    }
    // Nor what a leader sends was the thread's.
    assert_eq!(pool_stats(), PoolStats::default());
}

/// A crash, a clean end and a failed read each free what the node holds, and
/// a restart reserves it again.
#[test]
fn a_node_that_goes_down_frees_its_buffers() {
    let root = Root::new();
    let config = config(SAME_HOST);
    let disk = Faulty::new();
    let mut node = TimedNode::create(
        0,
        vec![0, 1, 2],
        (disk.clone(), &root.server(0)),
        geometry(),
        Journal::default(),
        &config,
    )
    .unwrap();
    let up = held(&node);
    assert!(up.iter().all(|&held| held > 0), "{up:?}");
    let whole = home(&config).1 + MAX_ENTRIES;
    assert_eq!(way_back(&node), [whole; 2]);
    for (round, end) in ["crash", "shutdown", "fault"].into_iter().enumerate() {
        let prev = round as u64;
        let term = prev + 1;
        let mut out = Vec::new();
        match end {
            "crash" => node.crash(),
            "shutdown" => {
                let _ = node.shutdown(&mut out);
            }
            _ => {
                disk.left.store(0, Ordering::Relaxed);
                node.deliver(1, append(term, (prev, prev), &[0], prev + 1), &mut out);
                assert!(disk.fired());
            }
        }
        assert!(!node.node().is_up(), "{end}");
        assert_eq!(held(&node), [0; 4], "{end}");
        // One that finds no log to open holds none either.
        disk.left.store(0, Ordering::Relaxed);
        assert!(node.restart(disk.clone()).is_err(), "{end}");
        assert!(disk.fired());
        assert_eq!(held(&node), [0; 4], "{end}");
        node.restart(disk.clone()).unwrap();
        assert_eq!(held(&node), up, "{end}");
        assert_eq!(way_back(&node), [whole; 2], "{end}");
        assert_eq!(free(&node), home(&config), "{end}");
        if end != "fault" {
            node.deliver(1, append(term, (prev, prev), &[0], prev + 1), &mut out);
            assert_eq!(node.node().applied(), Some(prev + 1), "{end}");
        }
    }
}

/// Runs `call` with one more reservation each time, until it needs no more:
/// how often it failed.
fn starved<T, E>(mut call: impl FnMut() -> Result<T, E>, mut failed: impl FnMut(E)) -> (T, usize) {
    for allowed in 0.. {
        RESERVATIONS.set(Some(allowed));
        let result = call();
        RESERVATIONS.set(None);
        match result {
            Ok(made) => return (made, allowed),
            Err(error) => failed(error),
        }
    }
    unreachable!()
}

fn memory(error: &NodeError) -> bool {
    matches!(
        error,
        NodeError::Core(StartError::Memory) | NodeError::Backlog(BacklogError::Memory)
    )
}

/// Each reservation fails in turn. The directory stays empty, without even
/// the file of the lock.
#[test]
fn a_node_without_memory_writes_nothing() {
    let root = Root::new();
    let dir = root.server(0);
    let mut timed = config(SAME_HOST);
    timed.limits.queue = 4;
    let config = PersistentConfig {
        id: 1,
        voters: vec![1, 2, 3],
        identity: ClusterId([7; 32]),
        geometry: geometry(),
        timed,
        snapshots: SnapshotConfig::default(),
        part_bytes: 64,
        parts: 1,
        output: crate::output::OutputSizes::least(3, timed.largest_frame).unwrap(),
    };
    let (node, failures) = starved(
        || PersistentNode::create((StdDisk, &dir), Journal::default(), &config),
        |error| {
            assert!(
                matches!(&error, PersistentError::Config(error) if memory(error)),
                "{error:?}"
            );
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        },
    );
    // A payload for each long and each short entry, and the vectors.
    assert!(failures > 2 * MAX_ENTRIES + 5, "{failures}");
    drop(node);
}

/// A node that cannot restart for want of memory stays down, holds none and
/// restarts later.
#[test]
fn a_restart_without_memory_can_be_tried_again() {
    let root = Root::new();
    let mut config = config(SAME_HOST);
    config.limits.queue = 4;
    let mut node = create(&root, 0, &config).unwrap();
    let up = held(&node);
    let mut allowed = 0;
    loop {
        RESERVATIONS.set(Some(allowed));
        let result = node.restart(StdDisk);
        RESERVATIONS.set(None);
        let Err(error) = result else {
            break;
        };
        assert!(memory(&error), "{error:?}");
        assert!(!node.node().is_up());
        assert_eq!(held(&node), [0; 4]);
        allowed += 1;
    }
    assert!(allowed > 2 * MAX_ENTRIES + 5, "{allowed}");
    assert_eq!((held(&node), free(&node)), (up, home(&config)));
}
