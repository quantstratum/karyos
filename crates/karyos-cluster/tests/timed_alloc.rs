// SPDX-License-Identifier: Apache-2.0

//! A host's node owns the memory of what it receives and applies
//! (ADR-0152 section 5, karyos#1717): opened on one thread and driven on
//! another, a follower allocates nothing there, and what it held is free
//! once it is dropped. The entries of a message are the host's own, so what
//! the node frees of them does not count.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use karyos_archive::disk::StdDisk;
use karyos_archive::segment::Geometry;
use karyos_cluster::backlog::BacklogLimits;
use karyos_cluster::consensus::{LAN_DEDICATED, Message as CoreMessage};
use karyos_cluster::custom::Message;
use karyos_cluster::driver::Limits;
use karyos_cluster::node::{Delivery, Storage, TimedConfig, TimedMessage, TimedNode};
use karyos_cluster::peer_codec::{LARGEST_FRAME, MAX_ENTRIES, MAX_ENTRY_PAYLOAD};
use karyos_cluster::service::{ClusteredService, ContainerConfig, Context, Envelope, MAX_COMMAND};
use karyos_cluster::{DedupConfig, Entry, Request};
use karyos_sys::alloc_count::{CountingAllocator, count_allocations, count_bytes};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[derive(Debug, Clone)]
struct Nothing;

impl ClusteredService for Nothing {
    fn on_command(&mut self, _: &mut Context<'_>, _: u64, _: &[u8], _: &mut [u8]) -> Option<usize> {
        Some(0)
    }

    fn on_timer(&mut self, _: &mut Context<'_>, _: u64) {}

    fn on_configuration(&mut self, _: &mut Context<'_>, _: &[u8]) {}
}

type Node = TimedNode<Nothing, StdDisk>;

const _: () = {
    const fn moves_between_threads<T: Send>() {}
    moves_between_threads::<Node>();
};

fn geometry() -> Geometry {
    Geometry::with_default_length(1 << 27).unwrap()
}

/// A directory of its own, removed at the end.
struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("karyos-timed-alloc-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config() -> TimedConfig {
        let container = ContainerConfig::default().with_dedup(
            DedupConfig::default()
                .with_sessions(4)
                .with_response_bytes(16),
        );
        TimedConfig {
            profile: LAN_DEDICATED,
            limits: Limits::W2,
            largest_frame: LARGEST_FRAME,
            container,
            backlog: BacklogLimits::of(&container),
        }
    }

    /// A new follower. Its log stays in one segment.
    fn create(&self, name: &str) -> Node {
        let at = (StdDisk, &*self.dir(name));
        let config = Self::config();
        Node::create(0, vec![0, 1, 2], at, geometry(), Nothing, &config).unwrap()
    }

    /// The follower that an earlier one left there.
    fn open(&self, name: &str) -> Node {
        let at = (StdDisk, &*self.dir(name));
        let config = Self::config();
        let storage = Storage::default();
        Node::open(0, vec![0, 1, 2], at, geometry(), Nothing, &config, storage).unwrap()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A request of a session that nobody opened: every replica refuses it.
fn request(command: usize) -> Vec<u8> {
    let command = &vec![7; command][..];
    let request = Request::new(9, 1, 0, 0);
    Envelope::Request { request, command }.to_vec().unwrap()
}

/// The appends of server 1 after `last`, one for each of `shapes`, with
/// the commit index `behind` entries before the end of each.
fn appends(last: &mut u64, shapes: &[Vec<usize>], behind: u64) -> Vec<TimedMessage> {
    let mut made = Vec::new();
    for shape in shapes {
        let prev_index = *last;
        let entries: Vec<Entry> = (prev_index + 1..)
            .zip(shape)
            .map(|(index, &command)| Entry {
                index,
                term: 1,
                event_time: index,
                payload: request(command),
            })
            .collect();
        *last += entries.len() as u64;
        made.push(Delivery::Core(Message {
            core: CoreMessage::Append {
                term: 1,
                prev_index,
                prev_term: u64::from(prev_index > 0),
                entries: entries.len() as u64,
                commit: last.saturating_sub(behind),
                epoch: 1,
            },
            entries,
        }));
    }
    made
}

/// 64 entries short and long, 15 of the longest, and 64 of those over
/// several calls.
fn shapes() -> Vec<Vec<usize>> {
    let mixed = (0..MAX_ENTRIES)
        .map(|at| if at % 8 == 0 { 9_000 } else { at })
        .collect();
    let mut shapes = vec![mixed, vec![MAX_COMMAND; 15]];
    shapes.extend([15, 15, 15, 15, 4].map(|count| vec![MAX_COMMAND; count]));
    shapes
}

#[test]
fn a_follower_driven_on_another_thread_allocates_nothing() {
    assert_eq!(request(MAX_COMMAND).len(), MAX_ENTRY_PAYLOAD);
    let root = Root::new("thread");
    let mut node = root.create("0");
    let mut last = 0;
    // The log's index and buffers grow to what a round needs.
    let mut warm = Vec::new();
    for _ in 0..4 {
        warm.extend(appends(&mut last, &shapes(), 0));
    }
    let measured = appends(&mut last, &shapes(), 0);
    // Then entries that wait, and one message that commits them all.
    let waiting = appends(&mut last, &vec![vec![1; MAX_ENTRIES]; 2], 1_000);
    let replay = appends(&mut last, &[vec![]], 0);
    let applied = std::thread::spawn(move || {
        let mut out = Vec::with_capacity(1_024);
        for message in warm {
            node.deliver(1, message, &mut out);
        }
        for message in measured.into_iter().chain(waiting).chain(replay) {
            out.clear();
            let ((), seen) = count_allocations(|| node.deliver(1, message, &mut out));
            assert_eq!(seen, 0);
            assert!(!out.is_empty());
        }
        node.node().container().applied()
    })
    .join()
    .unwrap();
    assert_eq!(applied, Some(last));
}

/// The first message finds all of it reserved: only the log's index and
/// buffers grow.
#[test]
fn the_first_message_reserves_nothing_large() {
    let root = Root::new("first");
    let mut node = root.create("0");
    let mut out = Vec::with_capacity(8);
    for message in appends(&mut 0, &[vec![1]], 0) {
        let ((), bytes) = count_bytes(|| node.deliver(1, message, &mut out));
        assert!(bytes.peak < 16 * 1024, "{}", bytes.peak);
    }
}

/// A node that opens a log reads it in runs, with the memory that it has
/// reserved: a log of 20 MiB takes no more than one of an entry, but for its
/// index.
#[test]
fn a_long_log_is_opened_with_the_memory_of_a_short_one() {
    let root = Root::new("reopen");
    let peak = |name: &str, shapes: &[Vec<usize>]| {
        let mut last = 0;
        let mut node = root.create(name);
        for message in appends(&mut last, shapes, 0) {
            node.deliver(1, message, &mut Vec::new());
        }
        node.shutdown(&mut Vec::new()).unwrap();
        drop(node);
        let (node, bytes) = count_bytes(|| root.open(name));
        assert_eq!(node.node().behind(), last);
        bytes.peak
    };
    // The first open fills what the process keeps.
    let _ = peak("warm", &[vec![1]]);
    let short = peak("short", &[vec![1]]);
    let long = peak("long", &vec![vec![MAX_COMMAND; 15]; 21]);
    assert!(long - short < 256 * 1024, "{short} {long}");
}

/// Each round leaves nothing held, though a node holds megabytes.
#[test]
fn nodes_opened_and_dropped_leave_nothing_held() {
    let root = Root::new("drop");
    let messages = |last: &mut u64| appends(last, &[vec![MAX_COMMAND; 15]], 0);
    for round in 0..4 {
        let names = [format!("{round}-a"), format!("{round}-b")];
        let ((), bytes) = count_bytes(|| {
            let mut nodes = names.each_ref().map(|name| root.create(name));
            for node in &mut nodes {
                for message in messages(&mut 0) {
                    node.deliver(1, message, &mut Vec::new());
                }
            }
        });
        // The first round fills what the process keeps.
        if round > 0 {
            assert_eq!(bytes.net, 0, "{round}");
        }
        assert!(bytes.peak > 2 * 2 * 64 * 65_581, "{}", bytes.peak);
    }
}
