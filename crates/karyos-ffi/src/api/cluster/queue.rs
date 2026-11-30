// SPDX-License-Identifier: Apache-2.0

//! A Cluster client handle's event queue (karyos#698; Codex review of
//! #1309): a FIFO of records in a slab reserved at open and at
//! registration, linked both ways so any entry leaves it in `O(1)`, with an
//! index from a request's sequence to its queued resend. A feed that
//! settles, overtakes or makes unknown a request removes that request's
//! queued resend directly, and a retry does the same, so no call scans the
//! queue and a poll visits only what it hands over. Nothing allocates
//! once reserved: the slab never grows past its reservation while a feed
//! checks its room first, and the index holds at most one entry per
//! outstanding request, at most the window, in a table reserved to twice
//! that so its in-place rehash never needs a larger one.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;

use super::Record;

/// No node.
const NIL: usize = usize::MAX;

#[derive(Debug, Clone, Copy)]
struct Node {
    record: Record,
    prev: usize,
    next: usize,
}

/// The queue.
#[derive(Debug)]
pub(super) struct Queue {
    nodes: Vec<Node>,
    head: usize,
    tail: usize,
    /// The free nodes, linked through `next`.
    free: usize,
    len: usize,
    /// A request's sequence to the node of its queued resend.
    resends: HashMap<u64, usize, RandomState>,
}

#[cfg(test)]
thread_local! {
    /// The queue nodes and index entries this thread's calls touched
    /// (tests of the bounded work of feeds and polls).
    pub(crate) static QUEUE_STEPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Counts one step (tests only).
#[inline]
fn step() {
    #[cfg(test)]
    QUEUE_STEPS.with(|steps| steps.set(steps.get().saturating_add(1)));
}

/// The queue could not reserve its room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unreserved;

impl Queue {
    /// An empty queue with no room.
    pub(super) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            head: NIL,
            tail: NIL,
            free: NIL,
            len: 0,
            resends: HashMap::with_hasher(RandomState::new()),
        }
    }

    /// Room for `events` entries in all and the resends of `window`
    /// outstanding requests; the only call that allocates.
    pub(super) fn reserve(&mut self, events: usize, window: usize) -> Result<(), Unreserved> {
        let more = events.saturating_sub(self.nodes.len());
        self.nodes.try_reserve_exact(more).map_err(|_| Unreserved)?;
        let index = window.saturating_mul(2);
        let more = index.saturating_sub(self.resends.len());
        self.resends.try_reserve(more).map_err(|_| Unreserved)
    }

    /// The entries that fit without allocating.
    pub(super) fn room(&self) -> usize {
        self.nodes.capacity().saturating_sub(self.len)
    }

    /// Queues `record` last; a resend replaces any resend of its request
    /// still queued, which it overtakes.
    pub(super) fn push(&mut self, record: Record) {
        if let Some(send) = record.resend {
            self.forget_resend(send.key.sequence);
        }
        let node = Node {
            record,
            prev: self.tail,
            next: NIL,
        };
        step();
        let at = if let Some(free) = self.nodes.get_mut(self.free) {
            let at = self.free;
            self.free = free.next;
            *free = node;
            at
        } else {
            // Within the reservation: the feed checked its room first.
            self.nodes.push(node);
            self.nodes.len().saturating_sub(1)
        };
        match self.nodes.get_mut(self.tail) {
            Some(tail) => tail.next = at,
            None => self.head = at,
        }
        self.tail = at;
        self.len = self.len.saturating_add(1);
        if let Some(send) = record.resend {
            step();
            let _ = self.resends.insert(send.key.sequence, at);
        }
    }

    /// Removes the queued resend of request `sequence`, if any: `O(1)`.
    pub(super) fn forget_resend(&mut self, sequence: u64) {
        step();
        if let Some(at) = self.resends.remove(&sequence) {
            let _ = self.unlink(at);
        }
    }

    /// Takes the oldest entry.
    pub(super) fn pop_front(&mut self) -> Option<Record> {
        let record = self.unlink(self.head)?;
        if let Some(send) = record.resend {
            let _ = self.resends.remove(&send.key.sequence);
        }
        Some(record)
    }

    /// Takes node `at` out of the queue onto the free list.
    fn unlink(&mut self, at: usize) -> Option<Record> {
        step();
        let node = *self.nodes.get(at)?;
        match self.nodes.get_mut(node.prev) {
            Some(prev) => prev.next = node.next,
            None => self.head = node.next,
        }
        match self.nodes.get_mut(node.next) {
            Some(next) => next.prev = node.prev,
            None => self.tail = node.prev,
        }
        if let Some(freed) = self.nodes.get_mut(at) {
            freed.prev = NIL;
            freed.next = self.free;
        }
        self.free = at;
        self.len = self.len.saturating_sub(1);
        Some(node.record)
    }

    /// The entries, oldest first (tests).
    #[cfg(test)]
    pub(super) fn records(&self) -> Vec<Record> {
        let mut out = Vec::new();
        let mut at = self.head;
        while let Some(node) = self.nodes.get(at) {
            out.push(node.record);
            at = node.next;
        }
        out
    }
}
