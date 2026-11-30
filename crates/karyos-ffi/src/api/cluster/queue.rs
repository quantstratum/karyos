// SPDX-License-Identifier: Apache-2.0

//! A Cluster client handle's event queue (karyos#698; Codex reviews of
//! #1309): a FIFO of records in a slab reserved at open and at
//! registration, linked both ways so any entry leaves it in `O(1)`, with
//! a second list through the queued resends alone. No hashing: a
//! request's queued resend is found by the node index its outstanding
//! slot holds as the client's tag (`ClusterClient::tag`), and a transition
//! that touches every request walks the resend list, which holds at most
//! one entry per outstanding request. Nothing allocates once reserved:
//! the slab never grows past its reservation while a feed checks its room
//! first.

use super::Record;

/// No node.
const NIL: usize = usize::MAX;

#[derive(Debug, Clone, Copy)]
struct Node {
    record: Record,
    prev: usize,
    next: usize,
    /// The resend list's links, for a queued resend.
    resend_prev: usize,
    resend_next: usize,
    /// Whether the node is queued (not on the free list).
    live: bool,
}

/// The queue.
#[derive(Debug)]
pub(super) struct Queue {
    nodes: Vec<Node>,
    head: usize,
    tail: usize,
    resend_head: usize,
    resend_tail: usize,
    /// The free nodes, linked through `next`.
    free: usize,
    len: usize,
    /// An accounting step failed (a broken invariant): every call is
    /// refused from then on ([`Queue::is_broken`]).
    broken: bool,
}

#[cfg(test)]
thread_local! {
    /// The queue nodes and request tags this thread's calls touched
    /// (tests of the bounded work of feeds and polls). Nothing else
    /// does work per entry: there is no hashing and no scan.
    pub(crate) static QUEUE_STEPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Counts one step (tests only).
#[inline]
pub(super) fn step() {
    #[cfg(test)]
    QUEUE_STEPS.with(|steps| steps.set(steps.get().saturating_add(1)));
}

/// The queue could not reserve its room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Unreserved;

impl Queue {
    /// An empty queue with no room.
    pub(super) const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            head: NIL,
            tail: NIL,
            resend_head: NIL,
            resend_tail: NIL,
            free: NIL,
            len: 0,
            broken: false,
        }
    }

    /// Room for `events` entries in all; the only call that allocates.
    pub(super) fn reserve(&mut self, events: usize) -> Result<(), Unreserved> {
        let more = events.saturating_sub(self.nodes.len());
        self.nodes.try_reserve_exact(more).map_err(|_| Unreserved)
    }

    /// Whether an accounting step failed: the queue's length can no
    /// longer be trusted, and the handle refuses every call.
    pub(super) const fn is_broken(&self) -> bool {
        self.broken
    }

    /// The entries that fit without allocating; `None` once the
    /// accounting failed, or when the capacity is below the queued length
    /// (each queued entry is a node of the slab), both broken invariants.
    pub(super) fn room(&self) -> Option<usize> {
        if self.broken {
            return None;
        }
        self.nodes.capacity().checked_sub(self.len)
    }

    /// Queues `record` last and returns its node.
    pub(super) fn push(&mut self, record: Record) -> usize {
        step();
        let node = Node {
            record,
            prev: self.tail,
            next: NIL,
            resend_prev: NIL,
            resend_next: NIL,
            live: true,
        };
        let at = if let Some(free) = self.nodes.get_mut(self.free) {
            let at = self.free;
            self.free = free.next;
            *free = node;
            at
        } else {
            // Within the reservation: the feed checked its room first.
            let at = self.nodes.len();
            self.nodes.push(node);
            at
        };
        match self.nodes.get_mut(self.tail) {
            Some(tail) => tail.next = at,
            None => self.head = at,
        }
        self.tail = at;
        match self.len.checked_add(1) {
            Some(len) => self.len = len,
            None => self.broken = true,
        }
        if record.resend.is_some() {
            if let Some(node) = self.nodes.get_mut(at) {
                node.resend_prev = self.resend_tail;
            }
            match self.nodes.get_mut(self.resend_tail) {
                Some(tail) => tail.resend_next = at,
                None => self.resend_head = at,
            }
            self.resend_tail = at;
        }
        at
    }

    /// The queued record at node `at`.
    pub(super) fn get(&self, at: usize) -> Option<&Record> {
        step();
        self.nodes
            .get(at)
            .filter(|node| node.live)
            .map(|node| &node.record)
    }

    /// The oldest queued resend's node.
    pub(super) const fn first_resend(&self) -> Option<usize> {
        if self.resend_head == NIL {
            None
        } else {
            Some(self.resend_head)
        }
    }

    /// The queued resend after node `at`.
    pub(super) fn next_resend(&self, at: usize) -> Option<usize> {
        step();
        self.nodes
            .get(at)
            .map(|node| node.resend_next)
            .filter(|next| *next != NIL)
    }

    /// Takes the oldest entry and its node.
    pub(super) fn pop_front(&mut self) -> Option<(usize, Record)> {
        let at = self.head;
        self.unlink(at).map(|record| (at, record))
    }

    /// Takes node `at` out of the queue onto the free list: `O(1)`.
    pub(super) fn unlink(&mut self, at: usize) -> Option<Record> {
        step();
        let node = *self.nodes.get(at).filter(|node| node.live)?;
        match self.nodes.get_mut(node.prev) {
            Some(prev) => prev.next = node.next,
            None => self.head = node.next,
        }
        match self.nodes.get_mut(node.next) {
            Some(next) => next.prev = node.prev,
            None => self.tail = node.prev,
        }
        if node.record.resend.is_some() {
            match self.nodes.get_mut(node.resend_prev) {
                Some(prev) => prev.resend_next = node.resend_next,
                None => self.resend_head = node.resend_next,
            }
            match self.nodes.get_mut(node.resend_next) {
                Some(next) => next.resend_prev = node.resend_prev,
                None => self.resend_tail = node.resend_prev,
            }
        }
        if let Some(freed) = self.nodes.get_mut(at) {
            freed.live = false;
            freed.prev = NIL;
            freed.next = self.free;
        }
        self.free = at;
        match self.len.checked_sub(1) {
            Some(len) => self.len = len,
            None => self.broken = true,
        }
        Some(node.record)
    }

    /// Breaks the accounting: the next unlink underflows (tests of the
    /// fail-safe path).
    #[cfg(test)]
    pub(super) const fn break_accounting(&mut self) {
        self.len = 0;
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
