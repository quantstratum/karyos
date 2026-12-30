// SPDX-License-Identifier: Apache-2.0

//! The custom Raft core (ADR-0105) behind [`ConsensusCore`]: parts (d)
//! and (e) of quantstratum/karyos#681.
//!
//! [`crate::consensus`] is the core: a pure [`Core`] that reads the log
//! through [`LogTerms`] and acts through [`Effects`]. This module puts it
//! behind [`ConsensusCore`], the interface [`crate::driver`] drives with
//! persist then send. The shipped node runs it, and `karyos-sim`'s harness
//! re-exports it (`karyos_sim::harness::custom`), so the evaluation and the
//! shipped path run one adapter and one state machine.
//!
//! **Mapping.**
//!
//! - Node ids: the harness numbers servers from 0, the core's voter ids
//!   start at 1, so core id = node id + 1. The hard state stores node ids.
//! - The log view: the core sees the node's written log, minus a pending
//!   truncation, plus the entries not yet handed to
//!   [`drive`](crate::driver::drive) (proposals, a new leader's no-op, a
//!   follower's received suffix). An entry's size is its payload's, which
//!   W2's in-flight byte cap bounds; its read cost is its frame's
//!   (`RaftLog::frame_span`), which the harness's metered log charges a
//!   duty, and nothing for an entry not yet written, which no read
//!   touches.
//! - Effects: [`Effects::persist`] and [`Effects::commit`] become the
//!   Ready's hard state; [`Effects::write`] truncates and takes the
//!   stepped append's entries; [`Effects::append`] adds the no-op;
//!   [`Effects::send`] goes in `messages` and
//!   [`Effects::send_after_persist`] in `after_persist`, which
//!   [`drive`](crate::driver::drive) releases once the Ready is durable
//!   (persist then send); [`Effects::send_snapshot`] goes in
//!   `snapshot_to`.
//! - Appends: the core sends positions and counts. Each append is filled
//!   with its entries as soon as the core emits it, from the same view
//!   the core read: the pending entries, or C4's log through the duty's
//!   metered [`LogView`]. An append whose entries the budget refuses is
//!   not sent, as if the network lost it, and the core's window recovers
//!   it as it recovers a loss (a heartbeat's rejection rewinds it). A
//!   core that encodes sends the append's head in its place.
//! - Committed entries are handed to apply in order, each once, as many
//!   per Ready as the duty's read budget covers; the rest follow in the
//!   next. After a restart they are applied again from the log's start,
//!   as the node rebuilds its state. A host's core hands out none: its node
//!   reads them from the log ([`crate::node`]).
//! - Limits: [`Limits`] map to the core's: `log_read_bytes` is
//!   [`CoreLimits::read_bytes`], charged in frame bytes, and a proposal
//!   whose frame is larger is refused with [`Limit::LogRead`]; the core's
//!   lookup count is unbounded here (the harness has no such limit).
//!   Every entry of a harness log is admitted by `propose` under the same
//!   limits or is a new leader's empty no-op, so the core's send-alone
//!   exception for an entry larger than the byte window never applies.
//! - Time under the harness (a host's two clocks are in
//!   [`crate::timed`]): the first tick sets the clock's baseline; each
//!   later tick runs the core once per unit of time passed, at most
//!   [`MAX_TICKS_PER_CALL`] per call, and the rest in the next calls.
//!   Its entries, proposals and a new leader's no-op alike, are stamped
//!   with [`crate::stamp`]: the latest reading clamped to the
//!   log's watermark (contract C-TIME, ADR-0111), which is the last
//!   entry's event time; after a restart, the largest event time of the
//!   recovered log's entries and the snapshot's log time.
//!
//! **Buffers.** Entries and their vectors come from one pool per thread,
//! shared by every node the simulation runs on it: what a follower is
//! done with (a message's entries, a Ready's recycled ones) goes back to
//! it, and a leader's next append takes from it. It stands for a
//! transport that hands a sent buffer back, so after the warm-up nothing
//! on the replication path allocates (ADR-0105, decision 3). The pool is
//! bounded, and prefilled once, from the declared limits ([`Bounds`]).
//!
//! A host's core has none of that (karyos#1717). It owns its buffers, so they
//! move with the node to another thread and are freed with the core
//! (`Own`): [`MAX_ENTRIES`] of the longest payload for what one call
//! receives, and short ones for what a leader proposes for itself. A
//! message's entries are copied into them, and each comes back when the call
//! ends. What it sends is encoded in the output that a
//! [`crate::persistent::PersistentNode`] lends it for the time of a call,
//! from a row of entries of its own ([`crate::output`]). In a bare
//! [`crate::node::TimedNode`] it is a value, whose memory comes from the
//! allocator.
//!
//! **Snapshots** (W5, #682): the node's compactions go to
//! [`Core::compacted`]; a leader's [`Effects::send_snapshot`] asks the
//! node to send its latest snapshot (`Ready::snapshot_to`); a follower's
//! install is reported to [`Core::install`] once the node has written the
//! snapshot and restarted its log after the base, and a restart over a
//! snapshot recovers with [`Core::with_snapshot`]. Committed entries are
//! handed out from the log's first index after a restart, and from the
//! base after an install: below them the snapshot holds the state. A
//! refused install (the core holds the base or more, or leads) is
//! [`InstallRefused::Stale`].
//!
//! **Membership** (karyos#711): the core's single-server changes.
//! [`ConsensusCore::propose_change`] maps to [`Core::propose_change`],
//! whose configuration entry ([`MembershipEntry`]) the leader writes like
//! any proposal; a follower reports each configuration entry it receives
//! to [`Core::configured`] as its write takes it, and a restart replays
//! those its log holds, over the configuration its snapshot recorded
//! ([`LogView::base_configuration`], given back by
//! [`Core::restore_membership`], as after an install). A server that is
//! not a bootstrap voter starts as a joining one ([`Config::joining`]). A
//! promotion is refused while the learner is more than
//! [`PROMOTION_LAG`] entries behind the commit.
//!
//! **Not taken:** leadership transfer answers
//! [`TransferRefused::Unsupported`](crate::driver::TransferRefused::Unsupported); C5 version 2's W5 retry changes the
//! leader by a crash, which needs no handover.

use std::cell::RefCell;
use std::ops::RangeBounds;

use crate::backlog::reserved;
use crate::consensus::{
    AppendLimits, AppendOutcome, Backpressure, ChangeError, Config, ConfigError, Core, Effects,
    Exhausted, Limits as CoreLimits, LogTerms, Message as CoreMessage, ProposeError, Role,
    TermVote, TimeoutProfile,
};
use crate::membership::{MEMBERSHIP, Membership, MembershipChange, MembershipEntry};
use crate::output::Wire;
use crate::peer_codec::{
    AppendHead, LARGEST_FRAME, LEAST_LARGEST_FRAME, MAX_ENTRIES, MAX_ENTRY_PAYLOAD, MAX_TAIL,
    PeerMessage, ServerId, append_frame_length,
};
use crate::service::{REGISTER, SESSION_BOUNDS, TIMER_FIRED};
use crate::timed::TimedCore;
use crate::{Entry, HardState, stamp};

use crate::driver::{
    Change, ChangeRefused, Configuration, ConsensusCore, InstallRefused, Limit, Limits, LogView,
    NodeId, NotLeader, Persisted, Ready, ReadyBuf, Refused, SnapshotBase, Unsupported,
    max_event_time,
};

/// The shortest election timeout, in ticks: the C5 manifest's timing
/// (version 1, kept by version 2), one harness step per tick.
pub const ELECTION_MIN: u32 = 15;
/// The election timeouts are drawn uniformly from
/// `ELECTION_MIN..ELECTION_MAX`, again at every reset, from the core's
/// seeded source.
pub const ELECTION_MAX: u32 = 30;
/// Entries a learner may be behind the leader's commit and be promoted:
/// the harness's promotion lag, the reference's.
pub const PROMOTION_LAG: u64 = 4;
/// Ticks between a leader's heartbeats.
pub const HEARTBEAT: u32 = 5;
/// The harness's timing: one tick for each unit of its clock.
const HARNESS: TimeoutProfile = TimeoutProfile {
    name: "harness",
    tick_us: 1,
    election_min: ELECTION_MIN,
    election_max: ELECTION_MAX,
    heartbeat: HEARTBEAT,
};
/// Entries per append at most under the harness: W1's primary batch limit. A
/// host's node takes as many as a frame holds ([`MAX_ENTRIES`]).
pub const BATCH: u64 = 16;
/// Ticks one [`ConsensusCore::tick`] call runs at most.
pub const MAX_TICKS_PER_CALL: u64 = 64;
/// The bytes C4's log reads at once at most (`RaftLog`'s read window).
pub const READ_WINDOW: usize = 1 << 20;
/// Messages one Ready holds, at once and after persistence, before its
/// vectors grow: reserved when the core starts. Unlike the entries, no
/// declared limit bounds them; the tests check no run passes it.
pub const READY_MESSAGES: usize = 256;
/// The limits the adapter takes as its own when the harness declares
/// none (W1): the manifest's W2 limits, which no W1 case reaches (its
/// tests check it), so that every buffer the replication path uses has a
/// bound to be preallocated from.
pub const DEFAULT_LIMITS: Limits = Limits::W2;
/// The most bytes of entry buffers a thread's pool preallocates; a
/// configuration whose bound passes it is refused ([`Unsupported`]). The most
/// that a host's node reserves for its entries too ([`StartError::Limits`]).
pub const MAX_POOL_BYTES: usize = 256 * 1024 * 1024;
/// The entries that a host's node applies at once, read from its log.
pub(crate) const REPLAY: usize = MAX_ENTRIES;
/// The entries of an append that a host's node is encoding, the row of its
/// `Wire`. A bare [`crate::node::TimedNode`] has no such row and takes the
/// memory of an append from the allocator. Counted for both, so one limit
/// holds for both.
const OUTBOUND: usize = MAX_ENTRIES;
/// The payload of a host's short entries: the longest that a leader proposes
/// for itself, and a change of membership.
const SHORT_PAYLOAD: usize = 72;
const _: () = assert!(
    SHORT_PAYLOAD >= MEMBERSHIP.max_length as usize
        && SHORT_PAYLOAD >= SESSION_BOUNDS.max_length as usize
        && SHORT_PAYLOAD >= REGISTER.max_length as usize
        && SHORT_PAYLOAD >= TIMER_FIRED.max_length as usize
);

/// What the replication path holds at once, from the declared limits
/// (`limits`) and the voters: the sizes the adapter reserves, so nothing
/// on that path allocates after initialisation (ADR-0105, decision 3).
///
/// - A Ready's new entries: a leader's uncommitted ones, at most
///   `queue` and its no-op, or a follower's received ones, at most
///   `in_flight_entries`.
/// - A Ready's committed entries: at most `in_flight_entries` (the rest
///   follow in the next).
/// - Entries out of the pool at once: for the leader, its pending entries,
///   one Ready's committed ones and the previous Ready's, returned
///   through the node (2 (queue + 1) + 2 in_flight_entries); for each
///   follower, the same with in_flight_entries pending (4
///   in_flight_entries); and in the network, each follower's in-flight
///   window ((voters - 1) in_flight_entries).
/// - Each entry's payload capacity: `in_flight_bytes /
///   in_flight_entries`, the most a full window's entries hold on average.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// New entries in one Ready.
    pub ready_entries: usize,
    /// Committed entries in one Ready.
    pub committed: usize,
    /// Entries out of the thread's pool at once.
    pub pool_entries: usize,
    /// Payload bytes each pooled entry is preallocated with.
    pub payload: usize,
    /// Entry vectors in flight at once: one per append in a window.
    pub vectors: usize,
}

impl Bounds {
    /// The bounds of `limits` over `voters` servers; `None` when one does
    /// not fit a `usize` or the pool would pass [`MAX_POOL_BYTES`].
    #[must_use]
    pub fn of(limits: &Limits, voters: usize) -> Option<Self> {
        let window = usize::try_from(limits.in_flight_entries).ok()?.max(1);
        let queue = usize::try_from(limits.queue).ok()?;
        let followers = voters.checked_sub(1)?;
        let leader = queue
            .checked_add(1)?
            .checked_mul(2)?
            .checked_add(window.checked_mul(2)?)?;
        let pool_entries = leader.checked_add(followers.checked_mul(window)?.checked_mul(5)?)?;
        let payload =
            usize::try_from(limits.in_flight_bytes / limits.in_flight_entries.max(1)).ok()?;
        if pool_entries.checked_mul(payload)? > MAX_POOL_BYTES {
            return None;
        }
        Some(Self {
            ready_entries: queue.checked_add(1)?.checked_add(window)?,
            committed: window,
            pool_entries,
            payload,
            vectors: followers.checked_mul(window)?.checked_add(voters)?,
        })
    }
}

impl Bounds {
    /// What a host's node holds at once: one call brings an append or a
    /// request, and all else that a leader proposes is short. `None` when
    /// it would pass [`MAX_POOL_BYTES`].
    pub(crate) fn host(limits: &Limits, voters: usize) -> Option<Self> {
        let short = usize::try_from(limits.queue).ok()?.checked_add(1)?;
        if Self::host_bytes(short, voters)? > MAX_POOL_BYTES {
            return None;
        }
        Some(Self {
            ready_entries: short.checked_add(MAX_ENTRIES)?,
            committed: 0,
            pool_entries: short.checked_add(MAX_ENTRIES)?,
            payload: MAX_ENTRY_PAYLOAD,
            vectors: 0,
        })
    }

    /// The bytes of a host's node with `short` short entries:
    ///
    /// - the longest payloads: received, replayed and outbound;
    /// - the short payloads;
    /// - the entries themselves, in the four vectors that can hold a whole
    ///   Ready (pending, the Ready's and the two on the way back), in the two
    ///   lists of free ones, and in the vectors of one append or one run;
    /// - the two read windows and the encoded request;
    /// - the messages, those that a node with a directory of its own holds
    ///   until the output is back among them, their terms and the followers
    ///   that need a snapshot.
    fn host_bytes(short: usize, voters: usize) -> Option<usize> {
        let long = MAX_ENTRIES.checked_add(REPLAY)?.checked_add(OUTBOUND)?;
        let ready = short.checked_add(MAX_ENTRIES)?;
        let entries = ready
            .checked_mul(4)?
            .checked_add(short)?
            // The free long ones, those of a message, the run and its spare,
            // and those of an append.
            .checked_add(2 * MAX_ENTRIES + 2 * REPLAY + OUTBOUND)?;
        let messages = 5 * size_of::<(NodeId, Message)>() + 2 * size_of::<(u64, CoreMessage)>();
        [
            long.checked_mul(MAX_ENTRY_PAYLOAD)?,
            short.checked_mul(SHORT_PAYLOAD)?,
            entries.checked_mul(size_of::<Entry>())?,
            2 * READ_WINDOW + MAX_ENTRY_PAYLOAD,
            READY_MESSAGES * messages,
            MAX_ENTRIES * size_of::<u64>(),
            voters.checked_mul(2 * size_of::<NodeId>())?,
        ]
        .into_iter()
        .try_fold(0usize, usize::checked_add)
    }
}

/// What a thread's pool and the adapters on it have shown, for the tests
/// and the run record ([`pool_stats`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Entries preallocated.
    pub prefilled: usize,
    /// Entries ever made, preallocated or not: more than `prefilled`
    /// means the bound was passed and the path allocated.
    pub created: usize,
    /// The most entries out of the pool at once since the last reset.
    pub peak_out: usize,
    /// Payload bytes each preallocated entry holds.
    pub payload: usize,
    /// Appends that found no vector large enough in the pool.
    pub vector_misses: usize,
    /// Entries that found no payload buffer large enough in the pool.
    pub payload_misses: usize,
    /// The largest Ready since the last reset: messages, messages after
    /// persistence, new entries, committed entries.
    pub peak_ready: [usize; 4],
    /// The most a leader had in flight to one follower since the last
    /// reset, as (entries, bytes).
    pub peak_window: (u64, u64),
}

/// The adapter's messages: the core's, and an append's entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The core's message.
    pub core: CoreMessage,
    /// The entries a [`CoreMessage::Append`] carries; empty otherwise.
    pub entries: Vec<Entry>,
}

/// The thread's buffers (see the module).
#[derive(Default)]
struct Pool {
    entries: Vec<Entry>,
    vectors: Vec<Vec<Entry>>,
    stats: PoolStats,
    /// The entries and vectors it keeps at most: the bounds it was filled
    /// to.
    keep: (usize, usize),
}

thread_local! {
    static POOL: RefCell<Pool> = RefCell::new(Pool::default());
}

/// The thread's pool and adapter statistics.
#[must_use]
pub fn pool_stats() -> PoolStats {
    POOL.with_borrow(|pool| pool.stats)
}

/// Resets the peaks of [`pool_stats`], before a run that measures them.
pub fn reset_pool_peaks() {
    POOL.with_borrow_mut(|pool| {
        pool.stats.peak_out = 0;
        pool.stats.vector_misses = 0;
        pool.stats.payload_misses = 0;
        pool.stats.peak_ready = [0; 4];
        pool.stats.peak_window = (0, 0);
    });
}

/// Fills the thread's pool to `bounds`, at initialisation (every core's
/// start, a restart included): everything the
/// replication path takes from it after that was allocated here. A pool
/// filled for smaller bounds grows to these; one filled for larger keeps
/// them.
fn prefill(bounds: &Bounds) {
    POOL.with_borrow_mut(|pool| {
        let entries = bounds.pool_entries.max(pool.keep.0);
        let vectors = bounds.vectors.max(pool.keep.1);
        let payload = bounds.payload.max(pool.stats.payload);
        pool.keep = (entries, vectors);
        pool.entries
            .reserve_exact(entries.saturating_sub(pool.entries.len()));
        pool.vectors
            .reserve_exact(vectors.saturating_sub(pool.vectors.len()));
        for entry in &mut pool.entries {
            entry
                .payload
                .reserve_exact(payload.saturating_sub(entry.payload.len()));
        }
        // Topped up at every start: a crashed node's buffers never come
        // back, and a restart is an initialisation.
        while pool.entries.len() < entries {
            pool.entries.push(Entry {
                index: 0,
                term: 0,
                event_time: 0,
                payload: Vec::with_capacity(payload),
            });
            pool.stats.prefilled += 1;
            pool.stats.created += 1;
        }
        let batch = usize::try_from(BATCH).unwrap_or(0);
        while pool.vectors.len() < vectors {
            pool.vectors.push(Vec::with_capacity(batch));
        }
        pool.stats.payload = payload;
    });
}

/// The position, nearest the top of the pool, of an item whose capacity
/// is at least `needed`. The simulated network delivers clones, whose
/// buffers are exactly as large as what they hold; the pool hands each use
/// one that fits, so a clone of a short vector or an empty entry is never
/// grown.
fn fitting<T>(items: &[T], needed: usize, capacity: impl Fn(&T) -> usize) -> Option<usize> {
    items.iter().rposition(|item| capacity(item) >= needed)
}

/// An entry with these fields, its buffer from the pool when one is free.
fn pooled(index: u64, term: u64, event_time: u64, payload: &[u8]) -> Entry {
    let mut entry = POOL
        .with_borrow_mut(|pool| {
            let fit = fitting(&pool.entries, payload.len(), |entry| {
                entry.payload.capacity()
            });
            let entry = match fit {
                Some(at) => Some(pool.entries.swap_remove(at)),
                None => {
                    if !pool.entries.is_empty() {
                        pool.stats.payload_misses += 1;
                    }
                    pool.entries.pop()
                }
            };
            if entry.is_none() {
                pool.stats.created += 1;
            }
            let out = pool.stats.created.saturating_sub(pool.entries.len());
            pool.stats.peak_out = pool.stats.peak_out.max(out);
            entry
        })
        .unwrap_or(Entry {
            index,
            term,
            event_time,
            payload: Vec::new(),
        });
    entry.index = index;
    entry.term = term;
    entry.event_time = event_time;
    entry.payload.clear();
    entry.payload.extend_from_slice(payload);
    entry
}

/// Gives `entries` back to the pool, leaving it empty.
fn release(entries: &mut Vec<Entry>) {
    give_back(&mut None, entries, ..);
}

/// Gives the entries of `range` back to `own`, or to the thread's pool, and
/// takes them out of `entries`.
fn give_back(own: &mut Option<Own>, entries: &mut Vec<Entry>, range: impl RangeBounds<usize>) {
    if let Some(own) = own {
        for entry in entries.drain(range) {
            own.give(entry);
        }
        return;
    }
    POOL.with_borrow_mut(|pool| {
        let room = pool.keep.0.saturating_sub(pool.entries.len());
        let mut back = entries.drain(range);
        pool.entries.extend(back.by_ref().take(room));
    });
}

/// The buffers of a host's core, its own (see the module).
#[derive(Debug)]
struct Own {
    /// Free entries for the longest payload: at most [`MAX_ENTRIES`].
    long: Vec<Entry>,
    /// Free entries for [`SHORT_PAYLOAD`] bytes: at most `shorts`.
    short: Vec<Entry>,
    shorts: usize,
    /// The entries of the message that arrives.
    received: Vec<Entry>,
    /// The entries that came from the allocator.
    #[cfg(test)]
    missed: usize,
}

impl Own {
    fn try_new(shorts: usize) -> Result<Self, StartError> {
        Ok(Self {
            long: free_entries(MAX_ENTRIES, MAX_ENTRY_PAYLOAD)?,
            short: free_entries(shorts, SHORT_PAYLOAD)?,
            shorts,
            received: reserved(MAX_ENTRIES).map_err(|_| StartError::Memory)?,
            #[cfg(test)]
            missed: 0,
        })
    }

    /// An entry with these fields. There is a free one for all that one call
    /// can bring; a proposal that is neither a request nor short takes the
    /// allocator's when the long ones are out.
    fn entry(&mut self, index: u64, term: u64, event_time: u64, payload: &[u8]) -> Entry {
        let short = (payload.len() <= SHORT_PAYLOAD)
            .then(|| self.short.pop())
            .flatten();
        let free = short.or_else(|| self.long.pop());
        #[cfg(test)]
        {
            self.missed += usize::from(free.is_none());
        }
        let mut entry = free.unwrap_or_else(empty);
        entry.index = index;
        entry.term = term;
        entry.event_time = event_time;
        entry.payload.clear();
        entry.payload.extend_from_slice(payload);
        entry
    }

    fn give(&mut self, entry: Entry) {
        let room = entry.payload.capacity();
        if room >= MAX_ENTRY_PAYLOAD {
            if self.long.len() < MAX_ENTRIES {
                self.long.push(entry);
            }
        } else if room >= SHORT_PAYLOAD && self.short.len() < self.shorts {
            self.short.push(entry);
        }
    }

    /// Copies a message's entries. `false`, with none taken, for a message
    /// that no server may send.
    fn receive(&mut self, entries: &[Entry], into: &mut Vec<Entry>) -> bool {
        let legal = within_append(entries);
        if legal {
            for entry in entries {
                into.push(self.entry(entry.index, entry.term, entry.event_time, &entry.payload));
            }
        }
        legal
    }
}

/// Whether one append may carry `entries` (ADR-0152 section 7): their count,
/// the length of each and their bytes in all. The count first, so that more
/// entries than that are not gone through.
pub(crate) fn within_append(entries: &[Entry]) -> bool {
    let lengths = || entries.iter().map(|entry| entry.payload.len());
    entries.len() <= MAX_ENTRIES
        && lengths().all(|length| length <= MAX_ENTRY_PAYLOAD)
        && lengths()
            .try_fold(0, usize::checked_add)
            .and_then(|payload| append_frame_length(entries.len(), payload))
            .is_some()
}

/// An entry without a buffer.
const fn empty() -> Entry {
    Entry {
        index: 0,
        term: 0,
        event_time: 0,
        payload: Vec::new(),
    }
}

/// `count` entries, each with room for `payload` bytes.
pub(crate) fn free_entries(count: usize, payload: usize) -> Result<Vec<Entry>, StartError> {
    let mut entries = reserved(count).map_err(|_| StartError::Memory)?;
    for _ in 0..count {
        entries.push(Entry {
            payload: reserved(payload).map_err(|_| StartError::Memory)?,
            ..empty()
        });
    }
    Ok(entries)
}

/// The memory of a core, reserved at once: nothing of it grows afterwards but
/// the messages, past [`READY_MESSAGES`].
#[derive(Debug)]
pub(crate) struct CoreRoom {
    bounds: Bounds,
    /// A host's own buffers. `None` under the harness, which has the
    /// thread's.
    own: Option<Own>,
    pending: Vec<Entry>,
    outgoing: Vec<(NodeId, Message)>,
    after: Vec<(NodeId, Message)>,
    sent: Vec<(u64, CoreMessage)>,
    sent_after: Vec<(u64, CoreMessage)>,
    snapshot_to: Vec<NodeId>,
    terms: Vec<u64>,
    window: Vec<u8>,
    spare: Vec<Entry>,
    reserved: Ready<Message>,
    returned: Vec<Message>,
}

impl CoreRoom {
    fn try_new(
        bounds: Bounds,
        own: Option<Own>,
        (voters, batch, returned): (usize, usize, usize),
    ) -> Result<Self, StartError> {
        fn room<T>(more: usize) -> Result<Vec<T>, StartError> {
            reserved(more).map_err(|_| StartError::Memory)
        }
        Ok(Self {
            own,
            pending: room(bounds.ready_entries)?,
            outgoing: room(READY_MESSAGES)?,
            after: room(READY_MESSAGES)?,
            sent: room(READY_MESSAGES)?,
            sent_after: room(READY_MESSAGES)?,
            snapshot_to: room(voters)?,
            terms: room(batch)?,
            // The log's largest read window (1 MiB), so its first read
            // after the warm-up does not allocate.
            window: room(READ_WINDOW)?,
            spare: room(bounds.ready_entries.saturating_add(bounds.committed))?,
            reserved: Ready {
                messages: room(READY_MESSAGES)?,
                entries: room(bounds.ready_entries)?,
                after_persist: room(READY_MESSAGES)?,
                committed: room(bounds.committed)?,
                snapshot_to: room(voters)?,
                ..Ready::default()
            },
            returned: room(returned)?,
            bounds,
        })
    }

    /// The memory of a host's core under `limits`.
    pub(crate) fn host(limits: &Limits, voters: usize) -> Result<Self, StartError> {
        let bounds = Bounds::host(limits, voters).ok_or(StartError::Limits)?;
        let own = Own::try_new(bounds.ready_entries.saturating_sub(MAX_ENTRIES))?;
        // What another server sends is not held to this one's window.
        Self::try_new(bounds, Some(own), (voters, MAX_ENTRIES, 0))
    }
}

/// An empty vector from the pool, holding `entries` without growing.
fn vector(entries: usize) -> Vec<Entry> {
    POOL.with_borrow_mut(|pool| {
        let vector =
            fitting(&pool.vectors, entries, Vec::capacity).map(|at| pool.vectors.swap_remove(at));
        if vector.is_none() {
            pool.stats.vector_misses += 1;
        }
        vector
    })
    .unwrap_or_default()
}

/// Gives `entries`, emptied, back to the pool.
fn recycle(mut entries: Vec<Entry>) {
    release(&mut entries);
    if entries.capacity() > 0 {
        POOL.with_borrow_mut(|pool| {
            if pool.vectors.len() < pool.keep.1 {
                pool.vectors.push(entries);
            }
        });
    }
}

/// Why the core refuses to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The declared limits need more buffers than [`MAX_POOL_BYTES`], or
    /// more than can be counted.
    #[error("the core's limits cannot be held")]
    Limits,
    /// A limit under which an entry of the longest payload could never be
    /// sent.
    #[error("the limit {limit:?} is below {least}")]
    Below {
        /// The limit.
        limit: Limit,
        /// Its least value.
        least: u64,
    },
    /// The largest frame is not one from [`LEAST_LARGEST_FRAME`] to
    /// [`LARGEST_FRAME`].
    #[error("the largest frame cannot be {0} bytes")]
    Frame(usize),
    /// The membership, the timeouts or a flow limit.
    #[error("the core's configuration: {0:?}")]
    Config(ConfigError),
    /// An entry of the log could not be read back, so its configuration
    /// or its watermark (ADR-0111) is not known.
    #[error("the core cannot read its log back")]
    Unread,
    /// The memory for its entries and messages cannot be reserved.
    #[error("the core's memory cannot be reserved")]
    Memory,
}

impl From<ConfigError> for StartError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

/// Why the core gets no message of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameRefused {
    /// An append's reply accepts `index`, and the leader's last is `last`.
    Beyond { index: u64, last: u64 },
    /// No message of the core.
    Unserved,
}

/// What a host's node starts its core with, beside the membership.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CoreSettings {
    /// The election timeouts and the heartbeat.
    pub profile: TimeoutProfile,
    /// The flow limits.
    pub limits: Limits,
    /// The largest frame it sends to another server.
    pub largest_frame: usize,
}

impl CoreSettings {
    /// What an append may hold, once the largest entry can be sent and read
    /// under these settings.
    fn append(&self) -> Result<AppendLimits, StartError> {
        if !(LEAST_LARGEST_FRAME..=LARGEST_FRAME).contains(&self.largest_frame) {
            return Err(StartError::Frame(self.largest_frame));
        }
        let frame = |entries| append_frame_length(entries, 0).and_then(|len| len.try_into().ok());
        let number = |bytes: usize| u64::try_from(bytes).map_err(|_| StartError::Limits);
        let head: u64 = frame(0).ok_or(StartError::Limits)?;
        let one: u64 = frame(1).ok_or(StartError::Limits)?;
        let append = AppendLimits {
            entries: number(MAX_ENTRIES)?,
            payload: number(MAX_ENTRY_PAYLOAD)?,
            payloads: number(MAX_TAIL)?,
            head,
            entry_head: one.checked_sub(head).ok_or(StartError::Limits)?,
            frame: number(self.largest_frame)?,
        };
        // An entry is read from the log in its frame there.
        let read = frame_len(MAX_ENTRY_PAYLOAD).ok_or(StartError::Limits)?;
        for (limit, value, least) in [
            (Limit::InFlightEntries, self.limits.in_flight_entries, 1),
            (
                Limit::InFlightBytes,
                self.limits.in_flight_bytes,
                append.payload,
            ),
            (Limit::Queue, self.limits.queue, 1),
            (Limit::LogRead, self.limits.log_read_bytes, read),
        ] {
            if value < least {
                return Err(StartError::Below { limit, least });
            }
        }
        Ok(append)
    }
}

/// The custom core under the harness (see the module).
#[derive(Debug)]
pub struct Custom {
    id: NodeId,
    core: Core,
    /// The proposal size limit by frame: W2's `log_read_bytes`.
    read_bytes: u64,
    /// Entries not yet handed to the node to persist, consecutive.
    pending: Vec<Entry>,
    /// The first index to remove before they are written.
    truncate: Option<u64>,
    /// The term and vote as the core last persisted them.
    term_vote: TermVote,
    /// The hard state needs saving.
    dirty: bool,
    /// The last index handed out to apply.
    handed: u64,
    /// Whether it hands them out: a host's node reads them from its log.
    hands_out: bool,
    /// Messages to send at once, and after persistence, filled.
    outgoing: Vec<(NodeId, Message)>,
    /// Followers the core asked a snapshot for, for the next Ready.
    snapshot_to: Vec<NodeId>,
    after: Vec<(NodeId, Message)>,
    /// What one core call sent, before it is filled.
    sent: Vec<(u64, CoreMessage)>,
    sent_after: Vec<(u64, CoreMessage)>,
    /// The raw event time of its entries: the harness's highest clock
    /// reading, or a host's last sample.
    now: u64,
    /// The C-TIME watermark (ADR-0111): the event time of its log's last
    /// entry, written or not, or its snapshot's log time.
    watermark: u64,
    /// The clock the core has ticked up to; `None` before the first tick.
    ticked: Option<u64>,
    /// The last index, written or not, after the last call.
    received: Option<u64>,
    /// Scratch: an append's entry terms, the log's read window, and the
    /// entries the node is done with on their way to the pool.
    terms: Vec<u64>,
    window: Vec<u8>,
    spare: Vec<Entry>,
    /// What the replication path holds at once, from the limits.
    bounds: Bounds,
    /// A host's own buffers. `None` under the harness.
    own: Option<Own>,
    /// How it encodes what it sends, lent by a node with a directory of its
    /// own for the time of a call ([`crate::persistent`]).
    wire: Option<Wire>,
    /// Vectors reserved at start, swapped into the node's Ready when its
    /// own are smaller (see [`Bounds`] and [`READY_MESSAGES`]).
    reserved: Ready<Message>,
    /// The messages the node gave back once it sent them
    /// ([`ReadyBuf::take_sent`]), on their way to the pool: their entries
    /// and entry vectors are the pool's (C5 v3).
    returned: Vec<Message>,
}

/// What one core call asked for, applied after it.
struct Sink<'a> {
    sent: &'a mut Vec<(u64, CoreMessage)>,
    sent_after: &'a mut Vec<(u64, CoreMessage)>,
    persist: Option<TermVote>,
    commit: Option<u64>,
    write: Option<(u64, u64)>,
    append: Option<(u64, u64)>,
    snapshot_to: &'a mut Vec<NodeId>,
}

impl Effects for Sink<'_> {
    fn persist(&mut self, term_vote: TermVote) {
        self.persist = Some(term_vote);
    }

    fn write(&mut self, index: u64, skip: u64) {
        self.write = Some((index, skip));
    }

    fn append(&mut self, index: u64, term: u64) {
        self.append = Some((index, term));
    }

    fn send(&mut self, to: u64, message: CoreMessage) {
        self.sent.push((to, message));
    }

    fn send_after_persist(&mut self, to: u64, message: CoreMessage) {
        self.sent_after.push((to, message));
    }

    fn commit(&mut self, index: u64) {
        self.commit = Some(index);
    }

    fn send_snapshot(&mut self, to: u64) {
        // One request per follower per Ready: the core asks at most once
        // per election timeout, and a duplicate would only resend.
        if let Some(to) = node_id(to)
            && !self.snapshot_to.contains(&to)
        {
            self.snapshot_to.push(to);
        }
    }
}

/// The core's view of the node's log: written, minus a pending
/// truncation, plus the pending entries.
struct View<'a, 'b> {
    log: &'a LogView<'b>,
    pending: &'a [Entry],
    truncate: Option<u64>,
}

impl View<'_, '_> {
    fn pending(&self, index: u64) -> Option<&Entry> {
        let first = self.pending.first()?.index;
        let at = usize::try_from(index.checked_sub(first)?).ok()?;
        self.pending.get(at)
    }

    fn written(&self, index: u64) -> bool {
        self.truncate.is_none_or(|from| index < from)
            && self.log.last_index().is_some_and(|last| index <= last)
    }
}

impl LogTerms for View<'_, '_> {
    fn last_index(&self) -> u64 {
        if let Some(entry) = self.pending.last() {
            return entry.index;
        }
        match self.truncate {
            Some(from) => from.saturating_sub(1),
            None => self
                .log
                .last_index()
                .or_else(|| self.log.base().map(|base| base.index))
                .unwrap_or(0),
        }
    }

    fn term(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        if let Some(entry) = self.pending(index) {
            return Some(entry.term);
        }
        if self.written(index) {
            return self.log.term(index);
        }
        None
    }

    fn size(&self, index: u64) -> Option<u64> {
        if let Some(entry) = self.pending(index) {
            return u64::try_from(entry.payload.len()).ok();
        }
        if self.written(index) {
            // The frame less its header: the payload, without a read.
            let header = frame_len(0)?;
            return self.log.frame_span(index)?.checked_sub(header);
        }
        None
    }

    fn cost(&self, index: u64) -> Option<u64> {
        if self.pending(index).is_some() {
            return Some(0);
        }
        if self.written(index) {
            return self.log.frame_span(index);
        }
        None
    }
}

pub(crate) const fn core_id(id: NodeId) -> u64 {
    // NodeId is u32: + 1 never overflows a u64.
    id as u64 + 1
}

fn node_id(id: u64) -> Option<NodeId> {
    NodeId::try_from(id.checked_sub(1)?).ok()
}

/// The membership a configuration entry's payload carries, if it is one.
fn membership_of(payload: &[u8]) -> Option<Membership> {
    MembershipEntry::decode(payload).ok().map(|entry| entry.0)
}

/// Reads the whole log once, at a restart: reports every configuration entry
/// that it holds to `core`, in order (karyos#711), and gives its watermark
/// ([`LogView::watermark`]). `None` when it cannot be read back.
///
/// At most [`REPLAY`] entries at once, in `run`, with the buffers of `free`,
/// which gets them back: a log is as long as its cluster is old.
fn replay_log(
    core: &mut Core,
    log: &mut LogView<'_>,
    (run, free, window): (&mut Vec<Entry>, &mut Vec<Entry>, &mut Vec<u8>),
) -> Option<u64> {
    let Some(last) = log.last_index() else {
        // Without entries it is known at once.
        return log.watermark();
    };
    let end = last.saturating_add(1);
    let mut watermark = log.base_time();
    let mut next = log.first_index();
    while next < end {
        let to = end.min(next.saturating_add(REPLAY as u64));
        let wanted = usize::try_from(to - next).ok()?;
        while run.len() < wanted {
            let Some(entry) = free.pop() else { break };
            run.push(entry);
        }
        log.entries_into(next..to, u64::MAX, run, window).ok()?;
        if run.len() != wanted {
            return None;
        }
        watermark = Some(max_event_time(run, watermark));
        let view = View {
            log,
            pending: &[],
            truncate: None,
        };
        for entry in run.iter() {
            if let Some(membership) = membership_of(&entry.payload) {
                core.configured(entry.index, membership, &view);
            }
        }
        free.append(run);
        next = to;
    }
    Some(watermark.unwrap_or(0))
}

/// A harness change in the core's ids.
const fn core_change(change: Change) -> MembershipChange {
    match change {
        Change::AddLearner(node) => MembershipChange::AddLearner(core_id(node)),
        Change::Promote(node) => MembershipChange::Promote(core_id(node)),
        Change::Remove(node) => MembershipChange::Remove(core_id(node)),
    }
}

/// `ids` as node ids.
fn node_ids(ids: impl Iterator<Item = u64>) -> Vec<NodeId> {
    ids.filter_map(node_id).collect()
}

/// An entry's frame size for a payload of `payload` bytes.
fn frame_len(payload: usize) -> Option<u64> {
    let empty = Entry {
        index: 0,
        term: 0,
        event_time: 0,
        payload: Vec::new(),
    };
    empty
        .encoded_len()?
        .checked_add(u64::try_from(payload).ok()?)
}

impl Custom {
    /// Makes this core the old-term commit mutant (the `test-hooks`
    /// feature, karyos#684): as leader it commits a majority-held entry of
    /// an older term directly. Tests only.
    #[cfg(feature = "test-hooks")]
    pub fn commit_old_terms(&mut self) {
        self.core.commit_old_terms();
    }

    /// The core's configuration for server `id` of `peers` under
    /// `profile`'s timeouts: all that a start can refuse but for the memory,
    /// before anything is written.
    ///
    /// # Errors
    ///
    /// [`StartError`].
    pub(crate) fn configure(
        id: NodeId,
        peers: &[NodeId],
        settings: &CoreSettings,
    ) -> Result<Config, StartError> {
        let append = settings.append()?;
        let _ = Bounds::host(&settings.limits, peers.len()).ok_or(StartError::Limits)?;
        let config = Self::configure_with(
            (id, peers),
            &settings.limits,
            &settings.profile,
            append.entries,
        )?;
        Ok(config.with_append_limits(append)?)
    }

    /// As [`Custom::configure`], with at most `batch` entries per append and
    /// no limit of a frame: the harness's.
    fn configure_with(
        (id, peers): (NodeId, &[NodeId]),
        limits: &Limits,
        profile: &TimeoutProfile,
        batch: u64,
    ) -> Result<Config, StartError> {
        let voters: Vec<u64> = peers.iter().map(|&peer| core_id(peer)).collect();
        // A batch never larger than the entries a follower may have in
        // flight.
        let batch = batch.min(limits.in_flight_entries);
        // Seeded by the run and the node: the same run reproduces the same
        // timeouts, and another seed draws others (`core::run_seed`).
        // A server that is not a bootstrap voter joins.
        let config = Config::joining(
            core_id(id),
            &voters,
            profile.election_min,
            profile.election_max,
            profile.heartbeat,
            batch,
            crate::driver::node_seed(crate::driver::run_seed(), u64::from(id)),
        )?
        .with_limits(CoreLimits {
            in_flight_entries: limits.in_flight_entries,
            in_flight_bytes: limits.in_flight_bytes,
            queue: limits.queue,
            reads: u64::MAX,
            read_bytes: limits.log_read_bytes,
        })?;
        Ok(config)
    }

    /// The core over `log`, and whether it could read the whole log back:
    /// if not, it may have an earlier configuration or a watermark too low.
    fn start(
        id: NodeId,
        read_bytes: u64,
        config: Config,
        room: CoreRoom,
        log: &mut LogView<'_>,
    ) -> (Self, bool) {
        let stored = log.hard_state();
        let term_vote = stored.map_or_else(TermVote::default, |state| TermVote {
            term: state.current_term,
            voted_for: state
                .voted_for
                .and_then(|vote| NodeId::try_from(vote).ok())
                .map(core_id),
        });
        let commit = stored.and_then(|state| state.commit).unwrap_or(0);
        // Over the node's latest snapshot, if it holds one, and the
        // configuration it recorded; then each configuration entry the
        // log holds, in order.
        let mut core = match log.base() {
            Some(base) => {
                let mut core =
                    Core::new(config, term_vote, commit).with_snapshot(base.index, base.term);
                if let Some(membership) = log.base_configuration().and_then(membership_of) {
                    core.restore_membership(base.index, membership);
                }
                core
            }
            None => Core::new(config, term_vote, commit),
        };
        let CoreRoom {
            bounds,
            mut own,
            pending,
            outgoing,
            after,
            sent,
            sent_after,
            snapshot_to,
            terms,
            mut window,
            spare,
            reserved,
            returned,
        } = room;
        let watermark = match own.as_mut() {
            Some(own) => {
                let buffers = (&mut own.received, &mut own.long, &mut window);
                replay_log(&mut core, log, buffers)
            }
            None => {
                let buffers = (&mut Vec::new(), &mut Vec::new(), &mut window);
                replay_log(&mut core, log, buffers)
            }
        };
        let started = Self {
            id,
            core,
            read_bytes,
            pending,
            truncate: None,
            term_vote,
            dirty: false,
            // The node applies from its log's start after a restart: below
            // it, its snapshot holds the state.
            handed: log.first_index().saturating_sub(1),
            hands_out: true,
            outgoing,
            snapshot_to,
            after,
            sent,
            sent_after,
            now: 0,
            // The largest event time of the recovered log's entries and
            // the snapshot's log time.
            watermark: watermark.unwrap_or(0),
            ticked: None,
            received: log
                .last_index()
                .or_else(|| log.base().map(|base| base.index)),
            terms,
            window,
            spare,
            bounds,
            own,
            wire: None,
            reserved,
            returned,
        };
        (started, watermark.is_some())
    }

    /// [`Custom::start`] with the harness's timing and batch.
    fn start_harness(
        id: NodeId,
        peers: &[NodeId],
        limits: &Limits,
        log: &mut LogView<'_>,
    ) -> Result<(Self, bool), StartError> {
        let bounds = Bounds::of(limits, peers.len()).ok_or(StartError::Limits)?;
        let config = Self::configure_with((id, peers), limits, &HARNESS, BATCH)?;
        prefill(&bounds);
        let batch = usize::try_from(BATCH.min(limits.in_flight_entries)).unwrap_or(0);
        let sizes = (peers.len(), batch, READY_MESSAGES.saturating_mul(2));
        let room = CoreRoom::try_new(bounds, None, sizes)?;
        Ok(Self::start(id, limits.log_read_bytes, config, room, log))
    }

    fn advance_ticks(&mut self, ticks: u64, log: &mut LogView<'_>) {
        let mut none = Vec::new();
        for _ in 0..ticks {
            self.call(log, &mut none, |core, view, sink| core.tick(view, sink));
        }
    }

    /// Runs one core call over the node's view, applies what it asked
    /// for, and fills what it sent; `incoming` is the stepped append's
    /// entries.
    fn call<R>(
        &mut self,
        log: &mut LogView<'_>,
        incoming: &mut Vec<Entry>,
        run: impl FnOnce(&mut Core, &View<'_, '_>, &mut Sink<'_>) -> R,
    ) -> R {
        let mut sink = Sink {
            sent: &mut self.sent,
            sent_after: &mut self.sent_after,
            persist: None,
            commit: None,
            write: None,
            append: None,
            snapshot_to: &mut self.snapshot_to,
        };
        let view = View {
            log,
            pending: &self.pending,
            truncate: self.truncate,
        };
        let result = run(&mut self.core, &view, &mut sink);
        let Sink {
            persist,
            commit,
            write,
            append,
            ..
        } = sink;
        let written = log.last_index().unwrap_or(0);
        if let Some(term_vote) = persist {
            self.term_vote = term_vote;
            self.dirty = true;
        }
        if commit.is_some() {
            self.dirty = true;
        }
        if let Some((index, skip)) = write {
            let keep = self
                .pending
                .iter()
                .position(|entry| entry.index >= index)
                .unwrap_or(self.pending.len());
            give_back(&mut self.own, &mut self.pending, keep..);
            if index <= written && self.pending.is_empty() {
                self.truncate = Some(self.truncate.map_or(index, |from| from.min(index)));
            }
            let skip = usize::try_from(skip)
                .unwrap_or(usize::MAX)
                .min(incoming.len());
            let from = self.pending.len();
            self.pending.extend(incoming.drain(skip..));
            if let Some(last) = self.pending.last() {
                self.watermark = last.event_time;
            }
            // Each configuration entry written takes effect now.
            let view = View {
                log,
                pending: &self.pending,
                truncate: self.truncate,
            };
            for entry in self.pending.get(from..).unwrap_or(&[]) {
                if let Some(membership) = membership_of(&entry.payload) {
                    self.core.configured(entry.index, membership, &view);
                }
            }
        }
        if let Some((index, term)) = append {
            self.watermark = stamp(self.now, self.watermark);
            self.push_pending(index, term, &[]);
        }
        // Each append filled now, from the view the core just read.
        let mut sent = std::mem::take(&mut self.sent);
        for (to, message) in sent.drain(..) {
            let Some(to) = node_id(to) else {
                continue;
            };
            if self.wire.is_some() {
                self.encode(log, to, &message);
                continue;
            }
            // Only an append with entries takes a vector: a heartbeat or a
            // reply carries an empty one, which allocates nothing.
            let mut entries = Vec::new();
            if let CoreMessage::Append {
                prev_index,
                entries: count,
                ..
            } = message
                && count > 0
            {
                let first = prev_index.saturating_add(1);
                let Some(filled) = self.append_entries(log, (first, count)) else {
                    // Refused by the duty's budget or the log: lost.
                    continue;
                };
                entries = filled;
            }
            self.outgoing.push((
                to,
                Message {
                    core: message,
                    entries,
                },
            ));
        }
        self.sent = sent;
        for (to, message) in self.sent_after.drain(..) {
            if let Some(to) = node_id(to) {
                // No call sends as many. A host's does not grow.
                if let Some(wire) = self.wire.as_mut()
                    && self.after.len() >= READY_MESSAGES
                {
                    if let Some(to) = ServerId::new(to) {
                        wire.lose_message(to);
                    }
                    continue;
                }
                self.after.push((
                    to,
                    Message {
                        core: message,
                        entries: Vec::new(),
                    },
                ));
            }
        }
        self.received =
            self.pending
                .last()
                .map(|entry| entry.index)
                .or_else(|| match self.truncate {
                    Some(from) => from.checked_sub(1).filter(|last| *last > 0),
                    None => log
                        .last_index()
                        .or_else(|| log.base().map(|base| base.index)),
                });
        result
    }

    /// The `count` entries from `first` for an append, as the core emits it:
    /// the one place where an append gets them. The view that the core read
    /// is still there, and only later calls decide when the message leaves.
    /// `None` when the budget or the log refuses one.
    ///
    /// The harness takes them from the thread's pool, where the message's end
    /// brings them back. A host's message is a value that need not come back,
    /// so its entries are not the node's own.
    fn append_entries(
        &mut self,
        log: &mut LogView<'_>,
        (first, count): (u64, u64),
    ) -> Option<Vec<Entry>> {
        let wanted = usize::try_from(count).unwrap_or(usize::MAX);
        let mut entries = if self.own.is_none() {
            vector(wanted)
        } else {
            Vec::with_capacity(wanted.min(MAX_ENTRIES))
        };
        if self.fill(log, (first, count), &mut entries) == count {
            return Some(entries);
        }
        if self.own.is_none() {
            recycle(entries);
        }
        None
    }

    /// Encodes `message` for `to` into the output that the node lent, from
    /// the view that the core read. An append whose entries have no room, or
    /// cannot be read, leaves as its head ([`crate::output`]).
    fn encode(&mut self, log: &mut LogView<'_>, to: NodeId, message: &CoreMessage) {
        let (Some(wire), Some(to)) = (self.wire.as_mut(), ServerId::new(to)) else {
            return;
        };
        let CoreMessage::Append {
            term,
            prev_index,
            prev_term,
            entries: count @ 1..,
            commit,
            epoch,
        } = *message
        else {
            wire.send(to, message);
            return;
        };
        let head = AppendHead {
            term,
            prev_index,
            prev_term,
            commit,
            epoch,
        };
        let first = prev_index.saturating_add(1);
        let end = first.saturating_add(count);
        let view = View {
            log,
            pending: &self.pending,
            truncate: self.truncate,
        };
        // Its room is asked before anything is read for it.
        let length = (first..end)
            .try_fold(0_u64, |sum, index| sum.checked_add(view.size(index)?))
            .and_then(|payloads| {
                append_frame_length(usize::try_from(count).ok()?, payloads.try_into().ok()?)
            });
        let sent = length.is_some_and(|length| {
            if !wire.admits(to, &head, length) {
                return false;
            }
            let pending_first = self.pending.first().map_or(u64::MAX, |entry| entry.index);
            let written_end = end.min(pending_first).max(first);
            let Ok(written) = usize::try_from(written_end - first) else {
                return false;
            };
            // The read removes no entry of the row, whatever it finds.
            let read = first == written_end
                || log
                    .read_into(
                        first..written_end,
                        u64::MAX,
                        &mut wire.row,
                        &mut self.window,
                    )
                    .is_ok_and(|read| read == written);
            let from = usize::try_from(written_end - pending_first.min(written_end));
            let pending = from.ok().and_then(|from| {
                let to = from.checked_add(usize::try_from(end - written_end).ok()?)?;
                self.pending.get(from..to)
            });
            read && pending
                .is_some_and(|pending| wire.append(to, &head, (written, pending), length))
        });
        if !sent {
            wire.lose(to, &head, end - 1);
        }
    }

    /// Takes the wire for the time of a call.
    pub(crate) fn lend(&mut self, wire: Wire) {
        self.wire = Some(wire);
    }

    /// Gives it back.
    pub(crate) fn take_wire(&mut self) -> Option<Wire> {
        self.wire.take()
    }

    /// What it has no number left for (ADR-0152 section 2).
    #[must_use]
    pub fn exhausted(&self) -> Option<Exhausted> {
        self.core.exhausted_after(self.received.unwrap_or(0))
    }

    /// The core steps a message that came in a frame. The entries of an
    /// append are copied once, from the frame into the core's own.
    ///
    /// # Errors
    ///
    /// [`FrameRefused`], and the core has none of it.
    pub(crate) fn step_frame(
        &mut self,
        from: NodeId,
        message: &PeerMessage<'_>,
        log: &mut LogView<'_>,
    ) -> Result<(), FrameRefused> {
        let mut entries = Vec::new();
        let core = match *message {
            PeerMessage::PreVote(message) => CoreMessage::PreVote {
                term: message.term,
                last_index: message.last_index,
                last_term: message.last_term,
                round: message.round,
            },
            PeerMessage::PreVoteReply(message) => CoreMessage::PreVoteReply {
                term: message.term,
                granted: message.granted,
                round: message.round,
            },
            PeerMessage::Vote(message) => CoreMessage::Vote {
                term: message.term,
                last_index: message.last_index,
                last_term: message.last_term,
            },
            PeerMessage::VoteReply(message) => CoreMessage::VoteReply {
                term: message.term,
                granted: message.granted,
            },
            PeerMessage::AppendReply(message) => {
                self.check_reply(from, message.term, message.outcome)?;
                CoreMessage::AppendReply {
                    term: message.term,
                    outcome: message.outcome,
                    epoch: message.epoch,
                }
            }
            PeerMessage::Append(message) => {
                let head = message.head;
                if let Some(own) = self.own.as_mut() {
                    entries = std::mem::take(&mut own.received);
                    for (index, entry) in
                        (head.prev_index.saturating_add(1)..).zip(message.entries.iter())
                    {
                        entries.push(own.entry(index, entry.term, entry.event_time, entry.payload));
                    }
                }
                CoreMessage::Append {
                    term: head.term,
                    prev_index: head.prev_index,
                    prev_term: head.prev_term,
                    entries: u64::try_from(entries.len()).unwrap_or(u64::MAX),
                    commit: head.commit,
                    epoch: head.epoch,
                }
            }
            _ => return Err(FrameRefused::Unserved),
        };
        self.step_with(from, core, &mut entries, log);
        if matches!(message, PeerMessage::Append(_)) {
            give_back(&mut self.own, &mut entries, ..);
            if let Some(own) = self.own.as_mut() {
                own.received = entries;
            }
        }
        Ok(())
    }

    /// Refuses a reply of the current term that accepts more than this
    /// leader has: the core would record it as contact and as progress.
    /// And ends the gap that a true one covers, before the core sends more.
    fn check_reply(
        &mut self,
        from: NodeId,
        term: u64,
        outcome: AppendOutcome,
    ) -> Result<(), FrameRefused> {
        let AppendOutcome::Accepted { index } = outcome else {
            return Ok(());
        };
        if !self.leading() || term != self.core.term_vote().term {
            return Ok(());
        }
        let last = self.received.unwrap_or(0);
        if index > last {
            return Err(FrameRefused::Beyond { index, last });
        }
        if let (Some(wire), Some(from)) = (self.wire.as_mut(), ServerId::new(from)) {
            wire.reached(from, term, index);
        }
        Ok(())
    }

    /// Adds an entry of this server to the pending ones, stamped with the
    /// watermark.
    fn push_pending(&mut self, index: u64, term: u64, payload: &[u8]) {
        let entry = match self.own.as_mut() {
            Some(own) => own.entry(index, term, self.watermark, payload),
            None => pooled(index, term, self.watermark, payload),
        };
        self.pending.push(entry);
    }

    /// The core steps `message`, whose entries are in `entries`: it takes
    /// what it keeps.
    fn step_with(
        &mut self,
        from: NodeId,
        message: CoreMessage,
        entries: &mut Vec<Entry>,
        log: &mut LogView<'_>,
    ) {
        self.terms.clear();
        self.terms.extend(entries.iter().map(|entry| entry.term));
        let terms = std::mem::take(&mut self.terms);
        // A refused message changes nothing: the harness's checks catch
        // what a faulty leader sent.
        let _ = self.call(log, entries, |state, view, sink| {
            state.step(core_id(from), message, &terms, view, sink)
        });
        self.terms = terms;
    }

    /// `message` reaches a host's core, which copies its entries into its
    /// own. One that no server may send is not taken, as if it were lost.
    /// `false` under the harness, with nothing done.
    fn receive(&mut self, from: NodeId, message: &Message, log: &mut LogView<'_>) -> bool {
        let Some(own) = self.own.as_mut() else {
            return false;
        };
        let mut entries = std::mem::take(&mut own.received);
        if own.receive(&message.entries, &mut entries) {
            self.step_with(from, message.core, &mut entries, log);
        }
        give_back(&mut self.own, &mut entries, ..);
        if let Some(own) = self.own.as_mut() {
            own.received = entries;
        }
        true
    }

    /// The room for the entries of a Ready on their way back.
    #[cfg(test)]
    pub(crate) const fn spare_room(&self) -> usize {
        self.spare.capacity()
    }

    /// The free entries of a host's core, long and short, and how many came
    /// from the allocator.
    #[cfg(test)]
    pub(crate) fn free(&self) -> (usize, usize, usize) {
        let own = self.own.as_ref();
        own.map_or((0, 0, 0), |own| {
            (own.long.len(), own.short.len(), own.missed)
        })
    }

    /// Fills `out` with the entries from `first`, at most `count`, in
    /// order: written ones read through the duty's metered log, pending
    /// ones copied; how many it holds. A read the budget or the log
    /// refuses stops it there.
    fn fill(
        &mut self,
        log: &mut LogView<'_>,
        (first, count): (u64, u64),
        out: &mut Vec<Entry>,
    ) -> u64 {
        let hosted = self.own.is_some();
        let release = |out: &mut Vec<Entry>| {
            if hosted {
                out.clear();
            } else {
                release(out);
            }
        };
        release(out);
        // Of a host, only for what it sends.
        let entry = |index, term, event_time, payload: &[u8]| {
            if hosted {
                Entry {
                    index,
                    term,
                    event_time,
                    payload: payload.to_vec(),
                }
            } else {
                pooled(index, term, event_time, payload)
            }
        };
        let end = first.saturating_add(count);
        let pending_first = self.pending.first().map_or(u64::MAX, |entry| entry.index);
        let written_end = end.min(pending_first);
        if first < written_end {
            // Entries from the pool, for the read to reuse.
            let wanted = usize::try_from(written_end - first).unwrap_or(0);
            while out.len() < wanted {
                out.push(entry(0, 0, 0, &[]));
            }
            if log
                .entries_into(first..written_end, u64::MAX, out, &mut self.window)
                .is_err()
            {
                release(out);
                return 0;
            }
            if out.len() != wanted {
                return u64::try_from(out.len()).unwrap_or(0);
            }
        }
        for index in first.max(pending_first)..end {
            let at = usize::try_from(index - pending_first).unwrap_or(usize::MAX);
            let Some(held) = self.pending.get(at) else {
                break;
            };
            out.push(entry(held.index, held.term, held.event_time, &held.payload));
        }
        u64::try_from(out.len()).unwrap_or(0)
    }

    /// The most this core, leading, has in flight to one follower now.
    fn peak_window(&self) -> (u64, u64) {
        let voters = u64::try_from(crate::consensus::MAX_VOTERS).unwrap_or(0);
        (1..=voters)
            .filter_map(|id| self.core.in_flight(id))
            .fold((0, 0), |(entries, bytes), (e, b)| {
                (entries.max(e), bytes.max(b))
            })
    }

    fn leading(&self) -> bool {
        self.core.role() == Role::Leader
    }

    fn not_leader(&self) -> NotLeader {
        let leader = match self.core.role() {
            Role::Follower { leader } => leader.and_then(node_id),
            Role::Leader => Some(self.id),
            Role::PreCandidate | Role::Candidate => None,
        };
        NotLeader { leader }
    }
}

impl TimedCore for Custom {
    fn recover_timed(
        id: NodeId,
        peers: &[NodeId],
        settings: &CoreSettings,
        room: Option<CoreRoom>,
        log: &mut LogView<'_>,
    ) -> Result<Self, StartError> {
        let config = Self::configure(id, peers, settings)?;
        let room = match room {
            Some(room) => room,
            None => CoreRoom::host(&settings.limits, peers.len())?,
        };
        match Self::start(id, settings.limits.log_read_bytes, config, room, log) {
            (mut core, true) => {
                core.hands_out = false;
                Ok(core)
            }
            (_, false) => Err(StartError::Unread),
        }
    }

    fn run_ticks(&mut self, ticks: u64, event_time_ns: u64, log: &mut LogView<'_>) {
        self.now = event_time_ns;
        self.advance_ticks(ticks, log);
    }

    fn event_time(&self) -> u64 {
        stamp(self.now, self.watermark)
    }
}

impl ConsensusCore for Custom {
    type Message = Message;

    fn is_configuration_entry(payload: &[u8]) -> bool {
        MembershipEntry::is_one(payload)
    }

    fn configuration_stamp(&self) -> Option<u64> {
        Some(self.core.configuration_changes())
    }

    fn configuration(&self) -> Option<Configuration> {
        let membership = self.core.membership();
        Some(Configuration {
            index: self.core.configuration_index(),
            voters: node_ids(membership.voters()),
            outgoing: Vec::new(),
            learners: node_ids(membership.learners()),
        })
    }

    fn propose_change(
        &mut self,
        change: Change,
        log: &mut LogView<'_>,
    ) -> Result<(), ChangeRefused> {
        // Every configuration entry is the template's fixed length.
        let size = u64::from(MEMBERSHIP.max_length);
        if frame_len(MEMBERSHIP.max_length as usize).is_none_or(|frame| frame > self.read_bytes) {
            return Err(ChangeRefused::Invalid);
        }
        let mut none = Vec::new();
        let change = core_change(change);
        let proposed = self.call(log, &mut none, |core, view, sink| {
            core.propose_change(change, size, PROMOTION_LAG, view, sink)
        });
        let (index, term, membership) = proposed.map_err(|error| match error {
            ChangeError::NotLeader(_) => ChangeRefused::NotLeader(self.not_leader()),
            ChangeError::InProgress => ChangeRefused::InProgress,
            ChangeError::Lagging { behind } => ChangeRefused::Lagging { behind },
            ChangeError::Invalid | ChangeError::Backpressure(_) => ChangeRefused::Invalid,
        })?;
        self.watermark = stamp(self.now, self.watermark);
        let payload = MembershipEntry(membership).to_vec();
        self.push_pending(index, term, &payload);
        self.call(log, &mut none, |core, view, sink| {
            core.replicate(view, sink)
        });
        Ok(())
    }

    fn recover(id: NodeId, peers: &[NodeId], log: &mut LogView<'_>) -> Self {
        // A membership the core refuses (not 3 or 5 voters) starts a
        // follower over a 3-voter view of itself: the others are not
        // there, so it never leads and the harness reports no progress,
        // never a pass.
        let inert = [id, id.wrapping_add(1), id.wrapping_add(2)];
        let mut core = Self::start_harness(id, peers, &DEFAULT_LIMITS, log);
        if core.is_err() {
            core = Self::start_harness(id, &inert, &DEFAULT_LIMITS, log);
        }
        // Three distinct voters, one of them the node: always valid.
        #[allow(clippy::expect_used)]
        // A log it could not read back whole is not told here: this
        // signature has no error. A disk that fails one read once leaves
        // the harness with the configurations read so far and a watermark
        // of zero. A host recovers with `recover_timed`, which refuses it.
        core.expect("a 3-voter configuration is valid").0
    }

    fn recover_with(
        id: NodeId,
        peers: &[NodeId],
        limits: &Limits,
        log: &mut LogView<'_>,
    ) -> Result<Self, Unsupported> {
        Self::start_harness(id, peers, limits, log)
            .map(|(core, _)| core)
            .map_err(|_| Unsupported)
    }

    fn propose(&mut self, command: Vec<u8>, log: &mut LogView<'_>) -> Result<(), Refused> {
        self.propose_slice(&command, log)
    }

    fn propose_slice(&mut self, command: &[u8], log: &mut LogView<'_>) -> Result<(), Refused> {
        let size = u64::try_from(command.len())
            .map_err(|_| Refused::Backpressure(Limit::InFlightBytes))?;
        let mut none = Vec::new();
        let proposed = self.call(log, &mut none, |core, view, _| core.propose(size, view));
        let (index, term) = proposed.map_err(|error| match error {
            ProposeError::NotLeader(_) => Refused::NotLeader(self.not_leader()),
            ProposeError::TooLarge => Refused::TooLarge,
            ProposeError::Backpressure(Backpressure::InFlightBytes) => {
                Refused::Backpressure(Limit::InFlightBytes)
            }
            // Nor will there be room later: `Custom::exhausted` tells why.
            ProposeError::Backpressure(Backpressure::Queue) | ProposeError::Exhausted => {
                Refused::Backpressure(Limit::Queue)
            }
            ProposeError::Backpressure(Backpressure::LogRead) => {
                Refused::Backpressure(Limit::LogRead)
            }
        })?;
        // A frame no duty could read to send it.
        if frame_len(command.len()).is_none_or(|frame| frame > self.read_bytes) {
            return Err(Refused::Backpressure(Limit::LogRead));
        }
        self.watermark = stamp(self.now, self.watermark);
        self.push_pending(index, term, command);
        self.call(log, &mut none, |core, view, sink| {
            core.replicate(view, sink)
        });
        Ok(())
    }

    fn step(&mut self, from: NodeId, message: Message, log: &mut LogView<'_>) {
        if self.receive(from, &message, log) {
            return;
        }
        let Message { core, mut entries } = message;
        self.step_with(from, core, &mut entries, log);
        recycle(entries);
    }

    /// The lent append's entries copied into entries of the thread's pool,
    /// which the core keeps; the node takes the lent message back whole
    /// (C5 v3): nothing of it is freed here.
    fn step_lent(&mut self, from: NodeId, message: &mut Message, log: &mut LogView<'_>) {
        if self.receive(from, message, log) {
            return;
        }
        let mut entries = vector(message.entries.len());
        for entry in &message.entries {
            entries.push(pooled(
                entry.index,
                entry.term,
                entry.event_time,
                &entry.payload,
            ));
        }
        self.step(
            from,
            Message {
                core: message.core,
                entries,
            },
            log,
        );
    }

    fn tick(&mut self, now: u64, log: &mut LogView<'_>) {
        self.now = self.now.max(now);
        let Some(ticked) = self.ticked else {
            // The first reading is the baseline.
            self.ticked = Some(now);
            return;
        };
        let ticks = now.saturating_sub(ticked).min(MAX_TICKS_PER_CALL);
        self.ticked = Some(ticked.saturating_add(ticks));
        self.advance_ticks(ticks, log);
    }

    fn ready(&mut self, log: &mut LogView<'_>) -> Option<Ready<Message>> {
        let mut out = ReadyBuf::default();
        self.ready_into(&mut out, log)
            .then(|| std::mem::take(&mut out.ready))
    }

    fn ready_into(&mut self, out: &mut ReadyBuf<Message>, log: &mut LogView<'_>) -> bool {
        // What the node is done with goes back to the thread's pool: the
        // entries it persisted and applied, and the messages it sent, whose
        // entries and vectors the pool gave out (C5 v3).
        out.take_spare(&mut self.spare);
        give_back(&mut self.own, &mut self.spare, ..);
        // Room for a Ready's entries going back once it is done, at the
        // first call: the recycling is the Ready stage's (C5 v3 coverage).
        out.reserve_spare(
            self.bounds
                .ready_entries
                .saturating_add(self.bounds.committed),
        );
        out.take_sent(&mut self.returned);
        for message in self.returned.drain(..) {
            if self.own.is_none() {
                recycle(message.entries);
            }
        }
        // The node's vectors, grown to the reserved ones' size once.
        let (ready, reserved) = (&mut out.ready, &mut self.reserved);
        if ready.messages.capacity() < reserved.messages.capacity() {
            std::mem::swap(&mut ready.messages, &mut reserved.messages);
        }
        if ready.after_persist.capacity() < reserved.after_persist.capacity() {
            std::mem::swap(&mut ready.after_persist, &mut reserved.after_persist);
        }
        if ready.entries.capacity() < reserved.entries.capacity() {
            std::mem::swap(&mut ready.entries, &mut reserved.entries);
        }
        if ready.committed.capacity() < reserved.committed.capacity() {
            std::mem::swap(&mut ready.committed, &mut reserved.committed);
        }
        if ready.snapshot_to.capacity() < reserved.snapshot_to.capacity() {
            std::mem::swap(&mut ready.snapshot_to, &mut reserved.snapshot_to);
        }
        out.ready.messages.append(&mut self.outgoing);
        out.ready.after_persist.append(&mut self.after);
        out.ready.snapshot_to.append(&mut self.snapshot_to);
        // Committed entries, written or in this Ready, from the last
        // handed out, as many as the duty's reads cover: `drive` applies
        // them once this Ready is durable.
        let commit = self.core.commit();
        if self.hands_out && commit > self.handed {
            let first = self.handed.saturating_add(1);
            let mut committed = std::mem::take(&mut out.ready.committed);
            // At most a Ready's bound: the rest in the next.
            let most = (commit - self.handed)
                .min(u64::try_from(self.bounds.committed).unwrap_or(u64::MAX));
            let filled = self.fill(log, (first, most), &mut committed);
            self.handed = self.handed.saturating_add(filled);
            out.ready.committed = committed;
        }
        out.ready.truncate_from = self.truncate.take();
        out.ready.entries.append(&mut self.pending);
        if self.dirty {
            self.dirty = false;
            let commit = self.core.commit();
            out.ready.hard_state = Some(HardState {
                current_term: self.term_vote.term,
                voted_for: self.term_vote.voted_for.and_then(node_id).map(u64::from),
                commit: (commit > 0).then_some(commit),
            });
        }
        // The thread's record is the harness's.
        if self.own.is_some() {
            return !out.is_empty();
        }
        let ready = &out.ready;
        let sizes = [
            ready.messages.len(),
            ready.after_persist.len(),
            ready.entries.len(),
            ready.committed.len(),
        ];
        let window = self.peak_window();
        POOL.with_borrow_mut(|pool| {
            for (peak, size) in pool.stats.peak_ready.iter_mut().zip(sizes) {
                *peak = (*peak).max(size);
            }
            let (entries, bytes) = &mut pool.stats.peak_window;
            *entries = (*entries).max(window.0);
            *bytes = (*bytes).max(window.1);
        });
        !out.is_empty()
    }

    fn advance(&mut self, persisted: Persisted, log: &mut LogView<'_>) {
        let Some(durable) = persisted.durable else {
            return;
        };
        let mut none = Vec::new();
        self.call(log, &mut none, |core, view, sink| {
            core.persisted(durable, view, sink);
        });
    }

    fn term(&self) -> u64 {
        self.core.term_vote().term
    }

    fn leads(&self) -> bool {
        self.leading()
    }

    fn received(&self) -> Option<u64> {
        self.received
    }

    fn committed(&self) -> Option<u64> {
        let commit = self.core.commit();
        (commit > 0).then_some(commit)
    }

    fn withdraw(&mut self) -> Result<(), Unsupported> {
        self.core.withdraw();
        Ok(())
    }

    fn compacted(&mut self, base: SnapshotBase, log: &mut LogView<'_>) -> Result<(), Unsupported> {
        let _ = log;
        // The node compacts only what it applied, which the core
        // committed: an uncommitted base would be the node's error, and the
        // core keeps its own base then.
        let _ = self.core.compacted(base.index, base.term);
        Ok(())
    }

    fn can_install(&self, base: SnapshotBase) -> Result<(), InstallRefused> {
        self.core
            .can_install(base.index)
            .map_err(|_| InstallRefused::Stale)
    }

    fn install(&mut self, base: SnapshotBase, log: &mut LogView<'_>) -> Result<(), InstallRefused> {
        self.core
            .can_install(base.index)
            .map_err(|_| InstallRefused::Stale)?;
        let mut none = Vec::new();
        self.call(log, &mut none, |core, _, sink| {
            core.install(base.index, base.term, sink)
        })
        .map_err(|_| InstallRefused::Stale)?;
        if let Some(membership) = log.base_configuration().and_then(membership_of) {
            self.core.restore_membership(base.index, membership);
        }
        // The log restarted after the base: what was pending at or below
        // it is gone with it, and the service holds the state up to it.
        let keep = self
            .pending
            .iter()
            .position(|entry| entry.index > base.index)
            .unwrap_or(self.pending.len());
        give_back(&mut self.own, &mut self.pending, ..keep);
        self.truncate = None;
        self.handed = self.handed.max(base.index);
        // What is left pending follows the base; with nothing, the
        // watermark is the snapshot's log time.
        match self.pending.last() {
            Some(last) => self.watermark = last.event_time,
            None => {
                if let Some(log_time) = log.base_time() {
                    self.watermark = log_time;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The spare place, past what the queue lets a leader propose: a short
    /// entry without a short buffer takes a long one, and then the
    /// allocator's, which is not kept.
    #[test]
    fn a_hosts_buffers_are_short_then_long_then_the_allocators() {
        let mut own = Own::try_new(3).unwrap();
        let mut out: Vec<Entry> = (0..3 + MAX_ENTRIES as u64)
            .map(|index| own.entry(index, 1, 2, &[7; SHORT_PAYLOAD]))
            .collect();
        assert_eq!((own.long.len(), own.short.len(), own.missed), (0, 0, 0));
        for length in [0, SHORT_PAYLOAD, MAX_ENTRY_PAYLOAD] {
            out.push(own.entry(9, 1, 2, &vec![7; length]));
        }
        assert_eq!(own.missed, 3);
        let mut own = Some(own);
        give_back(&mut own, &mut out, ..);
        let own = own.unwrap();
        assert!(out.is_empty());
        assert_eq!((own.long.len(), own.short.len()), (MAX_ENTRIES, 3));
        for (free, room) in [(&own.long, MAX_ENTRY_PAYLOAD), (&own.short, SHORT_PAYLOAD)] {
            assert!(free.iter().all(|entry| entry.payload.capacity() >= room));
        }
    }

    /// The longest queue that a host takes: 312 bytes for each place in it.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn the_cap_of_a_host_has_an_exact_edge() {
        let bytes = |queue: usize| Bounds::host_bytes(queue + 1, 3).unwrap();
        let place = SHORT_PAYLOAD + 5 * size_of::<Entry>();
        assert_eq!(bytes(1_025) - bytes(1_024), place);
        let edge = (MAX_POOL_BYTES - bytes(0)) / place;
        let bounds = |queue: usize| {
            let limits = Limits {
                queue: queue as u64,
                ..Limits::W2
            };
            Bounds::host(&limits, 3)
        };
        assert!(bytes(edge) <= MAX_POOL_BYTES && bytes(edge + 1) > MAX_POOL_BYTES);
        assert_eq!(bounds(edge).unwrap().ready_entries, edge + 1 + MAX_ENTRIES);
        assert_eq!(bounds(edge + 1), None);
        assert_eq!(edge, 812_523);
        let limits = Limits {
            queue: u64::MAX,
            ..Limits::W2
        };
        assert_eq!(Bounds::host(&limits, 3), None);
    }

    /// Recovery takes the latest membership and the largest event time,
    /// whichever of the reads holds them, and gives every buffer back.
    #[test]
    fn recovery_reads_a_log_of_several_runs() {
        use crate::RaftLog;
        use crate::consensus::SAME_HOST;
        use karyos_archive::disk::StdDisk;
        use karyos_archive::segment::Geometry;

        let dir = std::env::temp_dir().join(format!("karyos-recovery-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let geometry = Geometry::new(1 << 20, 1 << 24).unwrap();
        let mut log = RaftLog::create(StdDisk, &dir, geometry, 1).unwrap();
        let settings = CoreSettings {
            profile: SAME_HOST,
            limits: Limits::W2,
            largest_frame: LARGEST_FRAME,
        };
        let changes = [(10, 4), (100, 5), (190, 6)];
        let mut written = 0;
        // None, less than a run, exactly one, one more, and several.
        for length in [0, 9, 64, 65, 150, 200] {
            let entries: Vec<Entry> = (written + 1..=length)
                .map(|index| Entry {
                    index,
                    term: 1,
                    event_time: if index == 70 { 900 } else { index },
                    payload: changes.iter().find(|(at, _)| *at == index).map_or_else(
                        Vec::new,
                        |(_, learner)| {
                            let membership = Membership::new(&[1, 2, 3], &[*learner]).unwrap();
                            MembershipEntry(membership).to_vec()
                        },
                    ),
                })
                .collect();
            if !entries.is_empty() {
                let _ = log.append(&entries).unwrap();
            }
            written = length;
            let learner = changes.iter().rev().find(|(at, _)| *at <= length);
            let time = if length >= 70 { 900 } else { length };
            let view = &mut LogView::new(&mut log);
            let host = Custom::recover_timed(0, &[0, 1, 2], &settings, None, view).unwrap();
            assert_eq!(host.free(), (MAX_ENTRIES, 1_025, 0), "{length}");
            let harness = Custom::recover(0, &[0, 1, 2], view);
            for core in [&host, &harness] {
                let learners: Vec<u64> = core.core.membership().learners().collect();
                let expected: Vec<u64> = learner.iter().map(|(_, id)| *id).collect();
                assert_eq!((learners, core.watermark), (expected, time), "{length}");
            }
        }
        drop(log);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
