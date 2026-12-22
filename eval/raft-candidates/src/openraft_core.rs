// SPDX-License-Identifier: Apache-2.0

//! `openraft` 0.10.2 behind [`ConsensusCore`], on the bounded,
//! manually pumped [`Executor`] (plan issue 076, karyos#690; owner item
//! 33).
//!
//! OpenRaft is an actor: its core, replication and state machine run as
//! tasks that talk through channels. Here every one of them is a task of
//! the node's own [`Executor`], which runs only when the harness calls the
//! core: each [`ConsensusCore`] call does its work (a tick moves the
//! virtual clock, a message is handed to its RPC handler, a proposal to
//! `client_write_ff`) and pumps the executor, at most
//! [`PUMP_BUDGET`] polls. No Tokio, no thread, no wall clock: OpenRaft
//! runs with default features off.
//!
//! **Mapping to the harness** (`crates/karyos-sim/src/harness/core.rs`,
//! the openraft paragraph):
//!
//! - `RaftLogStorage::append(entries, callback)` writes to the in-memory
//!   view OpenRaft reads, queues the entries for the next [`Ready`], and
//!   keeps the callback; [`ConsensusCore::advance`] fires it once
//!   [`drive`](karyos_sim::harness::core::drive) made them durable.
//!   `IOFlushed` is never fired at a write's completion.
//! - `save_vote` puts the vote in the next [`Ready`]'s hard state and
//!   returns only after `advance`: a vote reply waits for the vote to be
//!   durable.
//! - `truncate_after` removes the entries from the view at once and, for
//!   those already handed to the log, asks for a truncation in the next
//!   [`Ready`] before its entries.
//! - The state machine's `apply` hands each entry to the next [`Ready`]'s
//!   `committed`.
//! - The network sends each RPC as a [`Message::Request`] and waits for
//!   its [`Message::Response`]; a lost one is OpenRaft's own RPC timeout.
//!   The pre-vote RPC is a real one: the peer runs OpenRaft's pre-vote
//!   handler, never the trait's default, which synthesises a grant.
//! - A proposal is accepted only when OpenRaft appended its entry in the
//!   call. `client_write_ff` queues the write and returns `Ok` whatever
//!   becomes of it; the outcome goes to the write's responder, so the
//!   adapter gives it one and refuses the proposal OpenRaft refused
//!   (`OpenRaftCore::propose_command`, karyos#1363). A leader refuses a
//!   write while its quorum lease is not valid, from its election to its
//!   first acknowledgement by a quorum, with its metrics already reading
//!   `Leader`.
//!
//! **Indices.** OpenRaft's log starts at 0 (its initialisation writes the
//! membership there); C4's at 1: harness index = OpenRaft index + 1.
//! Terms are OpenRaft's standard leader ids (one leader per term), so an
//! entry's committed leader id is its term.
//!
//! **Declared limits** (W2, karyos#679): `recover_with` takes them.
//! `max_payload_entries` is the in-flight entry cap, and OpenRaft's
//! sequential append stream keeps one append in flight per follower while
//! it is answered (not strict across an RPC timeout, after which the next
//! append can leave with the first unacknowledged; karyos#975); the
//! queue and the in-flight bytes are refused in `propose`
//! ([`crate::raft_rs::refuse_past`], the byte cap kept by entry size); an
//! entry cap outside `1..=MAX_IN_FLIGHT_ENTRIES` is `Unsupported`.
//! OpenRaft reads the adapter's in-memory view; under declared limits an
//! outgoing append's logged entries are read back through the harness's
//! metered log before it leaves, and an append the duty's budget cannot
//! cover is held back as lost (karyos#1040).
//!
//! **Not taken here:** snapshots and compaction (W5, karyos#679): they
//! answer `Unsupported`, which the harness reports as not demonstrated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use futures_channel::oneshot;
use futures_util::StreamExt;
use karyos_cluster::{Entry, HardState};
use karyos_sim::harness::core::{
    ConsensusCore, Limits, LogView, NotLeader, Persisted, Ready, ReadyBuf, Refused,
    TransferRefused, Unsupported,
};
use karyos_sim::harness::reference::{decode_configuration, encode_configuration};
use karyos_sim::net::NodeId;
use openraft::error::{ClientWriteError, NetworkError, RPCError, StreamingError, Unreachable};
use openraft::impls::ProgressResponder;
use openraft::network::RPCOption;
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, ClientWriteResult, SnapshotResponse,
    TransferLeaderRequest, TransferLeaderResponse, VoteRequest, VoteResponse,
};
use openraft::storage::{EntryResponder, IOFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{
    EmptyNode, EntryPayload, LogState, Membership, OptionalSend, Raft, RaftLogReader,
    RaftNetworkFactory, RaftNetworkV2, RaftSnapshotBuilder, ServerState, SnapshotPolicy,
    StoredMembership,
};
use openraft_rt::WatchReceiver;

use crate::executor::{Executor, SimRuntime};
use crate::process::{Cause, noted};
use crate::variant::Variant;
use openraft_rt::AsyncRuntime as _;

/// The build of `openraft` this adapter runs: the `0.10.2` crates.io
/// release, unpatched, admitted for the isolated evaluation only
/// (karyos#1472, quantstratum-docs#1502).
pub const VARIANT: Variant = Variant::Baseline;

/// Polls one core call pumps at most: the work budget of a call.
pub const PUMP_BUDGET: usize = 4096;

/// Milliseconds (harness ticks) between heartbeats: one harness step is
/// one OpenRaft millisecond (C5 v2 manifest, Timing).
pub const HEARTBEAT_MS: u64 = 5;

/// The election timeout's range, in milliseconds (harness ticks),
/// `[15, 30)` (C5 v2 manifest, Timing). OpenRaft draws it again at every
/// reset with `RT::thread_rng()`, which this adapter's runtime seeds from
/// the node's executor (`executor::SimRuntime::thread_rng`), so the draw
/// is the manifest's, from a seeded source.
pub const ELECTION_MS: (u64, u64) = (15, 30);

/// The retry delays after a failed RPC, on the harness's clock. OpenRaft's
/// default, 200 ms then up to 1 s, is 40 heartbeats here, which on a lossy
/// link stalls a follower for most of a run; raft-rs retries at its next
/// heartbeat. The adapter scales it to its own heartbeat instead, from
/// one heartbeat up to the longest election timeout: an adapter setting,
/// the same for every workload, not a workload parameter.
pub const BACKOFF: &str = "5ms, 10ms, 20ms ..30ms";

/// The shortest an RPC waits for its answer: OpenRaft's replication asks
/// for its heartbeat interval, 5 ticks, which is shorter than a reply's
/// round trip on the workloads' slower links; this is the election
/// timeout's upper bound instead. An adapter setting, the same for every
/// workload.
pub const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(ELECTION_MS.1);

/// Entries per append without declared limits.
pub const DEFAULT_PAYLOAD_ENTRIES: u64 = 300;

/// A client command: the harness's encoded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command(pub Vec<u8>);

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "command of {} bytes", self.0.len())
    }
}

openraft::declare_raft_types!(
    /// The evaluation's OpenRaft types: standard leader ids, the
    /// harness's commands, and the simulator's runtime.
    pub TypeConfig:
        D = Command,
        R = (),
        NodeId = u64,
        Node = EmptyNode,
        Term = u64,
        LeaderId = openraft::impls::leader_id_std::LeaderId<u64, u64>,
        AsyncRuntime = SimRuntime,
);

type C = TypeConfig;
type OEntry = <C as openraft::RaftTypeConfig>::Entry;
type OMem = <C as openraft::RaftTypeConfig>::Membership;
type OVote = <C as openraft::RaftTypeConfig>::Vote;
type Clid = <<C as openraft::RaftTypeConfig>::LeaderId as openraft::vote::RaftLeaderId>::Committed;
type OLogId = openraft::LogId<Clid>;
// openraft's own aliases need its `type-alias` feature, not admitted.
type SnapshotOf<SD> = openraft::storage::Snapshot<Clid, OMem, SD>;
type SnapshotMetaOf = openraft::storage::SnapshotMeta<Clid, OMem>;
type StoredMembershipOf = StoredMembership<Clid, OMem>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An OpenRaft entry as the harness logs it.
fn to_harness(entry: &OEntry) -> Option<Entry> {
    let payload = match &entry.payload {
        EntryPayload::Blank => Vec::new(),
        EntryPayload::Normal(command) => command.0.clone(),
        EntryPayload::Membership(membership) => {
            let voters: Vec<NodeId> = membership
                .voter_ids()
                .filter_map(|id| NodeId::try_from(id).ok())
                .collect();
            encode_configuration(&voters, &[])
        }
    };
    Some(Entry {
        index: entry.log_id.index.checked_add(1)?,
        term: entry.log_id.leader_id.term,
        // OpenRaft carries no event time: the entry's is its index's
        // place in the log, which the test service ignores.
        event_time: 0,
        payload,
    })
}

/// OpenRaft's `entries` as [`crate::raft_rs::Sent`], borrowed: a normal
/// entry's command in place; a membership entry, which OpenRaft holds as
/// a configuration, encoded (C5 v3). An index past `u64::MAX` saturates:
/// the caller refuses such an append first.
pub fn sent_entries(entries: &[OEntry]) -> impl Iterator<Item = crate::raft_rs::Sent<'_>> + Clone {
    entries.iter().map(|entry| crate::raft_rs::Sent {
        index: entry.log_id.index.saturating_add(1),
        term: entry.log_id.leader_id.term,
        event_time: 0,
        payload: match &entry.payload {
            EntryPayload::Blank => std::borrow::Cow::Borrowed(&[]),
            EntryPayload::Normal(command) => std::borrow::Cow::Borrowed(command.0.as_slice()),
            EntryPayload::Membership(membership) => {
                let voters: Vec<NodeId> = membership
                    .voter_ids()
                    .filter_map(|id| NodeId::try_from(id).ok())
                    .collect();
                std::borrow::Cow::Owned(encode_configuration(&voters, &[]))
            }
        },
    })
}

/// [`to_harness`], a normal entry's payload copied into a buffer from
/// `spare` (plan issue 073, karyos#691); a membership entry is encoded anew.
fn to_harness_into(spare: &mut Vec<Entry>, entry: &OEntry) -> Option<Entry> {
    let EntryPayload::Normal(command) = &entry.payload else {
        return to_harness(entry);
    };
    let mut harness = spare.pop().unwrap_or(Entry {
        index: 0,
        term: 0,
        event_time: 0,
        payload: Vec::new(),
    });
    harness.index = entry.log_id.index.checked_add(1)?;
    harness.term = entry.log_id.leader_id.term;
    harness.event_time = 0;
    harness.payload.clear();
    harness.payload.extend_from_slice(&command.0);
    Some(harness)
}

/// A harness entry as OpenRaft holds it.
fn to_openraft(entry: &Entry) -> Option<OEntry> {
    let payload = if entry.payload.is_empty() {
        EntryPayload::Blank
    } else if let Some((voters, _)) = decode_configuration(&entry.payload) {
        let voters: BTreeSet<u64> = voters.into_iter().map(u64::from).collect();
        EntryPayload::Membership(Membership::new_with_defaults(vec![voters], []))
    } else {
        EntryPayload::Normal(Command(entry.payload.clone()))
    };
    Some(OEntry {
        log_id: log_id(entry.term, entry.index.checked_sub(1)?),
        payload,
    })
}

fn log_id(term: u64, index: u64) -> OLogId {
    openraft::LogId::new(Clid::new(term), index)
}

/// The vote kept in C4's `HardState`, never committed: the bit is not
/// stored, and leader restoration is off (`OpenRaftCore::config`).
fn vote_of(state: &HardState) -> Option<OVote> {
    let voted_for = state.voted_for?;
    Some(OVote {
        leader_id: openraft::impls::leader_id_std::LeaderId {
            term: state.current_term,
            voted_for,
        },
        committed: false,
    })
}

fn hard_state_of(vote: &OVote) -> HardState {
    HardState {
        current_term: vote.leader_id.term,
        voted_for: Some(vote.leader_id.voted_for),
        commit: None,
    }
}

/// An RPC between two nodes' OpenRaft.
#[derive(Clone)]
pub enum Request {
    /// Append entries, or a heartbeat.
    Append(Arc<AppendEntriesRequest<C>>),
    /// A vote request.
    Vote(Arc<VoteRequest<C>>),
    /// A pre-vote request: the receiver runs OpenRaft's pre-vote handler.
    PreVote(Arc<VoteRequest<C>>),
    /// A leadership handover.
    TransferLeader(Arc<TransferLeaderRequest<C>>),
}

/// The adapter's answer to an [`AppendEntriesRequest`].
///
/// OpenRaft 0.10.2 replaced `AppendEntriesResponse` with [`AppendResult`];
/// this enum carries the four-tag wire format (tags 0..=3) without naming
/// the deprecated stub or adding `openraft-legacy`. Conflict hints are
/// dropped on purpose so the leader binary-searches as before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendAnswer {
    /// The follower accepted the whole request through `last_log_id()`.
    Success,
    /// The follower accepted a prefix up to the named log id.
    Partial(Option<OLogId>),
    /// The follower's log conflicted at the request's `prev_log_id`.
    Conflict,
    /// The follower holds a higher vote.
    HigherVote(OVote),
}

/// Returns whether `matched` is a valid prefix acknowledgement of `rpc`:
/// every log id in the acknowledged prefix (including `rpc.prev_log_id`)
/// has leader term at most `rpc.vote.leader_id.term`, contiguous indices
/// (starting at 0 when `prev_log_id` is `None`) and non-decreasing leader
/// ids. When `matched` equals `rpc.last_log_id()` (a full ack), all entries
/// across the complete request are validated in a single pass.
fn is_valid_append_prefix(rpc: &AppendEntriesRequest<C>, matched: Option<OLogId>) -> bool {
    let vote_term = rpc.vote.leader_id.term;
    if rpc
        .prev_log_id
        .is_some_and(|prev| prev.leader_id.term > vote_term)
    {
        return false;
    }

    let full = matched == rpc.last_log_id();
    if !full && matched == rpc.prev_log_id {
        return true;
    }
    if !full && matched.is_none() {
        return false;
    }

    let mut expected_prev = rpc.prev_log_id;
    for entry in &rpc.entries {
        if entry.log_id.leader_id.term > vote_term {
            return false;
        }
        let valid_step = match expected_prev {
            Some(prev) => {
                prev.index
                    .checked_add(1)
                    .is_some_and(|next| entry.log_id.index == next)
                    && entry.log_id.leader_id >= prev.leader_id
            }
            None => entry.log_id.index == 0,
        };
        if !valid_step {
            return false;
        }
        expected_prev = Some(entry.log_id);
        if !full && let Some(target) = matched {
            if entry.log_id == target {
                return true;
            }
            if entry.log_id.index >= target.index {
                return false;
            }
        }
    }

    full && expected_prev == matched
}

/// Converts OpenRaft's follower-side [`AppendResult`] to the adapter's
/// wire [`AppendAnswer`], or `None` when the acknowledged log id is not a
/// valid prefix of `rpc` or a conflict names a log id other than `rpc.prev_log_id`.
fn to_append_answer(
    rpc: &AppendEntriesRequest<C>,
    result: AppendResult<C>,
) -> Option<AppendAnswer> {
    match result {
        Ok(id) => {
            if !is_valid_append_prefix(rpc, id) {
                return None;
            }
            if id == rpc.last_log_id() {
                Some(AppendAnswer::Success)
            } else {
                Some(AppendAnswer::Partial(id))
            }
        }
        Err(AppendError::Conflict { log_id, hint: _ }) => {
            (Some(log_id) == rpc.prev_log_id).then_some(AppendAnswer::Conflict)
        }
        Err(AppendError::HigherVote(vote)) => Some(AppendAnswer::HigherVote(vote)),
    }
}

/// Converts a peer's [`AppendAnswer`] back to OpenRaft's [`AppendResult`]
/// against the sent [`AppendEntriesRequest`], refusing a malformed prefix
/// acknowledgement or a conflict without `prev_log_id`.
fn from_append_answer(
    rpc: &AppendEntriesRequest<C>,
    answer: &AppendAnswer,
) -> Result<AppendResult<C>, RPCError<C>> {
    match answer {
        AppendAnswer::Success => {
            let last = rpc.last_log_id();
            if is_valid_append_prefix(rpc, last) {
                Ok(Ok(last))
            } else {
                Err(unreachable("append ack on malformed request prefix"))
            }
        }
        AppendAnswer::Partial(matched) => {
            if is_valid_append_prefix(rpc, *matched) {
                Ok(Ok(*matched))
            } else {
                Err(unreachable("append partial ack out of range"))
            }
        }
        AppendAnswer::Conflict => match rpc.prev_log_id {
            Some(log_id) => Ok(Err(AppendError::Conflict { log_id, hint: None })),
            None => Err(unreachable("append conflict without prev_log_id")),
        },
        AppendAnswer::HigherVote(vote) => Ok(Err(AppendError::HigherVote(*vote))),
    }
}

/// An RPC's answer.
#[derive(Clone)]
pub enum Response {
    /// To [`Request::Append`].
    Append(Arc<AppendAnswer>),
    /// To [`Request::Vote`] or [`Request::PreVote`].
    Vote(Arc<VoteResponse<C>>),
    /// To [`Request::TransferLeader`].
    TransferLeader(Arc<TransferLeaderResponse<C>>),
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Append(_) => "Append",
            Self::Vote(_) => "Vote",
            Self::PreVote(_) => "PreVote",
            Self::TransferLeader(_) => "TransferLeader",
        })
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Append(_) => "Append",
            Self::Vote(_) => "Vote",
            Self::TransferLeader(_) => "TransferLeader",
        })
    }
}

/// Two RPCs are equal when their bytes are ([`crate::openraft_wire`]): the
/// same comparison in the simulator and between real processes. Two that
/// cannot be encoded are equal only when they are the same message.
impl PartialEq for Request {
    fn eq(&self, other: &Self) -> bool {
        match (
            crate::openraft_wire::request_bytes(self),
            crate::openraft_wire::request_bytes(other),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => match (self, other) {
                (Self::Append(a), Self::Append(b)) => Arc::ptr_eq(a, b),
                (Self::Vote(a), Self::Vote(b)) | (Self::PreVote(a), Self::PreVote(b)) => {
                    Arc::ptr_eq(a, b)
                }
                (Self::TransferLeader(a), Self::TransferLeader(b)) => Arc::ptr_eq(a, b),
                _ => false,
            },
        }
    }
}

/// Two answers are equal when their bytes are ([`crate::openraft_wire`]),
/// as for [`Request`]: an answer equals its own decoded wire form and any
/// answer built with the same content (karyos#959 review). Every answer
/// encodes.
impl PartialEq for Response {
    fn eq(&self, other: &Self) -> bool {
        crate::openraft_wire::response_bytes(self) == crate::openraft_wire::response_bytes(other)
    }
}

/// The adapter's messages between nodes.
#[derive(Clone, PartialEq)]
pub enum Message {
    /// An RPC, numbered by its sender.
    Request {
        /// The sender's number for it, unique within its incarnation.
        id: u64,
        /// The sender's incarnation: drawn at each recovery, so a number
        /// reused after a restart names a different request.
        incarnation: u64,
        /// The RPC.
        request: Request,
    },
    /// An RPC's answer; `None` when the receiver's OpenRaft failed it.
    Response {
        /// The request's number.
        id: u64,
        /// The request's incarnation, echoed.
        incarnation: u64,
        /// The request answered, echoed: the sender accepts the answer
        /// only for the very request it sent under `id`, to that peer
        /// (karyos#959 review).
        request: Request,
        /// The answer.
        response: Option<Response>,
    },
}

/// The incarnation is left out: it is drawn from the wall clock, so the
/// trace stays a function of the harness's seed. It only decides whether
/// a stale answer is dropped, which any two distinct draws decide alike.
impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request { id, request, .. } => f
                .debug_struct("Request")
                .field("id", id)
                .field("request", request)
                .finish_non_exhaustive(),
            Self::Response {
                id,
                request,
                response,
                ..
            } => f
                .debug_struct("Response")
                .field("id", id)
                .field("request", request)
                .field("response", response)
                .finish_non_exhaustive(),
        }
    }
}

/// A fresh incarnation: distinct for every recovery in this process (a
/// counter) and, across processes, independent of any clock (karyos#959
/// review: a wall-clock seed repeats after a rollback or a VM restore).
/// Each process starts its counter at a 64-bit nonce from the operating
/// system's entropy: std's `RandomState` keys SipHash from it, with no
/// dependency beyond std. Two processes of a node collide only if their
/// counter ranges overlap, about `n·m / 2^64` for `n` and `m` recoveries,
/// negligible for this evaluation; nothing is persisted, so the
/// simulator's runs stay a function of their seed (the incarnation is not
/// in the trace).
#[must_use]
pub fn next_incarnation() -> u64 {
    static NEXT: OnceLock<AtomicU64> = OnceLock::new();
    NEXT.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        AtomicU64::new(hasher.finish())
    })
    .fetch_add(1, Ordering::Relaxed)
}

/// What OpenRaft's storage, network and state machine share with the
/// adapter: the in-memory view and what waits for the next [`Ready`].
#[derive(Default)]
struct Io {
    /// The log as written, by OpenRaft index: what OpenRaft reads.
    log: BTreeMap<u64, OEntry>,
    vote: Option<OVote>,
    /// For the next Ready.
    truncate_from: Option<u64>,
    entries: Vec<Entry>,
    hard_state: Option<HardState>,
    callbacks: Vec<IOFlushed<C>>,
    vote_waiters: Vec<oneshot::Sender<()>>,
    committed: Vec<Entry>,
    /// Entries the node is done with, their payload buffers kept for the
    /// next conversion (plan issue 073, karyos#691).
    spare: Vec<Entry>,
    outbox: Vec<(NodeId, Message)>,
    /// Handed in a Ready, released at its advance.
    flushing: Vec<IOFlushed<C>>,
    voting: Vec<oneshot::Sender<()>>,
    /// The last harness index handed to the log.
    handed: Option<u64>,
    /// RPCs waiting for their answer, by number: the peer, the request
    /// and where its answer goes.
    waiting: BTreeMap<u64, Waiting>,
    next_rpc: u64,
    /// This recovery's incarnation, sent with every RPC.
    incarnation: u64,
    applied: Option<OLogId>,
    membership: StoredMembershipOf,
}

/// An RPC waiting for its answer.
struct Waiting {
    target: NodeId,
    request: Request,
    answer: oneshot::Sender<Option<Response>>,
}

/// Whether an answer from `from`, for `incarnation`, echoing `request`,
/// answers `waiting` (found under the answer's number). Numbers restart
/// with each incarnation of a node, so the answer must carry this
/// incarnation: an answer to an earlier one is dropped even when its
/// request is byte-identical to the one now waiting. The peer and the
/// echoed request must match too.
fn answers(
    waiting: &Waiting,
    current: u64,
    from: NodeId,
    incarnation: u64,
    request: &Request,
) -> bool {
    incarnation == current && waiting.target == from && waiting.request == *request
}

type Shared = Arc<Mutex<Io>>;

/// OpenRaft's log store and reader over the adapter's shared view.
#[derive(Clone)]
pub struct LogStore {
    io: Shared,
}

impl RaftLogReader<C> for LogStore {
    async fn try_get_log_entries<RB>(&mut self, range: RB) -> Result<Vec<OEntry>, io::Error>
    where
        RB: std::ops::RangeBounds<u64> + Clone + fmt::Debug + OptionalSend,
    {
        Ok(lock(&self.io)
            .log
            .range(range)
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    async fn read_vote(&mut self) -> Result<Option<OVote>, io::Error> {
        Ok(lock(&self.io).vote)
    }
}

impl RaftLogStorage<C> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<C>, io::Error> {
        let last = lock(&self.io)
            .log
            .last_key_value()
            .map(|(_, entry)| entry.log_id);
        Ok(LogState {
            last_purged_log_id: None,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &OVote) -> Result<(), io::Error> {
        let (sender, receiver) = oneshot::channel();
        {
            let mut io = lock(&self.io);
            io.vote = Some(*vote);
            io.hard_state = Some(hard_state_of(vote));
            io.vote_waiters.push(sender);
        }
        // Durable once the harness's drive saved it and advanced the core.
        receiver
            .await
            .map_err(|_| io::Error::other("the vote's persistence was dropped"))
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<C>) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = OEntry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut io = lock(&self.io);
        for entry in entries {
            let harness = to_harness_into(&mut io.spare, &entry)
                .ok_or_else(|| io::Error::other("index overflow"))?;
            io.entries.push(harness);
            let _ = io.log.insert(entry.log_id.index, entry);
        }
        io.callbacks.push(callback);
        Ok(())
    }

    async fn truncate_after(&mut self, last: Option<OLogId>) -> Result<(), io::Error> {
        // OpenRaft index of the first entry removed.
        let from = match last {
            Some(last) => last
                .index
                .checked_add(1)
                .ok_or_else(|| io::Error::other("index overflow"))?,
            None => 0,
        };
        let mut io = lock(&self.io);
        let _ = io.log.split_off(&from);
        let harness_from = from
            .checked_add(1)
            .ok_or_else(|| io::Error::other("index overflow"))?;
        io.entries.retain(|entry| entry.index < harness_from);
        if io.handed.is_some_and(|handed| handed >= harness_from) {
            io.truncate_from = Some(
                io.truncate_from
                    .map_or(harness_from, |at| at.min(harness_from)),
            );
            io.handed = harness_from.checked_sub(1).filter(|last| *last > 0);
        }
        Ok(())
    }

    async fn purge(&mut self, _upto: OLogId) -> Result<(), io::Error> {
        // No compaction runs without snapshots (karyos#679): entries stay.
        Ok(())
    }
}

/// OpenRaft's state machine: it hands what it applies to the harness.
#[derive(Clone)]
pub struct StateMachine {
    io: Shared,
}

/// Snapshots are not taken yet (karyos#679).
#[derive(Clone)]
pub struct NoSnapshots;

fn no_snapshots() -> io::Error {
    io::Error::other("snapshots are not supported by the adapter yet (karyos#679)")
}

impl RaftSnapshotBuilder<C> for NoSnapshots {
    type SnapshotData = ();

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<()>, io::Error> {
        Err(no_snapshots())
    }
}

impl RaftStateMachine<C> for StateMachine {
    type SnapshotData = ();
    type SnapshotBuilder = NoSnapshots;

    async fn applied_state(&mut self) -> Result<(Option<OLogId>, StoredMembershipOf), io::Error> {
        let io = lock(&self.io);
        Ok((io.applied, io.membership.clone()))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: futures_util::Stream<Item = Result<EntryResponder<C>, io::Error>>
            + Unpin
            + OptionalSend,
    {
        while let Some(item) = entries.next().await {
            let (entry, responder) = item?;
            {
                let mut io = lock(&self.io);
                io.applied = Some(entry.log_id);
                if let EntryPayload::Membership(membership) = &entry.payload {
                    io.membership = StoredMembership::new(Some(entry.log_id), membership.clone());
                }
                let harness = to_harness_into(&mut io.spare, &entry)
                    .ok_or_else(|| io::Error::other("index overflow"))?;
                io.committed.push(harness);
            }
            if let Some(responder) = responder {
                responder.send(());
            }
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        NoSnapshots
    }

    async fn install_snapshot(
        &mut self,
        _meta: &SnapshotMetaOf,
        _snapshot: (),
    ) -> Result<(), io::Error> {
        Err(no_snapshots())
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<SnapshotOf<()>>, io::Error> {
        Ok(None)
    }
}

/// OpenRaft's network: RPCs as harness messages.
#[derive(Clone)]
pub struct Network {
    io: Shared,
}

/// One peer's RPC client.
#[derive(Clone)]
pub struct Client {
    io: Shared,
    target: NodeId,
}

impl RaftNetworkFactory<C> for Network {
    type Network = Client;

    async fn new_client(&mut self, target: u64, _node: &EmptyNode) -> Client {
        Client {
            io: Arc::clone(&self.io),
            // An id OpenRaft knows is one the harness gave.
            target: NodeId::try_from(target).unwrap_or(NodeId::MAX),
        }
    }
}

fn unreachable(what: &str) -> RPCError<C> {
    RPCError::Unreachable(Unreachable::new(&io::Error::other(what.to_owned())))
}

impl Client {
    /// Sends `request` and waits for its answer, at most the option's
    /// hard TTL or [`RPC_TIMEOUT`], the longer, on the executor's clock: a
    /// lost request or answer is a timeout, as on a real network, never a
    /// wait forever (OpenRaft's sequential append stream does not time an
    /// RPC out itself).
    async fn call(&self, request: Request, option: &RPCOption) -> Result<Response, RPCError<C>> {
        let (sender, receiver) = oneshot::channel();
        {
            let mut io = lock(&self.io);
            // Answers that will never be waited for again.
            io.waiting
                .retain(|_, waiting| !waiting.answer.is_canceled());
            let id = io.next_rpc;
            io.next_rpc = id.saturating_add(1);
            let _ = io.waiting.insert(
                id,
                Waiting {
                    target: self.target,
                    request: request.clone(),
                    answer: sender,
                },
            );
            let incarnation = io.incarnation;
            io.outbox.push((
                self.target,
                Message::Request {
                    id,
                    incarnation,
                    request,
                },
            ));
        }
        match SimRuntime::timeout(option.hard_ttl().max(RPC_TIMEOUT), receiver).await {
            Ok(Ok(Some(response))) => Ok(response),
            Ok(Ok(None)) => Err(unreachable("the peer failed the request")),
            Ok(Err(_)) => Err(unreachable("the request was dropped")),
            Err(_) => Err(unreachable("the request timed out")),
        }
    }
}

impl RaftNetworkV2<C> for Client {
    type SnapshotData = ();

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<C>,
        option: RPCOption,
    ) -> Result<AppendResult<C>, RPCError<C>> {
        let rpc = Arc::new(rpc);
        match self
            .call(Request::Append(Arc::clone(&rpc)), &option)
            .await?
        {
            Response::Append(answer) => from_append_answer(&rpc, &answer),
            _ => Err(unreachable("a wrong answer")),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<C>,
        option: RPCOption,
    ) -> Result<VoteResponse<C>, RPCError<C>> {
        match self.call(Request::Vote(Arc::new(rpc)), &option).await? {
            Response::Vote(response) => Ok((*response).clone()),
            _ => Err(unreachable("a wrong answer")),
        }
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<C>,
        option: RPCOption,
    ) -> Result<VoteResponse<C>, RPCError<C>> {
        match self.call(Request::PreVote(Arc::new(rpc)), &option).await? {
            Response::Vote(response) => Ok((*response).clone()),
            _ => Err(unreachable("a wrong answer")),
        }
    }

    async fn full_snapshot(
        &mut self,
        _vote: OVote,
        _snapshot: SnapshotOf<()>,
        _cancel: impl std::future::Future<Output = openraft::error::ReplicationClosed>
        + OptionalSend
        + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<C>, StreamingError<C>> {
        Err(StreamingError::Network(NetworkError::new(&no_snapshots())))
    }

    async fn transfer_leader(
        &mut self,
        req: TransferLeaderRequest<C>,
        option: RPCOption,
    ) -> Result<TransferLeaderResponse<C>, RPCError<C>> {
        match self
            .call(Request::TransferLeader(Arc::new(req)), &option)
            .await?
        {
            Response::TransferLeader(response) => Ok((*response).clone()),
            _ => Err(unreachable("a wrong answer")),
        }
    }
}

type Handle = Raft<C, StateMachine>;

/// The buffer of `command`, its address and length: what tells a write's
/// entry from every other's ([`carries`]). A command that owns no buffer
/// (an empty one, as `Vec::new()` makes it) is given one first: without
/// it every such command would read at the same address, and one's entry
/// would stand for another's. The address is compared and never read
/// through.
fn own_buffer(command: &mut Vec<u8>) -> (*const u8, usize) {
    if command.capacity() == 0 {
        command.reserve_exact(1);
    }
    (command.as_ptr(), command.len())
}

/// Whether `entry` is the entry of the write whose command's buffer was
/// at `buffer` ([`own_buffer`]) when it was handed to OpenRaft. OpenRaft
/// moves a write's command into its entry and the entry into the log
/// store, so the entry of a write holds that very buffer and no other
/// write's entry does, whatever its bytes, empty ones included. While
/// the write's responder is unanswered its command is alive, queued or in
/// its entry, so no other command's buffer is at its address.
fn carries(entry: &OEntry, buffer: (*const u8, usize)) -> bool {
    matches!(
        &entry.payload,
        EntryPayload::Normal(command)
            if command.0.len() == buffer.1 && std::ptr::eq(command.0.as_ptr(), buffer.0)
    )
}

/// OpenRaft's refusal of a write as the harness's: the leader it names,
/// when it names one. A leader whose lease is not valid names none.
fn refused_by(refusal: &ClientWriteError<C>) -> NotLeader {
    let leader = match refusal {
        ClientWriteError::ForwardToLeader(forward)
        | ClientWriteError::LogEntryDiscarded(forward) => forward.leader_id,
        _ => None,
    };
    NotLeader {
        leader: leader.and_then(|leader| NodeId::try_from(leader).ok()),
    }
}

/// `openraft` 0.10.2 behind [`ConsensusCore`], pre-vote on when
/// `PRE_VOTE` (see the module).
pub struct OpenRaftCore<const PRE_VOTE: bool, const BATCH: u64 = 0> {
    executor: Executor,
    /// `None` when OpenRaft refused to start: the node stays silent.
    raft: Option<Handle>,
    io: Shared,
    last_tick: Option<u64>,
    /// A Ready is out and not advanced.
    out: bool,
    /// Polls a call pumps at most: [`PUMP_BUDGET`], but in a test of the
    /// budget's boundary ([`Self::set_pump_budget`]).
    budget: usize,
    /// Calls that ended with tasks still woken: the work budget was hit.
    overruns: u64,
    /// Proposals refused because the call ended with neither OpenRaft's
    /// refusal nor the write's entry ([`Self::undecided`]).
    undecided: u64,
    /// The declared limits (W2), when started with them.
    limits: Option<Limits>,
    /// The kept buffers of the metered read back
    /// ([`crate::raft_rs::read_back`]).
    reads: crate::raft_rs::ReadBack,
}

/// `openraft` with pre-vote on: the evaluated core.
pub type OpenRaft = OpenRaftCore<true>;

/// `openraft` with pre-vote off: only a negative control.
pub type OpenRaftNoPreVote = OpenRaftCore<false>;

/// [`OpenRaft`] with a batch entry cap of 16 (`max_payload_entries`), W1's
/// primary batch limit (quantstratum-docs:
/// karyos/evaluations/c5-raft-comparison-v1.md, W1; karyos#691).
pub type OpenRaftBatch16 = OpenRaftCore<true, 16>;

/// The entries an outgoing message appends and their payload bytes, for a
/// test that observes appends (karyos#691); `None` for any other message.
#[must_use]
pub fn append_shape(message: &Message) -> Option<(usize, u64)> {
    let Message::Request {
        request: Request::Append(rpc),
        ..
    } = message
    else {
        return None;
    };
    let bytes = rpc
        .entries
        .iter()
        .filter_map(to_harness)
        .fold(0u64, |sum, entry| {
            sum.saturating_add(u64::try_from(entry.payload.len()).unwrap_or(u64::MAX))
        });
    Some((rpc.entries.len(), bytes))
}

/// An append's leader term and its entries as (harness index, payload
/// bytes), read from the message itself for an oracle that never trusts
/// the adapter's counters (C5 version 2's W2 byte case; karyos#691);
/// `None` for any other message.
#[must_use]
pub fn append_entries(message: &Message) -> Option<(u64, Vec<(u64, u64)>)> {
    let Message::Request {
        request: Request::Append(rpc),
        ..
    } = message
    else {
        return None;
    };
    let entries = rpc
        .entries
        .iter()
        .filter_map(|entry| {
            let harness = to_harness(entry)?;
            let bytes = match &entry.payload {
                EntryPayload::Normal(command) => command.0.len(),
                _ => 0,
            };
            Some((harness.index, u64::try_from(bytes).unwrap_or(u64::MAX)))
        })
        .collect();
    Some((rpc.vote.leader_id.term, entries))
}

/// The leader term and harness index an append's answer acknowledges:
/// the echoed request's last entry (or, for an empty one, its previous
/// entry) on `Success`, the matched entry on a valid `Partial` prefix;
/// `None` for any other message or answer, for a malformed `Partial`
/// prefix, and for an empty append with no previous entry, which
/// acknowledges nothing.
#[must_use]
pub fn append_ack(message: &Message) -> Option<(u64, u64)> {
    let Message::Response {
        request: Request::Append(rpc),
        response: Some(Response::Append(response)),
        ..
    } = message
    else {
        return None;
    };
    let matched = match from_append_answer(rpc, response).ok()? {
        Ok(id) => id?,
        Err(_) => return None,
    };
    Some((rpc.vote.leader_id.term, matched.index.checked_add(1)?))
}

impl<const PRE_VOTE: bool, const BATCH: u64> fmt::Debug for OpenRaftCore<PRE_VOTE, BATCH> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenRaftCore")
            .field("pre_vote", &PRE_VOTE)
            .field("executor", &self.executor)
            .field("running", &self.raft.is_some())
            .finish_non_exhaustive()
    }
}

/// The node's executor seed, which also seeds OpenRaft's election
/// timeout draws (`RT::thread_rng`): from the run's seed and the node's
/// id (`harness::core::run_seed`), so a run is a function of the
/// harness's seed and calls, and each seed draws other timeouts.
fn seed_of(id: NodeId) -> u64 {
    crate::executor::splitmix64(
        karyos_sim::harness::core::node_seed(karyos_sim::harness::core::run_seed(), u64::from(id))
            ^ 0x0000_43C5,
    )
}

impl<const PRE_VOTE: bool, const BATCH: u64> OpenRaftCore<PRE_VOTE, BATCH> {
    /// The node's executor.
    #[must_use]
    pub fn executor(&self) -> &Executor {
        &self.executor
    }

    /// Calls that ended with work left by the budget.
    #[must_use]
    pub fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Proposals refused because their call ended with neither OpenRaft's
    /// refusal nor the write's own entry in the log: OpenRaft's core did
    /// not get to the write within the call's work budget, or stopped and
    /// dropped it unanswered. None is expected; the count says when the
    /// budget decided a proposal.
    #[must_use]
    pub fn undecided(&self) -> u64 {
        self.undecided
    }

    /// Sets the polls a call pumps at most. For tests of the budget's
    /// boundary only: no run of the comparison calls it, and every core
    /// starts at [`PUMP_BUDGET`].
    pub fn set_pump_budget(&mut self, polls: usize) {
        self.budget = polls;
    }

    /// Whether OpenRaft started.
    #[must_use]
    pub fn running(&self) -> bool {
        self.raft.is_some()
    }

    fn start(id: NodeId, peers: &[NodeId], limits: Option<&Limits>, log: &mut LogView<'_>) -> Self {
        let executor = Executor::new(seed_of(id));
        let mut io = Io {
            incarnation: next_incarnation(),
            ..Io::default()
        };
        let mut readable = true;
        if let Some(last) = log.last_index()
            && let Some(end) = last.checked_add(1)
        {
            let first = log.first_index();
            match log.entries(first..end, u64::MAX) {
                Ok(entries) => {
                    for entry in entries {
                        match to_openraft(&entry) {
                            Some(entry) => {
                                let _ = io.log.insert(entry.log_id.index, entry);
                            }
                            None => readable = false,
                        }
                    }
                    io.handed = Some(last);
                }
                Err(_) => readable = false,
            }
        }
        io.vote = log.hard_state().as_ref().and_then(vote_of);
        let pristine = io.log.is_empty() && io.vote.is_none();
        let io = Arc::new(Mutex::new(io));
        let mut core = Self {
            executor,
            raft: None,
            io: Arc::clone(&io),
            last_tick: None,
            out: false,
            budget: PUMP_BUDGET,
            overruns: 0,
            undecided: 0,
            limits: limits.copied(),
            reads: crate::raft_rs::ReadBack::default(),
        };
        let Some(config) = Self::config(limits).filter(|_| readable) else {
            return core;
        };
        let started: Arc<Mutex<Option<Handle>>> = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&started);
        let network = Network {
            io: Arc::clone(&io),
        };
        let store = LogStore {
            io: Arc::clone(&io),
        };
        let machine = StateMachine { io };
        core.executor.enter(|| {
            core.spawn(async move {
                if let Ok(raft) = Raft::new(u64::from(id), config, network, store, machine).await {
                    *lock(&slot) = Some(raft);
                }
            });
        });
        core.pump();
        core.raft = lock(&started).take();
        if pristine && let Some(raft) = core.raft.clone() {
            let members: BTreeSet<u64> = peers.iter().copied().map(u64::from).collect();
            core.executor.enter(|| {
                core.spawn(async move {
                    // Every node initialises with the same membership; a
                    // node that already has a log refuses, which is fine.
                    let _ = raft.initialize(members).await;
                });
            });
            core.pump();
        }
        core
    }

    /// Proposes `command`, accepted only when OpenRaft appended its entry
    /// in this call (karyos#1363).
    ///
    /// `client_write_ff` queues the write for OpenRaft's core and returns
    /// `Ok` whatever becomes of it: the outcome goes to the write's
    /// responder, an error as soon as the core does not take the write,
    /// the result once its entry is applied. With no responder a write the
    /// core refused was reported accepted and was in no log entry, and its
    /// client waited out its retry delay under a leader that kept leading.
    /// So the write gets a responder, and the call ends one of three ways:
    ///
    /// - OpenRaft answered the write with an error: refused, naming the
    ///   leader the error names. A leader refuses a write while its quorum
    ///   lease is not valid, `ForwardToLeader` with reason `LeaseExpired`
    ///   and no leader: from its election to the first acknowledgement by
    ///   a quorum, and whenever no quorum acknowledged it within the
    ///   lease. Its metrics read `Leader` all the while, which is all
    ///   [`ConsensusCore::leads`] sees.
    /// - The write's own entry is in the log view (or already applied):
    ///   accepted. From here OpenRaft loses it only by truncating it under
    ///   another leader, as any core does. Its own: the entry that holds
    ///   the command's buffer ([`carries`]). That the log grew in the call
    ///   is not enough, since the pump may have appended an earlier
    ///   write's entry and stopped at its budget before this one.
    /// - Neither: OpenRaft's core did not get to the write within the
    ///   call's work budget. Refused and counted ([`Self::undecided`]):
    ///   nothing could tell the harness later, and should the entry be
    ///   appended after all, the client's next send is deduplicated as any
    ///   retry is.
    ///
    /// While OpenRaft's core saves a vote it waits for the harness's
    /// `advance` and handles no message; its metrics can still read
    /// `Leader` with the vote that deposes it on its way to the disk. A
    /// write queued then would be answered after the call, so it is
    /// refused before it is queued.
    ///
    /// Each refusal made here while the core reads as leading notes its
    /// cause for a process run's diagnosis ([`noted::refusal`],
    /// karyos#1383): the guard, OpenRaft's own refusal, or undecided. The
    /// answer to the harness is the same `NotLeader` either way.
    fn propose_command(&mut self, mut command: Vec<u8>) -> Result<(), Refused> {
        let leader = self
            .metrics(|metrics| metrics.current_leader)
            .flatten()
            .and_then(|leader| NodeId::try_from(leader).ok());
        if !self.leads() {
            return Err(NotLeader { leader }.into());
        }
        let Some(raft) = self.raft.clone() else {
            return Err(NotLeader { leader: None }.into());
        };
        let (saving_vote, last) = {
            let io = lock(&self.io);
            (
                !io.vote_waiters.is_empty() || !io.voting.is_empty(),
                io.log.last_key_value().map(|(index, _)| *index),
            )
        };
        if saving_vote {
            noted::refusal(Cause::Guard);
            return Err(NotLeader { leader: None }.into());
        }
        if let Some(limits) = self.limits {
            let (last, committed) = self
                .metrics(|metrics| {
                    (
                        metrics.last_log_index.unwrap_or(0),
                        metrics
                            .local_committed
                            .map_or(0, |committed| committed.index),
                    )
                })
                .unwrap_or((0, 0));
            crate::raft_rs::refuse_past(&limits, &command, last, committed)?;
        }
        let (responder, mut outcome) =
            ProgressResponder::<C, ClientWriteResult<C>>::complete_only();
        // Taken before the command moves into OpenRaft.
        let buffer = own_buffer(&mut command);
        self.executor.enter(|| {
            drop(self.executor.spawn(async move {
                // A fatal error stops OpenRaft and drops the responder:
                // the write is then in no entry, and refused below.
                let _ = raft
                    .client_write_ff(Command(command), Some(responder))
                    .await;
            }));
        });
        self.pump();
        match outcome.try_recv() {
            Ok(Some(Err(refusal))) => {
                noted::refusal(Cause::Core);
                return Err(refused_by(&refusal).into());
            }
            // Applied within the call.
            Ok(Some(Ok(_))) => return Ok(()),
            // Not answered yet: the log view says whether this write's
            // entry was appended.
            Ok(None) => {}
            // The responder was dropped unanswered, so OpenRaft stopped:
            // nothing is taken as appended.
            Err(_) => {
                self.undecided = self.undecided.saturating_add(1);
                noted::refusal(Cause::Undecided);
                return Err(NotLeader { leader: None }.into());
            }
        }
        let appended = {
            let io = lock(&self.io);
            let new = last.map_or(0, |last| last.saturating_add(1));
            io.log.range(new..).any(|(_, entry)| carries(entry, buffer))
        };
        if !appended {
            self.undecided = self.undecided.saturating_add(1);
            noted::refusal(Cause::Undecided);
            return Err(NotLeader { leader: None }.into());
        }
        Ok(())
    }

    fn pump(&mut self) {
        if self.executor.pump(self.budget).left > 0 {
            self.overruns = self.overruns.saturating_add(1);
            noted::overrun();
        }
    }

    fn metrics<R>(&self, read: impl FnOnce(&openraft::RaftMetrics<C>) -> R) -> Option<R> {
        let raft = self.raft.as_ref()?;
        let metrics = raft.metrics();
        let current = metrics.borrow_watched();
        Some(read(&current))
    }

    fn spawn<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        drop(self.executor.spawn(future));
    }

    fn config(limits: Option<&Limits>) -> Option<Arc<openraft::Config>> {
        let config = openraft::Config {
            cluster_name: "karyos-c5".to_owned(),
            heartbeat_interval: HEARTBEAT_MS,
            election_timeout_min: ELECTION_MS.0,
            election_timeout_max: ELECTION_MS.1,
            enable_pre_vote: Some(PRE_VOTE),
            snapshot_policy: SnapshotPolicy::Never,
            backoff: Some(BACKOFF.to_owned()),
            // Under declared limits, at most the in-flight entries' count
            // in one append; OpenRaft's sequential append stream keeps one
            // append in flight per follower while it is answered. Not
            // strict across RPC timeouts: the adapter fails an RPC after
            // RPC_TIMEOUT ticks, and OpenRaft then sends the next append
            // while the first may still be in flight or unacknowledged
            // (karyos#975).
            // A capped variant (`BATCH` > 0, W1's batch limit, karyos#691)
            // never sends more than `BATCH` entries an append, under
            // declared limits too: the smaller of the two.
            max_payload_entries: match (limits, BATCH) {
                (Some(limits), 0) => limits.in_flight_entries,
                (Some(limits), batch) => limits.in_flight_entries.min(batch),
                (None, 0) => DEFAULT_PAYLOAD_ENTRIES,
                (None, batch) => batch,
            },
            // The durable vote is C4's `HardState`, which has no place for
            // OpenRaft's `committed` bit, so a restarted leader comes back
            // with an uncommitted vote. Leader restoration is off to match:
            // a restarted leader always stands for a new election, as in
            // standard Raft, and that is the recovery evaluated here
            // (karyos#959 review).
            enable_leader_restore: Some(false),
            ..openraft::Config::default()
        };
        config.validate().ok().map(Arc::new)
    }
}

impl<const PRE_VOTE: bool, const BATCH: u64> ConsensusCore for OpenRaftCore<PRE_VOTE, BATCH> {
    type Message = Message;

    fn recover(id: NodeId, peers: &[NodeId], log: &mut LogView<'_>) -> Self {
        Self::start(id, peers, None, log)
    }

    fn recover_with(
        id: NodeId,
        peers: &[NodeId],
        limits: &Limits,
        log: &mut LogView<'_>,
    ) -> Result<Self, Unsupported> {
        // OpenRaft refuses `max_payload_entries = 0`, and both adapters
        // bound the cap the same way: refused here, before startup, not a
        // core without Raft (karyos#963 review).
        if !crate::raft_rs::limits_supported(limits) {
            return Err(Unsupported);
        }
        Ok(Self::start(id, peers, Some(limits), log))
    }

    fn propose(&mut self, command: Vec<u8>, _log: &mut LogView<'_>) -> Result<(), Refused> {
        self.propose_command(command)
    }

    fn step(&mut self, from: NodeId, message: Self::Message, _log: &mut LogView<'_>) {
        match message {
            Message::Response {
                id,
                incarnation,
                request,
                response,
            } => {
                let mut io = lock(&self.io);
                let current = io.incarnation;
                // Another peer's, or an earlier incarnation's: dropped.
                if io
                    .waiting
                    .get(&id)
                    .is_some_and(|waiting| answers(waiting, current, from, incarnation, &request))
                    && let Some(waiting) = io.waiting.remove(&id)
                {
                    drop(io);
                    let _ = waiting.answer.send(response);
                }
            }
            Message::Request {
                id,
                incarnation,
                request,
            } => {
                let Some(raft) = self.raft.clone() else {
                    return;
                };
                let io = Arc::clone(&self.io);
                self.executor.enter(|| {
                    drop(self.executor.spawn(async move {
                        let echoed = request.clone();
                        let response = match request {
                            Request::Append(rpc) => raft
                                .append_entries((*rpc).clone())
                                .await
                                .ok()
                                .and_then(|r| to_append_answer(&rpc, r))
                                .map(|a| Response::Append(Arc::new(a))),
                            Request::Vote(rpc) => raft
                                .vote((*rpc).clone())
                                .await
                                .ok()
                                .map(|r| Response::Vote(Arc::new(r))),
                            Request::PreVote(rpc) => raft
                                .pre_vote((*rpc).clone())
                                .await
                                .ok()
                                .map(|r| Response::Vote(Arc::new(r))),
                            Request::TransferLeader(rpc) => raft
                                .handle_transfer_leader((*rpc).clone())
                                .await
                                .ok()
                                .map(|r| Response::TransferLeader(Arc::new(r))),
                        };
                        lock(&io).outbox.push((
                            from,
                            Message::Response {
                                id,
                                incarnation,
                                request: echoed,
                                response,
                            },
                        ));
                    }));
                });
            }
        }
        self.pump();
    }

    fn tick(&mut self, now: u64, _log: &mut LogView<'_>) {
        // The executor's clock is the node's: one millisecond a tick. The
        // first tick sets its origin.
        let origin = *self.last_tick.get_or_insert(now);
        let elapsed = now.saturating_sub(origin);
        self.executor.advance_to(elapsed);
        self.pump();
    }

    fn ready(&mut self, log: &mut LogView<'_>) -> Option<Ready<Self::Message>> {
        let mut out = ReadyBuf::default();
        self.ready_into(&mut out, log).then_some(out.ready)
    }

    /// The Ready swapped into `out` in place: the node's outgoing vectors
    /// trade places with `out`'s empty ones, which keep their capacity, and
    /// `out`'s spare entries go back to the node's pool.
    fn ready_into(&mut self, out: &mut ReadyBuf<Self::Message>, log: &mut LogView<'_>) -> bool {
        if self.out {
            return false;
        }
        self.pump();
        let mut io = lock(&self.io);
        out.take_spare(&mut io.spare);
        std::mem::swap(&mut out.ready.messages, &mut io.outbox);
        // Under declared limits, an append leaves only once its logged
        // entries were read back through the metered log (karyos#1040);
        // one held back is lost to its peer, and its RPC times out and is
        // retried, as after a loss on the network.
        if self.limits.is_some() {
            let reads = &mut self.reads;
            out.ready.messages.retain(|(_, message)| match message {
                Message::Request {
                    request: Request::Append(rpc),
                    ..
                } => {
                    // Compared in place, no entry copied (C5 v3).
                    rpc.entries
                        .iter()
                        .all(|entry| entry.log_id.index.checked_add(1).is_some())
                        && crate::raft_rs::read_back(sent_entries(&rpc.entries), log, reads)
                }
                _ => true,
            });
        }
        out.ready.truncate_from = io.truncate_from.take();
        std::mem::swap(&mut out.ready.entries, &mut io.entries);
        out.ready.hard_state = io.hard_state.take();
        std::mem::swap(&mut out.ready.committed, &mut io.committed);
        if out.is_empty() && io.callbacks.is_empty() && io.vote_waiters.is_empty() {
            return false;
        }
        if let Some(last) = out.ready.entries.last() {
            io.handed = Some(last.index);
        }
        // Appended, not taken: the emptied vectors keep their capacity.
        let inner = &mut *io;
        inner.flushing.append(&mut inner.callbacks);
        inner.voting.append(&mut inner.vote_waiters);
        drop(io);
        self.out = true;
        true
    }

    fn advance(&mut self, _persisted: Persisted, _log: &mut LogView<'_>) {
        self.out = false;
        let (flushing, voting) = {
            let mut io = lock(&self.io);
            (
                std::mem::take(&mut io.flushing),
                std::mem::take(&mut io.voting),
            )
        };
        let (mut flushing, mut voting) = (flushing, voting);
        self.executor.enter(|| {
            for callback in flushing.drain(..) {
                callback.io_completed(Ok(()));
            }
            for waiter in voting.drain(..) {
                let _ = waiter.send(());
            }
        });
        // The emptied vectors go back, keeping their capacity, unless the
        // callbacks queued new ones meanwhile.
        {
            let mut io = lock(&self.io);
            if io.flushing.is_empty() {
                io.flushing = flushing;
            }
            if io.voting.is_empty() {
                io.voting = voting;
            }
        }
        self.pump();
    }

    fn term(&self) -> u64 {
        self.metrics(|metrics| metrics.current_term).unwrap_or(0)
    }

    fn leads(&self) -> bool {
        self.metrics(|metrics| metrics.state == ServerState::Leader)
            .unwrap_or(false)
    }

    fn received(&self) -> Option<u64> {
        lock(&self.io)
            .log
            .last_key_value()
            .and_then(|(index, _)| index.checked_add(1))
    }

    fn committed(&self) -> Option<u64> {
        self.metrics(|metrics| metrics.local_committed.map(|committed| committed.index))
            .flatten()
            .and_then(|index| index.checked_add(1))
    }

    fn transfer_leadership(
        &mut self,
        to: NodeId,
        _log: &mut LogView<'_>,
    ) -> Result<(), TransferRefused> {
        let leader = self
            .metrics(|metrics| metrics.current_leader)
            .flatten()
            .and_then(|leader| NodeId::try_from(leader).ok());
        if !self.leads() {
            return Err(TransferRefused::NotLeader(NotLeader { leader }));
        }
        let voter = self
            .metrics(|metrics| {
                metrics
                    .membership_config
                    .membership()
                    .voter_ids()
                    .any(|id| id == u64::from(to))
            })
            .unwrap_or(false);
        if !voter || leader == Some(to) {
            return Err(TransferRefused::Invalid);
        }
        let Some(raft) = self.raft.clone() else {
            return Err(TransferRefused::NotLeader(NotLeader { leader: None }));
        };
        self.executor.enter(|| {
            drop(self.executor.spawn(async move {
                let _ = raft.trigger().transfer_leader(u64::from(to)).await;
            }));
        });
        self.pump();
        Ok(())
    }
}

impl<const PRE_VOTE: bool, const BATCH: u64> crate::process::Wire
    for OpenRaftCore<PRE_VOTE, BATCH>
{
    fn encode_into(message: &Message, out: &mut Vec<u8>) -> bool {
        crate::openraft_wire::encode_into(message, out)
    }

    fn decode(bytes: &[u8]) -> Option<Message> {
        crate::openraft_wire::decode(bytes)
    }

    /// OpenRaft's RPCs are its own types behind `Arc`s; the lent message
    /// is stepped as a clone of those `Arc`s. An append is decoded into the
    /// slot's own request once no clone of it is left, its entries and
    /// command buffers kept ([`crate::openraft_wire::decode_into`]); what
    /// OpenRaft still forces is listed there (C5 v3).
    type Decoder = Option<Message>;

    fn decoder() -> Self::Decoder {
        None
    }

    fn decode_lent<'a>(decoder: &'a mut Self::Decoder, bytes: &[u8]) -> Option<&'a mut Message> {
        crate::openraft_wire::decode_into(decoder, bytes).then_some(())?;
        decoder.as_mut()
    }

    fn appended(message: &Message) -> Option<(u64, Vec<(u64, u64)>)> {
        append_entries(message)
    }

    fn acknowledged(message: &Message) -> Option<(u64, u64)> {
        append_ack(message)
    }

    /// An append's last index is its last entry's, or its previous
    /// entry's when it is empty, as a harness index (OpenRaft's plus one);
    /// an answer accepts what [`append_ack`] reads from it.
    fn kind(message: &Message) -> crate::process::Kind {
        use crate::process::Kind;
        match message {
            Message::Request {
                request: Request::Append(rpc),
                ..
            } => Kind::Append {
                entries: u64::try_from(rpc.entries.len()).unwrap_or(u64::MAX),
                last: rpc
                    .entries
                    .last()
                    .map(|entry| entry.log_id)
                    .or(rpc.prev_log_id)
                    .map_or(0, |id| id.index.saturating_add(1)),
            },
            Message::Response {
                request: Request::Append(rpc),
                response: Some(Response::Append(response)),
                ..
            } => match from_append_answer(rpc, response) {
                Ok(Ok(None)) => Kind::Accepted { index: 0 },
                Ok(Ok(Some(id))) => id
                    .index
                    .checked_add(1)
                    .map_or(Kind::Other, |index| Kind::Accepted { index }),
                Ok(Err(_)) => Kind::Rejected,
                Err(_) => Kind::Other,
            },
            _ => Kind::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each run seed seeds each node's executor, and so OpenRaft's
    /// election timeout draws, differently; outside a run the seed is
    /// the node's alone, as before.
    #[test]
    fn the_run_seed_reseeds_each_node() {
        let base: Vec<u64> = (0..5_u32).map(seed_of).collect();
        assert_eq!(
            base,
            (0..5_u32)
                .map(|id| crate::executor::splitmix64(u64::from(id) ^ 0x0000_43C5))
                .collect::<Vec<_>>()
        );
        let one: Vec<u64> = {
            let _seed = karyos_sim::harness::core::RunSeed::set(1);
            (0..5_u32).map(seed_of).collect()
        };
        let two: Vec<u64> = {
            let _seed = karyos_sim::harness::core::RunSeed::set(2);
            (0..5_u32).map(seed_of).collect()
        };
        assert_ne!(one, base);
        assert_ne!(one, two);
    }

    fn append_rpc(term: u64, prev: Option<(u64, u64)>, entries: &[(u64, &[u8])]) -> Request {
        Request::Append(Arc::new(AppendEntriesRequest {
            vote: OVote {
                leader_id: openraft::impls::leader_id_std::LeaderId { term, voted_for: 1 },
                committed: true,
            },
            prev_log_id: prev.map(|(term, index)| log_id(term, index)),
            entries: entries
                .iter()
                .map(|(index, payload)| OEntry {
                    log_id: log_id(term, *index),
                    payload: if payload.is_empty() {
                        EntryPayload::Blank
                    } else {
                        EntryPayload::Normal(Command(payload.to_vec()))
                    },
                })
                .collect(),
            leader_commit: None,
        }))
    }

    fn answer(request: Request, response: AppendAnswer) -> Message {
        Message::Response {
            id: 1,
            incarnation: 1,
            request,
            response: Some(Response::Append(Arc::new(response))),
        }
    }

    fn append_with_terms(
        vote_term: u64,
        prev: Option<(u64, u64)>,
        entries: &[(u64, u64)],
    ) -> (Request, Arc<AppendEntriesRequest<C>>) {
        let rpc = Arc::new(AppendEntriesRequest {
            vote: OVote {
                leader_id: openraft::impls::leader_id_std::LeaderId {
                    term: vote_term,
                    voted_for: 1,
                },
                committed: true,
            },
            prev_log_id: prev.map(|(t, i)| log_id(t, i)),
            entries: entries
                .iter()
                .map(|(t, i)| OEntry {
                    log_id: log_id(*t, *i),
                    payload: EntryPayload::Blank,
                })
                .collect(),
            leader_commit: None,
        });
        (Request::Append(Arc::clone(&rpc)), rpc)
    }

    fn assert_full_ack_rejected(req: &Request, rpc: &AppendEntriesRequest<C>) {
        use crate::process::{Kind, Wire as _};

        let last = rpc.last_log_id();
        assert!(matches!(
            from_append_answer(rpc, &AppendAnswer::Success),
            Err(RPCError::Unreachable(_))
        ));
        assert!(matches!(
            from_append_answer(rpc, &AppendAnswer::Partial(last)),
            Err(RPCError::Unreachable(_))
        ));
        assert_eq!(to_append_answer(rpc, Ok(last)), None);
        for ans in [AppendAnswer::Success, AppendAnswer::Partial(last)] {
            let msg = answer(req.clone(), ans);
            assert_eq!(append_ack(&msg), None);
            assert_eq!(OpenRaft::kind(&msg), Kind::Other);
        }
    }

    /// The oracle's reading of OpenRaft's appends (karyos#691): harness
    /// indices are OpenRaft's plus one, payload bytes are the commands',
    /// and each answer acknowledges exactly what it covers.
    #[test]
    fn appends_and_their_answers_are_read_in_harness_indices() {
        let rpc = append_rpc(3, Some((2, 4)), &[(5, &[7; 100]), (6, &[]), (7, &[7; 10])]);
        let request = Message::Request {
            id: 1,
            incarnation: 1,
            request: rpc.clone(),
        };
        assert_eq!(
            append_entries(&request),
            Some((3, vec![(6, 100), (7, 0), (8, 10)]))
        );
        assert_eq!(
            append_ack(&answer(rpc.clone(), AppendAnswer::Success)),
            Some((3, 8))
        );
        assert_eq!(
            append_ack(&answer(
                rpc.clone(),
                AppendAnswer::Partial(Some(log_id(3, 5)))
            )),
            Some((3, 6))
        );
        assert_eq!(
            append_ack(&answer(rpc.clone(), AppendAnswer::Conflict)),
            None
        );
        // An empty append acknowledges its previous entry, OpenRaft's 0
        // being the harness's 1; with none, nothing.
        let heartbeat = append_rpc(3, Some((1, 0)), &[]);
        assert_eq!(
            append_ack(&answer(heartbeat, AppendAnswer::Success)),
            Some((3, 1))
        );
        let empty = append_rpc(3, None, &[]);
        assert_eq!(append_ack(&answer(empty, AppendAnswer::Success)), None);
        assert_eq!(append_ack(&request), None);
    }

    /// A run's diagnosis reads each message's kind from the message
    /// (karyos#1359), in harness indices: an append's last index is its
    /// last entry's, an empty one's its previous entry's or 0; an answer
    /// accepts what `append_ack` reads, or rejects; a vote is neither.
    #[test]
    fn every_message_has_its_kind() {
        use crate::process::{Kind, Wire as _};
        let sent = |request: Request| Message::Request {
            id: 1,
            incarnation: 1,
            request,
        };
        let rpc = append_rpc(3, Some((2, 4)), &[(5, &[7; 10]), (6, &[])]);
        assert_eq!(
            OpenRaft::kind(&sent(rpc.clone())),
            Kind::Append {
                entries: 2,
                last: 7,
            }
        );
        let heartbeat = append_rpc(3, Some((2, 4)), &[]);
        assert_eq!(
            OpenRaft::kind(&sent(heartbeat)),
            Kind::Append {
                entries: 0,
                last: 5,
            }
        );
        let empty = append_rpc(3, None, &[]);
        assert_eq!(
            OpenRaft::kind(&sent(empty.clone())),
            Kind::Append {
                entries: 0,
                last: 0,
            }
        );
        assert_eq!(
            OpenRaft::kind(&answer(rpc.clone(), AppendAnswer::Success)),
            Kind::Accepted { index: 7 }
        );
        assert_eq!(
            OpenRaft::kind(&answer(
                rpc.clone(),
                AppendAnswer::Partial(Some(log_id(3, 5)))
            )),
            Kind::Accepted { index: 6 }
        );
        // Accepted, with nothing matched to name.
        assert_eq!(
            OpenRaft::kind(&answer(empty, AppendAnswer::Success)),
            Kind::Accepted { index: 0 }
        );
        assert_eq!(
            OpenRaft::kind(&answer(rpc.clone(), AppendAnswer::Conflict)),
            Kind::Rejected
        );
        assert_eq!(OpenRaft::kind(&sent(vote_request_of(3))), Kind::Other);
        // An answer OpenRaft failed is no answer to an append.
        let failed = Message::Response {
            id: 1,
            incarnation: 1,
            request: rpc,
            response: None,
        };
        assert_eq!(OpenRaft::kind(&failed), Kind::Other);
    }

    /// The regression of the karyos#959 review: after a restart the RPC
    /// numbers start again, so an answer to an earlier incarnation's
    /// request can carry the number of a new one. It is refused, as is an
    /// answer from another peer; only the request sent, from its peer,
    /// is answered.
    fn vote_request_of(term: u64) -> Request {
        Request::Vote(Arc::new(VoteRequest::new(
            OVote {
                leader_id: openraft::impls::leader_id_std::LeaderId { term, voted_for: 0 },
                committed: false,
            },
            None,
        )))
    }

    #[test]
    fn an_answer_is_accepted_only_for_the_request_sent_to_that_peer() {
        let sent = vote_request_of(2);
        let (answer, _receiver) = oneshot::channel();
        let waiting = Waiting {
            target: 2,
            request: sent.clone(),
            answer,
        };
        let (before, now) = (7, 8);
        // The same number, an earlier incarnation's request: dropped.
        assert!(!answers(&waiting, now, 2, now, &vote_request_of(1)));
        // Another peer's: dropped.
        assert!(!answers(&waiting, now, 1, now, &sent));
        assert!(answers(&waiting, now, 2, now, &sent));
        // Decoded in another process: the same content answers.
        assert!(answers(&waiting, now, 2, now, &vote_request_of(2)));
        // The P1 of the karyos#959 review: after a restart the node sends a
        // byte-identical request under the same number; the answer made
        // for the earlier incarnation is dropped all the same.
        assert!(!answers(&waiting, now, 2, before, &vote_request_of(2)));
    }

    /// OpenRaft's refusal of a write names the leader to send it to, or
    /// none (karyos#1363): a leader whose quorum lease is not valid
    /// forwards to no one, and so does a leader id the harness cannot
    /// hold.
    #[test]
    fn a_refused_write_names_the_leader_openraft_names() {
        use openraft::error::{ForwardReason, ForwardToLeader};

        let lease = ForwardToLeader::<C>::empty().with_reason(ForwardReason::LeaseExpired);
        assert_eq!(lease.leader_id, None);
        assert_eq!(
            refused_by(&ClientWriteError::ForwardToLeader(lease)),
            NotLeader { leader: None }
        );
        let elsewhere = ForwardToLeader::<C>::new(2, EmptyNode {});
        assert_eq!(
            refused_by(&ClientWriteError::ForwardToLeader(elsewhere.clone())),
            NotLeader { leader: Some(2) }
        );
        assert_eq!(
            refused_by(&ClientWriteError::LogEntryDiscarded(elsewhere)),
            NotLeader { leader: Some(2) }
        );
        let beyond = ForwardToLeader::<C>::new(u64::MAX, EmptyNode {});
        assert_eq!(
            refused_by(&ClientWriteError::ForwardToLeader(beyond)),
            NotLeader { leader: None }
        );
    }

    /// A write's entry is the one that holds its command's buffer
    /// (karyos#1363): another write's entry is not, even with the same
    /// bytes, and neither is a blank entry. An empty command is given a
    /// buffer, so two empty commands are told apart as any two are.
    #[test]
    fn an_entry_is_a_writes_own_only_when_it_holds_its_buffer() {
        let entry = |payload| OEntry {
            log_id: log_id(1, 1),
            payload,
        };
        let mut command = b"command".to_vec();
        let before = command.as_ptr();
        let buffer = own_buffer(&mut command);
        // A command that owns a buffer keeps it.
        assert_eq!(buffer, (before, 7));
        let twin = entry(EntryPayload::Normal(Command(b"command".to_vec())));
        let own = entry(EntryPayload::Normal(Command(command)));
        assert!(carries(&own, buffer));
        assert!(!carries(&twin, buffer));
        assert!(!carries(&entry(EntryPayload::Blank), buffer));
        // A shorter view of the same buffer is another command.
        assert!(!carries(&own, (buffer.0, buffer.1 - 1)));

        let (mut first, mut second) = (Vec::<u8>::new(), Vec::<u8>::new());
        // Without a buffer of their own the two read at one address.
        assert_eq!(first.as_ptr(), second.as_ptr());
        let (first_buffer, second_buffer) = (own_buffer(&mut first), own_buffer(&mut second));
        assert_ne!(first_buffer.0, second_buffer.0);
        assert!(first.is_empty() && second.is_empty());
        let (first, second) = (
            entry(EntryPayload::Normal(Command(first))),
            entry(EntryPayload::Normal(Command(second))),
        );
        assert!(carries(&first, first_buffer));
        assert!(carries(&second, second_buffer));
        assert!(!carries(&first, second_buffer));
        assert!(!carries(&second, first_buffer));
        // Nor is an empty command that was given none, or a blank entry.
        let bare = entry(EntryPayload::Normal(Command(Vec::new())));
        assert!(!carries(&bare, first_buffer));
        assert!(!carries(&entry(EntryPayload::Blank), first_buffer));
    }

    #[test]
    fn every_recovery_draws_a_new_incarnation() {
        let draws: BTreeSet<u64> = (0..1000).map(|_| next_incarnation()).collect();
        assert_eq!(draws.len(), 1000);
    }

    #[test]
    fn append_answer_mapping_covers_every_follower_and_leader_case() {
        use openraft::error::{Fatal, RaftError};
        use openraft::raft::ConflictHint;

        let rpc = match append_rpc(3, Some((2, 4)), &[(5, &[1]), (6, &[2])]) {
            Request::Append(rpc) => rpc,
            _ => panic!("not an append"),
        };
        let from_zero = match append_rpc(3, None, &[(0, &[1]), (1, &[2])]) {
            Request::Append(rpc) => rpc,
            _ => panic!("not an append"),
        };
        let empty = match append_rpc(3, None, &[]) {
            Request::Append(rpc) => rpc,
            _ => panic!("not an append"),
        };
        let prev = Some(log_id(2, 4));
        let mid = Some(log_id(3, 5));
        let last = Some(log_id(3, 6));
        let higher = OVote {
            leader_id: openraft::impls::leader_id_std::LeaderId {
                term: 9,
                voted_for: 2,
            },
            committed: false,
        };

        // Follower: full ack, empty append with no prev, prefix ack, empty
        // prefix on a genuine prev_log_id = None request, conflict with hint,
        // mismatched conflict id, higher vote, and fatal.
        assert_eq!(
            to_append_answer(&rpc, Ok(last)),
            Some(AppendAnswer::Success)
        );
        assert_eq!(
            to_append_answer(&empty, Ok(None)),
            Some(AppendAnswer::Success)
        );
        assert_eq!(
            to_append_answer(&rpc, Ok(mid)),
            Some(AppendAnswer::Partial(mid))
        );
        assert_eq!(
            to_append_answer(&rpc, Ok(prev)),
            Some(AppendAnswer::Partial(prev))
        );
        assert_eq!(
            to_append_answer(&from_zero, Ok(None)),
            Some(AppendAnswer::Partial(None))
        );
        assert_eq!(
            to_append_answer(&from_zero, Ok(Some(log_id(3, 0)))),
            Some(AppendAnswer::Partial(Some(log_id(3, 0))))
        );
        let hint = ConflictHint::new(vec![log_id(2, 3)]);
        assert_eq!(
            to_append_answer(
                &rpc,
                Err(AppendError::Conflict {
                    log_id: log_id(2, 4),
                    hint: Some(hint),
                })
            ),
            Some(AppendAnswer::Conflict)
        );
        assert_eq!(
            to_append_answer(
                &rpc,
                Err(AppendError::Conflict {
                    log_id: log_id(2, 99),
                    hint: None,
                })
            ),
            None
        );
        assert_eq!(
            to_append_answer(
                &empty,
                Err(AppendError::Conflict {
                    log_id: log_id(2, 4),
                    hint: None,
                })
            ),
            None
        );
        assert_eq!(
            to_append_answer(&rpc, Err(AppendError::HigherVote(higher))),
            Some(AppendAnswer::HigherVote(higher))
        );
        let fatal: Result<AppendResult<C>, RaftError<C>> = Err(RaftError::Fatal(Fatal::Stopped));
        assert_eq!(fatal.ok().and_then(|r| to_append_answer(&rpc, r)), None);

        // Leader: Success, in-range Partial, legitimate prev None Partial,
        // out-of-range Partial, Conflict with/without prev, HigherVote.
        assert_eq!(
            from_append_answer(&rpc, &AppendAnswer::Success).unwrap(),
            Ok(last)
        );
        assert_eq!(
            from_append_answer(&empty, &AppendAnswer::Success).unwrap(),
            Ok(None)
        );
        for in_range in [prev, mid, last] {
            assert_eq!(
                from_append_answer(&rpc, &AppendAnswer::Partial(in_range)).unwrap(),
                Ok(in_range)
            );
        }
        for in_range in [None, Some(log_id(3, 0)), Some(log_id(3, 1))] {
            assert_eq!(
                from_append_answer(&from_zero, &AppendAnswer::Partial(in_range)).unwrap(),
                Ok(in_range)
            );
        }
        for out_of_range in [None, Some(log_id(2, 3)), Some(log_id(3, 7))] {
            assert!(matches!(
                from_append_answer(&rpc, &AppendAnswer::Partial(out_of_range)),
                Err(RPCError::Unreachable(_))
            ));
        }
        assert!(matches!(
            from_append_answer(&empty, &AppendAnswer::Partial(Some(log_id(1, 0)))),
            Err(RPCError::Unreachable(_))
        ));
        assert_eq!(
            from_append_answer(&rpc, &AppendAnswer::Conflict).unwrap(),
            Err(AppendError::Conflict {
                log_id: log_id(2, 4),
                hint: None,
            })
        );
        assert!(matches!(
            from_append_answer(&from_zero, &AppendAnswer::Conflict),
            Err(RPCError::Unreachable(_))
        ));
        assert_eq!(
            from_append_answer(&rpc, &AppendAnswer::HigherVote(higher)).unwrap(),
            Err(AppendError::HigherVote(higher))
        );
    }

    #[test]
    fn malformed_partial_prefixes_are_rejected_across_leader_follower_and_helpers() {
        use crate::process::{Kind, Wire as _};

        let unwrap_append = |req: Request| match req {
            Request::Append(rpc) => rpc,
            _ => panic!("not an append"),
        };

        // Main request: prev (2, 4), entries (3, 5), (3, 6).
        let req = append_rpc(3, Some((2, 4)), &[(5, &[1]), (6, &[2])]);
        let rpc = unwrap_append(req.clone());

        // Prev-only heartbeat: prev (2, 4), entries [].
        let heartbeat_req = append_rpc(3, Some((2, 4)), &[]);
        let heartbeat = unwrap_append(heartbeat_req.clone());

        // Legitimate prev None request: prev None, entries (3, 0), (3, 1).
        let from_zero_req = append_rpc(3, None, &[(0, &[1]), (1, &[2])]);
        let from_zero = unwrap_append(from_zero_req.clone());

        // Empty heartbeat: prev None, entries [].
        let empty_req = append_rpc(3, None, &[]);
        let empty = unwrap_append(empty_req.clone());

        // Malformed Partial acks for prev (2, 4), entries (3, 5), (3, 6):
        // - (2, 99): term 2 <= 3, index 99 not in request
        // - (3, 0): term 3 <= 3, index 0 before prev
        // - (2, 5): in-range index 5 with wrong term/leader
        // - (2, 6): in-range index 6 with wrong term/leader
        // - (4, 5): in-range index 5 with higher term/leader
        // - (3, 4): prev index with wrong term/leader
        // - None: prev is Some((2, 4)), so empty prefix None is ineligible
        for bad in [
            Some(log_id(2, 99)),
            Some(log_id(3, 0)),
            Some(log_id(2, 5)),
            Some(log_id(2, 6)),
            Some(log_id(4, 5)),
            Some(log_id(3, 4)),
            None,
        ] {
            assert!(
                matches!(
                    from_append_answer(&rpc, &AppendAnswer::Partial(bad)),
                    Err(RPCError::Unreachable(_))
                ),
                "leader must reject malformed partial {bad:?}"
            );
            assert_eq!(
                to_append_answer(&rpc, Ok(bad)),
                None,
                "follower must reject malformed partial {bad:?}"
            );
            let msg = answer(req.clone(), AppendAnswer::Partial(bad));
            assert_eq!(
                append_ack(&msg),
                None,
                "append_ack must ignore malformed partial {bad:?}"
            );
            assert_eq!(
                OpenRaft::kind(&msg),
                Kind::Other,
                "kind must not count malformed partial {bad:?} as Accepted"
            );
        }

        // Valid controls for prev (2, 4), entries (3, 5), (3, 6).
        for (matched, expected_index) in [
            (Some(log_id(2, 4)), 5),
            (Some(log_id(3, 5)), 6),
            (Some(log_id(3, 6)), 7),
        ] {
            assert_eq!(
                from_append_answer(&rpc, &AppendAnswer::Partial(matched)).unwrap(),
                Ok(matched)
            );
            let msg = answer(req.clone(), AppendAnswer::Partial(matched));
            assert_eq!(append_ack(&msg), Some((3, expected_index)));
            assert_eq!(
                OpenRaft::kind(&msg),
                Kind::Accepted {
                    index: expected_index
                }
            );
        }

        // Prev-only heartbeat: valid prev (2, 4) vs invalid partials.
        assert_eq!(
            from_append_answer(&heartbeat, &AppendAnswer::Partial(Some(log_id(2, 4)))).unwrap(),
            Ok(Some(log_id(2, 4)))
        );
        assert_eq!(
            append_ack(&answer(
                heartbeat_req.clone(),
                AppendAnswer::Partial(Some(log_id(2, 4)))
            )),
            Some((3, 5))
        );
        assert_eq!(
            OpenRaft::kind(&answer(
                heartbeat_req.clone(),
                AppendAnswer::Partial(Some(log_id(2, 4)))
            )),
            Kind::Accepted { index: 5 }
        );
        for bad in [
            None,
            Some(log_id(2, 3)),
            Some(log_id(2, 5)),
            Some(log_id(3, 4)),
        ] {
            assert!(
                matches!(
                    from_append_answer(&heartbeat, &AppendAnswer::Partial(bad)),
                    Err(RPCError::Unreachable(_))
                ),
                "leader must reject heartbeat partial {bad:?}"
            );
            assert_eq!(
                to_append_answer(&heartbeat, Ok(bad)),
                None,
                "follower must reject heartbeat partial {bad:?}"
            );
            let msg = answer(heartbeat_req.clone(), AppendAnswer::Partial(bad));
            assert_eq!(append_ack(&msg), None);
            assert_eq!(OpenRaft::kind(&msg), Kind::Other);
        }

        // Legitimate prev None request: None, (3, 0), (3, 1) valid; wrong term/index rejected.
        assert_eq!(
            append_ack(&answer(from_zero_req.clone(), AppendAnswer::Partial(None))),
            None
        );
        assert_eq!(
            OpenRaft::kind(&answer(from_zero_req.clone(), AppendAnswer::Partial(None))),
            Kind::Accepted { index: 0 }
        );
        assert_eq!(
            append_ack(&answer(
                from_zero_req.clone(),
                AppendAnswer::Partial(Some(log_id(3, 0)))
            )),
            Some((3, 1))
        );
        assert_eq!(
            OpenRaft::kind(&answer(
                from_zero_req.clone(),
                AppendAnswer::Partial(Some(log_id(3, 0)))
            )),
            Kind::Accepted { index: 1 }
        );
        for bad in [Some(log_id(2, 0)), Some(log_id(3, 2))] {
            assert!(matches!(
                from_append_answer(&from_zero, &AppendAnswer::Partial(bad)),
                Err(RPCError::Unreachable(_))
            ));
            assert_eq!(to_append_answer(&from_zero, Ok(bad)), None);
            let msg = answer(from_zero_req.clone(), AppendAnswer::Partial(bad));
            assert_eq!(append_ack(&msg), None);
            assert_eq!(OpenRaft::kind(&msg), Kind::Other);
        }

        // Malformed request prefixes with holes or term regressions.
        let hole_after_prev_req = append_rpc(3, Some((2, 4)), &[(6, &[1])]);
        let hole_after_prev = unwrap_append(hole_after_prev_req.clone());
        assert!(matches!(
            from_append_answer(&hole_after_prev, &AppendAnswer::Partial(Some(log_id(3, 6)))),
            Err(RPCError::Unreachable(_))
        ));
        assert_eq!(
            append_ack(&answer(
                hole_after_prev_req,
                AppendAnswer::Partial(Some(log_id(3, 6)))
            )),
            None
        );

        let hole_mid_req = append_rpc(3, Some((2, 4)), &[(5, &[1]), (7, &[2])]);
        let hole_mid = unwrap_append(hole_mid_req.clone());
        assert_eq!(
            from_append_answer(&hole_mid, &AppendAnswer::Partial(Some(log_id(3, 5)))).unwrap(),
            Ok(Some(log_id(3, 5)))
        );
        for bad in [Some(log_id(3, 6)), Some(log_id(3, 7))] {
            assert!(matches!(
                from_append_answer(&hole_mid, &AppendAnswer::Partial(bad)),
                Err(RPCError::Unreachable(_))
            ));
            assert_eq!(to_append_answer(&hole_mid, Ok(bad)), None);
            let msg = answer(hole_mid_req.clone(), AppendAnswer::Partial(bad));
            assert_eq!(append_ack(&msg), None);
            assert_eq!(OpenRaft::kind(&msg), Kind::Other);
        }

        let hole_from_zero_req = append_rpc(3, None, &[(1, &[1])]);
        let hole_from_zero = unwrap_append(hole_from_zero_req.clone());
        assert!(matches!(
            from_append_answer(&hole_from_zero, &AppendAnswer::Partial(Some(log_id(3, 1)))),
            Err(RPCError::Unreachable(_))
        ));
        assert_eq!(
            append_ack(&answer(
                hole_from_zero_req,
                AppendAnswer::Partial(Some(log_id(3, 1)))
            )),
            None
        );

        // Rejected by the vote cap (prev term 3 exceeds vote term 2).
        let prev_above_vote_req = append_rpc(2, Some((3, 4)), &[(5, &[1])]);
        let prev_above_vote = unwrap_append(prev_above_vote_req.clone());
        assert!(matches!(
            from_append_answer(&prev_above_vote, &AppendAnswer::Partial(Some(log_id(2, 5)))),
            Err(RPCError::Unreachable(_))
        ));
        assert_eq!(
            append_ack(&answer(
                prev_above_vote_req,
                AppendAnswer::Partial(Some(log_id(2, 5)))
            )),
            None
        );

        // Independent monotonic leader guard: all terms are within vote term 3
        // with contiguous indices 4..=6, but entry (2, 6) regresses below (3, 5).
        let (term_regression_req, term_regression) =
            append_with_terms(3, Some((2, 4)), &[(3, 5), (2, 6)]);
        assert_eq!(term_regression.last_log_id(), Some(log_id(2, 6)));
        assert_full_ack_rejected(&term_regression_req, &term_regression);
        for (matched, harness_idx) in [(Some(log_id(2, 4)), 5), (Some(log_id(3, 5)), 6)] {
            assert_eq!(
                from_append_answer(&term_regression, &AppendAnswer::Partial(matched)).unwrap(),
                Ok(matched)
            );
            assert_eq!(
                to_append_answer(&term_regression, Ok(matched)),
                Some(AppendAnswer::Partial(matched))
            );
            let msg = answer(term_regression_req.clone(), AppendAnswer::Partial(matched));
            assert_eq!(append_ack(&msg), Some((3, harness_idx)));
            assert_eq!(OpenRaft::kind(&msg), Kind::Accepted { index: harness_idx });
        }

        // Conflict without prev_log_id must not be counted as Rejected by kind.
        assert_eq!(
            OpenRaft::kind(&answer(empty_req, AppendAnswer::Conflict)),
            Kind::Other
        );
        assert_eq!(to_append_answer(&empty, Ok(Some(log_id(1, 0)))), None);
    }

    #[test]
    fn malformed_full_acks_and_higher_entry_terms_are_rejected() {
        use crate::process::{Kind, Wire as _};

        // Repeated prev ID at end: prev=(3,4), entries=[(3,5),(3,4)].
        let (rep_prev_req, rep_prev) = append_with_terms(3, Some((3, 4)), &[(3, 5), (3, 4)]);
        assert_eq!(rep_prev.last_log_id(), Some(log_id(3, 4)));
        assert_full_ack_rejected(&rep_prev_req, &rep_prev);
        // Legitimate 1-entry partial prefix (3,5) != last_log_id() remains accepted.
        let p5 = Some(log_id(3, 5));
        assert_eq!(
            from_append_answer(&rep_prev, &AppendAnswer::Partial(p5)).unwrap(),
            Ok(p5)
        );
        assert_eq!(
            to_append_answer(&rep_prev, Ok(p5)),
            Some(AppendAnswer::Partial(p5))
        );
        assert_eq!(
            append_ack(&answer(rep_prev_req.clone(), AppendAnswer::Partial(p5))),
            Some((3, 6))
        );
        assert_eq!(
            OpenRaft::kind(&answer(rep_prev_req, AppendAnswer::Partial(p5))),
            Kind::Accepted { index: 6 }
        );

        // Repeated intermediate ID at end: prev=(3,4), entries=[(3,5),(3,6),(3,5)].
        let (rep_mid_req, rep_mid) = append_with_terms(3, Some((3, 4)), &[(3, 5), (3, 6), (3, 5)]);
        assert_eq!(rep_mid.last_log_id(), Some(log_id(3, 5)));
        assert_full_ack_rejected(&rep_mid_req, &rep_mid);
        // Legitimate partial prefixes (3,4) and (3,6) remain accepted.
        for (matched, harness_idx) in [(Some(log_id(3, 4)), 5), (Some(log_id(3, 6)), 7)] {
            assert_eq!(
                from_append_answer(&rep_mid, &AppendAnswer::Partial(matched)).unwrap(),
                Ok(matched)
            );
            assert_eq!(
                to_append_answer(&rep_mid, Ok(matched)),
                Some(AppendAnswer::Partial(matched))
            );
            let msg = answer(rep_mid_req.clone(), AppendAnswer::Partial(matched));
            assert_eq!(append_ack(&msg), Some((3, harness_idx)));
            assert_eq!(OpenRaft::kind(&msg), Kind::Accepted { index: harness_idx });
        }

        // Repeated consecutive entry ID at end: prev=(3,4), entries=[(3,5),(3,5)].
        let (rep_adj_req, rep_adj) = append_with_terms(3, Some((3, 4)), &[(3, 5), (3, 5)]);
        assert_full_ack_rejected(&rep_adj_req, &rep_adj);

        // Log leader term higher than sending vote cannot be accepted as progress.
        let (hi_hb_req, hi_hb) = append_with_terms(2, Some((3, 4)), &[]);
        assert_full_ack_rejected(&hi_hb_req, &hi_hb);

        let (hi_entry_req, hi_entry) = append_with_terms(2, Some((2, 4)), &[(3, 5)]);
        assert_full_ack_rejected(&hi_entry_req, &hi_entry);
        // 0-entry prefix prev=(2,4) has term <= vote term 2 and remains accepted.
        let p4 = Some(log_id(2, 4));
        assert_eq!(
            from_append_answer(&hi_entry, &AppendAnswer::Partial(p4)).unwrap(),
            Ok(p4)
        );
        assert_eq!(
            to_append_answer(&hi_entry, Ok(p4)),
            Some(AppendAnswer::Partial(p4))
        );

        let (hi_zero_req, hi_zero) = append_with_terms(2, None, &[(3, 0)]);
        assert_full_ack_rejected(&hi_zero_req, &hi_zero);
        assert_eq!(
            from_append_answer(&hi_zero, &AppendAnswer::Partial(None)).unwrap(),
            Ok(None)
        );
        assert_eq!(
            to_append_answer(&hi_zero, Ok(None)),
            Some(AppendAnswer::Partial(None))
        );
        assert_eq!(
            OpenRaft::kind(&answer(hi_zero_req, AppendAnswer::Partial(None))),
            Kind::Accepted { index: 0 }
        );

        let (hi_tail_req, hi_tail) = append_with_terms(2, Some((2, 4)), &[(2, 5), (3, 6)]);
        assert_full_ack_rejected(&hi_tail_req, &hi_tail);
        assert_eq!(
            from_append_answer(&hi_tail, &AppendAnswer::Partial(Some(log_id(2, 5)))).unwrap(),
            Ok(Some(log_id(2, 5)))
        );

        // Index overflow boundary: prev at u64::MAX cannot advance to 0; zero-entry stays overflow-safe.
        let (ovf_req, ovf) = append_with_terms(3, Some((3, u64::MAX)), &[(3, 0)]);
        assert_full_ack_rejected(&ovf_req, &ovf);
        let (max_hb_req, max_hb) = append_with_terms(3, Some((3, u64::MAX)), &[]);
        assert_eq!(
            from_append_answer(&max_hb, &AppendAnswer::Success).unwrap(),
            Ok(Some(log_id(3, u64::MAX)))
        );
        assert_eq!(
            append_ack(&answer(max_hb_req.clone(), AppendAnswer::Success)),
            None
        );
        assert_eq!(
            OpenRaft::kind(&answer(max_hb_req, AppendAnswer::Success)),
            Kind::Other
        );
    }

    #[test]
    fn stream_append_keeps_one_in_flight_and_ends_on_partial_or_rejection() {
        let make_rpc =
            |prev: Option<(u64, u64)>, entries: &[(u64, &[u8])]| match append_rpc(3, prev, entries)
            {
                Request::Append(rpc) => (*rpc).clone(),
                _ => panic!("not an append"),
            };

        // Case 1: one in flight at a time, and a partial ack ends the stream.
        let executor = Executor::new(1);
        let io = Arc::new(Mutex::new(Io::default()));
        let mut client = Client {
            io: Arc::clone(&io),
            target: 1,
        };
        let rpcs = vec![
            make_rpc(Some((2, 4)), &[(5, &[1])]),
            make_rpc(Some((3, 5)), &[(6, &[2]), (7, &[3])]),
            make_rpc(Some((3, 7)), &[(8, &[4])]),
        ];
        let results = Arc::new(Mutex::new(Vec::new()));
        let out = Arc::clone(&results);
        let handle = executor.spawn(async move {
            let mut stream = client
                .stream_append(
                    futures_util::stream::iter(rpcs),
                    RPCOption::new(RPC_TIMEOUT),
                )
                .await
                .unwrap();
            while let Some(item) = stream.next().await {
                lock(&out).push(item.unwrap());
            }
        });
        let _ = executor.pump(64);
        assert_eq!(lock(&io).outbox.len(), 1, "only one append in flight");
        let (_, msg1) = lock(&io).outbox.remove(0);
        let Message::Request { id: id1, .. } = msg1 else {
            panic!("expected request");
        };
        let w1 = lock(&io).waiting.remove(&id1).unwrap();
        let _ = w1
            .answer
            .send(Some(Response::Append(Arc::new(AppendAnswer::Success))));
        let _ = executor.pump(64);
        assert_eq!(
            lock(&io).outbox.len(),
            1,
            "second append leaves after first ack"
        );
        let (_, msg2) = lock(&io).outbox.remove(0);
        let Message::Request { id: id2, .. } = msg2 else {
            panic!("expected request");
        };
        let w2 = lock(&io).waiting.remove(&id2).unwrap();
        let _ = w2
            .answer
            .send(Some(Response::Append(Arc::new(AppendAnswer::Partial(
                Some(log_id(3, 6)),
            )))));
        let _ = executor.pump(64);
        assert!(
            lock(&io).outbox.is_empty(),
            "third append never sent after partial ack"
        );
        assert_eq!(
            *lock(&results),
            vec![Ok(Some(log_id(3, 5))), Ok(Some(log_id(3, 6)))]
        );
        drop(handle);

        // Case 2: a rejection (Conflict) ends the stream without sending the next request.
        let executor = Executor::new(2);
        let io = Arc::new(Mutex::new(Io::default()));
        let mut client = Client {
            io: Arc::clone(&io),
            target: 1,
        };
        let rpcs = vec![
            make_rpc(Some((2, 4)), &[(5, &[1])]),
            make_rpc(Some((3, 5)), &[(6, &[2])]),
        ];
        let results = Arc::new(Mutex::new(Vec::new()));
        let out = Arc::clone(&results);
        let _handle = executor.spawn(async move {
            let mut stream = client
                .stream_append(
                    futures_util::stream::iter(rpcs),
                    RPCOption::new(RPC_TIMEOUT),
                )
                .await
                .unwrap();
            while let Some(item) = stream.next().await {
                lock(&out).push(item.unwrap());
            }
        });
        let _ = executor.pump(64);
        assert_eq!(lock(&io).outbox.len(), 1);
        let (_, msg1) = lock(&io).outbox.remove(0);
        let Message::Request { id: id1, .. } = msg1 else {
            panic!("expected request");
        };
        let w1 = lock(&io).waiting.remove(&id1).unwrap();
        let _ = w1
            .answer
            .send(Some(Response::Append(Arc::new(AppendAnswer::Conflict))));
        let _ = executor.pump(64);
        assert!(
            lock(&io).outbox.is_empty(),
            "second append never sent after conflict"
        );
        assert_eq!(
            *lock(&results),
            vec![Err(AppendError::Conflict {
                log_id: log_id(2, 4),
                hint: None,
            })]
        );

        // Case 3: a malformed Partial surfaces as Unreachable at the stream
        // boundary, ends the stream without sending the next request, and
        // leaks no Ok result.
        let executor = Executor::new(3);
        let io = Arc::new(Mutex::new(Io::default()));
        let mut client = Client {
            io: Arc::clone(&io),
            target: 1,
        };
        let rpcs = vec![
            make_rpc(Some((2, 4)), &[(5, &[1])]),
            make_rpc(Some((3, 5)), &[(6, &[2])]),
        ];
        let results = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(Mutex::new(false));
        let out = Arc::clone(&results);
        let finished = Arc::clone(&done);
        let _handle = executor.spawn(async move {
            let mut stream = client
                .stream_append(
                    futures_util::stream::iter(rpcs),
                    RPCOption::new(RPC_TIMEOUT),
                )
                .await
                .unwrap();
            while let Some(item) = stream.next().await {
                lock(&out).push(item);
            }
            *lock(&finished) = true;
        });
        let _ = executor.pump(64);
        assert_eq!(lock(&io).outbox.len(), 1);
        let (_, msg1) = lock(&io).outbox.remove(0);
        let Message::Request { id: id1, .. } = msg1 else {
            panic!("expected request");
        };
        let w1 = lock(&io).waiting.remove(&id1).unwrap();
        let _ = w1
            .answer
            .send(Some(Response::Append(Arc::new(AppendAnswer::Partial(
                Some(log_id(2, 99)),
            )))));
        let _ = executor.pump(64);
        assert!(
            lock(&io).outbox.is_empty(),
            "second append never sent after malformed partial"
        );
        assert!(*lock(&done), "stream ended after malformed partial");
        let observed = lock(&results);
        assert_eq!(observed.len(), 1);
        assert!(
            matches!(observed.first(), Some(Err(RPCError::Unreachable(_)))),
            "expected Unreachable at stream boundary, got {observed:?}"
        );
    }

    #[test]
    fn client_call_returns_within_max_of_hard_ttl_and_rpc_timeout() {
        for (hard_ttl_ms, expected_ms) in [(5u64, 30u64), (45u64, 45u64)] {
            let executor = Executor::new(1);
            let io = Arc::new(Mutex::new(Io::default()));
            let client = Client {
                io: Arc::clone(&io),
                target: 1,
            };
            let done_at = Arc::new(Mutex::new(None));
            let slot = Arc::clone(&done_at);
            let exec = executor.clone();
            let _handle = executor.spawn(async move {
                let option = RPCOption::new(std::time::Duration::from_millis(hard_ttl_ms));
                let res = client.call(vote_request_of(1), &option).await;
                assert!(matches!(res, Err(RPCError::Unreachable(_))));
                *lock(&slot) = Some(exec.now());
            });
            let _ = executor.pump(64);
            executor.advance_to(expected_ms - 1);
            let _ = executor.pump(64);
            assert_eq!(
                *lock(&done_at),
                None,
                "returned early for ttl {hard_ttl_ms}"
            );
            executor.advance_to(expected_ms);
            let _ = executor.pump(64);
            assert_eq!(*lock(&done_at), Some(expected_ms));
        }
    }

    #[test]
    fn leadership_transfer_crosses_openraft_wire_with_authorising_vote() {
        use std::path::Path;

        use karyos_cluster::RaftLog;
        use karyos_sim::disk::SimDisk;
        use karyos_sim::harness::core::drive;
        use karyos_sim::harness::workloads;

        let peers: Vec<NodeId> = vec![0, 1, 2];
        let mut logs: Vec<RaftLog<SimDisk>> = peers
            .iter()
            .map(|_| {
                RaftLog::create(
                    SimDisk::new(),
                    Path::new("log"),
                    workloads::geometry().unwrap(),
                    1,
                )
                .unwrap()
            })
            .collect();
        let mut cores: Vec<OpenRaft> = peers
            .iter()
            .zip(&mut logs)
            .map(|(id, log)| OpenRaft::recover(*id, &peers, &mut LogView::new(log)))
            .collect();

        let mut now = 0u64;
        let mut saw_transfer_rpc = false;
        let mut saw_transfer_vote = false;
        let step_all = |cores: &mut [OpenRaft],
                        logs: &mut [RaftLog<SimDisk>],
                        now: &mut u64,
                        saw_transfer_rpc: &mut bool,
                        saw_transfer_vote: &mut bool| {
            *now += 1;
            let mut queue: Vec<(NodeId, NodeId, Message)> = Vec::new();
            for id in 0..3u32 {
                let idx = usize::try_from(id).unwrap();
                cores[idx].tick(*now, &mut LogView::new(&mut logs[idx]));
                drive(
                    &mut cores[idx],
                    &mut logs[idx],
                    &mut |to, message, _| queue.push((id, to, message)),
                    &mut |_, _| {},
                    &mut |_| {},
                )
                .unwrap();
            }
            while !queue.is_empty() {
                let batch = std::mem::take(&mut queue);
                for (from, to, message) in batch {
                    let bytes = crate::openraft_wire::encode(&message).expect("wire encode");
                    let decoded = crate::openraft_wire::decode(&bytes).expect("wire decode");
                    assert_eq!(decoded, message);
                    if let Message::Request { request, .. } = &decoded {
                        match request {
                            Request::TransferLeader(_) => *saw_transfer_rpc = true,
                            Request::Vote(rpc) if rpc.leadership_transfer_from.is_some() => {
                                *saw_transfer_vote = true;
                            }
                            _ => {}
                        }
                    }
                    let idx = usize::try_from(to).unwrap();
                    cores[idx].step(from, decoded, &mut LogView::new(&mut logs[idx]));
                    drive(
                        &mut cores[idx],
                        &mut logs[idx],
                        &mut |next, out, _| queue.push((to, next, out)),
                        &mut |_, _| {},
                        &mut |_| {},
                    )
                    .unwrap();
                }
            }
        };

        for _ in 0..100 {
            step_all(
                &mut cores,
                &mut logs,
                &mut now,
                &mut saw_transfer_rpc,
                &mut saw_transfer_vote,
            );
        }
        let leader = (0..3u32)
            .find(|id| cores[usize::try_from(*id).unwrap()].leads())
            .expect("a leader elected");
        let target = (0..3u32).find(|id| *id != leader).unwrap();
        let leader_idx = usize::try_from(leader).unwrap();
        cores[leader_idx]
            .transfer_leadership(target, &mut LogView::new(&mut logs[leader_idx]))
            .unwrap();
        for _ in 0..150 {
            step_all(
                &mut cores,
                &mut logs,
                &mut now,
                &mut saw_transfer_rpc,
                &mut saw_transfer_vote,
            );
            if cores[usize::try_from(target).unwrap()].leads() {
                break;
            }
        }
        assert!(saw_transfer_rpc, "TransferLeader RPC crossed the wire");
        assert!(
            saw_transfer_vote,
            "transfer Vote with leadership_transfer_from crossed the wire"
        );
        assert!(
            cores[usize::try_from(target).unwrap()].leads(),
            "target {target} became leader"
        );
        for core in &cores {
            assert_eq!(core.overruns(), 0);
        }
    }
}
