// SPDX-License-Identifier: Apache-2.0

//! The shipped Cluster node (C6, quantstratum/karyos#681): a consensus core
//! behind [`ConsensusCore`] over C4's log on its own disk, driven with
//! persist then send ([`crate::driver::drive`]), feeding its committed entries to a
//! [`ServiceContainer`], whose C7a session table deduplicates. It was the
//! simulator's `DeliveryServer` (C10, karyos#686); the simulator now runs
//! this node behind its harness wrapper, so the delivery path's tests run
//! the shipped node. It is transport neutral and clock injected: its
//! caller sends what it puts in the outbox, feeds it what arrives, and
//! ticks it (a process and socket host is not part of C6).
//!
//! - **Proposing.** The node proposes through [`Propose`], which
//!   [`Proposer`] implements for any [`ConsensusCore`]. The node that took
//!   a request answers it when the entry it proposed for it applies: the
//!   one at the index the core names after the proposal
//!   ([`ConsensusCore::received`]), of the same term, with the request's
//!   client, epoch and sequence (decision E2, karyos#1722). Another
//!   entry at that index makes the outcome [`Answer::Unknown`]. An entry
//!   of an earlier leader answers nobody here.
//! - **Refused when applied** (ADR-0122, decisions 3 and 6). A request the
//!   container refuses as it applies is answered [`Answer::Refused`], and
//!   a registration [`Delivery::RegisterRefused`]. The refusal is about
//!   that one log entry: another entry of the same request may still
//!   apply, and is answered on its own.
//! - **Leader following** (decision D4). A follower that a client sends
//!   to forwards the message to the leader its core names, once, with
//!   the client's identity, epoch and sequence unchanged; the leader's
//!   answer comes back through it ([`Delivery::Forward`],
//!   [`Delivery::Relay`]). With no leader known, the client gets
//!   [`Delivery::NotLeader`] and tries again later.
//! - **Unknown outcomes** (decision D5). A server whose core stops
//!   leading, or moves to another term, answers every request it took
//!   [`Answer::Unknown`]: the entry may still commit. A [`TimedNode`] does
//!   so before anything more applies, and says it of a registration too
//!   ([`Delivery::RegisterUnknown`]), one held for the session bounds
//!   included.
//! - **What a leader takes while it is behind** (ADR-0152 section 5). A
//!   [`TimedNode`] that leads answers [`Delivery::Backpressure`] past its
//!   [`BacklogLimits`], and when its core has no room, also through a
//!   follower. Its own entries take no place in those limits, and still
//!   need room in the core's queue ([`crate::backlog`]).
//! - **A stopped container** ([`ClusterNode::halted`]). A leader whose
//!   container stopped answers every request still pending [`Answer::Unknown`],
//!   once, and proposes nothing more, a change of membership included: a
//!   client's message gets [`Delivery::NotLeader`] with no leader. A
//!   registration it had proposed gets no answer, as when a leader stops
//!   leading. A follower still forwards. The core gives its leadership up and
//!   stands for election no more, if it can
//!   ([`ConsensusCore::withdraw`]; karyos#1748).
//! - **Timers and configuration** (decision D6). A leader proposes a
//!   [`Envelope::TimerFired`] for every scheduled timer due at its clock
//!   that it has not proposed in its leadership; a new leadership proposes
//!   them all again, and a firing that applies twice delivers once. A
//!   core's own configuration entries, which
//!   [`ClusterNode::with_configurations`] recognises, reach the service
//!   as configuration changes when they apply. An operator's
//!   [`Delivery::Change`] goes to the core.
//! - **Session bounds** (karyos#927). A leader proposes its container's
//!   session bounds once per leadership while the log it applied carries
//!   none ([`ServiceContainer::propose_bounds`]), so the bounds are a log
//!   entry a restarted server reads back.
//! - **Restart.** [`ClusterNode::restart`] reopens the log, recovers the
//!   core, and rebuilds the container from the committed entries the core
//!   hands out again.
//! - **Applying from the log** (ADR-0152 section 5). The core of a
//!   [`TimedNode`] hands out no committed entry. The node reads them from
//!   its log, after the last one its container applied, a bounded number in
//!   each call. Votes, appends and heartbeats go on during a long replay,
//!   and [`ClusterNode::behind`] says how much is left.
//! - **Clocks** (karyos#1723). A host runs a [`TimedNode`]: a monotonic
//!   clock for the elections and the local duties, and an event time for
//!   the entries ([`crate::timed`]). [`ClusterNode::tick`] takes one
//!   number for all of it, for a harness that counts steps.
//! - **Replicated guards** (karyos#683, opt in with
//!   [`ClusterNode::with_guards`]). A leader proposes the guard table's
//!   bounds once per leadership while the log carries none
//!   ([`ServiceContainer::propose_guard_bounds`]) and renews the lease on
//!   its clock ([`ServiceContainer::propose_renew`]); an operator's or an
//!   agent's guard entry goes to the core through
//!   [`ClusterNode::propose_guard`]. What the table becomes reaches the
//!   host as [`GuardChange`]s, in log order, for the agent's delivery loop
//!   ([`crate::guard_delivery::GuardDelivery`]).

#[cfg(test)]
mod timed_tests;

use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use karyos_archive::control::HoldState;
use karyos_archive::disk::Disk;
use karyos_archive::segment::Geometry;

use crate::backlog::{BacklogError, BacklogLimits, Extent, Gate, Metered, Pressure, reserved};
use crate::consensus::{TimeoutProfile, following};
use crate::custom::{
    Bounds, CoreRoom, CoreSettings, Custom, FrameRefused, Message, READ_WINDOW, REPLAY, StartError,
    free_entries,
};
use crate::dedup::{ConfigError, DedupConfig, Outcome, Request};
use crate::driver::{
    Change, ConsensusCore, Detail, DriveError, DriveFault, Limits, LogView, NodeId, ReadyBuf,
    Refused, Release, SnapshotBase, Step, drive_inner,
};
use crate::fixed::{
    LogRefused, MembershipFault, SectionFault, SectionProblem, WholeLog, check_payload,
    check_sections,
};
use crate::guards::{GUARD_SCHEMA_ID, GuardEffect, GuardEntry, GuardTable};
use crate::log::{DEFAULT_SEAL_INTERVAL_NS, HoldSource};
use crate::membership::{Membership, MembershipEntry};
use crate::outcomes::{
    Became, Destination, Kept, NoRoom, NotTaken, Pending, Route, Sink, Taker, Told, Waiter,
    length_of, longest_reply,
};
use crate::output::{Answers, Wire};
use crate::peer_codec::{PeerMessage, RegisterRefusal, ServerId};
use crate::service::{
    Applied, ApplyError, ClusteredService, ComposeError, ContainerConfig, CoreRefusal, CoreRefused,
    Envelope, NotLeader, Propose, ProposeRefused, RestoreError, ServiceContainer, ServiceSnapshot,
    SessionBounds,
};
use crate::snapshot::{
    Section, SectionKind, SectionRead, SnapshotConfig, SnapshotError, SnapshotInfo, SnapshotStore,
    section_order,
};
use crate::snapshot_stream::largest_stream;
use crate::timed::{ClockError, ClockSample, TickClock, TimedCore};
use crate::{Entry, LogError, RaftLog};

/// What a node sends: to whom, and the message.
pub type Outbox<M> = Vec<(NodeId, M)>;

/// What became of the guard table, for the host's delivery loop
/// ([`ClusterNode::with_guards`], karyos#683), in log order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardChange {
    /// The container was rebuilt (a start, a restart or a snapshot
    /// install): the table as it stands at `index` (0 before any entry).
    /// The delivery loop installs it ([`GuardDelivery::install`]); the
    /// [`GuardChange::Applied`] that follow are the entries after it.
    ///
    /// [`GuardDelivery::install`]: crate::guard_delivery::GuardDelivery::install
    Install {
        /// The index the table stands at.
        index: u64,
        /// The table.
        table: GuardTable,
    },
    /// A guard entry applied at `index`, with every change it made, in
    /// the order the host hands them to its driver.
    Applied {
        /// The entry's index.
        index: u64,
        /// Its effects.
        effects: Vec<GuardEffect>,
    },
}

/// Why [`ClusterNode::propose_guard`] proposed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum GuardProposal {
    /// The node is down, or its core does not lead or refused it: another
    /// server may take it.
    #[error(transparent)]
    NotLeader(NotLeader),
    /// The entry does not encode.
    #[error("the guard entry does not encode: {0:?}")]
    Encode(karyos_codec::CodecError),
    /// The entry is larger than any server can send to another.
    #[error("the guard entry is too large")]
    TooLarge,
}

/// The longest a committed tail waits unsealed by default, in ticks.
pub const DEFAULT_SEAL_INTERVAL: u64 = 64;

/// Why a node could not be made.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// The log's refusal to be created.
    #[error("the node's log: {0}")]
    Log(#[from] LogError),
    /// A container configuration that cannot be held.
    #[error("the node's container: {0:?}")]
    Config(ConfigError),
    /// The snapshot store's refusal to open.
    #[error("the node's snapshot store: {0}")]
    Snapshot(#[from] SnapshotError),
    /// The container's refusal to restore the snapshot the log stands on.
    #[error("the node's snapshot restore: {0}")]
    Restore(#[from] RestoreError),
    /// The core's refusal to start, of a node with two clocks.
    #[error("the node's core: {0}")]
    Core(#[from] StartError),
    /// The timeout profile's tick, of a node with two clocks.
    #[error("the node's clock: {0}")]
    Clock(#[from] ClockError),
    /// The limits of what waits to apply, of a node with two clocks.
    #[error("the node's backlog: {0}")]
    Backlog(#[from] BacklogError),
    /// Another membership than the one a node with a fixed one has.
    #[error("the node's membership: {0}")]
    Membership(#[from] MembershipFault),
    /// The snapshot's consensus section, of a node with a fixed
    /// membership.
    #[error("the consensus section of the snapshot at {index}: {problem}")]
    Section {
        /// The snapshot's index.
        index: u64,
        /// What is wrong with it.
        problem: SectionProblem,
    },
    /// The snapshot has a section of the replicated guards, which a node with
    /// a fixed membership does not run.
    #[error("the snapshot at {index} has guards, which this node does not run")]
    Guards {
        /// The snapshot's index.
        index: u64,
    },
    /// The log lost its beginning, which a node that keeps the whole log
    /// never removes.
    #[error("the log starts at {first_index} and is not whole")]
    NotWhole {
        /// Its first index.
        first_index: u64,
    },
}

/// Why a node that ran went down.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NodeFault {
    /// The log or the hard state could not be made durable, or a committed
    /// entry could not be read back.
    #[error("the node's storage failed: {0:?}")]
    Storage(DriveError),
    /// A snapshot could not be written, of a node with a fixed
    /// membership. It may be published or not: an open tells.
    #[error("the node's snapshot failed: {0}")]
    Snapshot(SnapshotError),
    /// An append carried another membership.
    #[error("the node's membership: {0}")]
    Membership(MembershipFault),
    /// The session bounds of the log, of a node with a fixed membership.
    #[error(transparent)]
    Replies(RepliesTooLong),
    /// The session bounds of the log, of a node with a fixed membership:
    /// they allow a snapshot above its limit.
    #[error(transparent)]
    LargestSnapshot(SnapshotTooLarge),
    /// The log has an entry of the replicated guards, which a node with a
    /// fixed membership does not run: its snapshots have no section for them,
    /// and its largest snapshot does not count one (ADR-0152 section 2). The
    /// entry has not applied.
    #[error("entry {index} is one of the guards, which this node does not run")]
    Guards {
        /// The entry's index.
        index: u64,
    },
    /// The core did not give back the output that the caller lent it for a
    /// call: a fault of this crate. What the output had for other servers is
    /// lost, as messages can be. The caller goes on with another output, for
    /// what the node still owes its clients.
    #[error("the core lost the output of a call")]
    Output,
}

/// The session bounds and the service's parts allow a snapshot above the
/// largest that this server is configured for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a snapshot may have {bytes:?} bytes, and the largest of this server has {most}")]
#[non_exhaustive]
pub struct SnapshotTooLarge {
    /// The longest one ([`largest_stream`]), or `None` above `u64::MAX`.
    pub bytes: Option<u64>,
    /// The configured largest snapshot.
    pub most: u64,
}

impl SnapshotTooLarge {
    /// Whether `most` holds the longest snapshot under these bounds.
    pub(crate) fn check(
        sessions: &DedupConfig,
        (parts, part_bytes): (usize, usize),
        most: u64,
    ) -> Result<(), Self> {
        match largest_stream(sessions, parts, part_bytes) {
            Some(bytes) if bytes <= most => Ok(()),
            bytes => Err(Self { bytes, most }),
        }
    }
}

/// The log's session bounds allow a reply that this server cannot pass on:
/// its largest frame would not hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a reply may have {bytes} bytes, and this server passes on at most {most}")]
pub struct RepliesTooLong {
    /// The longest reply under the bounds.
    pub bytes: usize,
    /// The longest one that fits.
    pub most: usize,
}

impl RepliesTooLong {
    /// Whether a server whose largest frame has `largest_frame` bytes passes
    /// on replies of `bytes` bytes.
    pub(crate) fn check(bytes: u32, largest_frame: usize) -> Result<(), Self> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        let most = longest_reply(largest_frame);
        if bytes > most {
            return Err(Self { bytes, most });
        }
        Ok(())
    }
}

/// A snapshot that was not taken: the service's parts do not fit their
/// capacity. The last snapshot stays, and the log stays whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SnapshotRefused {
    /// The index it was to be taken at.
    pub index: u64,
    /// Why.
    pub error: ComposeError,
    /// The bytes the parts had asked for when one was refused: the state
    /// is at least that large.
    pub asked: u64,
    /// The log's bytes since the last snapshot, then.
    since: u64,
}

/// What the last opening of the snapshot store found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SnapshotRecovery {
    /// Ids of unpublished or purged snapshots removed.
    pub removed: Vec<u64>,
    /// Published snapshots that no longer read whole: not used.
    pub damaged: Vec<SnapshotInfo>,
    /// Published snapshots with a section this build does not know: not
    /// used.
    pub unknown: Vec<SnapshotInfo>,
}

/// What [`ClusterNode::open`] reopens beside the log: the snapshot store
/// (its directory, policy and the service's parts, as
/// [`ClusterNode::with_snapshots`] takes them) and the Archive's hold.
#[derive(Default)]
pub struct Storage<'a> {
    /// The snapshot store, for a node that compacts.
    pub snapshots: Option<(&'a Path, SnapshotConfig, ServiceSnapshot)>,
    /// The Archive's hold on the log.
    pub hold: Option<Box<dyn HoldSource + Send>>,
}

/// The version of the node's consensus section: the core's last applied
/// configuration entry, empty for the bootstrap configuration
/// (karyos#711).
pub const CONSENSUS_SECTION_VERSION: u64 = 1;

impl From<ConfigError> for NodeError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

/// The messages of a Cluster node: between cores, and between clients
/// and servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery<M> {
    /// Between cores.
    Core(M),
    /// A client asks for a session.
    Register,
    /// Its session opened: the epoch its requests carry.
    Registered {
        /// The epoch.
        epoch: u64,
    },
    /// No session opened: every slot is live, the registration came out
    /// of log order, or its entry is past a coordinated stop.
    RegisterRefused,
    /// What becomes of a registration that a host's node took cannot be
    /// determined, as [`Answer::Unknown`] says of a request. The client may
    /// register again. A harness's node gives no answer then.
    RegisterUnknown,
    /// A host's leader has no room for this registration or request now.
    /// Nothing was proposed, and the client may try again. A harness's node
    /// answers [`Delivery::NotLeader`] instead.
    Backpressure(Pressure),
    /// A client's command.
    Request {
        /// Its client, epoch, sequence and lowest unanswered sequence.
        request: Request,
        /// The command.
        command: Vec<u8>,
    },
    /// The outcome of a request.
    Answer {
        /// The request.
        request: Request,
        /// What became of it.
        answer: Answer,
    },
    /// This server does not lead.
    NotLeader {
        /// The leader it knows of.
        leader: Option<NodeId>,
    },
    /// A follower passes a client's registration or request to the
    /// leader it knows of, one hop (decision D4): the leader proposes it
    /// and sends the answer back through the follower.
    Forward {
        /// The client.
        client: NodeId,
        /// Its [`Delivery::Register`] or [`Delivery::Request`].
        message: Box<Self>,
    },
    /// An operator's membership change, for the core; nothing answers
    /// it. The service sees it when the core's entry for it applies.
    Change(Change),
    /// The leader's answer to a forwarded message, for the follower to
    /// pass to the client.
    Relay {
        /// The client.
        client: NodeId,
        /// The answer.
        message: Box<Self>,
    },
    /// The leader's latest snapshot, for a follower whose next entry its
    /// log no longer holds: the follower installs it.
    Snapshot {
        /// Its base.
        base: SnapshotBase,
        /// Its sections.
        sections: Vec<SectionRead>,
    },
}

/// A request's outcome, owned, as the session table gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The command ran; its reply.
    Applied(Vec<u8>),
    /// Applied before; its retained reply.
    Retained(Vec<u8>),
    /// Applied before, its reply acknowledged and gone.
    Duplicate,
    /// The command ran; its reply did not fit.
    ReplyTooLarge,
    /// No live session holds the client and epoch.
    SessionExpired,
    /// The session's window is full.
    WindowFull,
    /// The identity applied before with another command (karyos#750).
    PayloadMismatch,
    /// The container refused the request's entry when it applied, the same
    /// on every replica (ADR-0122): that entry ran nothing. It says
    /// nothing of another entry of the same request, which may still
    /// apply.
    Refused(CoreRefusal),
    /// The request's fate cannot be determined: it may or may not have
    /// been applied (decision D5). A server gives it for the requests it
    /// took when it stops leading; a client gives it when it cannot
    /// resolve a request before its deadline. Never a guess.
    Unknown,
    /// The sequence is past the next one that the session expects, under the
    /// rules of a log that an earlier build wrote.
    OutOfOrder {
        /// The sequence the session expects.
        expected: u64,
    },
}

impl Answer {
    /// The reply bytes of an applied or retained request; empty otherwise.
    #[must_use]
    pub fn reply(&self) -> &[u8] {
        match self {
            Self::Applied(reply) | Self::Retained(reply) => reply,
            _ => &[],
        }
    }

    /// The outcome, its reply copied into a buffer of `replies` when one
    /// is free.
    pub(crate) fn of(became: Became<'_>, replies: &mut Vec<Vec<u8>>) -> Self {
        let mut copied = |reply: &[u8]| {
            let mut buffer = replies.pop().unwrap_or_default();
            buffer.clear();
            buffer.extend_from_slice(reply);
            buffer
        };
        let outcome = match became {
            Became::Applied(outcome) => outcome,
            Became::Refused(refusal) => return Self::Refused(refusal),
            Became::Unknown => return Self::Unknown,
        };
        match outcome {
            Outcome::Applied(reply) => Self::Applied(copied(reply)),
            Outcome::Retained(reply) => Self::Retained(copied(reply)),
            Outcome::Duplicate => Self::Duplicate,
            Outcome::ReplyTooLarge => Self::ReplyTooLarge,
            Outcome::SessionExpired => Self::SessionExpired,
            Outcome::WindowFull => Self::WindowFull,
            Outcome::PayloadMismatch => Self::PayloadMismatch,
            Outcome::OutOfOrder { expected } => Self::OutOfOrder { expected },
        }
    }
}

/// [`Propose`] for a [`ConsensusCore`] and its log, for one call.
pub struct Proposer<'a, 'l, C> {
    core: &'a mut C,
    log: &'a mut LogView<'l>,
}

impl<'a, 'l, C: ConsensusCore> Proposer<'a, 'l, C> {
    /// Proposing to `core`, over `log`.
    pub fn new(core: &'a mut C, log: &'a mut LogView<'l>) -> Self {
        Self { core, log }
    }
}

impl<C: ConsensusCore> Propose for Proposer<'_, '_, C> {
    fn leads(&self) -> bool {
        self.core.leads()
    }

    fn propose(&mut self, payload: Vec<u8>) -> Result<(), CoreRefused> {
        self.propose_slice(&payload)
    }

    fn propose_slice(&mut self, payload: &[u8]) -> Result<(), CoreRefused> {
        self.core
            .propose_slice(payload, self.log)
            .map_err(|refused| match refused {
                Refused::NotLeader(refused) => NotLeader::new(refused.leader.map(u64::from)).into(),
                Refused::TooLarge => CoreRefused::TooLarge,
                Refused::Backpressure(limit) => CoreRefused::Backpressure(Pressure::Core(limit)),
            })
    }
}

/// A node's snapshot store and its policy.
struct Snapshots<D: Disk + Clone> {
    store: SnapshotStore<D>,
    dir: PathBuf,
    config: SnapshotConfig,
    /// The service's parts, allocated once and reused.
    parts: ServiceSnapshot,
    recovery: SnapshotRecovery,
}

/// Opens a snapshot store, with what the opening found.
fn open_store<D: Disk + Clone>(
    (disk, dir): (D, &Path),
    geometry: Geometry,
    config: SnapshotConfig,
) -> Result<(SnapshotStore<D>, SnapshotRecovery), SnapshotError> {
    let opened = SnapshotStore::open(disk, dir, geometry, config)?;
    Ok((
        opened.store,
        SnapshotRecovery {
            removed: opened.removed,
            damaged: opened.damaged,
            unknown: opened.unknown,
        },
    ))
}

/// The Archive's hold as the log reads it: none without a source.
struct Hold<'a>(Option<&'a (dyn HoldSource + Send)>);

impl HoldSource for Hold<'_> {
    fn hold_state(&self) -> HoldState {
        self.0.map_or(HoldState::None, HoldSource::hold_state)
    }
}

/// How a node starts its core: the harness's one clock
/// ([`ConsensusCore::recover`]), or a host's two ([`TimedCore`]). It lasts
/// as long as the node, so a restart keeps it.
#[expect(
    clippy::large_enum_variant,
    reason = "a node has one, and a box would be memory that no error reports"
)]
enum Start<C> {
    Harness,
    Timed {
        settings: CoreSettings,
        recover: RecoverTimed<C>,
        /// The memory of the next start, if it is reserved.
        room: Option<CoreRoom>,
    },
}

/// [`TimedCore::recover_timed`].
type RecoverTimed<C> = fn(
    NodeId,
    &[NodeId],
    &CoreSettings,
    Option<CoreRoom>,
    &mut LogView<'_>,
) -> Result<C, StartError>;

impl<C: ConsensusCore> Start<C> {
    fn recover(
        &mut self,
        id: NodeId,
        peers: &[NodeId],
        log: &mut LogView<'_>,
    ) -> Result<C, StartError> {
        match self {
            Self::Harness => Ok(C::recover(id, peers, log)),
            Self::Timed {
                settings,
                recover,
                room,
            } => recover(id, peers, settings, room.take(), log),
        }
    }

    /// Whether the node reads what it applies from its log, a bounded part
    /// in each call (ADR-0152 section 5). A harness's node applies what its
    /// core hands out, all of it.
    const fn applies_from_log(&self) -> bool {
        matches!(self, Self::Timed { .. })
    }

    /// The seal interval of the node's clock.
    const fn seal_interval(&self) -> u64 {
        match self {
            Self::Harness => DEFAULT_SEAL_INTERVAL,
            Self::Timed { .. } => DEFAULT_SEAL_INTERVAL_NS,
        }
    }
}

/// The most entries that one call of a host's node applies. The rest wait
/// in the log for the next call, so a long replay holds up no heartbeat.
const APPLY_ENTRIES: u64 = 1_024;

/// The most bytes of frames that one call of a host's node reads to apply.
/// The first entry is read whatever its length, so an apply always goes on.
const APPLY_BYTES: u64 = 1 << 20;

/// The most entries read at once.
const APPLY_RUN: u64 = REPLAY as u64;

/// What one call has read to apply.
#[derive(Debug, Default)]
struct ApplyBudget {
    entries: u64,
    bytes: u64,
}

impl ApplyBudget {
    /// Takes the entry whose frame has `span` bytes, if it is the call's
    /// first or fits what is left.
    fn take(&mut self, span: u64) -> bool {
        let bytes = self.bytes.saturating_add(span);
        let fits = self.entries == 0 || (self.entries < APPLY_ENTRIES && bytes <= APPLY_BYTES);
        if fits {
            self.entries += 1;
            self.bytes = bytes;
        }
        fits
    }
}

/// A Cluster node: a core over C4's log in its own directory on its own
/// disk, and a service container.
///
/// Under a harness it applies in a call all that its core hands out, so a
/// call that finds more committed entries than 64 Readys hold (4,096 under
/// [`Limits::W2`]) stops it with [`DriveError::WorkBudget`]. A
/// [`TimedNode`] has no such limit: it applies from its log, a bounded part
/// in each call.
pub struct ClusterNode<C: ConsensusCore, S, D: Disk + Clone> {
    id: NodeId,
    peers: Vec<NodeId>,
    geometry: Geometry,
    disk: D,
    /// The log's directory on `disk`.
    dir: PathBuf,
    /// How its core starts.
    start: Start<C>,
    /// The longest a committed tail waits unsealed, on the clock its seal
    /// duty reads.
    seal_interval: u64,
    running: Option<(C, RaftLog<D>)>,
    /// The Ready the core fills in place, reused across duties.
    ready: ReadyBuf<C::Message>,
    /// The driver's injected fault: [`DriveFault::None`] outside tests.
    fault: DriveFault,
    /// Messages the driver released before what they wait for was
    /// durable: refused, never sent (persist then send).
    early: u64,
    /// The service as it starts, for a rebuild.
    fresh: S,
    config: ContainerConfig,
    container: ServiceContainer<S>,
    /// Requests and registrations this server proposed, and who it
    /// answers, in the order of their entries: one for each entry not yet
    /// applied, so a request sent twice waits twice.
    pending: VecDeque<Waiter>,
    /// The unknown outcomes that have no room yet, and whose turn it is.
    kept: Kept,
    /// The refusals that had no room: for clients of other servers.
    unanswered: u64,
    /// Whether the core led, and its term, at the end of the last duty.
    led: Option<u64>,
    /// The timer firings this server proposed while leading, by timer
    /// and deadline; cleared when its leadership changes, so a new
    /// leader proposes every due timer again (decision D6).
    fired: BTreeSet<(u64, u64)>,
    /// Whether this server proposed the session bounds in its leadership
    /// (karyos#927); cleared when its leadership changes.
    bounds_proposed: bool,
    /// Registrations taken while leading before the session bounds
    /// applied (karyos#927): proposed once they apply. At most
    /// `held_capacity`; one more is answered `NotLeader` naming this
    /// server, so its client retries. On a loss of leadership each is
    /// answered, never dropped silently (D5).
    deferred: Vec<Taker>,
    /// The most registrations held: the session table's size by default.
    held_capacity: usize,
    /// Whether this server proposes the session bounds as a leader (a
    /// test turns it off to hold registrations deterministically).
    proposes_bounds: bool,
    /// What a host's leader takes while its container is behind, and which
    /// of its own entries wait. `None` under a harness, which has no such
    /// limits.
    gate: Option<Gate>,
    /// Whether it runs the replicated guards ([`ClusterNode::with_guards`]).
    guards: bool,
    /// Whether this server proposed the guard bounds in its leadership;
    /// cleared when its leadership changes.
    guard_bounds_proposed: bool,
    /// The guard changes the host has not taken.
    guard_changes: Vec<GuardChange>,
    /// Which of the core's own entries are configuration changes.
    configurations: fn(&[u8]) -> bool,
    /// Every entry applied since the last start: its index and kind.
    kinds: Vec<(u64, &'static str)>,
    /// Every entry applied since the last start: its index, term and the
    /// FNV-1a digest of its payload (with the records).
    identities: Vec<(u64, u64, u64)>,
    /// Every entry applied since the last start: its index and outcome.
    outcomes: Vec<(u64, Option<Answer>)>,
    /// Why the container stopped, if it did.
    halted: Option<ApplyError>,
    /// The one membership of a node that takes no other and keeps its
    /// whole log ([`crate::persistent`]). `None` for every other node.
    fixed: Option<Membership>,
    /// Why it went down, if it did.
    stopped: Option<NodeFault>,
    /// Whether its core encodes what it sends ([`crate::persistent`]). What
    /// waits for persistence then goes to `released` and not to the outbox,
    /// and a core that goes down to `downed`, since it has the output that
    /// the caller lent.
    wired: bool,
    released: Vec<(NodeId, C::Message)>,
    /// The core's messages that had no way out: no place in `released`,
    /// which does not grow, or a caller that takes no values.
    unreleased: u64,
    downed: Option<C>,
    /// The last snapshot due and not taken, of a node with a fixed
    /// membership.
    snapshot_refused: Option<SnapshotRefused>,
    /// The largest snapshot, with the number and the bytes of the service's
    /// parts, of a node that has a limit.
    snapshot_limit: Option<(u64, (usize, usize))>,
    /// Whether it records every applied entry's kind and outcome (a
    /// harness's observation; off by default: it grows without bound).
    records: bool,
    /// The committed entries of a duty, and the pool their buffers go
    /// back to.
    committed: Vec<Entry>,
    spare: Vec<Entry>,
    /// The bytes of the frames that a host's node reads to apply.
    window: Vec<u8>,
    /// Byte buffers for replies and commands: what the host gave back
    /// ([`ClusterNode::recycle`]) and the commands proposed.
    replies: Vec<Vec<u8>>,
    /// The envelope a proposal is encoded into.
    encoded: Vec<u8>,
    /// Its snapshot store, once it compacts.
    snapshots: Option<Snapshots<D>>,
    /// The snapshot its log stands on.
    base: Option<SnapshotBase>,
    /// The applied index the log bytes since the base were counted to,
    /// and those bytes.
    since: (u64, u64),
    /// The Archive's hold on the log (A2): a prefix purge never crosses
    /// it.
    hold: Option<Box<dyn HoldSource + Send>>,
    /// Purges the hold refused.
    held_purges: u64,
    /// The core's last applied configuration entry (karyos#711).
    configuration: Option<Vec<u8>>,
    /// Stops right after an installed snapshot is published (tests).
    #[cfg(feature = "test-hooks")]
    stop_after_publish: bool,
    /// The delayed apply (R-CORE-4 hook 2, the `sim-hooks` feature): the
    /// first committed index held, while held.
    #[cfg(feature = "sim-hooks")]
    apply_held_from: Option<u64>,
    /// The committed entries held, in order.
    #[cfg(feature = "sim-hooks")]
    held: std::collections::VecDeque<Entry>,
}

impl<C: ConsensusCore, S: ClusteredService + Clone, D: Disk + Clone> ClusterNode<C, S, D> {
    /// Server `id` of `peers`, with a new log in `dir` on `disk`, and
    /// `service`.
    ///
    /// # Errors
    ///
    /// [`NodeError::Log`], the log's refusal to be created, or
    /// [`NodeError::Config`], a container configuration that cannot be
    /// held.
    pub fn new(
        id: NodeId,
        peers: Vec<NodeId>,
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        config: ContainerConfig,
    ) -> Result<Self, NodeError> {
        Self::create_with(
            (id, peers),
            (disk, dir),
            geometry,
            service,
            config,
            Start::Harness,
        )
    }

    fn create_with(
        (id, peers): (NodeId, Vec<NodeId>),
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        config: ContainerConfig,
        mut start: Start<C>,
    ) -> Result<Self, NodeError> {
        let container = ServiceContainer::new(service.clone(), config)?;
        let mut log = RaftLog::create(disk.clone(), dir, geometry, 1)?;
        let core = start.recover(id, &peers, &mut LogView::new(&mut log))?;
        let mut node = Self::down(
            (id, peers),
            (disk, dir),
            geometry,
            (service, container),
            config,
            start,
        );
        node.running = Some((core, log));
        Ok(node)
    }

    /// Server `id` of `peers` over the log in `dir` on `disk` that an
    /// earlier process left, with `service`: the snapshot store and the
    /// Archive's hold of `storage` are opened as
    /// [`ClusterNode::with_snapshots`] and [`ClusterNode::with_hold`] set
    /// them, then the node starts as a restart does, from the latest
    /// snapshot its log stands on and the entries after it.
    ///
    /// # Errors
    ///
    /// [`NodeError`]: the store, the log, the container configuration or
    /// the snapshot's restore refused.
    pub fn open(
        id: NodeId,
        peers: Vec<NodeId>,
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        config: ContainerConfig,
        storage: Storage<'_>,
    ) -> Result<Self, NodeError> {
        Self::open_with(
            (id, peers),
            (disk, dir),
            geometry,
            service,
            config,
            storage,
            (Start::Harness, None),
        )
    }

    fn open_with(
        (id, peers): (NodeId, Vec<NodeId>),
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        config: ContainerConfig,
        storage: Storage<'_>,
        (start, fixed): (Start<C>, Option<Membership>),
    ) -> Result<Self, NodeError> {
        let container = ServiceContainer::new(service.clone(), config)?;
        let mut node = Self::down(
            (id, peers),
            (disk, dir),
            geometry,
            (service, container),
            config,
            start,
        );
        node.fixed = fixed;
        node.hold = storage.hold;
        if let Some((snapshots, config, parts)) = storage.snapshots {
            node = node.with_snapshots(snapshots, config, parts)?;
        }
        node.start_opened()?;
        Ok(node)
    }

    /// A node that is not running yet.
    fn down(
        (id, peers): (NodeId, Vec<NodeId>),
        (disk, dir): (D, &Path),
        geometry: Geometry,
        (service, container): (S, ServiceContainer<S>),
        config: ContainerConfig,
        start: Start<C>,
    ) -> Self {
        // A host's node gets its tables from [`Tables`].
        let sessions = u64::from(config.dedup.sessions);
        let (waiters, held) = if start.applies_from_log() {
            (0, 0)
        } else {
            let waiters = sessions.saturating_mul(u64::from(config.dedup.window));
            (waiters.min(1 << 16), sessions.min(4096))
        };
        let room = |more: u64| usize::try_from(more).unwrap_or(usize::MAX);
        Self {
            id,
            peers,
            geometry,
            disk,
            dir: dir.to_path_buf(),
            seal_interval: start.seal_interval(),
            start,
            running: None,
            container,
            fresh: service,
            config,
            pending: VecDeque::with_capacity(room(waiters)),
            kept: Kept::default(),
            unanswered: 0,
            led: None,
            fired: BTreeSet::new(),
            bounds_proposed: false,
            deferred: Vec::with_capacity(room(held)),
            held_capacity: room(sessions),
            proposes_bounds: true,
            gate: None,
            guards: false,
            guard_bounds_proposed: false,
            guard_changes: Vec::new(),
            configurations: |_| false,
            kinds: Vec::new(),
            identities: Vec::new(),
            outcomes: Vec::new(),
            halted: None,
            fixed: None,
            stopped: None,
            wired: false,
            released: Vec::new(),
            unreleased: 0,
            downed: None,
            snapshot_refused: None,
            snapshot_limit: None,
            ready: ReadyBuf::default(),
            fault: DriveFault::None,
            early: 0,
            records: false,
            committed: Vec::new(),
            spare: Vec::new(),
            window: Vec::new(),
            replies: Vec::new(),
            encoded: Vec::new(),
            snapshots: None,
            base: None,
            since: (0, 0),
            hold: None,
            held_purges: 0,
            configuration: None,
            #[cfg(feature = "test-hooks")]
            stop_after_publish: false,
            #[cfg(feature = "sim-hooks")]
            apply_held_from: None,
            #[cfg(feature = "sim-hooks")]
            held: std::collections::VecDeque::new(),
        }
    }

    /// Stops right after an installed snapshot is published, before the
    /// log stands on it, as a crash there would (the `test-hooks`
    /// feature): the node goes down until a restart.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_stop_after_publish(mut self) -> Self {
        self.stop_after_publish = true;
        self
    }

    /// Its latest snapshot and its sections, as a leader sends it to a
    /// follower its log no longer serves.
    #[must_use]
    pub fn latest_snapshot(&self) -> Option<(SnapshotBase, Vec<SectionRead>)> {
        let snapshots = self.snapshots.as_ref()?;
        let info = snapshots.store.latest()?;
        let sections = snapshots.store.read(&info).ok()?;
        Some((
            SnapshotBase {
                index: info.index,
                term: info.term,
            },
            sections,
        ))
    }

    /// Compacts its log through a snapshot store in `dir` on its disk, at
    /// `config`'s policy: a snapshot of the container (and the core's
    /// configuration) when one is due, then a prefix purge below the
    /// policy's floor, never across the Archive's hold. `parts` holds the
    /// service's parts of each snapshot, reused.
    ///
    /// # Errors
    ///
    /// [`NodeError::Snapshot`]: the store's refusal to open.
    pub fn with_snapshots(
        mut self,
        dir: &Path,
        config: SnapshotConfig,
        parts: ServiceSnapshot,
    ) -> Result<Self, NodeError> {
        let (store, recovery) = open_store((self.disk.clone(), dir), self.geometry, config)?;
        self.snapshots = Some(Snapshots {
            store,
            dir: dir.to_path_buf(),
            config,
            parts,
            recovery,
        });
        Ok(self)
    }

    /// Records every applied entry's kind and outcome
    /// ([`ClusterNode::kinds`], [`ClusterNode::outcomes`]), for a test's
    /// observation.
    #[must_use]
    pub fn with_records(mut self) -> Self {
        self.records = true;
        self
    }

    /// Takes back a message the host is done with (sent, or encoded for
    /// the wire), so its buffers serve the next one: a node that gets its
    /// answers back allocates nothing for them once warm.
    pub fn recycle(&mut self, message: Delivery<C::Message>) {
        match message {
            Delivery::Answer {
                answer: Answer::Applied(reply) | Answer::Retained(reply),
                ..
            } => self.give_buffer(reply),
            Delivery::Relay { message, .. } | Delivery::Forward { message, .. } => {
                self.recycle(*message);
            }
            _ => {}
        }
    }

    /// Reads the Archive's hold on the log from `hold` (A2's purge floor):
    /// while it holds, or cannot be read, nothing is purged.
    #[must_use]
    pub fn with_hold(mut self, hold: Box<dyn HoldSource + Send>) -> Self {
        self.hold = Some(hold);
        self
    }

    /// The snapshot its log stands on, if any.
    #[must_use]
    pub fn base(&self) -> Option<SnapshotBase> {
        self.base
    }

    /// Its snapshots, oldest first.
    #[must_use]
    pub fn snapshots(&self) -> &[SnapshotInfo] {
        self.snapshots
            .as_ref()
            .map_or(&[], |snapshots| snapshots.store.snapshots())
    }

    /// Its log's first index, while up.
    #[must_use]
    pub fn first_index(&self) -> Option<u64> {
        self.running.as_ref().map(|(_, log)| log.first_index())
    }

    /// Room in its log's index for `additional` more entries, so a run of
    /// that many grows nothing ([`RaftLog::reserve`]); without it the
    /// index grows by doubling, an allocation now and then.
    ///
    /// # Errors
    ///
    /// [`LogError::IndexFull`], or [`LogError::Poisoned`] for a node that
    /// is down.
    pub fn reserve(&mut self, additional: usize) -> Result<(), LogError> {
        match self.running.as_mut() {
            Some((_, log)) => log.reserve(additional),
            None => Err(LogError::Poisoned),
        }
    }

    /// The prefix purges the Archive's hold refused.
    #[must_use]
    pub fn held_purges(&self) -> u64 {
        self.held_purges
    }

    /// Seals a committed tail after at most `ticks` of the node's clock.
    #[must_use]
    pub fn with_seal_interval(mut self, ticks: u64) -> Self {
        self.seal_interval = ticks;
        self
    }

    /// Drives with `fault` injected, so a test shows the node refuses what
    /// a faulty driver releases early (the `test-hooks` feature).
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_drive_fault(mut self, fault: DriveFault) -> Self {
        self.fault = fault;
        self
    }

    /// The messages refused because the driver released them before what
    /// they wait for was durable: zero for a correct driver.
    #[must_use]
    pub fn early_sends(&self) -> u64 {
        self.early
    }

    /// Its disk.
    #[must_use]
    pub fn disk(&self) -> &D {
        &self.disk
    }

    /// Delivers the core's own entries that `configurations` recognises
    /// to the service as configuration changes (decision D6), so a core
    /// that writes its membership in its own format does not stop the
    /// container. Every replica recognises the same entries.
    #[must_use]
    pub fn with_configurations(mut self, configurations: fn(&[u8]) -> bool) -> Self {
        self.configurations = configurations;
        self
    }

    /// The registrations held until the session bounds apply.
    #[must_use]
    pub fn held_registrations(&self) -> usize {
        self.deferred.len()
    }

    /// Holds at most `capacity` registrations before the session bounds
    /// apply (karyos#927 review).
    #[must_use]
    pub fn with_held_registrations(mut self, capacity: usize) -> Self {
        self.held_capacity = capacity;
        self.deferred = Vec::with_capacity(capacity.min(4096));
        self
    }

    /// Never proposes the session bounds: registrations stay held, for a
    /// test of the holding itself.
    #[must_use]
    pub fn without_bounds_proposal(mut self) -> Self {
        self.proposes_bounds = false;
        self
    }

    /// Runs the replicated guards (karyos#683): as a leader it proposes
    /// the guard bounds and renews the lease, and every change of the
    /// guard table is kept for [`ClusterNode::take_guard_changes`],
    /// starting with the table as it stands now.
    #[must_use]
    pub fn with_guards(mut self) -> Self {
        self.guards = true;
        self.guard_changes = vec![self.installed()];
        self
    }

    /// The guard table as the container stands, as an install.
    fn installed(&self) -> GuardChange {
        GuardChange::Install {
            index: self.container.applied().unwrap_or(0),
            table: self.container.guards().clone(),
        }
    }

    /// The guard changes since the last call, in log order: empty unless
    /// [`ClusterNode::with_guards`]. The host drains them after every
    /// [`ClusterNode::tick`] and [`ClusterNode::deliver`], as its delivery
    /// loop needs them; until it does they accumulate, one per guard entry
    /// applied (a crash drops them, and the restart's
    /// [`GuardChange::Install`] stands in for them).
    pub fn take_guard_changes(&mut self) -> Vec<GuardChange> {
        std::mem::take(&mut self.guard_changes)
    }

    /// Proposes a guard entry (karyos#683): an operator's close, reopen or
    /// define, or a delivery loop's recovery close. The table decides it
    /// when it applies, the same on every replica.
    ///
    /// # Errors
    ///
    /// [`GuardProposal::NotLeader`] when the node is down or its core does
    /// not lead, or the core refuses it; [`GuardProposal::Encode`] for an
    /// entry its codec refuses (a value out of range): the caller's, and
    /// no other server would take it either.
    pub fn propose_guard(&mut self, entry: GuardEntry) -> Result<(), GuardProposal> {
        let payload = entry.to_vec().map_err(GuardProposal::Encode)?;
        let base = self.base;
        let Some((core, log)) = self.running.as_mut() else {
            return Err(GuardProposal::NotLeader(NotLeader::new(None)));
        };
        // Its container stopped: it proposes nothing more.
        if self.halted.is_some() && core.leads() {
            return Err(GuardProposal::NotLeader(NotLeader::new(None)));
        }
        Proposer::new(core, &mut LogView::new(log).with_base(base))
            .propose(payload)
            .map_err(|refused| match refused {
                CoreRefused::NotLeader(refused) => GuardProposal::NotLeader(refused),
                CoreRefused::Backpressure(_) => GuardProposal::NotLeader(NotLeader::new(None)),
                CoreRefused::TooLarge => GuardProposal::TooLarge,
            })
    }

    /// Holds the application of committed entries from index `from` on
    /// (R-CORE-4 hook 2, a delayed apply; the `sim-hooks` feature, for the
    /// simulation surface only): the core keeps appending, replicating
    /// and committing, and the node keeps admitting requests, but each
    /// committed entry from `from` on waits, unapplied and unanswered, in
    /// order, until [`ClusterNode::release_apply`]. A crash drops what
    /// waits, as a process's memory; the restart replays it from the log.
    /// Compaction follows the applied index, so it never covers a held
    /// entry.
    #[cfg(feature = "sim-hooks")]
    pub fn hold_apply(&mut self, from: u64) {
        self.apply_held_from = Some(from);
    }

    /// Releases a held application: what waits applies, in order, at the
    /// node's next duty (the `sim-hooks` feature).
    #[cfg(feature = "sim-hooks")]
    pub fn release_apply(&mut self) {
        self.apply_held_from = None;
    }

    /// The committed entries waiting for a held application (the
    /// `sim-hooks` feature).
    #[cfg(feature = "sim-hooks")]
    #[must_use]
    pub fn held_entries(&self) -> usize {
        self.held.len()
    }

    /// Every entry applied since the last start, with its index and its
    /// kind: `register`, `close`, `request`, `timer`, `configuration`,
    /// `bounds`, `guard` (a guard entry, karyos#683) or `core`.
    #[must_use]
    pub fn kinds(&self) -> &[(u64, &'static str)] {
        &self.kinds
    }

    /// Every entry applied since the last start, with its index, its term
    /// and the 64-bit FNV-1a digest of the payload it applied: what two
    /// replicas compare to tell they applied the same entry (with
    /// [`ClusterNode::with_records`]).
    #[must_use]
    pub fn identities(&self) -> &[(u64, u64, u64)] {
        &self.identities
    }

    /// The timer firings it proposed in its leadership and has not seen
    /// apply.
    #[must_use]
    pub fn proposed_firings(&self) -> usize {
        self.gate
            .as_ref()
            .map_or_else(|| self.fired.len(), Gate::firings)
    }

    /// A clean shutdown (karyos#1050 review): the server stops and its log
    /// closes, sealing its committed tail; its restart reopens it.
    ///
    /// # Errors
    ///
    /// The log's close error.
    pub fn shutdown(&mut self) -> Result<(), LogError> {
        let running = self.running.take();
        self.free_buffers();
        match running {
            Some((_, log)) => log.close(),
            None => Ok(()),
        }
    }

    /// Whether it is up.
    #[must_use]
    pub fn is_up(&self) -> bool {
        self.running.is_some()
    }

    /// The container.
    #[must_use]
    pub fn container(&self) -> &ServiceContainer<S> {
        &self.container
    }

    /// Every entry applied since the last start, with its index and, for
    /// a request, its outcome.
    #[must_use]
    pub fn outcomes(&self) -> &[(u64, Option<Answer>)] {
        &self.outcomes
    }

    /// The requests this server took and has not answered.
    #[must_use]
    pub fn pending_requests(&self) -> usize {
        self.pending
            .iter()
            .chain(self.kept.iter())
            .filter(|waiter| matches!(waiter.key, Pending::Request(..)))
            .count()
    }

    /// Why the container stopped, if it did.
    #[must_use]
    pub fn halted(&self) -> Option<ApplyError> {
        self.halted
    }

    /// Why it went down, if a failure or a refusal did it. A restart that
    /// works clears it.
    #[must_use]
    pub fn stopped(&self) -> Option<&NodeFault> {
        self.stopped.as_ref()
    }

    /// The last snapshot that was due and did not fit, of a node with a
    /// fixed membership, until one is taken.
    #[must_use]
    pub fn snapshot_refused(&self) -> Option<SnapshotRefused> {
        self.snapshot_refused
    }

    /// What the last opening of its snapshot store found.
    #[must_use]
    pub fn snapshot_recovery(&self) -> Option<&SnapshotRecovery> {
        self.snapshots.as_ref().map(|snapshots| &snapshots.recovery)
    }

    /// The core, while up.
    #[must_use]
    pub fn core(&self) -> Option<&C> {
        self.running.as_ref().map(|(core, _)| core)
    }

    /// Proposes `envelope` for `taker`, or forwards it once to the leader
    /// that this server knows of when `taker` is its own client. The outcome
    /// follows when the entry applies.
    fn ask(
        &mut self,
        taker: Taker,
        envelope: &Envelope<'_>,
        out: &mut dyn Sink<C::Message>,
    ) -> Result<(), NotTaken> {
        let refused = match self.propose(taker, envelope, out) {
            Err(refused) => refused,
            Ok(()) => return Ok(()),
        };
        // Forwarded once: a message that came forwarded is answered.
        if let NotTaken::NotLeader {
            leader: Some(leader),
        } = refused
            && leader != self.id
            && taker.route == Route::Direct
        {
            if !self.kept.spares(length_of(envelope), out) {
                return Err(NotTaken::Backpressure(Pressure::Output));
            }
            // One that does not go in was not taken, whatever the room said.
            return if out.forward(leader, taker, envelope) {
                Ok(())
            } else {
                Err(NotTaken::Backpressure(Pressure::Output))
            };
        }
        Err(refused)
    }

    /// As [`Self::ask`], with the refusal as an answer. For the client of
    /// another server it needs room there: without it nothing is said, as if
    /// the message had been lost, and it is counted.
    fn ask_or_answer(
        &mut self,
        taker: Taker,
        envelope: &Envelope<'_>,
        out: &mut dyn Sink<C::Message>,
    ) {
        let Err(refused) = self.ask(taker, envelope, out) else {
            return;
        };
        if !refused.is_said() {
            return;
        }
        let told = Told::NotProposed {
            why: refused,
            own: self.id,
        };
        let goes =
            taker.destination() == Destination::Clients || self.kept.spares(told.length(), out);
        if !(goes && out.answer(taker, &told, &mut self.replies)) {
            self.unanswered = self.unanswered.saturating_add(1);
        }
    }

    /// Proposes `envelope` for `taker`, as a leader.
    fn propose(
        &mut self,
        taker: Taker,
        envelope: &Envelope<'_>,
        out: &mut dyn Sink<C::Message>,
    ) -> Result<(), NotTaken> {
        let Some((core, _)) = self.running.as_ref() else {
            return Err(NotTaken::Down);
        };
        let leads = core.leads();
        // Its container stopped, so nothing it proposed would apply here:
        // no server it could name takes the message (karyos#1722).
        if self.halted.is_some() && leads {
            return Err(NotTaken::NotLeader { leader: None });
        }
        // The registrations that a host's node held were taken before this
        // message: while one of them finds no room, neither does this.
        if leads
            && self.gate.is_some()
            && self.container.bounds_logged()
            && let Some(pressure) = self.propose_held(out)
        {
            return Err(NotTaken::Backpressure(pressure));
        }
        // Each one that waits has a place, the held registrations too, and
        // the unknown outcomes without room.
        let open = self
            .pending
            .len()
            .saturating_add(self.deferred.len())
            .saturating_add(self.kept.len());
        if leads
            && self
                .gate
                .as_ref()
                .is_some_and(|gate| open >= gate.open_requests())
        {
            return Err(NotTaken::Backpressure(Pressure::OpenRequests));
        }
        // The session bounds are the first entry after the one that opened
        // the term. A registration is held for them below.
        if leads && !self.has_bounds() && !matches!(envelope, Envelope::Register { .. }) {
            return Err(NotTaken::BoundsPending);
        }
        match self.offer(envelope) {
            Ok((index, term)) => {
                if let Some(key) = Pending::of(envelope) {
                    self.wait(index, term, (key, taker), out);
                }
                Ok(())
            }
            Err(ProposeRefused::Backpressure(pressure)) if self.gate.is_some() => {
                Err(NotTaken::Backpressure(pressure))
            }
            // No registration before the cluster's session bounds have
            // applied (ADR-0087; the container's gate since karyos#1053):
            // a registration under this replica's own configuration could
            // apply under other limits on a replica with other startup
            // bounds. This host holds it, bounded, until the bounds apply;
            // past the bound it answers NotLeader naming itself, so the
            // client retries.
            Err(ProposeRefused::BoundsPending) => {
                // A host's node has given it a place above.
                if self.gate.is_some() || self.deferred.len() < self.held_capacity {
                    self.deferred.push(taker);
                    return Ok(());
                }
                Err(NotTaken::NotLeader {
                    leader: Some(self.id),
                })
            }
            // A message schema 2 refuses (a zero client or epoch, a command
            // too long) is never proposed, and neither is one that no server
            // can send to another.
            Err(ProposeRefused::Codec(_) | ProposeRefused::TooLarge) => Err(NotTaken::Malformed),
            Err(ProposeRefused::NotLeader(refused)) => Err(NotTaken::NotLeader {
                leader: refused.leader.and_then(|leader| u32::try_from(leader).ok()),
            }),
            Err(ProposeRefused::VersionInactive { required, active }) => {
                Err(NotTaken::VersionInactive { required, active })
            }
            Err(ProposeRefused::Stopping) => Err(NotTaken::Stopping),
            Err(ProposeRefused::Backpressure(_)) => Err(NotTaken::NotLeader { leader: None }),
        }
    }

    /// Whether the log of a host's leader has session bounds, applied or not.
    /// `true` where this server proposes none.
    fn has_bounds(&self) -> bool {
        self.gate.is_none()
            || !self.proposes_bounds
            || self.container.bounds_logged()
            || self.bounds_proposed
            || self
                .running
                .as_ref()
                .is_some_and(|(_, log)| log.first_bounds().is_some())
    }

    /// Proposes `envelope`, on a host's node within the room that its tail
    /// leaves: the entry's index and term.
    fn offer(&mut self, envelope: &Envelope<'_>) -> Result<(Option<u64>, u64), ProposeRefused> {
        let (base, applied) = (self.base, self.applied());
        let Some((core, log)) = self.running.as_mut() else {
            return Err(NotLeader::new(None).into());
        };
        let room = self
            .gate
            .as_ref()
            .map(|gate| gate.room(tail_of(core, log, applied)));
        let mut view = LogView::new(log).with_base(base);
        let mut proposer = Metered::new(Proposer::new(core, &mut view), room);
        self.container
            .propose_with(envelope, &mut proposer, &mut self.encoded)?;
        let frame = proposer.frame;
        if let Some(gate) = self.gate.as_mut() {
            gate.proposed(frame);
        }
        Ok((core.received(), core.term()))
    }

    /// Proposes the registrations that a host's node holds, in their order,
    /// once the session bounds have applied. Each keeps its place among the
    /// open requests. The ones that find no room now stay held, and the limit
    /// that they met is returned.
    ///
    /// They go before the firings of a tick and before any newer message, so
    /// the first room is theirs. None is held after the bounds have applied,
    /// so they hold up the others only until these few are in.
    fn propose_held(&mut self, out: &mut dyn Sink<C::Message>) -> Option<Pressure> {
        let mut met = None;
        let mut held = std::mem::take(&mut self.deferred);
        let mut done = 0;
        for &taker in &held {
            let client = taker.client;
            match self.offer(&Envelope::Register { client }) {
                Ok((index, term)) => {
                    self.wait(index, term, (Pending::Register(client), taker), out)
                }
                Err(ProposeRefused::Backpressure(pressure)) => {
                    met = Some(pressure);
                    break;
                }
                Err(_) => self.unknown(held_waiter(taker), out),
            }
            done += 1;
        }
        drop(held.drain(..done));
        self.deferred = held;
        met
    }

    /// Settles a leadership that ended in this call, or began: before
    /// anything applies, the outcome of each request that the earlier one took
    /// is unknown, the held registrations too, and the whole tail counts
    /// but the entry that opened the new term. Only on a host's node.
    fn settle(&mut self, core: &C, log: &RaftLog<D>) {
        let Some(gate) = self.gate.as_mut() else {
            return;
        };
        gate.written();
        let now = core.leads().then(|| core.term());
        if self.led == now {
            return;
        }
        // The entry that opened the term, the first of it in the log.
        let first = log
            .last_index()
            .filter(|_| now.is_some())
            .filter(|&last| log.term(last) == now)
            .map(|mut index| {
                while index > 1 && log.term(index - 1) == now {
                    index -= 1;
                }
                index
            });
        gate.lead(first);
        self.fired.clear();
        self.bounds_proposed = false;
        self.guard_bounds_proposed = false;
        for waiter in self.pending.drain(..) {
            self.kept.push(waiter);
        }
        for taker in self.deferred.drain(..) {
            self.kept.push(held_waiter(taker));
        }
        self.led = now;
    }

    /// Has `taker` wait for the entry at `index`. The waiters' indexes rise
    /// and are above what has applied, so there is at most one for each
    /// entry left to apply, and their terms never fall. A core that names
    /// another index or an earlier term is broken, and the outcome is
    /// unknown at once.
    fn wait(
        &mut self,
        index: Option<u64>,
        term: u64,
        (key, taker): (Pending, Taker),
        out: &mut dyn Sink<C::Message>,
    ) {
        let last = self.pending.back();
        let falls = last.is_some_and(|last| term < last.term);
        let above = last.map(|waiter| waiter.index).max(self.applied());
        let waiter = Waiter {
            index: index.unwrap_or(0),
            term,
            key,
            taker,
        };
        if !falls && Some(waiter.index) > above.or(Some(0)) {
            self.pending.push_back(waiter);
        } else {
            self.unknown(waiter, out);
        }
    }

    /// The outcome of `waiter` is unknown. A harness, which has room for
    /// everything, sends it at once, but for a registration: that it drops,
    /// and the client registers again. A host's node keeps both until the
    /// end of its duty ([`Self::give_up`]), so none takes the room that an
    /// entry has asked for.
    fn unknown(&mut self, waiter: Waiter, out: &mut dyn Sink<C::Message>) {
        if self.gate.is_some() {
            self.kept.push(waiter);
        } else if matches!(waiter.key, Pending::Request(..)) {
            self.kept.push(waiter);
            self.kept.hand_out(out);
        }
    }

    /// The waiter of `entry`, about to apply, taken out. Those before it,
    /// and one at its index that waits for another entry, get their
    /// unknown outcome.
    fn waiter_of(
        &mut self,
        entry: &Entry,
        key: Option<Pending>,
        out: &mut dyn Sink<C::Message>,
    ) -> Option<Waiter> {
        while let Some(waiter) = self
            .pending
            .pop_front_if(|waiter| waiter.index <= entry.index)
        {
            if waiter.index == entry.index && waiter.term == entry.term && Some(waiter.key) == key {
                return Some(waiter);
            }
            self.unknown(waiter, out);
        }
        None
    }

    /// Takes `message` from client `client`, whose answer goes by `route`.
    fn take(
        &mut self,
        route: Route,
        client: NodeId,
        message: Delivery<C::Message>,
        out: &mut dyn Sink<C::Message>,
    ) {
        let taker = Taker::harness(route, client);
        match &message {
            Delivery::Register => {
                let envelope = Envelope::Register {
                    client: u64::from(client),
                };
                self.ask_or_answer(taker, &envelope, out);
            }
            // A client speaks for itself only.
            Delivery::Request { request, command } if request.client == u64::from(client) => {
                let envelope = Envelope::Request {
                    request: *request,
                    command,
                };
                self.ask_or_answer(taker, &envelope, out);
            }
            _ => {}
        }
        // The command is in the log: its buffer serves the next message.
        if let Delivery::Request { command, .. } = message {
            self.give_buffer(command);
        }
    }

    /// A byte buffer from the node's pool, empty: what a transport decodes
    /// a client's command into, so the node takes it back once proposed
    /// and allocates nothing for it once warm.
    pub fn buffer(&mut self) -> Vec<u8> {
        let mut buffer = self.replies.pop().unwrap_or_default();
        buffer.clear();
        buffer
    }

    /// Keeps `buffer` for a later message, up to the pool's bound.
    fn give_buffer(&mut self, buffer: Vec<u8>) {
        if self.replies.len() < self.pending.capacity().max(64) {
            self.replies.push(buffer);
        }
    }

    /// A core that stopped leading, or moved to another term, cannot know
    /// what becomes of the requests it took, and neither can a node that
    /// went down: each is answered [`Answer::Unknown`] (decision D5),
    /// whether or not a duty had seen it lead. A registration is dropped; the
    /// client registers again, and a session opened meanwhile expires
    /// unused. A server whose container stopped applies none of them
    /// either and gives them up the same way, once: it takes no more.
    fn give_up(&mut self, out: &mut dyn Sink<C::Message>) {
        let now = self
            .running
            .as_ref()
            .and_then(|(core, _)| core.leads().then(|| core.term()));
        let halted = self.halted.is_some();
        let waits = |waiter: &Waiter| !halted && now == Some(waiter.term);
        // The waiters' terms never fall, so if the first and the last wait
        // on, all do: a duty of a steady leader reads two of them.
        let hosted = self.gate.is_some();
        if !(self.pending.front().is_none_or(waits) && self.pending.back().is_none_or(waits)) {
            let kept = &mut self.kept;
            self.pending.retain(|waiter| {
                let waits = waits(waiter);
                if !waits && (hosted || matches!(waiter.key, Pending::Request(..))) {
                    kept.push(*waiter);
                }
                waits
            });
        }
        if self.led != now {
            // A drive that failed has not settled it.
            if let Some(gate) = self.gate.as_mut() {
                gate.lead(None);
            }
            self.fired.clear();
            self.bounds_proposed = false;
            self.guard_bounds_proposed = false;
        }
        // A host's node took the held ones too, and says that their outcome is
        // unknown. A log without an index left has none for them either.
        let full = self
            .running
            .as_ref()
            .and_then(|(core, _)| core.received())
            .is_some_and(|last| following(last).is_none());
        if (halted || now.is_none() || full) && hosted {
            for taker in self.deferred.drain(..) {
                self.kept.push(held_waiter(taker));
            }
        }
        // No entry applies any more, so none waits for room.
        if halted || self.running.is_none() {
            self.kept.retry();
        }
        self.kept.hand_out(out);
        // A held registration is answered, never dropped silently:
        // proposing it now forwards it to the leader this core knows,
        // or answers NotLeader with that hint. A server that leads
        // again keeps it held until the bounds apply, which they never do
        // once its container stopped. A node that went down names nobody.
        if (halted || now.is_none()) && !self.deferred.is_empty() {
            for taker in std::mem::take(&mut self.deferred) {
                if self.running.is_none() {
                    let told = Told::NotProposed {
                        why: NotTaken::NotLeader { leader: None },
                        own: self.id,
                    };
                    if !out.answer(taker, &told, &mut self.replies) {
                        self.unanswered = self.unanswered.saturating_add(1);
                    }
                    continue;
                }
                let envelope = Envelope::Register {
                    client: taker.client,
                };
                self.ask_or_answer(taker, &envelope, out);
            }
        }
        self.led = now;
    }

    /// A leader proposes a firing for every scheduled timer due at
    /// `event_time` that it has not proposed in its leadership. A firing
    /// its predecessor proposed too applies once (decision D6). The lease
    /// is renewed on `now`.
    ///
    /// A host's leader proposes none of these before an entry of its own
    /// term has applied: until then its container is behind the entries it
    /// inherited, and would propose again what they already did.
    fn propose_due(&mut self, now: u64, event_time: u64) {
        let base = self.base;
        let applied = self.applied();
        let Some((core, log)) = self.running.as_mut() else {
            return;
        };
        if !core.leads() {
            if self.guards {
                self.container.forget_renewal();
            }
            return;
        }
        // A stopped container applies no firing, bounds or lease.
        if self.halted.is_some() {
            return;
        }
        if self.start.applies_from_log()
            && applied.and_then(|index| log.term(index)) != Some(core.term())
        {
            return;
        }
        // The guard bounds once per leadership while the log carries none,
        // then the lease renewed (karyos#683).
        if self.guards {
            let mut view = LogView::new(log).with_base(base);
            let mut proposer = Proposer::new(core, &mut view);
            if !self.guard_bounds_proposed
                && self.container.propose_guard_bounds(&mut proposer) == Ok(true)
            {
                self.guard_bounds_proposed = true;
            }
            if self.container.guards().bounds_logged() {
                let _ = self
                    .container
                    .propose_renew_at(&mut proposer, now, event_time);
            }
        }
        self.propose_bounds();
        let Some((core, log)) = self.running.as_mut() else {
            return;
        };
        if let Some(gate) = self.gate.as_mut() {
            let node = (core, log, base);
            Self::fire(&self.container, gate, node, &mut self.encoded, event_time);
            return;
        }
        let due: Vec<_> = self
            .container
            .due(event_time)
            .filter(|envelope| match *envelope {
                Envelope::TimerFired { timer, deadline } => {
                    !self.fired.contains(&(timer, deadline))
                }
                _ => false,
            })
            .collect();
        let mut view = LogView::new(log).with_base(base);
        for envelope in due {
            if let Envelope::TimerFired { timer, deadline } = envelope
                && let Ok(payload) = envelope.to_vec()
                && Proposer::new(core, &mut view).propose(payload).is_ok()
            {
                let _ = self.fired.insert((timer, deadline));
            }
        }
    }

    /// A leader proposes the session bounds, once per leadership while the log
    /// carries none (karyos#927). A host's leader waits for the first entry
    /// of its term to apply, as with all that it proposes itself.
    fn propose_bounds(&mut self) {
        if !self.proposes_bounds
            || self.bounds_proposed
            || self.halted.is_some()
            || self.container.bounds_logged()
        {
            return;
        }
        let (base, applied) = (self.base, self.applied());
        let Some((core, log)) = self.running.as_mut() else {
            return;
        };
        if !core.leads()
            || (self.start.applies_from_log()
                && applied.and_then(|index| log.term(index)) != Some(core.term()))
        {
            return;
        }
        let mut view = LogView::new(log).with_base(base);
        let mut proposer = Metered::new(Proposer::new(core, &mut view), None);
        if self.container.propose_bounds(&mut proposer) == Ok(true) {
            self.bounds_proposed = true;
            let frame = proposer.frame;
            if let Some(gate) = self.gate.as_mut() {
                gate.proposed(frame);
                gate.push(core.received().unwrap_or(0), frame, None);
            }
        }
    }

    /// Proposes the firings that are due on a host's leader, in their turn
    /// ([`crate::backlog`]), until the core has no room or every place for a
    /// firing is taken.
    fn fire(
        container: &ServiceContainer<S>,
        gate: &mut Gate,
        (core, log, base): (&mut C, &mut RaftLog<D>, Option<SnapshotBase>),
        encoded: &mut Vec<u8>,
        event_time: u64,
    ) {
        gate.begin(
            container
                .due(event_time)
                .filter_map(|envelope| match envelope {
                    Envelope::TimerFired { timer, deadline } => Some((timer, deadline)),
                    _ => None,
                }),
        );
        let mut view = LogView::new(log).with_base(base);
        let mut at = 0;
        while let Some((timer, deadline)) = gate.turn(at) {
            let firing = Envelope::TimerFired { timer, deadline };
            if firing.encode_into(encoded).is_ok() {
                let mut proposer = Metered::new(Proposer::new(core, &mut view), None);
                if proposer.propose_slice(encoded).is_err() {
                    break;
                }
                let frame = proposer.frame;
                gate.proposed(frame);
                gate.push(core.received().unwrap_or(0), frame, Some(timer));
            }
            at += 1;
        }
        gate.end(at);
    }

    /// Drives the core, applies what it committed, and answers what this
    /// server took.
    fn duty(&mut self, out: &mut dyn Sink<C::Message>) {
        let Some((mut core, mut log)) = self.running.take() else {
            self.free_buffers();
            self.give_up(out);
            return;
        };
        let mut committed = std::mem::take(&mut self.committed);
        let mut spare = std::mem::take(&mut self.spare);
        let mut snapshot_to = Vec::new();
        let mut ready = std::mem::take(&mut self.ready);
        let early = &mut self.early;
        let (wired, released) = (self.wired, &mut self.released);
        let unreleased = &mut self.unreleased;
        let driven = drive_inner(
            &mut core,
            &mut log,
            &mut ready,
            (None, self.base, self.fault, Detail::Lean),
            &mut |to, message, release| {
                if release.is_some_and(|release| !durable(&release)) {
                    *early = early.saturating_add(1);
                } else if !wired {
                    if !out.send(to, Delivery::Core(message)) {
                        *unreleased = unreleased.saturating_add(1);
                    }
                } else if released.len() < released.capacity() {
                    released.push((to, message));
                } else {
                    *unreleased = unreleased.saturating_add(1);
                }
            },
            &mut |entry, _| {
                let mut copy = spare.pop().unwrap_or_else(|| Entry {
                    index: 0,
                    term: 0,
                    event_time: 0,
                    payload: Vec::new(),
                });
                copy.index = entry.index;
                copy.term = entry.term;
                copy.event_time = entry.event_time;
                copy.payload.clear();
                copy.payload.extend_from_slice(&entry.payload);
                committed.push(copy);
            },
            &mut |step| {
                if let Step::SnapshotTo(to) = step {
                    snapshot_to.push(to);
                }
            },
        );
        self.ready = ready;
        // A failed persistence stops the node until a restart, as for
        // `ServerNode`; what it committed before still applies.
        let mut failed = driven.is_err();
        if let Err(error) = driven {
            self.stopped = Some(NodeFault::Storage(error));
        }
        // A host's node applies nothing more after a failure: `open` goes on
        // from what is durable. What an earlier leadership took is settled
        // first: no entry of the log answers it any more.
        if !failed {
            self.settle(&core, &log);
            self.kept.hand_out(out);
        }
        if self.start.applies_from_log()
            && !failed
            && let Err(error) =
                self.apply_from_log(&core, &mut log, &mut committed, &mut spare, out)
        {
            self.stopped = Some(NodeFault::Storage(error.into()));
            failed = true;
        }
        // A released hold (R-CORE-4 hook 2): what waited applies first, in
        // order, before what this duty committed.
        #[cfg(feature = "sim-hooks")]
        if self.apply_held_from.is_none() {
            while let Some(entry) = self.held.pop_front() {
                self.apply(&entry, out);
            }
        }
        for entry in &committed {
            // Held: it waits, behind anything already waiting.
            #[cfg(feature = "sim-hooks")]
            if self.apply_held_from.is_some_and(|from| entry.index >= from) || !self.held.is_empty()
            {
                self.held.push_back(entry.clone());
                continue;
            }
            self.apply(entry, out);
        }
        spare.append(&mut committed);
        self.committed = committed;
        self.spare = spare;
        // Another server is to lead, one that can apply (karyos#1748). A core
        // that cannot give its leadership up keeps it.
        if self.halted.is_some() {
            let _ = core.withdraw();
        }
        if !failed && self.stopped.is_none() {
            self.compact(&mut core, &mut log);
        }
        if failed || self.stopped.is_some() {
            self.put_down(core);
        } else {
            self.running = Some((core, log));
        }
        for to in snapshot_to {
            self.send_snapshot(to, out);
        }
        // The core took its own along.
        if self.running.is_none() {
            self.free_buffers();
        }
        self.give_up(out);
        // As soon as the entry that opened the term has applied, and before
        // anything that a later call brings.
        if self.gate.is_some() {
            self.propose_bounds();
        }
        debug_assert!(
            self.pending.len() <= self.unapplied(),
            "a waiter without an entry left to apply"
        );
    }

    /// The one way in which a core that a failure stopped goes down during a
    /// call: with a caller's output in it, it stays until that is out
    /// ([`TimedNode::home`]).
    fn put_down(&mut self, core: C) {
        if self.wired {
            self.downed = Some(core);
        }
    }

    /// Stops the node for `fault`, outside a drive.
    fn stop(&mut self, fault: NodeFault, out: &mut dyn Sink<C::Message>) {
        self.stopped = Some(fault);
        if let Some((core, _)) = self.running.take() {
            self.put_down(core);
        }
        self.duty(out);
    }

    /// Frees what a host's node reads, writes and applies with, once it is
    /// down, whatever entries a failure left there. [`TimedNode::restart`]
    /// reserves it again.
    fn free_buffers(&mut self) {
        if self.gate.is_some() {
            self.ready = ReadyBuf::default();
            self.committed = Vec::new();
            self.spare = Vec::new();
            self.window = Vec::new();
            self.encoded = Vec::new();
        }
    }

    /// Takes the memory of a host's node.
    fn hold(&mut self, buffers: Buffers<C::Message>) {
        self.ready = buffers.ready;
        self.committed = buffers.run;
        self.spare = buffers.spare;
        self.window = buffers.window;
        self.encoded = buffers.encoded;
    }

    /// Applies the committed entries after [`Self::applied`] that are
    /// durable here, read from the log in order, until the call's budget is
    /// spent, the container stops or an answer has no room. The cursor is the
    /// container's own, so what is left waits in the log and nothing is
    /// applied twice.
    ///
    /// # Errors
    ///
    /// The log's, for an entry that cannot be read back. Nothing at or after
    /// it has applied.
    fn apply_from_log(
        &mut self,
        core: &C,
        log: &mut RaftLog<D>,
        run: &mut Vec<Entry>,
        spare: &mut Vec<Entry>,
        out: &mut dyn Sink<C::Message>,
    ) -> Result<(), LogError> {
        let end = core.committed().min(log.durable_index()).unwrap_or(0);
        let mut budget = ApplyBudget::default();
        self.kept.retry();
        while self.halted.is_none() {
            let first = self.applied().unwrap_or(0).saturating_add(1);
            // Before the read: an entry that waits costs none.
            if first <= end && !self.may_apply(first, log.term(first), out) {
                break;
            }
            // Decided before anything is read: a read of its own would let a
            // long first entry in at every run.
            let mut next = first;
            while next <= end && next - first < APPLY_RUN {
                let span = log.frame_span(next).ok_or(LogError::OutOfRange {
                    index: next,
                    first: log.first_index(),
                    last: log.last_index(),
                })?;
                if !budget.take(span) {
                    break;
                }
                next += 1;
            }
            if next == first {
                break;
            }
            // The entries of earlier runs, for the read to reuse.
            let wanted = usize::try_from(next - first).unwrap_or(0);
            while run.len() < wanted {
                let Some(entry) = spare.pop() else { break };
                run.push(entry);
            }
            log.entries_into(first..next, u64::MAX, run, &mut self.window)?;
            let mut waits = false;
            for entry in run.iter() {
                waits = !self.may_apply(entry.index, Some(entry.term), out);
                if waits {
                    break;
                }
                self.apply(entry, out);
                if self.halted.is_some() || self.stopped.is_some() {
                    break;
                }
            }
            spare.append(run);
            if waits || self.stopped.is_some() {
                break;
            }
        }
        Ok(())
    }

    /// Whether the entry at `index` of `term` may apply: nobody waits for its
    /// answer here, or the largest one that it can have has room where it
    /// goes. Nothing of the entry has changed anything before.
    fn may_apply(&mut self, index: u64, term: Option<u64>, out: &mut dyn Sink<C::Message>) -> bool {
        let waiter = self
            .pending
            .iter()
            .find(|waiter| waiter.index >= index)
            .filter(|waiter| waiter.index == index && Some(waiter.term) == term);
        let reply = self.container.sessions().config().response_bytes;
        let reply = usize::try_from(reply).unwrap_or(usize::MAX);
        waiter.is_none_or(|waiter| self.kept.admits(waiter, reply, out))
    }

    /// Why a node with a fixed membership cannot apply `entry`, found before
    /// anything of it is installed: an entry of the guards, also one that does
    /// not decode, or session bounds that it cannot hold.
    fn refuses(&self, entry: &Entry) -> Result<(), NodeFault> {
        if self.fixed.is_none() {
            return Ok(());
        }
        let schema = karyos_codec::Envelope::read(&entry.payload).map(|read| read.schema_id);
        if schema == Ok(GUARD_SCHEMA_ID) {
            return Err(NodeFault::Guards { index: entry.index });
        }
        match SessionBounds::decode(&entry.payload) {
            Ok(bounds) if self.container.takes_bounds() => {
                self.check_replies(&bounds.config)
                    .map_err(NodeFault::Replies)?;
                self.check_snapshot(&bounds.config)
                    .map_err(NodeFault::LargestSnapshot)
            }
            _ => Ok(()),
        }
    }

    /// Whether session bounds allow only replies that a node with a fixed
    /// membership can pass on.
    fn check_replies(&self, sessions: &DedupConfig) -> Result<(), RepliesTooLong> {
        match (&self.start, self.fixed) {
            (Start::Timed { settings, .. }, Some(_)) => {
                RepliesTooLong::check(sessions.response_bytes, settings.largest_frame)
            }
            _ => Ok(()),
        }
    }

    /// Whether session bounds allow only snapshots within the limit of a node
    /// that has one.
    fn check_snapshot(&self, sessions: &DedupConfig) -> Result<(), SnapshotTooLarge> {
        match self.snapshot_limit {
            Some((most, parts)) => SnapshotTooLarge::check(sessions, parts, most),
            None => Ok(()),
        }
    }

    /// The committed entries that its container has still to apply: a host's
    /// node applies a bounded number in each call, and the host may call
    /// again at once. 0 while it is down, and once its container stopped.
    #[must_use]
    pub fn behind(&self) -> u64 {
        if self.halted.is_some() {
            return 0;
        }
        self.running
            .as_ref()
            .and_then(|(core, log)| core.committed().min(log.durable_index()))
            .map_or(0, |end| end.saturating_sub(self.applied().unwrap_or(0)))
    }

    /// The last index its container applied, or its snapshot covers.
    fn applied(&self) -> Option<u64> {
        self.container
            .applied()
            .max(self.base.map(|base| base.index))
    }

    /// The entries of its log that its container can still apply: the
    /// most it has waiters for, since each waits for one of them.
    fn unapplied(&self) -> usize {
        if self.halted.is_some() {
            return 0;
        }
        let applied = self.applied();
        self.running
            .as_ref()
            .and_then(|(_, log)| log.last_index())
            .map_or(0, |last| last.saturating_sub(applied.unwrap_or(0)))
            .try_into()
            .unwrap_or(usize::MAX)
    }

    /// Takes a snapshot of the container when the store's policy says one
    /// is due ([`SnapshotConfig::due`]: entries or log bytes applied since
    /// the base), then purges the log below [`SnapshotConfig::log_floor`]
    /// unless the Archive holds it, and tells the core.
    ///
    /// A node with a fixed membership purges nothing, and a snapshot that it
    /// cannot write stops it. One that the service's parts do not fit is
    /// reported, and tried again after another interval of the policy.
    fn compact(&mut self, core: &mut C, log: &mut RaftLog<D>) {
        let (Some(snapshots), Some(applied)) = (self.snapshots.as_mut(), self.container.applied())
        else {
            return;
        };
        let from = self.base.map_or(0, |base| base.index);
        let Some(entries) = applied.checked_sub(from) else {
            return;
        };
        // The log bytes since the base, counted once per entry.
        let (counted_to, mut bytes) = self.since;
        let start = counted_to.max(from);
        if start != counted_to {
            bytes = 0;
        }
        let held = log.first_index();
        for index in start.saturating_add(1)..=applied {
            match log.frame_span(index) {
                Some(span) => bytes = bytes.saturating_add(span),
                // Below the log's first index after an install.
                None if index < held => {}
                None => return,
            }
        }
        self.since = (applied, bytes);
        if !snapshots.config.due(entries, bytes)
            || self.snapshot_refused.is_some_and(|refused| {
                !snapshots.config.due(
                    applied.saturating_sub(refused.index),
                    bytes.saturating_sub(refused.since),
                )
            })
        {
            return;
        }
        let Some(term) = log.term(applied) else {
            return;
        };
        let composed = match self.container.snapshot(&mut snapshots.parts) {
            Ok(composed) => composed,
            Err(error) => {
                if self.fixed.is_some() {
                    self.snapshot_refused = Some(SnapshotRefused {
                        index: applied,
                        error,
                        asked: snapshots.parts.asked(),
                        since: bytes,
                    });
                }
                return;
            }
        };
        let fixed = self.fixed.map(|own| MembershipEntry(own).to_vec());
        let configuration = fixed
            .as_deref()
            .or(self.configuration.as_deref())
            .unwrap_or_default();
        let mut sections = composed.sections();
        sections.push(Section::new(
            SectionKind::Consensus,
            CONSENSUS_SECTION_VERSION,
            configuration,
        ));
        sections.sort_unstable_by_key(|section| section_order(section.kind, section.version));
        if let Err(error) = snapshots.store.write(applied, term, &sections) {
            if self.fixed.is_some() {
                self.stopped = Some(NodeFault::Snapshot(error));
            }
            return;
        }
        self.snapshot_refused = None;
        let base = SnapshotBase {
            index: applied,
            term,
        };
        self.base = Some(base);
        self.since = (applied, 0);
        if self.fixed.is_some() {
            let _ = core.compacted(base, &mut LogView::new(log).with_base(Some(base)));
            return;
        }
        // Below the oldest kept snapshot, but the allowance's bytes.
        let oldest = snapshots
            .store
            .snapshots()
            .first()
            .map_or(applied, |info| info.index);
        let first = log.first_index();
        let floor = snapshots.config.log_floor(first, oldest, |index| {
            // Where entry `index` starts, relative to the first: the
            // spans below it summed.
            (first..index).try_fold(0u64, |at, below| {
                log.frame_span(below).map(|span| at.saturating_add(span))
            })
        });
        // A2's purge floor: the Archive's hold, read right before the
        // purge, refuses it whole (C8b).
        if let Err(LogError::ArchiveHeld { .. }) =
            log.purge_prefix_under(floor, &Hold(self.hold.as_deref()))
        {
            self.held_purges = self.held_purges.saturating_add(1);
        }
        let _ = core.compacted(base, &mut LogView::new(log).with_base(Some(base)));
    }

    /// Sends `to` its latest snapshot, which its core asked for.
    /// None from a node with a fixed membership, whose log holds every
    /// entry that a follower can ask for.
    fn send_snapshot(&self, to: NodeId, out: &mut dyn Sink<C::Message>) {
        if self.fixed.is_none()
            && let Some((base, sections)) = self.latest_snapshot()
        {
            // One that does not go is a lost message: the leader sends
            // another.
            let _ = out.send(to, Delivery::Snapshot { base, sections });
        }
    }

    /// Installs a leader's snapshot at `base`: it goes to the store, a
    /// fresh container restores it, the log starts after it, and the core
    /// is told. A node without a snapshot store, or one the snapshot does
    /// not move, keeps running unchanged; a log the install fails stops
    /// the node until a restart, which recovers from what is durable.
    fn install(&mut self, base: SnapshotBase, sections: &[SectionRead]) {
        if self.snapshots.is_none()
            || self
                .container
                .applied()
                .is_some_and(|applied| applied >= base.index)
        {
            return;
        }
        let Some((mut core, mut log)) = self.running.take() else {
            return;
        };
        if self.install_into(&mut core, &mut log, base, sections) {
            self.running = Some((core, log));
        }
    }

    /// [`ClusterNode::install`] over the node's core and log: whether the
    /// node keeps running.
    fn install_into(
        &mut self,
        core: &mut C,
        log: &mut RaftLog<D>,
        base: SnapshotBase,
        sections: &[SectionRead],
    ) -> bool {
        // A log that holds the base's entry keeps the entries after it,
        // which the leader may already count (Raft's figure 13, step 6):
        // it installs nothing, and the entries apply as they commit.
        if log.term(base.index) == Some(base.term) {
            return true;
        }
        // The core's admission before anything changes, with no other call
        // to it until the install it then reports (a leader, or a commit at
        // the base, refuses).
        if core.can_install(base).is_err() {
            return true;
        }
        // The Archive's hold before anything is published: the leader asks
        // again, and the same snapshot installs once the hold clears.
        let hold = Hold(self.hold.as_deref());
        if hold.hold_state() != HoldState::None {
            return true;
        }
        // Two would leave the choice to their order, which publishing
        // changes: this node and its restart could take different ones.
        let mut consensus = sections
            .iter()
            .filter(|section| section.kind == SectionKind::Consensus);
        if consensus.nth(1).is_some() {
            return true;
        }
        let Some(container) = ServiceContainer::new(self.fresh.clone(), self.config)
            .ok()
            .and_then(|mut container| {
                container.restore(base.index, sections).ok()?;
                Some(container)
            })
        else {
            return true;
        };
        let Some(snapshots) = self.snapshots.as_mut() else {
            return true;
        };
        // Published unless an earlier attempt published it, keeping the
        // snapshot the node stands on until the install is durable.
        let published = snapshots
            .store
            .latest()
            .is_some_and(|info| info.index == base.index && info.term == base.term);
        if !published {
            let pin = self.base.and_then(|active| {
                snapshots
                    .store
                    .snapshots()
                    .iter()
                    .find(|kept| kept.index == active.index && kept.term == active.term)
                    .map(|kept| kept.id)
            });
            if publish(&mut snapshots.store, base, sections, pin).is_err() {
                return true;
            }
        }
        #[cfg(feature = "test-hooks")]
        if self.stop_after_publish {
            return false;
        }
        match log.install_under(base.index, base.term, &snapshots.store, &hold) {
            Ok(()) => {}
            // Refused whole, changing nothing: the leader asks again.
            Err(
                LogError::ArchiveHeld { .. }
                | LogError::InstallStale { .. }
                | LogError::InstallUnverified { .. },
            ) => return true,
            // The log is poisoned: down until a restart.
            Err(_) => return false,
        }
        self.container = container;
        self.configuration = consensus_section(sections);
        self.base = Some(base);
        if self.guards {
            self.guard_changes.push(self.installed());
        }
        self.since = (base.index, 0);
        // Admitted above, so never refused; were it, the core would not
        // stand on the log, and a restart recovers both from the disk.
        core.install(
            base,
            &mut LogView::new(log)
                .with_base(Some(base))
                .with_base_time(Some(self.container.sessions().log_time()))
                .with_base_configuration(self.configuration.clone()),
        )
        .is_ok()
    }

    fn apply(&mut self, entry: &Entry, out: &mut dyn Sink<C::Message>) {
        // An entry the snapshot it stands on holds: a recovered core hands
        // out the log from its first index, which a purge keeps below the
        // latest snapshot by the allowance.
        if self.halted.is_some() || self.base.is_some_and(|base| entry.index <= base.index) {
            return;
        }
        if let Err(fault) = self.refuses(entry) {
            self.stopped = Some(fault);
            return;
        }
        if let Some(gate) = self.gate.as_mut() {
            gate.applied(entry.index);
        }
        // The core's configuration, which a snapshot carries (karyos#711).
        if C::is_configuration_entry(&entry.payload) {
            self.configuration = Some(entry.payload.clone());
        }
        // A core's own configuration entry, as the service's change. One
        // that schema 2 cannot carry stays as it is, and stops the
        // container at it on every replica.
        let translated;
        let entry = if (self.configurations)(&entry.payload)
            && let Ok(payload) = Envelope::Configuration(&entry.payload).to_vec()
        {
            translated = Entry {
                payload,
                ..entry.clone()
            };
            &translated
        } else {
            entry
        };
        let kind = match Envelope::decode(&entry.payload) {
            _ if entry.payload.is_empty() => "core",
            _ if SessionBounds::decode(&entry.payload).is_ok() => "bounds",
            _ if GuardEntry::decode(&entry.payload).is_ok() => "guard",
            Ok(Envelope::Register { .. }) => "register",
            Ok(Envelope::Close { .. }) => "close",
            Ok(Envelope::Request { .. }) => "request",
            Ok(Envelope::TimerFired { timer, deadline }) => {
                let _ = self.fired.remove(&(timer, deadline));
                "timer"
            }
            Ok(Envelope::Configuration(_)) => "configuration",
            _ => "unknown",
        };
        let envelope = Envelope::decode(&entry.payload).ok();
        let key = envelope.as_ref().and_then(Pending::of);
        // The request, for the refusal of its entry: the container gives a
        // refusal alone.
        let requested = match envelope {
            Some(Envelope::Request { request, .. }) => Some(request),
            _ => None,
        };
        // An answer is built for a taker waiting here, or a record: a
        // replica that took nothing answers nothing.
        let waiting = self.waiter_of(entry, key, out);
        let answers = waiting.is_some() || self.records;
        // A registration changes no bounds.
        let bounds = self.container.sessions().config();
        let told = match self.container.apply(entry) {
            Ok(Applied::Registered(registered)) => Some(match registered {
                Ok(registered) => Told::Registered {
                    epoch: registered.epoch,
                    bounds,
                },
                Err(error) => Told::NotRegistered(error.into()),
            }),
            Ok(Applied::Answered { request, outcome }) if answers => Some(Told::Became {
                request,
                outcome: Became::Applied(outcome),
            }),
            // The entry was refused, the same on every replica: its client
            // is told so (ADR-0122, decisions 3 and 6; karyos#1722).
            Ok(Applied::CoreRefused(refusal)) if answers => match (requested, key) {
                (Some(request), _) => Some(Told::Became {
                    request,
                    outcome: Became::Refused(refusal),
                }),
                (None, Some(Pending::Register(_))) => {
                    Some(Told::NotRegistered(RegisterRefusal::PastStop))
                }
                _ => None,
            },
            Ok(Applied::Guard { index, effects, .. }) if self.guards => {
                self.guard_changes.push(GuardChange::Applied {
                    index,
                    effects: effects.to_vec(),
                });
                None
            }
            Ok(_) => None,
            Err(error) => {
                // Given up with the others, once this duty ends.
                if let Some(waiter) = waiting {
                    self.pending.push_front(waiter);
                }
                self.halted = Some(error);
                return;
            }
        };
        if self.records {
            let outcome = match told {
                Some(Told::Became { outcome, .. }) => Some(Answer::of(outcome, &mut Vec::new())),
                _ => None,
            };
            self.outcomes.push((entry.index, outcome));
            self.kinds.push((entry.index, kind));
            self.identities
                .push((entry.index, entry.term, fnv1a(&entry.payload)));
        }
        match (waiting, told) {
            (Some(waiter), Some(told)) => {
                // Its room was asked for before the entry applied. An outcome
                // that does not go in all the same is still owed.
                if out.answer(waiter.taker, &told, &mut self.replies) {
                    self.kept.answered(waiter.taker.destination());
                } else {
                    self.unknown(waiter, out);
                }
            }
            (Some(waiter), None) => self.unknown(waiter, out),
            (None, _) => {}
        }
    }

    /// Stops at once, as a crash does: the core and the open log are
    /// dropped and nothing this server took is answered. [`Self::restart`]
    /// brings it back.
    pub fn crash(&mut self) {
        // What a held apply kept waits in memory only: the restart replays
        // it from the log.
        #[cfg(feature = "sim-hooks")]
        {
            self.held.clear();
            self.apply_held_from = None;
        }
        self.running = None;
        self.free_buffers();
        self.pending.clear();
        self.deferred.clear();
        self.kept.clear();
        self.led = None;
        if let Some(gate) = self.gate.as_mut() {
            gate.lead(None);
        }
        self.guard_changes.clear();
    }

    /// Restarts on `disk` (what survived): opens the log, recovers the core
    /// and rebuilds the container from the entries it hands out again.
    pub fn restart(&mut self, disk: D) {
        self.disk = disk;
        // A node that cannot start stays down: what failed is durable, and
        // the next restart tries again.
        let _ = self.start();
    }

    /// Opens the snapshot store again, then as [`Self::start_opened`].
    fn start(&mut self) -> Result<(), NodeError> {
        if let Some(snapshots) = self.snapshots.as_mut() {
            // A store a crash cut short reopens without what it left
            // unpublished.
            (snapshots.store, snapshots.recovery) = open_store(
                (self.disk.clone(), &snapshots.dir),
                self.geometry,
                snapshots.config,
            )?;
        }
        self.start_opened()
    }

    /// The log, opened. A node with a fixed membership checks what it holds
    /// before the open writes anything.
    fn open_log(&self) -> Result<RaftLog<D>, NodeError> {
        let store = self.snapshots.as_ref().map(|snapshots| &snapshots.store);
        let disk = self.disk.clone();
        let hold = Hold(self.hold.as_deref());
        let Some(own) = self.fixed else {
            let opened = RaftLog::open_with_under(disk, &self.dir, self.geometry, store, &hold)?;
            return Ok(opened.log);
        };
        let mut whole = WholeLog::new(own);
        match RaftLog::open_admitted(disk, &self.dir, self.geometry, store, &hold, &mut whole) {
            Ok(opened) => Ok(opened.log),
            Err(error) => Err(match whole.refused {
                Some(LogRefused::Purged { first_index }) => NodeError::NotWhole { first_index },
                Some(LogRefused::Membership(fault)) => fault.into(),
                None => error.into(),
            }),
        }
    }

    /// Opens the log beside the snapshot store that is open, restores the
    /// container from the snapshot the log stands on, recovers the core and
    /// rebuilds the container from the entries it hands out again.
    fn start_opened(&mut self) -> Result<(), NodeError> {
        let mut log = self.open_log()?;
        let store = self.snapshots.as_ref().map(|snapshots| &snapshots.store);
        let mut container = ServiceContainer::new(self.fresh.clone(), self.config)?;
        // The snapshot the log stands on: the newest its commit reaches.
        // One past the commit is an install a crash cut short.
        let commit = log.hard_state().and_then(|state| state.commit);
        let newest = store.and_then(|store| {
            store
                .snapshots()
                .iter()
                .rev()
                .find(|info| commit.is_some_and(|commit| info.index <= commit))
                .map(|info| (store, *info))
        });
        // One that cannot be read back is no reason to start without it:
        // the log may no longer hold what it stands for.
        let active = match newest {
            Some((store, info)) => Some((info, store.read(&info)?)),
            None => None,
        };
        let mut base = None;
        let mut configuration = None;
        if let Some((info, sections)) = active {
            // Before the service sees any of it.
            if let Some(own) = self.fixed {
                check_sections(own, info.index, &sections).map_err(|fault| match fault {
                    SectionFault::Bad(problem) => NodeError::Section {
                        index: info.index,
                        problem,
                    },
                    SectionFault::Membership(fault) => fault.into(),
                })?;
                if sections
                    .iter()
                    .any(|section| section.kind == SectionKind::Guards)
                {
                    return Err(NodeError::Guards { index: info.index });
                }
            }
            container.restore(info.index, &sections)?;
            base = Some(SnapshotBase {
                index: info.index,
                term: info.term,
            });
            configuration = consensus_section(&sections);
        }
        let core = self.start.recover(
            self.id,
            &self.peers,
            &mut LogView::new(&mut log)
                .with_base(base)
                .with_base_time(base.map(|_| container.sessions().log_time()))
                .with_base_configuration(configuration.clone()),
        )?;
        self.base = base;
        self.since = (base.map_or(0, |base| base.index), 0);
        self.configuration = configuration;
        self.container = container;
        self.outcomes.clear();
        self.kinds.clear();
        self.identities.clear();
        self.fired.clear();
        self.bounds_proposed = false;
        self.guard_bounds_proposed = false;
        self.deferred.clear();
        if let Some(gate) = self.gate.as_mut() {
            gate.written();
            gate.lead(None);
        }
        self.halted = None;
        self.stopped = None;
        self.snapshot_refused = None;
        if self.guards {
            self.guard_changes = vec![self.installed()];
        }
        self.running = Some((core, log));
        Ok(())
    }
}

impl<C: ConsensusCore, S: ClusteredService + Clone, D: Disk + Clone> ClusterNode<C, S, D> {
    /// Time passes: the node's clock reads `now`. The core ticks, the log
    /// seals a committed tail that waited its interval, due timers and
    /// held registrations are proposed, and the node does its duty.
    ///
    /// The clock of a harness: one number, one core tick for each unit of
    /// it, and the event time of the entries. A host has two clocks, and
    /// runs a [`TimedNode`].
    pub fn tick(&mut self, now: u64, out: &mut Outbox<Delivery<C::Message>>) {
        if let Some((core, log)) = self.running.as_mut() {
            core.tick(now, &mut LogView::new(log).with_base(self.base));
        }
        self.after_ticks(now, now, out);
    }

    /// What follows the core's ticks: the local duties at `now`, the
    /// proposals at `event_time`, and the node's duty.
    fn after_ticks(&mut self, now: u64, event_time: u64, out: &mut dyn Sink<C::Message>) {
        if let Some((_, log)) = self.running.as_mut() {
            // The log's seal duty (karyos#1050 review): a committed tail
            // waits at most its seal interval unsealed. A failed seal
            // poisons the log; the next drive stops the server, and a node
            // with a fixed membership stops here, with the cause: it may
            // have nothing more to write.
            log.set_seal_interval(self.seal_interval);
            if let Err(error) = log.tick(now)
                && self.fixed.is_some()
            {
                self.stop(NodeFault::Storage(DriveError::Log(error)), out);
                return;
            }
        }
        // The registrations held for the bounds go once they apply: on a
        // host's node before the firings.
        if self.container.bounds_logged() && self.gate.is_some() {
            let _ = self.propose_held(out);
        }
        self.propose_due(now, event_time);
        if self.container.bounds_logged() && !self.deferred.is_empty() && self.gate.is_none() {
            for taker in std::mem::take(&mut self.deferred) {
                let envelope = Envelope::Register {
                    client: taker.client,
                };
                self.ask_or_answer(taker, &envelope, out);
            }
        }
        self.duty(out);
    }

    /// `message` from `from` arrives, and the node does its duty.
    pub fn deliver(
        &mut self,
        from: NodeId,
        message: Delivery<C::Message>,
        out: &mut Outbox<Delivery<C::Message>>,
    ) {
        let base = self.base;
        match message {
            Delivery::Core(message) => {
                if let Some((core, log)) = self.running.as_mut() {
                    core.step(from, message, &mut LogView::new(log).with_base(base));
                }
            }
            Delivery::Snapshot { base, sections } => self.install(base, &sections),
            Delivery::Forward { client, message } => {
                self.take(route(from, client), client, *message, out);
            }
            Delivery::Relay { client, message } => out.push((client, *message)),
            // A leader whose container stopped proposes no change either.
            Delivery::Change(change) if self.halted.is_none() => {
                if let Some((core, log)) = self.running.as_mut() {
                    let _ = core.propose_change(change, &mut LogView::new(log).with_base(base));
                }
            }
            message @ (Delivery::Register | Delivery::Request { .. }) => {
                self.take(Route::Direct, from, message, out);
            }
            _ => {}
        }
        self.duty(out);
    }
}

/// The settings of a [`TimedNode`], the same after every restart.
#[derive(Debug, Clone, Copy)]
pub struct TimedConfig {
    /// The tick, the election timeouts and the heartbeat.
    pub profile: TimeoutProfile,
    /// The core's limits, this server's own. A start refuses the ones under
    /// which an entry of the longest payload could never be sent.
    pub limits: Limits,
    /// The largest frame it sends to another server, this server's own:
    /// from [`LEAST_LARGEST_FRAME`](crate::peer_codec::LEAST_LARGEST_FRAME)
    /// to [`LARGEST_FRAME`](crate::peer_codec::LARGEST_FRAME) bytes. An
    /// append takes as many entries as fit it. It receives any legal frame.
    pub largest_frame: usize,
    /// The service container's.
    pub container: ContainerConfig,
    /// What it takes as a leader while its container is behind, this
    /// server's own ([`BacklogLimits::of`] by default).
    pub backlog: BacklogLimits,
}

/// The memory for what a host's node takes and has not answered, reserved
/// before the node touches its directory. It lasts as long as the node. And
/// the memory of its first start.
pub(crate) struct Tables {
    room: Option<CoreRoom>,
    buffers: Buffers<<Custom as ConsensusCore>::Message>,
    gate: Gate,
    pending: VecDeque<Waiter>,
    /// Every open request can have an unknown outcome without room.
    kept: Kept,
    /// Every open request can be a held registration.
    held: Vec<Taker>,
}

/// What a host's node reads, writes and applies with, beside its core: from
/// a start until it goes down.
struct Buffers<M> {
    ready: ReadyBuf<M>,
    /// The entries that it applies at once, and their buffers.
    run: Vec<Entry>,
    spare: Vec<Entry>,
    window: Vec<u8>,
    encoded: Vec<u8>,
}

/// The memory of one start.
fn start_memory<M>(limits: &Limits, voters: usize) -> Result<(CoreRoom, Buffers<M>), StartError> {
    fn room<T>(more: usize) -> Result<Vec<T>, StartError> {
        reserved(more).map_err(|_| StartError::Memory)
    }
    let bounds = Bounds::host(limits, voters).ok_or(StartError::Limits)?;
    let buffers = Buffers {
        ready: ReadyBuf::with_spare(room(bounds.ready_entries)?),
        run: room(REPLAY)?,
        spare: free_entries(REPLAY, bounds.payload)?,
        window: room(READ_WINDOW)?,
        encoded: room(bounds.payload)?,
    };
    Ok((CoreRoom::host(limits, voters)?, buffers))
}

impl Tables {
    fn of(config: &TimedConfig, voters: usize) -> Result<Self, NodeError> {
        let (room, buffers) = start_memory(&config.limits, voters)?;
        let gate = Gate::try_new(config.backlog, config.container.timers)?;
        let open = gate.open_requests();
        Ok(Self {
            room: Some(room),
            buffers,
            gate,
            pending: reserved(open)?.into(),
            kept: Kept::new(reserved(open)?.into()),
            held: reserved(open)?,
        })
    }
}

impl TimedConfig {
    const fn core(&self) -> CoreSettings {
        CoreSettings {
            profile: self.profile,
            limits: self.limits,
            largest_frame: self.largest_frame,
        }
    }
}

/// A node that a host runs on its two clocks (karyos#1723; section 4 of
/// ADR-0152, which is Proposed until it is accepted): elections,
/// heartbeats and local duties on a monotonic clock, the stamps of entries
/// on an event time, both in nanoseconds. The node is internal, as the
/// whole crate is.
///
/// It is a [`ClusterNode`] whose core started under a timeout profile, and
/// gives no way to its harness constructors, restart or tick: with those
/// the clock would be one number again.
///
/// **A directory whose event times are ticks is not supported.** A node
/// that a harness ran, or a host that gave [`ClusterNode::tick`] a count
/// of steps, stamped its entries with that count. Nothing converts such a
/// directory and nothing here finds out: its sessions would expire and its
/// timers fire at the first real time. Start from an empty one.
pub struct TimedNode<S, D: Disk + Clone> {
    node: ClusterNode<Custom, S, D>,
    clock: TickClock,
}

/// A message of a [`TimedNode`].
pub type TimedMessage = Delivery<<Custom as ConsensusCore>::Message>;

impl<S: ClusteredService + Clone, D: Disk + Clone> TimedNode<S, D> {
    /// Server `id` of `peers`, with a new log in `dir` on `disk`, as
    /// [`ClusterNode::new`]. A server that `peers` does not name joins.
    ///
    /// # Errors
    ///
    /// [`NodeError`]. A profile, a membership or limits that the core
    /// refuses are found before anything is written.
    pub fn create(
        id: NodeId,
        peers: Vec<NodeId>,
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        config: &TimedConfig,
    ) -> Result<Self, NodeError> {
        let _ = Self::check(id, &peers, config)?;
        let tables = Tables::of(config, peers.len())?;
        Self::create_in(id, peers, (disk, dir), geometry, service, (config, tables))
    }

    fn create_in(
        id: NodeId,
        peers: Vec<NodeId>,
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        (config, mut tables): (&TimedConfig, Tables),
    ) -> Result<Self, NodeError> {
        let clock = Self::check(id, &peers, config)?;
        let node = ClusterNode::create_with(
            (id, peers),
            (disk, dir),
            geometry,
            service,
            config.container,
            Self::start(config, &mut tables),
        )?;
        Ok(Self::with_tables(node, clock, tables))
    }

    /// The node, which has proposed nothing yet, with its tables.
    fn with_tables(mut node: ClusterNode<Custom, S, D>, clock: TickClock, tables: Tables) -> Self {
        node.gate = Some(tables.gate);
        node.pending = tables.pending;
        node.kept = tables.kept;
        node.deferred = tables.held;
        node.hold(tables.buffers);
        Self { node, clock }
    }

    /// Server `id` of `peers` over the log in `dir` on `disk` that an
    /// earlier process left, as [`ClusterNode::open`].
    ///
    /// # Errors
    ///
    /// As [`TimedNode::create`], or the log's or the store's refusal.
    pub fn open(
        id: NodeId,
        peers: Vec<NodeId>,
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        config: &TimedConfig,
        storage: Storage<'_>,
    ) -> Result<Self, NodeError> {
        let clock = Self::check(id, &peers, config)?;
        let mut tables = Tables::of(config, peers.len())?;
        let node = ClusterNode::open_with(
            (id, peers),
            (disk, dir),
            geometry,
            service,
            config.container,
            storage,
            (Self::start(config, &mut tables), None),
        )?;
        Ok(Self::with_tables(node, clock, tables))
    }

    /// As [`TimedNode::create`], with `own` as its fixed membership.
    pub(crate) fn create_fixed(
        (id, own): (NodeId, (Vec<NodeId>, Membership)),
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        settings: (&TimedConfig, Tables),
    ) -> Result<Self, NodeError> {
        let (peers, own) = own;
        let mut created = Self::create_in(id, peers, (disk, dir), geometry, service, settings)?;
        created.node.fixed = Some(own);
        Ok(created)
    }

    /// As [`TimedNode::open`], with `own` as its fixed membership.
    pub(crate) fn open_fixed(
        (id, own): (NodeId, (Vec<NodeId>, Membership)),
        (disk, dir): (D, &Path),
        geometry: Geometry,
        service: S,
        (config, mut tables): (&TimedConfig, Tables),
        storage: Storage<'_>,
    ) -> Result<Self, NodeError> {
        let (peers, own) = own;
        let clock = Self::check(id, &peers, config)?;
        let node = ClusterNode::open_with(
            (id, peers),
            (disk, dir),
            geometry,
            service,
            config.container,
            storage,
            (Self::start(config, &mut tables), Some(own)),
        )?;
        Ok(Self::with_tables(node, clock, tables))
    }

    /// All that a start can refuse of `config` alone, and the memory of the
    /// node's tables.
    pub(crate) fn validate(
        id: NodeId,
        peers: &[NodeId],
        service: S,
        config: &TimedConfig,
    ) -> Result<Tables, NodeError> {
        let _ = Self::check(id, peers, config)?;
        let _ = ServiceContainer::new(service, config.container)?;
        Tables::of(config, peers.len())
    }

    /// The first index, the number of entries and the bytes of its log,
    /// from memory; `None` while it is down.
    pub(crate) fn log_extent(&self) -> Option<(u64, u64, u64)> {
        let (_, log) = self.node.running.as_ref()?;
        let first = log.first_index();
        let entries = log.next_index().unwrap_or(u64::MAX).saturating_sub(first);
        Some((
            first,
            entries,
            log.written().saturating_sub(log.store_start()),
        ))
    }

    /// From now on its core encodes what it sends, with `released` for what
    /// waits for persistence.
    pub(crate) fn wire(&mut self, released: Vec<(NodeId, Message)>) {
        self.node.wired = true;
        self.node.released = released;
    }

    /// Lends `wire` to the core for a call. It gives it back when the node is
    /// down.
    pub(crate) fn lend(&mut self, wire: Wire) -> Option<Wire> {
        let Some((core, _)) = self.node.running.as_mut() else {
            return Some(wire);
        };
        core.lend(wire);
        None
    }

    /// The wire back from the core at the end of a call, also from one that
    /// went down in it, with the messages that the call released.
    pub(crate) fn home(&mut self) -> Option<Wire> {
        let mut downed = self.node.downed.take();
        let running = self.node.running.as_mut().map(|(core, _)| core);
        let mut wire = downed.as_mut().or(running)?.take_wire()?;
        for (to, message) in self.node.released.drain(..) {
            if let Some(to) = ServerId::new(to) {
                wire.send(to, &message.core);
            }
        }
        Some(wire)
    }

    /// The core did not give back what [`Self::lend`] gave it: the node goes
    /// down, unless something else stopped it before.
    pub(crate) fn keeps_output(&mut self, out: &mut dyn Sink<Message>) {
        if self.node.stopped.is_none() {
            self.node.stop(NodeFault::Output, out);
        }
        self.node.downed = None;
    }

    /// The messages that waited for persistence and had no place then. No
    /// call makes as many as there are places.
    pub(crate) const fn unreleased(&self) -> u64 {
        self.node.unreleased
    }

    /// `message` came in a frame from `from`, another voter: the core has it,
    /// and the node does its duty. An append of the core's term or a later
    /// one is searched for another membership first, before any of it is
    /// copied, and one stops the node.
    ///
    /// # Errors
    ///
    /// [`FrameRefused`]: the core has none of it, and nothing changed.
    pub(crate) fn receive(
        &mut self,
        from: NodeId,
        message: &PeerMessage<'_>,
        out: &mut dyn Sink<Message>,
    ) -> Result<(), FrameRefused> {
        let base = self.node.base;
        if let Some((core, log)) = self.node.running.as_mut() {
            if let (PeerMessage::Append(append), Some(own)) = (message, self.node.fixed)
                && append.head.term >= core.term()
            {
                let found = (append.head.prev_index.saturating_add(1)..)
                    .zip(append.entries.iter())
                    .try_for_each(|(index, entry)| check_payload(own, index, entry.payload));
                if let Err(fault) = found {
                    self.node.stop(NodeFault::Membership(fault), out);
                    return Ok(());
                }
            }
            core.step_frame(from, message, &mut LogView::new(log).with_base(base))?;
        }
        self.node.duty(out);
        Ok(())
    }

    /// The clock of `config`, once the core takes its configuration.
    fn check(id: NodeId, peers: &[NodeId], config: &TimedConfig) -> Result<TickClock, NodeError> {
        let clock = TickClock::new(&config.profile)?;
        let _ = Custom::configure(id, peers, &config.core())?;
        Ok(clock)
    }

    fn start(config: &TimedConfig, tables: &mut Tables) -> Start<Custom> {
        Start::Timed {
            settings: config.core(),
            recover: Custom::recover_timed,
            room: tables.room.take(),
        }
    }

    /// As [`ClusterNode::with_snapshots`].
    ///
    /// # Errors
    ///
    /// As [`ClusterNode::with_snapshots`].
    pub fn with_snapshots(
        mut self,
        dir: &Path,
        config: SnapshotConfig,
        parts: ServiceSnapshot,
    ) -> Result<Self, NodeError> {
        self.node = self.node.with_snapshots(dir, config, parts)?;
        Ok(self)
    }

    /// As [`ClusterNode::with_guards`]. A host has no guards yet (ADR-0152
    /// section 2).
    #[cfg(test)]
    fn with_guards(mut self) -> Self {
        self.node = self.node.with_guards();
        self
    }

    /// As [`ClusterNode::with_records`].
    #[must_use]
    pub fn with_records(mut self) -> Self {
        self.node = self.node.with_records();
        self
    }

    /// The node, to read.
    #[must_use]
    pub const fn node(&self) -> &ClusterNode<Custom, S, D> {
        &self.node
    }

    /// The samples whose monotonic reading was below the highest one, since
    /// the last start.
    #[must_use]
    pub const fn clock_backwards(&self) -> u64 {
        self.clock.backwards()
    }

    /// Time passes: the host's clocks read `sample`. The first sample after
    /// a start is the baseline and runs no tick. Between two samples an
    /// entry is stamped with the event time of the last one, or with the
    /// log's watermark when that is higher.
    pub fn tick(&mut self, sample: ClockSample, out: &mut Outbox<TimedMessage>) {
        self.tick_into(sample, out);
    }

    /// As [`TimedNode::tick`], into any sink.
    pub(crate) fn tick_into(&mut self, sample: ClockSample, out: &mut dyn Sink<Message>) {
        let ticks = self.clock.read(sample.monotonic_ns);
        let base = self.node.base;
        let mut event_time = sample.event_time_ns;
        if let Some((core, log)) = self.node.running.as_mut() {
            let mut view = LogView::new(log).with_base(base);
            core.run_ticks(ticks, sample.event_time_ns, &mut view);
            event_time = core.event_time();
        }
        self.node.after_ticks(self.clock.now(), event_time, out);
    }

    /// As [`ClusterNode::deliver`].
    pub fn deliver(&mut self, from: NodeId, message: TimedMessage, out: &mut Outbox<TimedMessage>) {
        self.node.deliver(from, message, out);
    }

    /// Takes `envelope` for `taker`, and the node does its duty. A host's
    /// client is refused in the result, and one of another server with an
    /// answer.
    pub(crate) fn ask(
        &mut self,
        taker: Taker,
        envelope: &Envelope<'_>,
        out: &mut dyn Sink<Message>,
    ) -> Result<(), NotTaken> {
        let taken = match taker.route {
            Route::Direct => self.node.ask(taker, envelope, out),
            Route::Through(_) => {
                self.node.ask_or_answer(taker, envelope, out);
                Ok(())
            }
        };
        self.node.duty(out);
        taken
    }

    /// Passes `message`, another server's answer in schema 7, on to its
    /// client as it is, and the node does its duty. `false` when it has to
    /// come again: it has no room, or an outcome of this server goes first.
    pub(crate) fn relay(&mut self, message: &[u8], out: &mut Answers<'_>) -> bool {
        let goes = self.node.kept.relays::<Message>(message.len(), out) && out.pass(message);
        if goes {
            self.node.kept.passed();
        }
        self.node.duty(out);
        goes
    }

    /// Hands out what a node that is down still owes.
    pub(crate) fn hand_out(&mut self, out: &mut dyn Sink<Message>) {
        self.node.kept.hand_out(out);
    }

    /// The outcomes that wait for room, and whether each destination is full
    /// for what waits: this server's clients, and the other servers.
    pub(crate) fn kept(&self) -> (usize, [bool; 2]) {
        let kept = &self.node.kept;
        let full = [Destination::Clients, Destination::Servers].map(|at| kept.waits(at));
        (kept.len(), full)
    }

    /// The refusals for clients of other servers that had no room.
    pub(crate) const fn unanswered(&self) -> u64 {
        self.node.unanswered
    }

    /// Whether the node passes on every reply that its log allows.
    pub(crate) fn check_replies(&self) -> Result<(), RepliesTooLong> {
        self.node
            .check_replies(&self.node.container.sessions().config())
    }

    /// Limits its snapshots to `most` bytes, with the number and the bytes
    /// of the service's `parts`: session bounds that allow more stop it as
    /// they apply.
    ///
    /// # Errors
    ///
    /// The bounds that it has already allow more.
    pub(crate) fn limit_snapshots(
        &mut self,
        most: u64,
        parts: (usize, usize),
    ) -> Result<(), SnapshotTooLarge> {
        self.node.snapshot_limit = Some((most, parts));
        self.node
            .check_snapshot(&self.node.container.sessions().config())
    }

    /// Closes the log, and gives back what the node owes.
    pub(crate) fn close(mut self) -> (Result<(), LogError>, Kept) {
        let closed = self.node.shutdown();
        self.node.give_up(&mut NoRoom);
        (closed, self.node.kept)
    }

    /// As [`ClusterNode::buffer`].
    pub fn buffer(&mut self) -> Vec<u8> {
        self.node.buffer()
    }

    /// As [`ClusterNode::recycle`].
    pub fn recycle(&mut self, message: TimedMessage) {
        self.node.recycle(message);
    }

    /// As [`ClusterNode::crash`].
    pub fn crash(&mut self) {
        self.node.crash();
    }

    /// As [`ClusterNode::shutdown`]. Each request and registration that it
    /// took and has not answered gets its unknown outcome in `out`, once,
    /// also when the log's close fails: a later start answers none of them.
    ///
    /// # Errors
    ///
    /// As [`ClusterNode::shutdown`].
    pub fn shutdown(&mut self, out: &mut Outbox<TimedMessage>) -> Result<(), LogError> {
        let closed = self.node.shutdown();
        self.node.give_up(out);
        closed
    }

    /// Starts again from what `disk` holds, under the same profile. A node
    /// that still runs stops first, as in a crash. The next sample is a new
    /// baseline, so the monotonic clock may have another origin; the event
    /// time may not.
    ///
    /// # Errors
    ///
    /// [`NodeError`]: why it stays down. Another restart may try again.
    pub fn restart(&mut self, disk: D) -> Result<(), NodeError> {
        self.node.crash();
        self.node.disk = disk;
        self.clock.reset();
        if let Start::Timed { settings, room, .. } = &mut self.node.start {
            let (core, buffers) = start_memory(&settings.limits, self.node.peers.len())?;
            *room = Some(core);
            self.node.hold(buffers);
        }
        let started = self.node.start();
        if started.is_err() {
            if let Start::Timed { room, .. } = &mut self.node.start {
                *room = None;
            }
            self.node.free_buffers();
        }
        started
    }
}

/// How the answer to `client` goes back to `from`, which sent its message.
const fn route(from: NodeId, client: NodeId) -> Route {
    if from == client {
        Route::Direct
    } else {
        Route::Through(from)
    }
}

/// A registration that was held: it has no entry.
const fn held_waiter(taker: Taker) -> Waiter {
    Waiter {
        index: 0,
        term: 0,
        key: Pending::Register(taker.client),
        taker,
    }
}

/// What waits to apply after `applied`: the entries that `core` has, written
/// or not, and the bytes of those in `log`.
fn tail_of<C: ConsensusCore, D: Disk + Clone>(
    core: &C,
    log: &RaftLog<D>,
    applied: Option<u64>,
) -> Extent {
    let applied = applied.unwrap_or(0);
    Extent {
        entries: core.received().unwrap_or(0).saturating_sub(applied),
        bytes: log.bytes_after(applied),
    }
}

/// The 64-bit FNV-1a digest of `bytes`: an applied entry's identity in the
/// records, not a cryptographic one.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Whether what an `after_persist` message waits for was durable when it
/// was released: its Ready's last entry and its hard state.
fn durable(release: &Release) -> bool {
    release.needs <= release.durable
        && (release.needs_state.is_none() || release.needs_state == release.stored_state)
}

/// Publishes a leader's snapshot at `base` from its `sections`, keeping
/// the kept snapshot `pin` from the purge (the one the node stands on
/// until the new one is installed). An unfinished one is abandoned. The
/// sections are written in this build's order, whatever order they came in.
fn publish<D: Disk + Clone>(
    store: &mut SnapshotStore<D>,
    base: SnapshotBase,
    sections: &[SectionRead],
    pin: Option<u64>,
) -> Result<SnapshotInfo, SnapshotError> {
    let mut sections: Vec<&SectionRead> = sections.iter().collect();
    sections.sort_unstable_by_key(|section| section_order(section.kind, section.version));
    let mut pending = store.begin(base.index, base.term)?;
    let written = sections.iter().try_for_each(|section| {
        let length = u64::try_from(section.bytes.len()).map_err(|_| SnapshotError::Failed)?;
        pending.section(section.kind, section.version, length)?;
        pending.write(&section.bytes)
    });
    if let Err(error) = written {
        let _ = store.abandon(pending);
        return Err(error);
    }
    let sealed = store.seal(pending)?;
    store.publish_sealed(sealed, pin)
}

/// The core's configuration entry a snapshot's consensus section holds:
/// none when it is empty or missing (the bootstrap configuration).
fn consensus_section(sections: &[SectionRead]) -> Option<Vec<u8>> {
    sections
        .iter()
        .find(|section| section.kind == SectionKind::Consensus && !section.bytes.is_empty())
        .map(|section| section.bytes.clone())
}
