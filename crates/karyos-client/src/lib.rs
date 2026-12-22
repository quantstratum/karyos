// SPDX-License-Identifier: Apache-2.0

//! Publications, subscriptions, the client conductor, conflation and lanes.
//!
//! That is the planned scope from `quantstratum-docs: karyos/SPEC.md` §14. Implemented so far: the
//! publication and subscription API over up to `Lane::COUNT` lanes of a
//! stream (copy delivery), a bounded client view over the keyed
//! conflation table, and the client conductor that requests capabilities
//! from the driver, for the embedded driver and, on Linux, for a driver
//! in another process (`ipc`, attachment over its admission socket).

/// Counts this test binary's allocations, for the data calls that must not
/// allocate (`karyos_sys::alloc_count`).
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: karyos_sys::alloc_count::CountingAllocator =
    karyos_sys::alloc_count::CountingAllocator;

pub mod aggregate;
pub mod capabilities;
pub mod client;
pub mod concurrent;
pub mod conductor;
pub mod conflated_subscription;
pub mod counter;
pub mod error;
pub mod generation;
pub mod groups;
pub mod guard_acks;
pub mod guarded;
#[cfg(target_os = "linux")]
pub mod ipc;
pub mod journal;
pub mod link;
pub mod loss;
pub mod merge;
mod prelocked;
#[cfg(target_os = "linux")]
pub mod probe;
pub mod publication;
pub mod refresh;
pub mod schedule;
pub mod subscription;
#[cfg(target_os = "linux")]
pub mod tool;
pub mod trace;

/// The validated, immutable trace one logical message carries in every
/// fragment of every attempt of it (`MessageTrace::try_new`; karyos#1463).
pub use client::MessageTrace;
pub use client::{
    Accepted, Claim, Client, ConcurrentPublisher, ConcurrentPublisherClaim, Connection, Context,
    ContextBuilder, DEFAULT_MAX_IMAGES, DEFAULT_MAX_PENDING, DEFAULT_TIMEOUT, IdleStrategy,
    ImageChange, ImageEnd, ImageStop, JoinLoss, MessageLength, NotRejoinable, OfferError,
    OfferOptions, Publication, RejoiningSubscription, ReleaseOutcome, ReplayTargetSubscriber,
    Subscription, SubscriptionError, SubscriptionLanes, SubscriptionOptions, SubscriptionPoll,
};
pub use concurrent::{
    ClientConcurrentClaim, ClientConcurrentPublication, ConcurrentClaimOutcome,
    ConcurrentOfferOutcome,
};
pub use conductor::{
    ClientConductor, Completion, ConductorError, ConductorPoll, DEFAULT_DRIVER_TIMEOUT,
    DEFAULT_HEARTBEAT_INTERVAL, EVENT_QUEUE, Fetchable, FetchableConflated, Outcome, Request,
};
pub use conflated_subscription::{
    CONFLATION_BUDGETS_EXHAUSTED, CONFLATION_SKIPS, ConflatedLimits, ConflatedOptions,
    ConflatedSubscription, ConflatedValue, ReaderCounts, ViewClosed,
};
pub use counter::{ClientCounterHandle, CounterKind, CounterReleases, TracePointHandle};
pub use error::ClientError;
pub use generation::{GenerationLink, LinkStatus, Next, Successor};
pub use guarded::{ConsumedCell, GuardBinding, HeapWords, SharedWords};
/// Why an attach failed, the payload of [`ClientError::Attach`], and the
/// connection of a client of a driver in another process, the `C` of the
/// [`Client`] that [`Client::connect`] returns (karyos#1357).
#[cfg(target_os = "linux")]
pub use ipc::{AttachError, RemoteClient};
pub use journal::{ClientJournal, FetchableJournal};
/// A driver's refusal code ([`ClientError::Refused`]) and the code this
/// client does not know (`ErrorCode::Unknown`; karyos#1357).
pub use karyos_protocol::cnc::{ErrorCode, UnknownCode};
pub use karyos_protocol::cnc::{NetworkAdmission, StreamId, SubscriberRole};
/// The error of a trace extension that does not decode
/// (`TraceExtension::decode`; karyos#1357).
pub use karyos_protocol::error::ProtocolError;
/// A message's decoded trace context, as [`MessageInfo::trace`] returns
/// it (karyos#1357).
pub use karyos_protocol::frame::TraceExtension;

/// The admission protocol version this client announces in its `Hello`
/// (karyos#752, R-CORE-33): a driver of another version refuses the attach
/// with `AttachError::IncompatibleVersion`, naming its own. Written out,
/// not aliased, so a protocol change has to update the public value on
/// purpose; it is asserted equal at compile time.
pub const PROTOCOL_VERSION: u64 = 8;
const _: () = assert!(PROTOCOL_VERSION == karyos_protocol::admission::VERSION);
/// The borrowed roles `PublicationRoles::roles` returns (karyos#1357).
pub use karyos_protocol::roles::Roles;
pub use karyos_protocol::roles::{PublicationRoles, ReceiverIdentity, Strategy};
/// The publication identity a replay and a live merge name (merge module).
pub use karyos_protocol::trace_hook::PublicationIdentity;
pub use karyos_sys::conflation::Budget as ConflatedBudget;
/// The configuration of a conflated view's table, as
/// [`ConflatedSubscription::config`] returns it: named here so that a
/// crate on this one or on the facade needs no `karyos-sys` dependency
/// for it (karyos#1350).
pub use karyos_sys::conflation::ConflationConfig;
/// The conflation table's errors: the payload of
/// [`ClientError::Conflation`] and the error of
/// [`ConflationConfig::shape`] (karyos#1350).
pub use karyos_sys::conflation::ConflationError;
/// What one poll of a conflated view did, as
/// [`ConflatedSubscription::poll_changed`] returns it (karyos#1350).
pub use karyos_sys::conflation::PollReport as ConflatedPollReport;
/// The error of a client counter's update
/// ([`ClientCounterHandle::increment`]; karyos#1350).
pub use karyos_sys::counters::CounterError;
/// The errors a [`ClientError::Sys`] carries, and the layout error among
/// them, which `Lane::try_new` also returns (karyos#1357).
pub use karyos_sys::error::{LayoutError, SysError};
pub use karyos_sys::frame::Lane;
pub use karyos_sys::freshness::Freshness;
/// A conflated view's published terminal invalidation: what
/// [`ViewClosed::of`] takes and a [`ConflatedPollReport`] carries
/// (karyos#1350).
pub use karyos_sys::freshness::Terminal as ViewTerminal;
/// Why a receiver gave up a range of a network image: the payload of
/// `SkipReason::LocalGap` (karyos#1357).
pub use karyos_sys::local_gap::GapReason;
/// The shape of a conflation table that its publications check, as
/// [`ConflationConfig::shape`] returns it (karyos#1350).
pub use karyos_sys::log_buffer::ConflationShape;
/// Why a stream sealed, as a retired image's end reports it ([`ImageEnd`]).
pub use karyos_sys::log_buffer::SealReason;
/// Why a subscription skipped a range, as a [`Skipped`] reports it
/// (karyos#1357).
pub use karyos_sys::log_buffer::SkipReason;
/// A delivery outcome record's kind, exported under a name that says what
/// it is the kind of (karyos#1357).
pub use karyos_sys::outcome_ring::Kind as OutcomeKind;
/// The outcome ring's errors, the payload of [`ClientError::Outcomes`]
/// (karyos#1357).
pub use karyos_sys::outcome_ring::OutcomeError;
/// A delivery outcome as [`Publication::poll_outcomes_on`] hands it to its
/// handler, exported under a name that says what it records
/// (karyos#1357).
pub use karyos_sys::outcome_ring::Record as OutcomeRecord;
/// The schedule ring's errors, a payload of [`SysError`] (karyos#1357).
pub use karyos_sys::schedule_ring::ScheduleError;
/// The term storage of a handle, the `T` of a [`Publication`] and a
/// [`Subscription`]: [`HeapTerms`] in process, [`SharedTerms`] for a
/// client of a driver in another process, and the sealed trait both
/// implement (karyos#1357).
pub use karyos_sys::term_bytes::{HeapTerms, SharedTerms, TermBytes};
pub use loss::{LOSS_REPORT_QUEUE, LossReports};
pub use merge::{
    LiveMerge, MergeError, MergeFailed, MergePoll, Replay, ReplayProvider, ReplayRejoin,
    ReplayRequest, ReplayStatus, ReplayStop, ReplayUnavailable,
};
pub use publication::{ClaimOutcome, ClientClaim, ClientPublication, CommitOutcome, OfferOutcome};
pub use refresh::{CycleError, CycleId, RefreshCycle, Scope as CycleScope};
pub use subscription::{
    Aborted, ClientSubscription, InvalidExtensions, MessageInfo, MessageLimit, Overrun, PollError,
    PollSummary, RejoinOutcome, RejoinPolicy, ReplayFallbackReason, Secondary, SecondaryOutcome,
    Skipped, SnapshotFailed, SnapshotSource,
};
pub use trace::TraceDecision;
