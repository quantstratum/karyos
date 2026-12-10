// SPDX-License-Identifier: Apache-2.0

//! The embedded subscription with copy delivery (SPEC.md §4 reader roles,
//! §10 `poll`).
//!
//! Each message is copied, under the log buffer's loan, into a private
//! buffer allocated when the subscription is created; the handler then runs
//! on that copy, so a slow handler never pins term memory. For a required
//! subscription the message is acknowledged only after the handler returns:
//! if the handler panics, the panic unwinds before the acknowledgement and
//! the next poll delivers the same message again. An optional subscription's
//! copy is its acknowledgement, so a failed handler is not replayed.
//!
//! An overrun optional or observer reader follows its rejoin policy
//! (`quantstratum-docs: karyos/design/rejoin-policies.md`, SPEC.md §4,
//! Recovery of an overrun reader): it rejoins at the head, rebuilds through
//! a snapshot source, or closes; `replay` falls back to a secondary policy
//! in phase 1, which has no Archive. A subscription handed over by a client
//! conductor also queues a loss report of each overrun for its conductor
//! ([`crate::loss`]).

use std::sync::Arc;

use karyos_sys::frame::{EXTENSION_LENGTH, Lane};
use karyos_sys::log_buffer::{
    LogBuffer, PollOutcome, ReleasedSubscription, SealReason, SkipReason, Subscription,
};

use crate::aggregate::{Leftover, Leftovers};
use karyos_sys::term_bytes::{HeapTerms, TermBytes};

use karyos_protocol::frame::TraceExtension;
use karyos_protocol::trace_hook::{PublicationIdentity, SubscriberIdentity, TraceHook};

use crate::error::ClientError;
use crate::generation::{GenerationLink, Next, Retired, RetiredHandle, Successor, representable};
use crate::link::{Export, Lease, Origin};
use crate::loss::LossReporter;
use crate::trace::DeliveryTrace;

/// Metadata delivered with each message. The client builds it; more
/// fields may follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageInfo {
    /// Stream position of the message.
    pub position: u64,
    /// The bytes the message takes in the stream, its frames and their
    /// alignment: its frames end at `position + extent` (a pad, an abort or a
    /// gap may follow before the next message).
    pub extent: u32,
    /// Reserved value of the first fragment.
    pub reserved_value: i64,
    /// End of stream.
    pub end_of_stream: bool,
    /// The opaque trace extension, if the message carries one.
    pub extension: Option<[u8; EXTENSION_LENGTH as usize]>,
    /// The session of the image it came from: a network subscription's
    /// images differ in it.
    pub session_id: i32,
    /// The lane of the image it came from.
    pub lane: Lane,
    /// The registration of the network image it came from, the driver's
    /// name for that image (ADR-0089): `None` for a stream that is not an
    /// image of a network subscription. Two images of one alias have two.
    pub image: Option<u64>,
}

impl MessageInfo {
    /// The decoded trace context (SPEC.md §10, `Fragment::trace()`): `None`
    /// for an untraced message and for an extension that does not decode,
    /// which the subscription counts. Pass it as the parent of the messages
    /// this one causes.
    #[must_use]
    pub fn trace(&self) -> Option<TraceExtension> {
        self.extension
            .and_then(|bytes| TraceExtension::decode(&bytes).ok())
    }
}

/// Messages delivered whose trace extension did not decode. The count is
/// checked: it never wraps or saturates silently; once it would overflow it
/// keeps its value and `overflowed` stays set (SPEC.md §14, ADR-0007).
/// Delivery is never affected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct InvalidExtensions {
    /// Messages counted.
    pub count: u64,
    /// The count would have overflowed.
    pub overflowed: bool,
}

impl InvalidExtensions {
    fn count_one(&mut self) {
        match self.count.checked_add(1) {
            Some(count) => self.count = count,
            None => self.overflowed = true,
        }
    }
}

/// Upper bound on whole messages delivered by one poll. Counts reassembled
/// messages, never fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageLimit(u32);

impl MessageLimit {
    /// A limit of `messages` whole messages; 0 makes a poll do nothing.
    #[inline]
    #[must_use]
    pub const fn new(messages: u32) -> Self {
        Self(messages)
    }

    /// The number of messages.
    #[inline]
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A lost range reported by an optional subscription.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Overrun {
    /// First position not delivered.
    pub from: u64,
    /// End of the range known lost (below the retention floor).
    pub lost_to: u64,
    /// Position delivery resumed from.
    pub resume: u64,
}

impl Overrun {
    /// The range `[from, lost_to)` lost, the reader resuming at `resume`.
    #[must_use]
    pub const fn new(from: u64, lost_to: u64, resume: u64) -> Self {
        Self {
            from,
            lost_to,
            resume,
        }
    }
}

/// The application's rebuild of its state after an overrun
/// (`quantstratum-docs: karyos/design/rejoin-policies.md`, `snapshot`).
///
/// Applications implement it, so it only grows compatibly (owner item 41):
/// a method added later comes with a default body, and any other change is
/// a breaking version. Its argument and error types, [`Overrun`] and
/// [`SnapshotFailed`], are re-exported beside it by the `karyos` facade.
pub trait SnapshotSource: Send {
    /// Brings the application's state to where it would be after consuming
    /// every message before `overrun.resume`. Runs once per overrun, on the
    /// polling thread, outside any loan, before any message at or after
    /// `resume` is delivered.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotFailed`] when the state could not be rebuilt; the
    /// subscription then closes rather than resume on top of it.
    fn rebuild(&mut self, overrun: &Overrun) -> Result<(), SnapshotFailed>;
}

/// A snapshot source could not rebuild the application's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, thiserror::Error)]
#[error("the snapshot source could not rebuild the state")]
pub struct SnapshotFailed;

/// What follows an overrun of an optional or observer reader, declared at
/// creation (SPEC.md §4 and §10). A required reader is never lapped, so for
/// it the policy is accepted and never used. A snapshot source belongs to
/// one subscription: a network subscription's images each take a copy of
/// their subscription's policy, so a network subscription refuses
/// `Snapshot` (and a `Replay` whose secondary is one).
#[derive(Default)]
#[non_exhaustive]
pub enum RejoinPolicy {
    /// Delivery continues at the head (the default).
    #[default]
    RejoinAtHead,
    /// The source rebuilds the state before delivery continues at the head.
    Snapshot(Box<dyn SnapshotSource>),
    /// The subscription disposes of its live state and stays closed.
    Close,
    /// Replay from a recording; in phase 1 there is no Archive, so the
    /// secondary policy applies and the outcome reports why.
    Replay {
        /// The policy applied instead.
        secondary: Secondary,
    },
}

/// The policy `replay` falls back to.
#[non_exhaustive]
pub enum Secondary {
    /// As [`RejoinPolicy::RejoinAtHead`].
    RejoinAtHead,
    /// As [`RejoinPolicy::Snapshot`].
    Snapshot(Box<dyn SnapshotSource>),
    /// As [`RejoinPolicy::Close`].
    Close,
}

impl core::fmt::Debug for RejoinPolicy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RejoinAtHead => f.write_str("RejoinAtHead"),
            Self::Snapshot(_) => f.write_str("Snapshot(..)"),
            Self::Close => f.write_str("Close"),
            Self::Replay { secondary } => f
                .debug_struct("Replay")
                .field("secondary", secondary)
                .finish(),
        }
    }
}

impl core::fmt::Debug for Secondary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RejoinAtHead => f.write_str("RejoinAtHead"),
            Self::Snapshot(_) => f.write_str("Snapshot(..)"),
            Self::Close => f.write_str("Close"),
        }
    }
}

impl RejoinPolicy {
    /// A copy of the policy, for each image of a network subscription;
    /// `None` for one that holds a snapshot source, which serves one
    /// stream.
    pub(crate) fn duplicate(&self) -> Option<Self> {
        match self {
            Self::RejoinAtHead => Some(Self::RejoinAtHead),
            Self::Close => Some(Self::Close),
            Self::Snapshot(_) => None,
            Self::Replay { secondary } => Some(Self::Replay {
                secondary: secondary.duplicate()?,
            }),
        }
    }
}

impl Secondary {
    /// As [`RejoinPolicy::duplicate`].
    fn duplicate(&self) -> Option<Self> {
        match self {
            Self::RejoinAtHead => Some(Self::RejoinAtHead),
            Self::Close => Some(Self::Close),
            Self::Snapshot(_) => None,
        }
    }
}

/// What a non-replay policy did after an overrun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecondaryOutcome {
    /// Delivery continues at `resume`.
    ResumedAtHead,
    /// The snapshot source rebuilt the state; delivery continues at
    /// `resume`.
    SnapshotRebuilt,
    /// The snapshot source failed or panicked: the subscription is closed.
    SnapshotFailed,
    /// The subscription is closed.
    Closed,
}

/// Why `replay` was not used. The values are fixed: none ever changes
/// meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplayFallbackReason {
    /// No Archive exists: a plain [`RejoinPolicy::Replay`], which has no
    /// replay provider ([`crate::merge::ReplayRejoin`] has one).
    NoArchive,
    /// No recording covers the gap (phase 3).
    NoRecording,
    /// The recording's retention does not reach the gap (phase 3).
    RetentionShort,
    /// The recording had not reached the gap's end in time (phase 3).
    RecordingBehind,
    /// The Archive refused the replay (phase 3).
    Refused,
    /// The replay and the live stream did not merge (phase 3): the
    /// merge's typed error is on the poll that failed.
    MergeFailed,
    /// The gap was given up before it resolved (phase 3): the
    /// [`crate::merge::ReplayRejoin`] was dropped, or its live reader taken
    /// back, while the gap was asked for or merging. Only a loss report
    /// carries it, with the live reader resumed at its resume.
    Withdrawn,
}

/// What the rejoin policy did after an overrun, reported with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejoinOutcome {
    /// Delivery continues at `resume`.
    ResumedAtHead,
    /// The snapshot source rebuilt the state; delivery continues at
    /// `resume`.
    SnapshotRebuilt,
    /// The snapshot source failed or panicked: the subscription is closed.
    SnapshotFailed,
    /// The subscription is closed.
    Closed,
    /// `replay` fell back to its secondary policy.
    ReplayFallback {
        /// Why replay was not used.
        reason: ReplayFallbackReason,
        /// What the secondary policy did.
        secondary: SecondaryOutcome,
    },
    /// `replay` is recovering the gap from a recording
    /// ([`crate::merge::ReplayRejoin`]): set with the overrun; a later
    /// poll reports how it resolved, `Replayed` or `ReplayFallback`.
    Replaying,
    /// `replay` recovered the gap from a recording and merged back into
    /// the live stream at `cutover`.
    Replayed {
        /// The cutover position.
        cutover: u64,
    },
}

impl RejoinOutcome {
    /// Whether the outcome closed the subscription.
    #[must_use]
    pub fn closed(self) -> bool {
        matches!(
            self,
            Self::SnapshotFailed
                | Self::Closed
                | Self::ReplayFallback {
                    secondary: SecondaryOutcome::SnapshotFailed | SecondaryOutcome::Closed,
                    ..
                }
        )
    }
}

impl From<SecondaryOutcome> for RejoinOutcome {
    fn from(outcome: SecondaryOutcome) -> Self {
        match outcome {
            SecondaryOutcome::ResumedAtHead => Self::ResumedAtHead,
            SecondaryOutcome::SnapshotRebuilt => Self::SnapshotRebuilt,
            SecondaryOutcome::SnapshotFailed => Self::SnapshotFailed,
            SecondaryOutcome::Closed => Self::Closed,
        }
    }
}

/// An aborted block the poll skipped: the claim that reserved it never
/// committed, so its extent carries no message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Aborted {
    /// Stream position of the block.
    pub position: u64,
    /// Bytes skipped.
    pub extent: u32,
}

impl Aborted {
    /// The aborted block at `position`, of `extent` bytes.
    #[must_use]
    pub const fn new(position: u64, extent: u32) -> Self {
        Self { position, extent }
    }
}

/// A range of an image skipped because it delivers no message
/// (`quantstratum-docs: karyos/design/receive-publication.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Skipped {
    /// Stream position of the range.
    pub position: u64,
    /// Bytes skipped.
    pub extent: u32,
    /// Why the range delivers no message.
    pub reason: SkipReason,
}

impl Skipped {
    /// The range at `position`, of `extent` bytes, skipped for `reason`.
    #[must_use]
    pub const fn new(position: u64, extent: u32, reason: SkipReason) -> Self {
        Self {
            position,
            extent,
            reason,
        }
    }
}

/// What one poll did. A poll stops at the first overrun or aborted block,
/// so no loss or abort report is ever overwritten or hidden behind later
/// deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PollSummary {
    /// Messages delivered to the handler (and acknowledged) before the poll
    /// stopped.
    pub delivered: u32,
    /// The overrun that stopped the poll, if any.
    pub overrun: Option<Overrun>,
    /// The aborted block that stopped the poll, if any; the next poll
    /// resumes after it.
    pub aborted: Option<Aborted>,
    /// The skipped range of an image that stopped the poll, if any; the
    /// next poll resumes after it.
    pub skipped: Option<Skipped>,
    /// The seal position, when the poll reached it: the stream is sealed
    /// and no message can follow (`quantstratum-docs: karyos/design/publication-seal.md`).
    /// Every later poll reports it again.
    pub closed: Option<u64>,
    /// Why the stream was sealed, set together with `closed`.
    pub close_reason: Option<SealReason>,
    /// The read position, when the subscription was revoked because its
    /// client was lost (quantstratum-docs: `karyos/design/required-participant-loss.md`): the subscription is over, and every later
    /// poll reports it again.
    pub revoked: Option<u64>,
    /// What the rejoin policy did, set together with `overrun`, and again
    /// on every later poll of a subscription it closed.
    pub rejoin: Option<RejoinOutcome>,
    /// The lost range, when the rejoin policy closed the subscription:
    /// every later poll reports the same, touching no buffer or link.
    pub closed_by_overrun: Option<Overrun>,
    /// A poll that does not move to a successor mapping
    /// (`Subscription::poll_adopted`) stopped at its mapping's seal: the
    /// next adoption moves, and a poll after it reads the successor
    /// (`quantstratum-docs: karyos/design/mapping-generations.md`). Never
    /// set by a poll that moves.
    pub stopped_at_seal: bool,
}

/// A poll that failed after possibly delivering messages: `summary` reports
/// the deliveries that were handled and acknowledged before `cause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("poll failed after {} deliveries: {cause}", summary.delivered)]
#[non_exhaustive]
pub struct PollError {
    /// Progress made before the failure.
    pub summary: PollSummary,
    /// The failure.
    pub cause: ClientError,
    /// The lane that failed, for a subscription of every lane
    /// (karyos#1433): its other lanes delivered what `summary` counts,
    /// and `summary` reports nothing else. `None` for a subscription of
    /// one lane.
    pub lane: Option<Lane>,
}

impl PollError {
    /// A poll that failed with `cause` after the progress in `summary`.
    #[must_use]
    pub const fn new(summary: PollSummary, cause: ClientError) -> Self {
        Self {
            summary,
            cause,
            lane: None,
        }
    }

    /// The same failure, of `lane` of a subscription of every lane.
    #[must_use]
    pub const fn with_lane(mut self, lane: Lane) -> Self {
        self.lane = Some(lane);
        self
    }
}

/// A subscription on one stream.
#[derive(Debug)]
pub struct ClientSubscription<T: TermBytes = HeapTerms> {
    /// The live cell; `None` once the rejoin policy closed the
    /// subscription.
    inner: Option<Subscription<Arc<LogBuffer<T>>>>,
    /// What follows an overrun.
    rejoin: RejoinPolicy,
    /// A closure by the rejoin policy: the lost range, the outcome and the
    /// acknowledged position, reported by every later poll.
    closed: Option<(Overrun, RejoinOutcome, u64)>,
    scratch: Box<[u8]>,
    origin: Option<Origin>,
    /// The link to the stream's successor mappings, if the driver gave one
    /// (`quantstratum-docs: karyos/design/mapping-generations.md`).
    link: Option<Arc<GenerationLink<T>>>,
    /// The stream position where this handle's mapping starts.
    base: u64,
    /// A holding poll stopped at the mapping's seal without moving to its
    /// successor: [`ClientSubscription::advance`] moves.
    at_seal: bool,
    /// [`ClientSubscription::advance`] found that no successor will come
    /// (the cutover was fenced, or its activation refused): the next poll
    /// reports the close instead of holding at the seal again.
    ended: bool,
    /// The trace hook, identities and delivery boundary, for a traced
    /// subscription.
    trace: Option<DeliveryTrace>,
    /// Messages whose extension did not decode; delivered untraced.
    invalid_extensions: InvalidExtensions,
    /// Where each overrun is reported, for a handle from a client
    /// conductor that knows the stream's identity; boxed, since overruns
    /// are rare and the handle stays small.
    loss: Option<Box<LossReporter>>,
    /// The bin of the client that made the handle, if one did
    /// ([`ClientSubscription::with_bin`]): where what a close by the
    /// rejoin policy left goes, for that client's next service to drop.
    bin: Option<Leftovers<T>>,
    /// What the cell held, once a close by the rejoin policy freed it:
    /// the mapping. A poll never drops it.
    husk: Option<ReleasedSubscription<Arc<LogBuffer<T>>>>,
    /// The link of a subscription its rejoin policy closed, closed too
    /// ([`GenerationLink::close_released`]): this may be its last
    /// reference, which a poll never drops.
    closed_link: Option<Arc<GenerationLink<T>>>,
    /// A close by the rejoin policy left something the bin has not taken:
    /// the husk, the copy buffer, the closed link, the lease and the
    /// export. A handle with a bin hands them over at the close or at a
    /// later poll, whenever the bin's lock is free; a handle with none
    /// keeps them until it is dropped.
    left: bool,
    /// The stream lease of a handle from the direct driver API, held only
    /// for its drop.
    _lease: Option<Lease>,
    /// The export of a handle adopted from another process's grant. Last:
    /// it is dropped after the mapping, and its drop sends `Detach`.
    _export: Option<Export>,
}

impl<T: TermBytes> ClientSubscription<T> {
    /// Attaches the export of a grant adopted from another process.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "remote clients exist only on Linux")
    )]
    #[must_use]
    pub(crate) fn with_export(mut self, export: Export) -> Self {
        self._export = Some(export);
        self
    }

    /// Wraps a log buffer subscription, allocating its private copy buffer
    /// (control path) for the largest message of the buffer it reads.
    #[must_use]
    pub fn new(inner: Subscription<Arc<LogBuffer<T>>>) -> Self {
        let max_message_length = inner.buffer().max_message_length();
        Self {
            inner: Some(inner),
            rejoin: RejoinPolicy::RejoinAtHead,
            closed: None,
            scratch: vec![0u8; max_message_length as usize].into_boxed_slice(),
            origin: None,
            link: None,
            base: 0,
            at_seal: false,
            ended: false,
            trace: None,
            invalid_extensions: InvalidExtensions::default(),
            loss: None,
            bin: None,
            husk: None,
            closed_link: None,
            left: false,
            _lease: None,
            _export: None,
        }
    }

    /// Gives the handle the bin of the client that made it (control
    /// path): what a close by the rejoin policy leaves is pushed there,
    /// in the [`LEFT_BY_CLOSE`] entries the bin reserves for it, and
    /// dropped at that client's next service. Without one the handle
    /// keeps it until it is dropped.
    #[must_use]
    pub(crate) fn with_bin(mut self, bin: Leftovers<T>) -> Self {
        self.bin = Some(bin);
        self
    }

    /// Sets what follows an overrun (control path; the default is
    /// [`RejoinPolicy::RejoinAtHead`]).
    #[must_use]
    pub fn with_rejoin(mut self, policy: RejoinPolicy) -> Self {
        self.rejoin = policy;
        self
    }

    /// Records the `SubscriberPoll` observation of every traced message
    /// through `hook`, for messages of `publication` received by
    /// `subscriber` (control path). Each position is recorded at its first
    /// delivery attempt only. Binding a new hook to a traced subscription
    /// keeps its delivery boundary, so a message attempted before the
    /// rebinding is not recorded again by the new hook.
    #[must_use]
    pub fn with_trace(
        mut self,
        hook: Box<dyn TraceHook>,
        publication: PublicationIdentity,
        subscriber: SubscriberIdentity,
    ) -> Self {
        let boundary = self.trace.as_ref().map_or(0, DeliveryTrace::boundary);
        self.trace = Some(DeliveryTrace::new(hook, publication, subscriber, boundary));
        self
    }

    /// Whether the subscription has a trace hook.
    #[must_use]
    pub fn is_traced(&self) -> bool {
        self.trace.is_some()
    }

    /// Control path: lets the hook refill what it consumes.
    pub fn trace_maintenance(&mut self) {
        if let Some(trace) = &mut self.trace {
            trace.maintain();
        }
    }

    /// The delivery boundary of a traced subscription: the end of the
    /// highest message it attempted to deliver (its position plus its
    /// reserved extent), advanced before the handler runs and independently
    /// of acknowledgement; 0 before the first attempt or without a hook. A
    /// message at `p` was attempted when the boundary is above `p`.
    #[must_use]
    pub fn delivery_boundary(&self) -> u64 {
        self.trace.as_ref().map_or(0, DeliveryTrace::boundary)
    }

    /// Messages delivered whose extension did not decode.
    #[must_use]
    pub fn invalid_extensions(&self) -> InvalidExtensions {
        self.invalid_extensions
    }

    /// Attaches the generation link the driver keeps for this handle, and
    /// the base of the mapping it reads.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::PositionsExhausted`] when the mapping starting
    /// at `base` could report a position at or above `2^63`, and
    /// [`ClientError::ClosedByOverrun`] for a subscription its rejoin policy
    /// closed, which no cutover may reach; the handle is then dropped,
    /// releasing what it holds.
    pub fn with_generation(
        mut self,
        link: Arc<GenerationLink<T>>,
        base: u64,
    ) -> Result<Self, ClientError> {
        let Some(inner) = &self.inner else {
            return Err(ClientError::ClosedByOverrun);
        };
        if !representable(base, inner.buffer()) {
            return Err(ClientError::PositionsExhausted { base });
        }
        self.link = Some(link);
        self.base = base;
        Ok(self)
    }

    /// The handle's generation link, if any.
    #[must_use]
    pub fn generation_link(&self) -> Option<&Arc<GenerationLink<T>>> {
        self.link.as_ref()
    }

    /// Wraps a subscription from the direct driver API; the handle keeps
    /// the stream's lease until it is dropped.
    #[must_use]
    pub fn with_lease(inner: Subscription<Arc<LogBuffer<T>>>, lease: Lease) -> Self {
        let mut subscription = Self::new(inner);
        subscription._lease = Some(lease);
        subscription
    }

    /// Wraps a subscription handed over through a client conductor; the
    /// handle keeps the stream's lease until it is dropped.
    #[must_use]
    pub fn from_hand_over(inner: Subscription<Arc<LogBuffer<T>>>, origin: Origin) -> Self {
        let mut subscription = Self::new(inner);
        subscription.origin = Some(origin);
        subscription
    }

    /// Reports each overrun through `reporter` (control path).
    #[must_use]
    pub(crate) fn with_loss_reports(mut self, reporter: LossReporter) -> Self {
        self.loss = Some(Box::new(reporter));
        self
    }

    /// The publication its loss reports name, which a replay of its gaps
    /// recovers from; `None` for a subscription handed over without one.
    pub(crate) fn loss_source(&self) -> Option<karyos_protocol::trace_hook::PublicationIdentity> {
        self.loss.as_ref().map(|reporter| reporter.publication)
    }

    /// Takes the loss reporter, for a wrapper that reports the overruns
    /// itself.
    pub(crate) fn take_loss_reports(&mut self) -> Option<Box<LossReporter>> {
        self.loss.take()
    }

    /// Gives back the loss reporter [`Self::take_loss_reports`] took.
    pub(crate) fn restore_loss_reports(&mut self, loss: Option<Box<LossReporter>>) {
        self.loss = loss;
    }

    /// Replaces the rejoin policy; returns the one it had.
    pub(crate) fn replace_rejoin(&mut self, policy: RejoinPolicy) -> RejoinPolicy {
        std::mem::replace(&mut self.rejoin, policy)
    }

    /// The owner and registration, for a handle from a client conductor.
    #[must_use]
    pub fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }

    /// Delivers up to `message_limit` messages to `handler`.
    ///
    /// The handler gets a slice of the private copy, valid only for that
    /// call; no loan is held while it runs. A normal return means the message
    /// was handled. Work is bounded: a limit of 0 does nothing; otherwise at
    /// most `message_limit + 1` lower-layer polls run, each copying at most
    /// one message after stepping over at most one PAD. The poll stops when
    /// nothing is published, at the first overrun, or at the first aborted
    /// block, which it reports and which needs no acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`PollError`] carrying the deliveries handled before a
    /// lower-layer failure, such as a required subscription whose data is
    /// gone. A message handed to the handler and not yet acknowledged stays
    /// pending for redelivery; a PAD stepped over before the failure may
    /// still have been acknowledged.
    #[expect(
        clippy::result_large_err,
        reason = "the error carries the whole summary by value so a failed poll reports its progress; the Ok summary is as large, so boxing the error saves nothing"
    )]
    pub fn poll<H>(
        &mut self,
        mut handler: H,
        message_limit: MessageLimit,
    ) -> Result<PollSummary, PollError>
    where
        H: FnMut(&[u8], MessageInfo),
    {
        self.poll_taking(
            |bytes, info| {
                handler(bytes, info);
                true
            },
            message_limit,
        )
    }

    /// [`ClientSubscription::poll`], with a handler that may decline a
    /// message: the poll then stops, and a required reader's message is
    /// not acknowledged, so the next poll delivers it again. An optional
    /// or observer reader acknowledges on copy: what it declines is gone.
    ///
    /// # Errors
    ///
    /// As [`ClientSubscription::poll`].
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    pub fn poll_taking<H>(
        &mut self,
        handler: H,
        message_limit: MessageLimit,
    ) -> Result<PollSummary, PollError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        self.poll_with(handler, message_limit, false)
    }

    /// [`ClientSubscription::poll`] that never moves to a successor
    /// mapping: at the seal of one with a successor it stops, reports
    /// `stopped_at_seal`, and leaves the move to
    /// [`ClientSubscription::advance`] (the facade's `poll_adopted`).
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    pub(crate) fn poll_holding<H>(
        &mut self,
        mut handler: H,
        message_limit: MessageLimit,
    ) -> Result<PollSummary, PollError>
    where
        H: FnMut(&[u8], MessageInfo),
    {
        self.poll_with(
            |bytes, info| {
                handler(bytes, info);
                true
            },
            message_limit,
            true,
        )
    }

    /// [`ClientSubscription::poll_taking`] that never moves to a successor
    /// mapping, as [`ClientSubscription::poll_holding`] (a merge's live
    /// reader under the facade's `poll_adopted`).
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    pub(crate) fn poll_taking_holding<H>(
        &mut self,
        handler: H,
        message_limit: MessageLimit,
    ) -> Result<PollSummary, PollError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        self.poll_with(handler, message_limit, true)
    }

    /// Moves to the successor mapping a holding poll stopped before, if it
    /// is offered (the facade's `adopt`); otherwise the handle stays at its
    /// seal for a later call.
    pub(crate) fn advance(&mut self) {
        if !self.at_seal {
            return;
        }
        match self.after_end() {
            Some(true) => self.at_seal = false,
            // Still pending: the hold stays.
            Some(false) => {}
            // No successor will come: the next poll reports the close.
            None => {
                self.at_seal = false;
                self.ended = true;
            }
        }
    }

    /// The poll; with `hold`, it stops at a seal instead of moving.
    #[expect(clippy::result_large_err, reason = "as ClientSubscription::poll")]
    fn poll_with<H>(
        &mut self,
        mut handler: H,
        message_limit: MessageLimit,
        hold: bool,
    ) -> Result<PollSummary, PollError>
    where
        H: FnMut(&[u8], MessageInfo) -> bool,
    {
        let message_limit = message_limit.get();
        let mut summary = PollSummary::default();
        if let Some((overrun, outcome, _)) = self.closed {
            // What the close left and the bin could not take then: one
            // try of its lock per poll until it has it all.
            self.leave();
            summary.rejoin = Some(outcome);
            summary.closed_by_overrun = Some(overrun);
            return Ok(summary);
        }
        if message_limit == 0 {
            return Ok(summary);
        }
        let attempts = message_limit.checked_add(1).unwrap_or(message_limit);
        for _ in 0..attempts {
            if summary.delivered == message_limit {
                break;
            }
            let Some(inner) = self.inner.as_mut() else {
                break;
            };
            let outcome = match inner.poll(&mut self.scratch) {
                Ok(outcome) => outcome,
                Err(error) => {
                    return Err(PollError::new(summary, ClientError::from(error)));
                }
            };
            match outcome {
                PollOutcome::Message {
                    position,
                    length,
                    end_of_stream,
                    reserved_value,
                    extension,
                } => {
                    // The read cursor is already past the message, by less
                    // than a term; 0 would mark an impossible cursor.
                    let extent = inner
                        .position()
                        .checked_sub(position)
                        .and_then(|extent| u32::try_from(extent).ok())
                        .unwrap_or(0);
                    let info = MessageInfo {
                        position: self.base + position,
                        extent,
                        reserved_value,
                        end_of_stream,
                        extension,
                        session_id: inner.buffer().config().session_id,
                        lane: inner.buffer().lane(),
                        image: None,
                    };
                    if let Some(trace) = &mut self.trace {
                        let decoded = info.trace();
                        if decoded.is_none() && extension.is_some() {
                            self.invalid_extensions.count_one();
                        }
                        let lane = inner.buffer().lane();
                        // The read cursor is already past the message.
                        let end = self.base + inner.position();
                        trace.attempt(decoded.as_ref(), lane, info.position, end);
                    } else if extension.is_some_and(|bytes| TraceExtension::decode(&bytes).is_err())
                    {
                        self.invalid_extensions.count_one();
                    }
                    let message = self.scratch.get(..length as usize).unwrap_or(&[]);
                    if !handler(message, info) {
                        // Declined: pending for a required reader.
                        break;
                    }
                    // Reached only if the handler returned.
                    inner.acknowledge();
                    summary.delivered += 1;
                }
                PollOutcome::Overrun {
                    from,
                    lost_to,
                    resume,
                } => {
                    let overrun = Overrun {
                        from: self.base + from,
                        lost_to: self.base + lost_to,
                        resume: self.base + resume,
                    };
                    // Read before a `close` outcome drops the cell.
                    let lane = inner.buffer().lane().get();
                    summary.overrun = Some(overrun);
                    let outcome = self.rejoin(&overrun);
                    summary.rejoin = Some(outcome);
                    if let Some(loss) = &self.loss {
                        loss.report(lane, &overrun, &self.rejoin, outcome);
                    }
                    if outcome.closed() {
                        summary.closed_by_overrun = Some(overrun);
                    }
                    break;
                }
                PollOutcome::Aborted { position, extent } => {
                    summary.aborted = Some(Aborted {
                        position: self.base + position,
                        extent,
                    });
                    break;
                }
                PollOutcome::Skipped {
                    position,
                    extent,
                    reason,
                } => {
                    summary.skipped = Some(Skipped {
                        position: self.base + position,
                        extent,
                        reason,
                    });
                    break;
                }
                // A holding poll leaves a successor for the next advance.
                PollOutcome::Closed { .. }
                    if hold
                        && !self.ended
                        && self.link.is_some()
                        && self
                            .inner
                            .as_ref()
                            .is_some_and(|inner| inner.buffer().sealed_with_successor()) =>
                {
                    self.at_seal = true;
                    summary.stopped_at_seal = true;
                    break;
                }
                PollOutcome::Closed { position, reason } => match self.after_end() {
                    // Moved: the successor's first message is next, in the
                    // same poll and budget; an earlier hold is over.
                    Some(true) => self.at_seal = false,
                    // A cutover is pending: nothing to deliver yet.
                    Some(false) => break,
                    None => {
                        summary.closed = Some(self.base + position);
                        summary.close_reason = Some(reason);
                        break;
                    }
                },
                PollOutcome::Revoked { position } => {
                    summary.revoked = Some(self.base + position);
                    break;
                }
                PollOutcome::Pending => break,
            }
        }
        Ok(summary)
    }

    /// The largest message its stream accepts, and so delivers; 0 once it
    /// is closed.
    #[must_use]
    pub fn max_message_length(&self) -> u32 {
        self.inner
            .as_ref()
            .map_or(0, |inner| inner.buffer().max_message_length())
    }

    /// The terminal seal of the mapping it reads, as an image's end: its
    /// reason and its stream position, once positioned. `None` while the
    /// stream is open, at a cutover seal, and once the rejoin policy
    /// closed it.
    pub(crate) fn terminal_seal(&self) -> Option<crate::ImageEnd> {
        let (reason, position) = self.inner.as_ref()?.buffer().terminal_seal()?;
        Some(crate::ImageEnd {
            reason,
            position: position.and_then(|position| self.base.checked_add(position)),
        })
    }

    /// The acknowledged stream position.
    #[inline]
    #[must_use]
    pub fn position(&self) -> u64 {
        match (&self.inner, self.closed) {
            (Some(inner), _) => self.base + inner.acknowledged_position(),
            (None, Some((_, _, position))) => position,
            (None, None) => self.base,
        }
    }

    /// The lane read; `None` once the rejoin policy closed the
    /// subscription.
    #[must_use]
    pub fn lane(&self) -> Option<Lane> {
        self.inner.as_ref().map(|inner| inner.buffer().lane())
    }

    /// The stream it reads, as the driver names it; `None` once it holds
    /// no mapping.
    pub(crate) fn stream_key(&self) -> Option<karyos_protocol::cnc::StreamKey> {
        self.inner.as_ref().map(|inner| {
            let config = inner.buffer().config();
            karyos_protocol::cnc::StreamKey {
                stream_id: config.stream_id,
                session_id: config.session_id,
            }
        })
    }

    /// Whether the rejoin policy closed the subscription.
    #[must_use]
    pub fn is_closed_by_overrun(&self) -> bool {
        self.closed.is_some()
    }

    /// Applies the rejoin policy after `overrun` was reported (the poll
    /// that observed it, outside any loan).
    fn rejoin(&mut self, overrun: &Overrun) -> RejoinOutcome {
        let outcome = apply_rejoin(&mut self.rejoin, overrun);
        if outcome.closed() {
            self.close_by_overrun(*overrun, outcome);
        }
        outcome
    }

    /// The `close` policy: the subscription reads no more, and lets go of
    /// its whole live state at once without dropping any of it, since
    /// this is a poll (karyos#1456).
    ///
    /// Every cell it could hold a publisher with is freed here, each by
    /// one atomic step: its own ([`Subscription::release`]; its last
    /// access, outside any loan), and, in the link, the cell of a
    /// successor it was offered and the cell of what the retired slot
    /// holds ([`GenerationLink::close_released`]). The generation link
    /// closes for good. What is left is memory (the mappings and the copy
    /// buffer), the link, whose last reference this may be, the stream
    /// lease and a remote grant's export, whose drop sends `Detach`: all
    /// of it stays in the handle until the control path has it
    /// ([`ClientSubscription::leave`]). Only the closure result stays
    /// readable.
    pub(crate) fn close_by_overrun(&mut self, overrun: Overrun, outcome: RejoinOutcome) {
        let position = self.position();
        self.husk = self.inner.take().map(Subscription::release);
        self.closed_link = self.link.take();
        if let Some(link) = &self.closed_link {
            link.close_released();
        }
        self.closed = Some((overrun, outcome, position));
        self.left = true;
        self.leave();
    }

    /// Hands what a close left to the control path. A handle a client
    /// made pushes it to that client's bin, in the entries the bin
    /// reserves for it, when the bin's lock is free: the client's next
    /// service drops it there, the mapping first and then the export,
    /// whose `Detach` is sent then, and the link after. The lease of a
    /// handle a client made is its registration's (its origin's) and
    /// stays with the handle until the application removes or drops it,
    /// as before the close; the lease that goes with the link is the one
    /// of a handle from the direct driver API, which has no bin unless
    /// it is given one.
    /// While the lock is held it all stays here for a later poll to hand
    /// over, one try a poll, or for the handle's drop. A handle no client
    /// made has no bin and nobody to service one: it keeps it all until
    /// it is dropped, which is on the control path. Never allocates,
    /// frees or waits.
    fn leave(&mut self) {
        if !self.left {
            return;
        }
        let Some(bin) = self.bin.as_ref() else {
            return;
        };
        let mut bin = match bin.try_lock() {
            Ok(bin) => bin,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            // The client is emptying it.
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        // Both entries or neither: the bin is this handle's alone and
        // reserved for them, so there is room unless it was built short.
        if bin
            .capacity()
            .checked_sub(bin.len())
            .is_none_or(|room| room < LEFT_BY_CLOSE)
        {
            return;
        }
        bin.push(Leftover::Retired(Retired {
            _handle: Some(RetiredHandle::Released {
                inner: self.husk.take(),
                // An empty boxed slice owns nothing: no allocation.
                scratch: core::mem::take(&mut self.scratch),
            }),
            _export: self._export.take(),
        }));
        bin.push(Leftover::Bound {
            _link: self.closed_link.take(),
            _lease: self._lease.take(),
        });
        self.left = false;
    }

    /// The poll reached the seal of the handle's mapping. With a link,
    /// moves to an offered successor (`Some(true)`) or finds a pending
    /// cutover (`Some(false)`); `None` when no successor will come.
    fn after_end(&mut self) -> Option<bool> {
        let link = self.link.as_ref()?;
        let successor = self.inner.as_ref()?.buffer().sealed_with_successor();
        // An in-process successor is taken, and the predecessor left,
        // under one hold of the link's lock
        // ([`GenerationLink::next_leaving`]): the predecessor's cell is
        // freed here by one atomic step, and what it held, its mapping
        // and its copy buffer, waits in the link's slot for the driver's
        // duty cycle. Nothing is allocated, freed or unmapped
        // (karyos#1456). Anything else comes back as it was found.
        let (inner, scratch, base) = (&mut self.inner, &mut self.scratch, &mut self.base);
        let other = link.next_leaving(successor, |next| match next {
            Next::Moved {
                base: moved_to,
                successor:
                    Successor::Subscription {
                        inner: moved,
                        scratch: copy,
                    },
            } => {
                let predecessor = inner.replace(moved).map(Subscription::release);
                let left = Retired {
                    _handle: Some(RetiredHandle::Released {
                        inner: predecessor,
                        scratch: core::mem::replace(scratch, copy),
                    }),
                    _export: None,
                };
                *base = moved_to;
                (None, Some(left))
            }
            other => (Some(other), None),
        });
        let Some(other) = other else {
            return Some(true);
        };
        match other {
            Next::Wait => Some(false),
            // A remote successor is activated here, without allocating; the
            // predecessor waits in the link for the control path.
            Next::Moved {
                base,
                successor:
                    Successor::PreparedSubscription {
                        prepared,
                        scratch,
                        export,
                    },
            } => match prepared.activate() {
                Ok(inner) => {
                    let Some(predecessor) = self.inner.replace(inner) else {
                        unreachable!("a handle at its seal holds its cell")
                    };
                    let predecessor_scratch = core::mem::replace(&mut self.scratch, scratch);
                    let predecessor_export = self._export.replace(export);
                    self.base = base;
                    link.retire(Retired {
                        _handle: Some(RetiredHandle::Subscription {
                            inner: predecessor,
                            scratch: predecessor_scratch,
                        }),
                        _export: predecessor_export,
                    });
                    Some(true)
                }
                // The driver's fence won: this mapping is the last.
                Err(refused) => {
                    link.fail_activation(match refused.prepared {
                        Some(prepared) => Retired {
                            _handle: Some(RetiredHandle::Successor(
                                Successor::PreparedSubscription {
                                    prepared,
                                    scratch,
                                    export,
                                },
                            )),
                            _export: None,
                        },
                        None => Retired {
                            _handle: None,
                            _export: Some(export),
                        },
                    });
                    None
                }
            },
            // A successor of another kind is a driver bug: never used.
            Next::Moved { .. } | Next::End => None,
        }
    }
}

/// The entries a subscription of one lane leaves in its client's bin when
/// its rejoin policy closes it ([`ClientSubscription::with_bin`]): what
/// its cell held with its export, and its link with its lease.
pub(crate) const LEFT_BY_CLOSE: usize = 2;

/// Applies `policy` once after `overrun` was reported, outside any loan.
pub(crate) fn apply_rejoin(policy: &mut RejoinPolicy, overrun: &Overrun) -> RejoinOutcome {
    match policy {
        RejoinPolicy::RejoinAtHead => RejoinOutcome::ResumedAtHead,
        RejoinPolicy::Snapshot(source) => rebuild(source.as_mut(), overrun).into(),
        RejoinPolicy::Close => RejoinOutcome::Closed,
        RejoinPolicy::Replay { secondary } => RejoinOutcome::ReplayFallback {
            reason: ReplayFallbackReason::NoArchive,
            secondary: match secondary {
                Secondary::RejoinAtHead => SecondaryOutcome::ResumedAtHead,
                Secondary::Snapshot(source) => rebuild(source.as_mut(), overrun),
                Secondary::Close => SecondaryOutcome::Closed,
            },
        },
    }
}

/// What an aggregate lane keeps of a subscription
/// (`quantstratum-docs: karyos/design/aggregate-subscriber.md`, "Per-lane
/// state"): the cell, now served by a frame reader, and the state around
/// it.
pub(crate) struct LaneParts<T: TermBytes> {
    pub(crate) inner: Option<Subscription<Arc<LogBuffer<T>>>>,
    pub(crate) rejoin: RejoinPolicy,
    pub(crate) link: Option<Arc<GenerationLink<T>>>,
    pub(crate) base: u64,
    pub(crate) trace: Option<DeliveryTrace>,
    pub(crate) loss: Option<Box<LossReporter>>,
    /// Where a handed-over handle came from: its release names it.
    pub(crate) origin: Option<Origin>,
    pub(crate) lease: Option<Lease>,
    pub(crate) export: Option<Export>,
}

impl<T: TermBytes> ClientSubscription<T> {
    /// The parts an aggregate lane keeps; the private copy buffer goes, as
    /// the lane's frame reader has its own assembly.
    pub(crate) fn into_lane_parts(self) -> LaneParts<T> {
        LaneParts {
            inner: self.inner,
            rejoin: self.rejoin,
            link: self.link,
            base: self.base,
            trace: self.trace,
            loss: self.loss,
            origin: self.origin,
            lease: self._lease,
            export: self._export,
        }
    }

    /// A handle made again from an aggregate lane's parts, for its owner
    /// to release: it names what the lane's handle named (its origin, its
    /// link, its lease and its export). Its private copy buffer is empty
    /// (nothing is allocated here), so it is released, never polled.
    pub(crate) fn from_lane_parts(parts: LaneParts<T>) -> Self {
        Self {
            inner: parts.inner,
            rejoin: parts.rejoin,
            closed: None,
            scratch: Box::default(),
            origin: parts.origin,
            link: parts.link,
            base: parts.base,
            at_seal: false,
            ended: false,
            trace: parts.trace,
            invalid_extensions: InvalidExtensions::default(),
            loss: parts.loss,
            bin: None,
            husk: None,
            closed_link: None,
            left: false,
            _lease: parts.lease,
            _export: parts.export,
        }
    }

    /// The MTU of the stream it reads; `None` once the rejoin policy
    /// closed the subscription.
    pub(crate) fn mtu(&self) -> Option<u32> {
        self.inner.as_ref().map(|inner| inner.buffer().config().mtu)
    }
}

/// Runs `source` once for `overrun`; a panic counts as a failure.
pub(crate) fn rebuild(source: &mut dyn SnapshotSource, overrun: &Overrun) -> SecondaryOutcome {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| source.rebuild(overrun))) {
        Ok(Ok(())) => SecondaryOutcome::SnapshotRebuilt,
        Ok(Err(SnapshotFailed)) | Err(_) => SecondaryOutcome::SnapshotFailed,
    }
}

/// A subscription at the seal of its mapping, whose successor of a larger
/// term is offered only later (tests of the facade's `poll_adopted`).
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{AppendOptions, LogBufferConfig, Role};
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    fn buffer(term_length: u32) -> Arc<LogBuffer> {
        Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(term_length).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: term_length / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        )
    }

    /// The successor's base.
    pub(crate) const BASE: u64 = 1 << 20;

    /// What offers the successor: its link, and the handles that keep both
    /// mappings' writers alive.
    pub(crate) struct Later {
        link: Arc<GenerationLink>,
        kept: Vec<Box<dyn core::any::Any>>,
    }

    impl Later {
        /// Fences the cutover, as the driver's deadline does: no successor
        /// will come.
        pub(crate) fn fence(&self) {
            let _ = self.link.fence();
        }

        /// Offers the successor, of twice the term, holding one message of
        /// its largest length, and returns that length.
        pub(crate) fn offer(&mut self) -> u32 {
            let successor = buffer(MIN_TERM_LENGTH * 2);
            let mut conductor = successor.conductor_owned().unwrap();
            let inner = conductor.subscribe(Role::Required).unwrap();
            let max = successor.max_message_length();
            let mut publication = successor.publication_owned().unwrap().unwrap();
            let _ = publication
                .append(&vec![9u8; max as usize], AppendOptions::default())
                .unwrap();
            let scratch = vec![0u8; max as usize].into_boxed_slice();
            assert!(
                self.link
                    .offer(BASE, Successor::Subscription { inner, scratch })
                    .is_ok()
            );
            self.kept.push(Box::new(conductor));
            self.kept.push(Box::new(publication));
            max
        }
    }

    /// A subscription that read `before` and stands at its mapping's seal,
    /// with no successor offered yet.
    pub(crate) fn at_seal() -> (ClientSubscription, Later) {
        let predecessor = buffer(MIN_TERM_LENGTH);
        let mut conductor = predecessor.conductor_owned().unwrap();
        let link = GenerationLink::new();
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap())
                .with_generation(Arc::clone(&link), 0)
                .unwrap();
        let mut publication = predecessor.publication_owned().unwrap().unwrap();
        let _ = publication
            .append(b"before", AppendOptions::default())
            .unwrap();
        conductor.seal_for_cutover().unwrap();
        // The writer sees the seal, which completes it.
        assert_eq!(
            publication
                .append(b"late", AppendOptions::default())
                .unwrap(),
            karyos_sys::log_buffer::AppendOutcome::Closed
        );
        // The cutover started: the driver's step before its offer.
        assert!(link.set_pending());
        let _ = conductor.duty_cycle().unwrap();
        let mut seen = Vec::new();
        let _ = subscription
            .poll(|bytes, _| seen.push(bytes.to_vec()), MessageLimit::new(8))
            .unwrap();
        assert_eq!(seen, vec![b"before".to_vec()]);
        let kept: Vec<Box<dyn core::any::Any>> = vec![
            Box::new(conductor),
            Box::new(publication),
            Box::new(predecessor),
        ];
        (subscription, Later { link, kept })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use karyos_sys::frame::Lane;
    use karyos_sys::log_buffer::{AppendOptions, ClaimOutcome, LogBufferConfig, Role};
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    /// A policy is copied for each image of a network subscription, except
    /// one holding a snapshot source (directly or as a replay's secondary).
    #[test]
    fn a_policy_is_duplicated_unless_it_holds_a_snapshot_source() {
        struct Source;
        impl SnapshotSource for Source {
            fn rebuild(&mut self, _: &Overrun) -> Result<(), SnapshotFailed> {
                Ok(())
            }
        }
        assert!(matches!(
            RejoinPolicy::RejoinAtHead.duplicate(),
            Some(RejoinPolicy::RejoinAtHead)
        ));
        assert!(matches!(
            RejoinPolicy::Close.duplicate(),
            Some(RejoinPolicy::Close)
        ));
        assert!(matches!(
            RejoinPolicy::Replay {
                secondary: Secondary::Close
            }
            .duplicate(),
            Some(RejoinPolicy::Replay {
                secondary: Secondary::Close
            })
        ));
        assert!(
            RejoinPolicy::Snapshot(Box::new(Source))
                .duplicate()
                .is_none()
        );
        assert!(
            RejoinPolicy::Replay {
                secondary: Secondary::Snapshot(Box::new(Source))
            }
            .duplicate()
            .is_none()
        );
    }

    fn buffer() -> Arc<LogBuffer> {
        Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 2,
                max_subscribers: 2,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: karyos_sys::log_buffer::PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        )
    }

    /// Each message's extent reaches the next message, a fragmented one
    /// too, and the last one's reaches the acknowledged position.
    #[test]
    fn a_message_extent_reaches_the_next_message() {
        let buffer = buffer();
        let mut conductor = buffer.conductor_owned().unwrap();
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        for payload in [&b"a"[..], &[7u8; 3000][..], &b"tail"[..]] {
            let _ = publication
                .append(payload, AppendOptions::default())
                .unwrap();
        }
        let mut infos = Vec::new();
        let summary = subscription
            .poll(|_, info| infos.push(info), MessageLimit::new(8))
            .unwrap();
        assert_eq!(summary.delivered, 3);
        for pair in infos.windows(2) {
            assert_eq!(
                pair[0].position + u64::from(pair[0].extent),
                pair[1].position
            );
        }
        let last = infos[2];
        assert_eq!(
            last.position + u64::from(last.extent),
            subscription.position()
        );
        // The fragmented message spans more than one frame.
        assert!(infos[1].extent > 3000);
    }

    /// A required reader that declines a message stops the poll and gets
    /// the same message again on the next one.
    #[test]
    fn a_declined_message_stays_pending() {
        let buffer = buffer();
        let mut conductor = buffer.conductor_owned().unwrap();
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        let _ = publication
            .append(b"one", AppendOptions::default())
            .unwrap();
        let start = subscription.position();
        let summary = subscription
            .poll_taking(|_, _| false, MessageLimit::new(8))
            .unwrap();
        assert_eq!(summary.delivered, 0);
        assert_eq!(subscription.position(), start);
        let mut seen = Vec::new();
        let summary = subscription
            .poll_taking(
                |bytes, _| {
                    seen.push(bytes.to_vec());
                    true
                },
                MessageLimit::new(8),
            )
            .unwrap();
        assert_eq!(summary.delivered, 1);
        assert_eq!(seen, vec![b"one".to_vec()]);
    }

    /// DATA, ABORTED, DATA: the abort stops the poll after the first
    /// delivery and is reported; a required subscriber needs no
    /// acknowledgement for it and is not stalled by it.
    #[test]
    fn an_aborted_block_stops_the_poll_and_is_reported() {
        let buffer = buffer();
        let mut conductor = buffer.conductor_owned().unwrap();
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        let _ = publication
            .append(b"first", AppendOptions::default())
            .unwrap();
        let ClaimOutcome::Claimed(mut claim) =
            publication.try_claim(40, AppendOptions::default()).unwrap()
        else {
            panic!("not claimed");
        };
        claim.payload().fill(0xEE);
        let aborted_at = claim.position();
        claim.abort();
        let _ = publication
            .append(b"second", AppendOptions::default())
            .unwrap();

        let mut seen = Vec::new();
        let summary = subscription
            .poll(|bytes, _| seen.push(bytes.to_vec()), MessageLimit::new(8))
            .unwrap();
        assert_eq!(summary.delivered, 1);
        assert_eq!(summary.overrun, None);
        assert_eq!(
            summary.aborted,
            Some(Aborted {
                position: aborted_at,
                extent: 96,
            })
        );
        assert_eq!(seen, vec![b"first".to_vec()]);
        // Already past the extent: nothing to acknowledge.
        assert_eq!(subscription.position(), aborted_at + 96);

        let summary = subscription
            .poll(|bytes, _| seen.push(bytes.to_vec()), MessageLimit::new(8))
            .unwrap();
        assert_eq!(summary.delivered, 1);
        assert_eq!(summary.aborted, None);
        assert_eq!(seen, vec![b"first".to_vec(), b"second".to_vec()]);
    }

    /// The invalid-extension count is checked, with and without a hook: at
    /// its limit it keeps its value, reports the overflow, and the message
    /// is still delivered.
    #[test]
    fn the_invalid_extension_count_is_checked() {
        for traced in [false, true] {
            let buffer = buffer();
            let mut conductor = buffer.conductor_owned().unwrap();
            let mut subscription =
                ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            if traced {
                let (hook, _seen) = crate::trace::test_hook::recording(false);
                subscription = subscription.with_trace(
                    hook,
                    karyos_protocol::trace_hook::PublicationIdentity::default(),
                    karyos_protocol::trace_hook::SubscriberIdentity {
                        driver: [1, 2],
                        registration: 1,
                        incarnation: 1,
                    },
                );
            }
            subscription.invalid_extensions.count = u64::MAX;
            let mut publication = buffer.publication_owned().unwrap().unwrap();
            let mut bytes = [0u8; 64];
            bytes[0] = 9;
            let options = AppendOptions {
                extension: Some(bytes),
                ..AppendOptions::default()
            };
            let _ = publication.append(b"odd", options).unwrap();
            let mut seen = Vec::new();
            let summary = subscription
                .poll(|bytes, _| seen.push(bytes.to_vec()), MessageLimit::new(1))
                .unwrap();
            assert_eq!(summary.delivered, 1);
            assert_eq!(seen, vec![b"odd".to_vec()]);
            assert_eq!(
                subscription.invalid_extensions(),
                InvalidExtensions {
                    count: u64::MAX,
                    overflowed: true,
                }
            );
        }
    }

    /// An abort first in line still stops the poll with nothing delivered,
    /// and counts as one of the bounded lower-layer polls.
    #[test]
    fn an_aborted_block_alone_is_reported_with_no_delivery() {
        let buffer = buffer();
        let mut conductor = buffer.conductor_owned().unwrap();
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = buffer.publication_owned().unwrap().unwrap();
        let ClaimOutcome::Claimed(claim) =
            publication.try_claim(8, AppendOptions::default()).unwrap()
        else {
            panic!("not claimed");
        };
        drop(claim);
        let summary = subscription
            .poll(|_, _| panic!("nothing to deliver"), MessageLimit::new(1))
            .unwrap();
        assert_eq!(summary.delivered, 0);
        assert_eq!(
            summary.aborted,
            Some(Aborted {
                position: 0,
                extent: 64,
            })
        );
    }

    /// Counts the drops of the exports it marks.
    struct DropMark(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for DropMark {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A remote subscription on a predecessor sealed after `before`, and a
    /// successor with cell `cell` registered for export 7 and its publisher.
    struct RemoteCutover {
        link: Arc<GenerationLink>,
        subscription: ClientSubscription,
        successor: Arc<LogBuffer>,
        publication: karyos_sys::log_buffer::Publication<Arc<LogBuffer>>,
        conductor: karyos_sys::log_buffer::Conductor<Arc<LogBuffer>>,
        cell: usize,
        detached: Arc<std::sync::atomic::AtomicUsize>,
    }

    fn remote_cutover() -> RemoteCutover {
        let predecessor = buffer();
        let mut conductor = predecessor.conductor_owned().unwrap();
        let link = GenerationLink::new_remote();
        let detached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap())
                .with_generation(Arc::clone(&link), 0)
                .unwrap()
                .with_export(Export::new(DropMark(Arc::clone(&detached))));
        let mut publication = predecessor.publication_owned().unwrap().unwrap();
        let _ = publication
            .append(b"before", AppendOptions::default())
            .unwrap();
        conductor.seal_for_cutover().unwrap();
        assert_eq!(
            publication
                .append(b"late", AppendOptions::default())
                .unwrap(),
            karyos_sys::log_buffer::AppendOutcome::Closed
        );
        let _ = conductor.duty_cycle().unwrap();
        let mut seen = Vec::new();
        let summary = subscription
            .poll(|bytes, _| seen.push(bytes.to_vec()), MessageLimit::new(8))
            .unwrap();
        assert_eq!(seen, vec![b"before".to_vec()]);
        // The seal is unresolved: not the end.
        assert_eq!(summary.closed, None);
        let successor = buffer();
        let mut successor_conductor = successor.conductor_owned().unwrap();
        let cell = successor_conductor
            .register_subscriber_with(Role::Required, false, 7)
            .unwrap();
        let successor_publication = successor.publication_owned().unwrap().unwrap();
        RemoteCutover {
            link,
            subscription,
            successor,
            publication: successor_publication,
            conductor: successor_conductor,
            cell,
            detached,
        }
    }

    #[test]
    fn a_remote_subscription_activates_its_prepared_successor_at_the_seal() {
        let RemoteCutover {
            link,
            mut subscription,
            successor,
            mut publication,
            cell,
            detached,
            ..
        } = remote_cutover();
        let prepared =
            Subscription::prepare_adopt(Arc::clone(&successor), cell, Role::Required, 7).unwrap();
        let scratch = vec![0u8; successor.max_message_length() as usize].into_boxed_slice();
        link.offer(
            1 << 20,
            Successor::PreparedSubscription {
                prepared,
                scratch,
                export: Export::new(DropMark(Arc::clone(&detached))),
            },
        )
        .unwrap();
        let _ = publication
            .append(b"after", AppendOptions::default())
            .unwrap();
        // The poll that crosses the seal neither allocates nor frees.
        let mut seen = None;
        let (summary, operations) = karyos_sys::alloc_count::count(|| {
            subscription
                .poll(
                    |bytes, info| {
                        if bytes == b"after" {
                            seen = Some(info.position);
                        }
                    },
                    MessageLimit::new(8),
                )
                .ok()
        });
        let summary = summary.unwrap();
        assert_eq!(operations, 0, "the move allocated or freed");
        assert_eq!(summary.closed, None);
        assert_eq!(summary.delivered, 1);
        assert_eq!(seen, Some(1 << 20));
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 0);
        drop(link.take_retired());
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    /// The remote subscription of [`remote_cutover`] as the one lane of an
    /// aggregate, as a subscription of every lane holds it.
    fn one_lane(subscription: ClientSubscription) -> crate::aggregate::AggregateSubscription {
        let lanes = vec![(karyos_sys::frame::Lane::ZERO, subscription)];
        let profile = crate::aggregate::image_profile(&lanes).unwrap();
        crate::aggregate::AggregateSubscription::of_stream(profile, lanes)
            .map_err(|refused| refused.error)
            .unwrap()
    }

    /// What the polls of `lanes` left in its bin.
    fn left(lanes: &crate::aggregate::AggregateSubscription) -> usize {
        lanes.leftovers().unwrap().lock().unwrap().len()
    }

    /// Empties the bin of `lanes`, as the client's service does.
    fn empty(lanes: &crate::aggregate::AggregateSubscription) {
        let mut emptied = Vec::new();
        crate::aggregate::empty_leftovers(lanes.leftovers().unwrap(), &mut emptied);
    }

    /// karyos#1433: a lane of an aggregate read in process moves to the
    /// successor its link offers with the buffer the driver allocated for
    /// it. The poll that crosses the seal neither allocates nor frees: the
    /// predecessor's cell and its assembly go to the bin, for the client's
    /// next service.
    #[test]
    fn an_in_process_lane_moves_to_its_successor_and_frees_nothing() {
        let (subscription, mut later) = testing::at_seal();
        let mut lanes = one_lane(subscription);
        let max = later.offer();
        let mut seen = None;
        let (poll, operations) = karyos_sys::alloc_count::count(|| {
            lanes.poll_image(
                |bytes, _, info| {
                    seen = Some((bytes.len(), info.position));
                    true
                },
                8,
                false,
            )
        });
        assert_eq!(operations, 0, "the move allocated or freed");
        assert!(poll.stopped.is_none(), "{:?}", poll.stopped);
        assert!(poll.failed.is_none(), "{:?}", poll.failed);
        assert_eq!(seen, Some((max as usize, testing::BASE)));
        assert_eq!(left(&lanes), 1);
        empty(&lanes);
        assert_eq!(left(&lanes), 0);
    }

    /// karyos#1433: an in-process lane whose cutover the driver fenced
    /// ends at its seal, and the poll frees nothing.
    #[test]
    fn an_in_process_lane_whose_cutover_was_fenced_ends_and_frees_nothing() {
        let (subscription, later) = testing::at_seal();
        let mut lanes = one_lane(subscription);
        later.fence();
        let (poll, operations) =
            karyos_sys::alloc_count::count(|| lanes.poll_image(|_, _, _| true, 8, false));
        assert_eq!(operations, 0, "the lane's end allocated or freed");
        let (_, summary) = poll.stopped.unwrap();
        assert!(summary.closed.is_some(), "{summary:?}");
        assert_eq!(left(&lanes), 1);
    }

    /// karyos#1433: what a move left with the lane is handed over by the
    /// next poll that finds the bin free, with no further cutover and no
    /// end. The bin's lock is held at the move (as while the client
    /// empties it), so the predecessor stays with the lane; once the lock
    /// is free, an ordinary poll of the lane, open and at no seal, hands
    /// it over. Neither poll allocates or frees.
    #[test]
    fn an_open_lane_hands_its_predecessor_over_once_the_bin_is_free() {
        let (subscription, mut later) = testing::at_seal();
        let mut lanes = one_lane(subscription);
        let bin = Arc::clone(lanes.leftovers().unwrap());
        let _ = later.offer();
        let emptying = bin.lock().unwrap();
        let (poll, operations) =
            karyos_sys::alloc_count::count(|| lanes.poll_image(|_, _, _| true, 8, false));
        assert_eq!(operations, 0, "the move allocated or freed");
        assert!(poll.stopped.is_none() && poll.failed.is_none());
        assert_eq!(poll.delivered, 1, "the lane moved and read its successor");
        assert!(emptying.is_empty());
        drop(emptying);
        let (poll, operations) =
            karyos_sys::alloc_count::count(|| lanes.poll_image(|_, _, _| true, 8, false));
        assert_eq!(operations, 0, "the hand-over allocated or freed");
        assert!(poll.stopped.is_none() && poll.failed.is_none());
        assert_eq!(poll.delivered, 0);
        assert_eq!(left(&lanes), 1, "the predecessor stayed with the open lane");
    }

    /// karyos#1433, the bound of what a lane holds for the control path:
    /// one predecessor. While the bin has not taken it (here its lock is
    /// held, as while the client empties it), the lane moved once and
    /// waits at its next seal, dropping nothing and delivering nothing;
    /// once the bin takes it the lane moves on. No poll allocates or
    /// frees.
    #[test]
    fn an_in_process_lane_waits_at_its_seal_until_its_last_predecessor_is_taken() {
        let first = buffer();
        let mut first_conductor = first.conductor_owned().unwrap();
        let link = GenerationLink::new();
        let subscription =
            ClientSubscription::new(first_conductor.subscribe(Role::Required).unwrap())
                .with_generation(Arc::clone(&link), 0)
                .unwrap();
        let mut lanes = one_lane(subscription);
        let bin = Arc::clone(lanes.leftovers().unwrap());
        let mut first_publication = first.publication_owned().unwrap().unwrap();
        let second = buffer();
        let mut second_conductor = second.conductor_owned().unwrap();
        let mut second_publication = second.publication_owned().unwrap().unwrap();
        let third = buffer();
        let mut third_conductor = third.conductor_owned().unwrap();
        let mut third_publication = third.publication_owned().unwrap().unwrap();
        // The first cutover: the first mapping seals, the second is offered.
        first_conductor.seal_for_cutover().unwrap();
        assert_eq!(
            first_publication
                .append(b"late", AppendOptions::default())
                .unwrap(),
            karyos_sys::log_buffer::AppendOutcome::Closed
        );
        assert!(link.set_pending());
        let _ = first_conductor.duty_cycle().unwrap();
        let scratch = vec![0u8; second.max_message_length() as usize].into_boxed_slice();
        let inner = second_conductor.subscribe(Role::Required).unwrap();
        let _ = second_publication
            .append(b"second", AppendOptions::default())
            .unwrap();
        assert!(
            link.offer(1 << 20, Successor::Subscription { inner, scratch })
                .is_ok()
        );
        let mut seen = Vec::new();
        let emptying = bin.lock().unwrap();
        let poll = |lanes: &mut crate::aggregate::AggregateSubscription,
                    seen: &mut Vec<Vec<u8>>| {
            let (poll, operations) = karyos_sys::alloc_count::count(|| {
                let mut taken = None;
                let poll = lanes.poll_image(
                    |bytes, _, _| {
                        taken = Some(bytes.first().copied());
                        true
                    },
                    1,
                    false,
                );
                (poll, taken)
            });
            assert_eq!(operations, 0, "a poll allocated or freed");
            let (poll, taken) = poll;
            if let Some(first) = taken {
                seen.push(first.into_iter().collect());
            }
            poll
        };
        // The lane reads up to its seal and moves, in one poll or two; its
        // predecessor stays with it, the bin being held.
        let mut moved = poll(&mut lanes, &mut seen);
        if moved.delivered == 0 {
            assert!(moved.stopped.is_none(), "{:?}", moved.stopped);
            moved = poll(&mut lanes, &mut seen);
        }
        assert_eq!(moved.delivered, 1);
        assert_eq!(seen, [b"s".to_vec()]);
        assert!(emptying.is_empty());
        // The second cutover, offered while that predecessor still waits.
        second_conductor.seal_for_cutover().unwrap();
        assert_eq!(
            second_publication
                .append(b"late", AppendOptions::default())
                .unwrap(),
            karyos_sys::log_buffer::AppendOutcome::Closed
        );
        assert!(link.set_pending());
        let _ = second_conductor.duty_cycle().unwrap();
        let scratch = vec![0u8; third.max_message_length() as usize].into_boxed_slice();
        let inner = third_conductor.subscribe(Role::Required).unwrap();
        let _ = third_publication
            .append(b"third", AppendOptions::default())
            .unwrap();
        assert!(
            link.offer(2 << 20, Successor::Subscription { inner, scratch })
                .is_ok()
        );
        for _ in 0..3 {
            let waiting = poll(&mut lanes, &mut seen);
            assert_eq!(waiting.delivered, 0);
            assert!(waiting.stopped.is_none(), "{:?}", waiting.stopped);
            assert!(waiting.failed.is_none(), "{:?}", waiting.failed);
        }
        assert_eq!(link.status(), crate::LinkStatus::Offered);
        assert!(emptying.is_empty());
        // The bin is free again: it takes the predecessor, and the lane moves.
        drop(emptying);
        let mut moved = poll(&mut lanes, &mut seen);
        if moved.delivered == 0 {
            moved = poll(&mut lanes, &mut seen);
        }
        assert_eq!(moved.delivered, 1);
        assert_eq!(seen, [b"s".to_vec(), b"t".to_vec()]);
        assert_eq!(left(&lanes), 2);
        drop((first_publication, second_publication, third_publication));
    }

    /// karyos#1433: a lane that ends while its link holds a successor it
    /// never moved to (here it is revoked with one offered) frees neither
    /// in the poll: its reader and the successor go to the bin.
    #[test]
    fn a_lane_that_ends_with_a_successor_offered_frees_nothing() {
        let first = buffer();
        let mut conductor = first.conductor_owned().unwrap();
        let link = GenerationLink::new();
        let inner = conductor.subscribe_as(Role::Required, false, 7).unwrap();
        let cell = inner.cell();
        let subscription = ClientSubscription::new(inner)
            .with_generation(Arc::clone(&link), 0)
            .unwrap();
        let mut lanes = one_lane(subscription);
        let second = buffer();
        let mut second_conductor = second.conductor_owned().unwrap();
        assert!(link.set_pending());
        let scratch = vec![0u8; second.max_message_length() as usize].into_boxed_slice();
        let inner = second_conductor.subscribe(Role::Required).unwrap();
        assert!(
            link.offer(1 << 20, Successor::Subscription { inner, scratch })
                .is_ok()
        );
        assert!(
            conductor
                .revoke_participant(cell, 7, karyos_sys::log_buffer::LossPolicy::Abort)
                .is_ok()
        );
        let held = (Arc::strong_count(&first), Arc::strong_count(&second));
        let (poll, operations) =
            karyos_sys::alloc_count::count(|| lanes.poll_image(|_, _, _| true, 8, false));
        assert_eq!(operations, 0, "the lane's end allocated or freed");
        let (_, summary) = poll.stopped.unwrap();
        assert!(summary.revoked.is_some(), "{summary:?}");
        assert_eq!(link.status(), crate::LinkStatus::Closed);
        assert_eq!(
            (Arc::strong_count(&first), Arc::strong_count(&second)),
            held
        );
        assert_eq!(left(&lanes), 2);
        empty(&lanes);
        assert_eq!(
            (Arc::strong_count(&first), Arc::strong_count(&second)),
            (held.0 - 1, held.1 - 1)
        );
    }

    /// karyos#1433: a lane whose stream was never reconfigured ends at its
    /// seal without allocating. Nothing locks the lane's generation link
    /// before that poll, which closes it: the link's lock is made with the
    /// link (`crate::prelocked`), since the standard library's mutex
    /// allocates at its first lock on macOS.
    #[test]
    fn a_lane_whose_link_was_never_used_ends_and_allocates_nothing() {
        use karyos_sys::log_buffer::SealReason;

        let first = buffer();
        let mut conductor = first.conductor_owned().unwrap();
        let link = GenerationLink::new();
        let subscription = ClientSubscription::new(conductor.subscribe(Role::Required).unwrap())
            .with_generation(Arc::clone(&link), 0)
            .unwrap();
        let mut lanes = one_lane(subscription);
        conductor
            .seal_with_reason(SealReason::StreamRemoved)
            .unwrap();
        let _ = conductor.duty_cycle().unwrap();
        let (poll, operations) =
            karyos_sys::alloc_count::count(|| lanes.poll_image(|_, _, _| true, 8, false));
        assert_eq!(operations, 0, "the lane's end allocated or freed");
        let (_, summary) = poll.stopped.unwrap();
        assert_eq!(summary.close_reason, Some(SealReason::StreamRemoved));
        assert_eq!(link.status(), crate::LinkStatus::Closed);
    }

    /// karyos#1433: the same of a subscription of one lane: the poll that
    /// ends it at its seal is the first to lock its generation link, and
    /// allocates nothing.
    #[test]
    fn a_stream_whose_link_was_never_used_ends_and_allocates_nothing() {
        use karyos_sys::log_buffer::SealReason;

        let second = buffer();
        let mut conductor = second.conductor_owned().unwrap();
        let link = GenerationLink::new();
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Required).unwrap())
                .with_generation(Arc::clone(&link), 0)
                .unwrap();
        conductor
            .seal_with_reason(SealReason::StreamRemoved)
            .unwrap();
        let _ = conductor.duty_cycle().unwrap();
        let (closed, operations) = karyos_sys::alloc_count::count(|| {
            subscription
                .poll(|_, _| {}, MessageLimit::new(8))
                .ok()
                .and_then(|summary| summary.close_reason)
        });
        assert_eq!(operations, 0, "the stream's end allocated or freed");
        assert_eq!(closed, Some(SealReason::StreamRemoved));
    }

    /// karyos#1433: a lane of an aggregate that a remote client reads
    /// activates its prepared successor at the seal, as a stream
    /// subscription does. The poll that crosses the seal neither
    /// allocates nor frees: the predecessor's handle, its assembly and its
    /// export wait in the link for the control path.
    #[test]
    fn a_remote_lane_activates_its_prepared_successor_at_the_seal() {
        let RemoteCutover {
            link,
            subscription,
            successor,
            mut publication,
            cell,
            detached,
            ..
        } = remote_cutover();
        let mut lanes = one_lane(subscription);
        let prepared =
            Subscription::prepare_adopt(Arc::clone(&successor), cell, Role::Required, 7).unwrap();
        let scratch = vec![0u8; successor.max_message_length() as usize].into_boxed_slice();
        link.offer(
            1 << 20,
            Successor::PreparedSubscription {
                prepared,
                scratch,
                export: Export::new(DropMark(Arc::clone(&detached))),
            },
        )
        .unwrap();
        let _ = publication
            .append(b"after", AppendOptions::default())
            .unwrap();
        let mut seen = None;
        let (poll, operations) = karyos_sys::alloc_count::count(|| {
            lanes.poll_image(
                |bytes, lane, info| {
                    if bytes == b"after" {
                        seen = Some((lane, info.position));
                    }
                    true
                },
                8,
                false,
            )
        });
        assert_eq!(operations, 0, "the move allocated or freed");
        assert!(poll.stopped.is_none(), "{:?}", poll.stopped);
        assert!(poll.failed.is_none(), "{:?}", poll.failed);
        assert_eq!(poll.delivered, 1);
        assert_eq!(seen, Some((karyos_sys::frame::Lane::ZERO, 1 << 20)));
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 0);
        drop(link.take_retired());
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 1);
        // The lane reads on from the successor.
        let _ = publication
            .append(b"later", AppendOptions::default())
            .unwrap();
        let poll = lanes.poll_image(|bytes, _, _| bytes == b"later", 8, false);
        assert_eq!(poll.delivered, 1);
    }

    /// karyos#1433: a remote lane whose successor the driver fenced ends
    /// at its seal, and the poll neither allocates nor frees: its reader
    /// goes to the bin, and so do the prepared handle and its export, for
    /// the client's next service. The lane's own export stays with its
    /// handle until that is released.
    #[test]
    fn a_remote_lane_whose_successor_was_fenced_ends() {
        let RemoteCutover {
            link,
            subscription,
            successor,
            mut conductor,
            cell,
            detached,
            ..
        } = remote_cutover();
        let mut lanes = one_lane(subscription);
        let prepared =
            Subscription::prepare_adopt(Arc::clone(&successor), cell, Role::Required, 7).unwrap();
        assert!(conductor.fence_subscriber(cell, 7));
        let scratch = vec![0u8; successor.max_message_length() as usize].into_boxed_slice();
        link.offer(
            1 << 20,
            Successor::PreparedSubscription {
                prepared,
                scratch,
                export: Export::new(DropMark(Arc::clone(&detached))),
            },
        )
        .unwrap();
        let (poll, operations) =
            karyos_sys::alloc_count::count(|| lanes.poll_image(|_, _, _| true, 8, false));
        assert_eq!(operations, 0, "the lane's end allocated or freed");
        let (lane, summary) = poll.stopped.unwrap();
        assert_eq!(lane, karyos_sys::frame::Lane::ZERO);
        assert!(summary.closed.is_some(), "{summary:?}");
        assert_eq!(link.status(), crate::LinkStatus::Closed);
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 0);
        // The lane took what the link kept, for the bin.
        assert!(link.take_retired().is_none());
        assert_eq!(left(&lanes), 2);
        empty(&lanes);
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 1);
        drop(lanes);
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[test]
    fn a_remote_subscription_whose_successor_was_fenced_ends() {
        let RemoteCutover {
            link,
            mut subscription,
            successor,
            mut conductor,
            cell,
            detached,
            ..
        } = remote_cutover();
        let prepared =
            Subscription::prepare_adopt(Arc::clone(&successor), cell, Role::Required, 7).unwrap();
        assert!(conductor.fence_subscriber(cell, 7));
        let scratch = vec![0u8; successor.max_message_length() as usize].into_boxed_slice();
        link.offer(
            1 << 20,
            Successor::PreparedSubscription {
                prepared,
                scratch,
                export: Export::new(DropMark(Arc::clone(&detached))),
            },
        )
        .unwrap();
        let summary = subscription.poll(|_, _| {}, MessageLimit::new(8)).unwrap();
        assert!(summary.closed.is_some());
        assert_eq!(link.status(), crate::LinkStatus::Closed);
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 0);
        drop(link.take_retired());
        assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    /// The allocations (reallocations included) and the frees of `call`
    /// on this thread, apart.
    fn counted<R>(call: impl FnOnce() -> R) -> (R, (u64, u64)) {
        let ((result, operations), allocations) =
            karyos_sys::alloc_count::count_allocations(|| karyos_sys::alloc_count::count(call));
        (result, (allocations, operations - allocations))
    }

    /// karyos#1456, the in-process cutover: a subscription of one lane
    /// moves to the successor its link offers, and the poll that crosses
    /// the seal neither allocates nor frees.
    #[test]
    fn an_in_process_subscription_moves_to_its_successor_and_frees_nothing() {
        let (mut subscription, mut later) = testing::at_seal();
        let max = later.offer();
        let mut seen = None;
        let (summary, counts) = counted(|| {
            subscription
                .poll(
                    |bytes, info| seen = Some((bytes.len(), info.position)),
                    MessageLimit::new(8),
                )
                .ok()
        });
        assert_eq!(counts, (0, 0), "the move's allocations and frees");
        assert_eq!(summary.unwrap().delivered, 1);
        assert_eq!(seen, Some((max as usize, testing::BASE)));
    }

    /// karyos#1456, closed at the seal: a subscription of one lane whose
    /// in-process cutover the driver fenced ends at its seal, and neither
    /// that poll nor a later one allocates or frees.
    #[test]
    fn an_in_process_subscription_whose_cutover_was_fenced_ends_and_frees_nothing() {
        let (mut subscription, later) = testing::at_seal();
        later.fence();
        for _ in 0..2 {
            let (summary, counts) =
                counted(|| subscription.poll(|_, _| {}, MessageLimit::new(8)).ok());
            assert_eq!(counts, (0, 0), "the end's allocations and frees");
            assert!(summary.unwrap().closed.is_some());
        }
    }

    /// One mapping of a stream in the tests of two cutovers: its buffer,
    /// its conductor and its publication.
    struct Mapping {
        buffer: Arc<LogBuffer>,
        conductor: karyos_sys::log_buffer::Conductor<Arc<LogBuffer>>,
        publication: karyos_sys::log_buffer::Publication<Arc<LogBuffer>>,
    }

    fn mapping() -> Mapping {
        let buffer = buffer();
        let conductor = buffer.conductor_owned().unwrap();
        let publication = buffer.publication_owned().unwrap().unwrap();
        Mapping {
            buffer,
            conductor,
            publication,
        }
    }

    /// The driver's side of a cutover from `from` to `to` at `base`, and
    /// nothing more of the driver: a last message, the seal and its
    /// position, the link pending, the successor's cell and copy buffer,
    /// a first message, and the offer. It never looks at the link's flag.
    fn cut_over(link: &GenerationLink, from: &mut Mapping, to: &mut Mapping, base: u64) {
        let _ = from
            .publication
            .append(b"last", AppendOptions::default())
            .unwrap();
        from.conductor.seal_for_cutover().unwrap();
        // The writer sees the seal, which completes it.
        assert_eq!(
            from.publication
                .append(b"late", AppendOptions::default())
                .unwrap(),
            karyos_sys::log_buffer::AppendOutcome::Closed
        );
        assert!(link.set_pending());
        // The seal's position: what the driver waits for before it offers.
        let _ = from.conductor.duty_cycle().unwrap();
        let inner = to.conductor.subscribe(Role::Required).unwrap();
        let scratch = vec![0u8; to.buffer.max_message_length() as usize].into_boxed_slice();
        let _ = to
            .publication
            .append(b"first", AppendOptions::default())
            .unwrap();
        assert!(
            link.offer(base, Successor::Subscription { inner, scratch })
                .is_ok()
        );
    }

    /// karyos#1456: a handle nobody services moves twice, and its driver
    /// does nothing between the two moves but the second cutover itself:
    /// no duty cycle looks at the link. Neither move allocates, frees or
    /// waits. Each leaves its predecessor in the link's slot, which holds
    /// one entry: the slot is empty at the second move because the offer
    /// of the second successor emptied it, on the driver's side. The
    /// first predecessor's mapping is given up by that offer and the
    /// second one's by the driver's next look.
    #[test]
    fn a_subscription_moves_twice_with_no_duty_cycle_between_and_frees_nothing() {
        let (mut first, mut second, mut third) = (mapping(), mapping(), mapping());
        let link = GenerationLink::new();
        let inner = first.conductor.subscribe(Role::Required).unwrap();
        let cell = inner.cell();
        let mut subscription = ClientSubscription::new(inner)
            .with_generation(Arc::clone(&link), 0)
            .unwrap();
        // Each mapping as held with its reader on it: by the test, its
        // conductor, its publication and the reader.
        let held = Arc::strong_count(&first.buffer);
        assert!(first.conductor.cell_position(cell).is_some());
        // The reader's polls alone, each counted, with nothing done on
        // the driver's side between them: what three of them delivered.
        let poll = |subscription: &mut ClientSubscription| {
            let (mut delivered, mut bytes) = (0u32, 0usize);
            for _ in 0..3 {
                let (summary, counts) = counted(|| {
                    subscription
                        .poll(|message, _| bytes += message.len(), MessageLimit::new(8))
                        .ok()
                });
                assert_eq!(counts, (0, 0), "a move's allocations and frees");
                delivered += summary.unwrap().delivered;
            }
            (delivered, bytes)
        };

        cut_over(&link, &mut first, &mut second, 1 << 20);
        // The last message of the predecessor and the first of the
        // successor: it did not wait for anyone.
        assert_eq!(poll(&mut subscription), (2, 9));
        assert_eq!(subscription.position() >> 20, 1);
        // The predecessor's cell is free, and its mapping still held by
        // what the move left.
        assert_eq!(first.conductor.cell_position(cell), None);
        assert_eq!(Arc::strong_count(&first.buffer), held);

        // No look at the link: the driver's next step is the next cutover.
        cut_over(&link, &mut second, &mut third, 2 << 20);
        assert_eq!(
            Arc::strong_count(&first.buffer),
            held - 1,
            "the offer left the first predecessor in the slot"
        );
        assert_eq!(poll(&mut subscription), (2, 9));
        assert_eq!(subscription.position() >> 20, 2);
        assert_eq!(Arc::strong_count(&second.buffer), held);
        // The driver's look: the flag is set, the entry taken.
        assert!(link.drop_left());
        assert_eq!(Arc::strong_count(&second.buffer), held - 1);
        assert!(!link.drop_left());
        assert_eq!(Arc::strong_count(&third.buffer), held);
    }

    /// What the link of [`lapped`] holds when the reader is lapped.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Held {
        /// An in-process successor, offered and never moved to.
        Offered,
        /// Nothing: the driver fenced the cutover.
        Fenced,
        /// A remote grant's successor, prepared and never activated.
        Prepared,
    }

    /// An optional reader under `Close`, lapped, with an export, whose
    /// link holds `Held`: the fixture of the close tests.
    struct Lapped {
        subscription: ClientSubscription,
        /// The driver's end of the link, weak as the driver holds it: the
        /// handle's reference is the last.
        link: std::sync::Weak<GenerationLink>,
        buffers: [Arc<LogBuffer>; 2],
        conductors: [karyos_sys::log_buffer::Conductor<Arc<LogBuffer>>; 2],
        /// The drops of the handle's export, and of the prepared
        /// successor's.
        detached: [Arc<std::sync::atomic::AtomicUsize>; 2],
        /// The successor's cell, registered for export 7 ([`Held::Prepared`]).
        cell: Option<usize>,
        _publication: karyos_sys::log_buffer::Publication<Arc<LogBuffer>>,
    }

    impl Lapped {
        /// The references to each buffer.
        fn held(&self) -> [usize; 2] {
            self.buffers.each_ref().map(Arc::strong_count)
        }

        /// The drops of each export.
        fn detached(&self) -> [usize; 2] {
            self.detached
                .each_ref()
                .map(|count| count.load(std::sync::atomic::Ordering::Relaxed))
        }

        /// One counted poll: it reports the close and neither allocates
        /// nor frees.
        fn poll(&mut self) -> Overrun {
            let subscription = &mut self.subscription;
            let (summary, counts) =
                counted(|| subscription.poll(|_, _| {}, MessageLimit::new(8)).ok());
            assert_eq!(counts, (0, 0), "the poll's allocations and frees");
            let summary = summary.unwrap();
            assert_eq!(summary.rejoin, Some(RejoinOutcome::Closed));
            summary.closed_by_overrun.unwrap()
        }
    }

    fn lapped(held: Held, bin: Option<&Leftovers<HeapTerms>>) -> Lapped {
        // [`buffer`] with the spare slot an optional reader's credit
        // needs, and one subscriber cell: a second reader registers only
        // once the first one's cell is free.
        let roomy = || {
            let mut config = *buffer().config();
            config.spare_slots = 3;
            config.max_subscribers = 1;
            Arc::new(LogBuffer::new(config).unwrap())
        };
        let buffers: [Arc<LogBuffer>; 2] = [roomy(), roomy()];
        let mut conductors = buffers
            .each_ref()
            .map(|buffer| buffer.conductor_owned().unwrap());
        let [first, second] = &buffers;
        let [conductor, second_conductor] = &mut conductors;
        let link = if held == Held::Prepared {
            GenerationLink::new_remote()
        } else {
            GenerationLink::new()
        };
        let detached = [(); 2].map(|()| Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let mut subscription =
            ClientSubscription::new(conductor.subscribe(Role::Optional).unwrap())
                .with_generation(Arc::clone(&link), 0)
                .unwrap()
                .with_rejoin(RejoinPolicy::Close)
                .with_export(Export::new(DropMark(Arc::clone(&detached[0]))));
        if let Some(bin) = bin {
            subscription = subscription.with_bin(Arc::clone(bin));
        }
        let scratch = vec![0u8; second.max_message_length() as usize].into_boxed_slice();
        let mut cell = None;
        match held {
            Held::Offered => {
                assert!(link.set_pending());
                let inner = second_conductor.subscribe(Role::Optional).unwrap();
                assert!(
                    link.offer(1 << 20, Successor::Subscription { inner, scratch })
                        .is_ok()
                );
            }
            Held::Fenced => {
                assert!(link.set_pending());
                assert!(link.fence().is_none());
            }
            Held::Prepared => {
                let registered = second_conductor
                    .register_subscriber(Role::Optional, 7)
                    .unwrap();
                let prepared =
                    Subscription::prepare_adopt(Arc::clone(second), registered, Role::Optional, 7)
                        .unwrap();
                assert!(
                    link.offer(
                        1 << 20,
                        Successor::PreparedSubscription {
                            prepared,
                            scratch,
                            export: Export::new(DropMark(Arc::clone(&detached[1]))),
                        },
                    )
                    .is_ok()
                );
                cell = Some(registered);
            }
        }
        let mut publication = first.publication_owned().unwrap().unwrap();
        for _ in 0..300 {
            let _ = publication.append(&[1; 3000], AppendOptions::default());
            let _ = conductor.duty_cycle().unwrap();
        }
        let weak = Arc::downgrade(&link);
        drop(link);
        Lapped {
            subscription,
            link: weak,
            buffers,
            conductors,
            detached,
            cell,
            _publication: publication,
        }
    }

    /// A bin as a client makes it for a subscription of one lane.
    fn bin() -> Leftovers<HeapTerms> {
        Arc::new(crate::prelocked::mutex(Vec::with_capacity(LEFT_BY_CLOSE)))
    }

    /// The client's service of `bin`.
    fn serve(bin: &Leftovers<HeapTerms>) {
        let mut emptied = Vec::with_capacity(LEFT_BY_CLOSE);
        crate::aggregate::empty_leftovers(bin, &mut emptied);
    }

    /// karyos#1456, the close by the rejoin policy of a handle no client
    /// made, and every poll after it: an optional reader under `Close` is
    /// lapped while its link holds a successor it never moved to and it
    /// holds an export. The poll that closes it neither allocates nor
    /// frees, sends no `Detach`, gives up no mapping and keeps the link,
    /// whose last reference is the handle's; and it frees both readers'
    /// cells, with no later poll: each buffer registers its one
    /// subscriber again. Later polls say the same and touch nothing.
    /// Nothing is given up until the handle is dropped, on the control
    /// path, and everything is then.
    #[test]
    fn a_close_by_the_rejoin_policy_frees_its_cells_and_nothing_else_in_the_poll() {
        let mut lapped = lapped(Held::Offered, None);
        let held = lapped.held();
        for conductor in &mut lapped.conductors {
            assert!(
                conductor.subscribe(Role::Optional).is_err(),
                "a cell was free before the close"
            );
        }
        let overrun = lapped.poll();
        assert_eq!(lapped.detached(), [0, 0], "a Detach sent in the poll");
        assert_eq!(lapped.held(), held, "a mapping given up in the poll");
        assert!(
            lapped.link.upgrade().is_some(),
            "the link dropped in the poll"
        );
        // Both cells were freed by the poll that closed.
        for conductor in &mut lapped.conductors {
            drop(conductor.subscribe(Role::Optional).unwrap());
        }
        for _ in 0..3 {
            assert_eq!(lapped.poll(), overrun);
        }
        assert_eq!((lapped.detached(), lapped.held()), ([0, 0], held));
        assert!(lapped.subscription.generation_link().is_none());
        let Lapped {
            subscription,
            link,
            buffers,
            detached,
            ..
        } = lapped;
        drop(subscription);
        assert_eq!(detached[0].load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(
            buffers.each_ref().map(Arc::strong_count),
            [held[0] - 1, held[1] - 1]
        );
        assert!(link.upgrade().is_none());
    }

    /// karyos#1456, the close of a handle a client made: what the close
    /// left goes to the client's bin in the poll that closes, which still
    /// neither allocates nor frees and sends no `Detach`; the client's
    /// next service gives up the mappings, sends the `Detach` and drops
    /// the link. The handle then holds nothing more to give up.
    #[test]
    fn a_closed_subscription_hands_what_it_left_to_its_clients_bin() {
        let bin = bin();
        let mut lapped = lapped(Held::Offered, Some(&bin));
        let held = lapped.held();
        let overrun = lapped.poll();
        assert_eq!((lapped.detached(), lapped.held()), ([0, 0], held));
        assert!(lapped.link.upgrade().is_some());
        assert_eq!(bin.lock().unwrap().len(), LEFT_BY_CLOSE);
        for conductor in &mut lapped.conductors {
            drop(conductor.subscribe(Role::Optional).unwrap());
        }
        serve(&bin);
        assert_eq!(lapped.detached(), [1, 0]);
        assert_eq!(lapped.held(), [held[0] - 1, held[1] - 1]);
        assert!(lapped.link.upgrade().is_none());
        assert_eq!(lapped.poll(), overrun);
        assert!(bin.lock().unwrap().is_empty());
        let before = (lapped.detached(), lapped.held());
        let Lapped {
            subscription,
            buffers,
            detached,
            ..
        } = lapped;
        drop(subscription);
        assert_eq!(
            (
                detached
                    .each_ref()
                    .map(|count| count.load(std::sync::atomic::Ordering::Relaxed)),
                buffers.each_ref().map(Arc::strong_count)
            ),
            before
        );
    }

    /// karyos#1456, the close while the client empties its bin: the poll
    /// that closes cannot hand anything over, and still frees both cells
    /// in that poll, with no later one, sends no `Detach` and neither
    /// allocates nor frees. A service then finds nothing. The hand-over
    /// is tried again by each later poll, which returns at its top for a
    /// closed subscription: one more poll, one service, and the `Detach`
    /// is sent, by the service and not by the poll.
    #[test]
    fn a_close_with_its_bin_locked_frees_its_cells_and_hands_over_at_a_later_poll() {
        let bin = bin();
        let mut lapped = lapped(Held::Offered, Some(&bin));
        let held = lapped.held();
        let emptying = bin.lock().unwrap();
        let overrun = lapped.poll();
        assert!(emptying.is_empty());
        // Polled again while the bin is held: still nothing handed over,
        // nothing dropped.
        assert_eq!(lapped.poll(), overrun);
        assert!(emptying.is_empty());
        drop(emptying);
        assert_eq!((lapped.detached(), lapped.held()), ([0, 0], held));
        for conductor in &mut lapped.conductors {
            drop(conductor.subscribe(Role::Optional).unwrap());
        }
        serve(&bin);
        assert_eq!((lapped.detached(), lapped.held()), ([0, 0], held));
        // One more poll hands over; the service after it drops.
        assert_eq!(lapped.poll(), overrun);
        assert_eq!(bin.lock().unwrap().len(), LEFT_BY_CLOSE);
        assert_eq!(lapped.detached(), [0, 0], "a Detach sent in the poll");
        serve(&bin);
        assert_eq!(lapped.detached(), [1, 0]);
        assert_eq!(lapped.held(), [held[0] - 1, held[1] - 1]);
        assert!(lapped.link.upgrade().is_none());
    }

    /// karyos#1456, the close when the driver had fenced the cutover: the
    /// link holds no successor, and the close is the same, with a bin and
    /// without one.
    #[test]
    fn a_close_after_a_fenced_cutover_frees_nothing_in_the_poll() {
        for with_bin in [false, true] {
            let bin = bin();
            let mut lapped = lapped(Held::Fenced, with_bin.then_some(&bin));
            let held = lapped.held();
            let overrun = lapped.poll();
            assert_eq!((lapped.detached(), lapped.held()), ([0, 0], held));
            drop(lapped.conductors[0].subscribe(Role::Optional).unwrap());
            assert_eq!(lapped.poll(), overrun);
            serve(&bin);
            let given_up = usize::from(with_bin);
            assert_eq!(lapped.detached(), [given_up, 0]);
            assert_eq!(lapped.held(), [held[0] - given_up, held[1]]);
            assert_eq!(lapped.link.upgrade().is_none(), with_bin);
        }
    }

    /// karyos#1456, the close while a remote grant's successor is offered,
    /// prepared and never activated. Its cell is the driver's
    /// registration for the successor's export, which the driver ends
    /// only at that export's `Detach`: the poll that closes frees the
    /// cell itself, by adopting it and letting it go, and keeps the
    /// export, so no `Detach` of either grant is sent in the poll. The
    /// cell is then another subscriber's to take, before the late
    /// `Detach`: the driver's end of the old registration finds the cell
    /// another's and leaves it alone, and the new holder reads on.
    #[test]
    fn a_close_with_a_prepared_successor_frees_its_cell_and_a_late_detach_spares_the_next_holder() {
        let bin = bin();
        let mut lapped = lapped(Held::Prepared, Some(&bin));
        let held = lapped.held();
        let cell = lapped.cell.unwrap();
        let _ = lapped.poll();
        assert_eq!((lapped.detached(), lapped.held()), ([0, 0], held));
        // The successor's only cell, free before its `Detach`: the next
        // subscriber takes it.

        let inner = lapped.conductors[1]
            .subscribe_as(Role::Optional, false, 8)
            .unwrap();
        assert_eq!(inner.cell(), cell);
        let mut next = ClientSubscription::new(inner);
        // The service: both mappings given up, both `Detach` sent.
        serve(&bin);
        assert_eq!(lapped.detached(), [1, 1]);
        // The driver serves the late `Detach` of export 7: the cell is
        // export 8's now.
        assert!(!lapped.conductors[1].end_subscriber(cell, 7));
        let mut publication = lapped.buffers[1].publication_owned().unwrap().unwrap();
        let _ = publication
            .append(b"to the next holder", AppendOptions::default())
            .unwrap();
        let mut seen = Vec::new();
        let summary = next
            .poll(|bytes, _| seen.push(bytes.to_vec()), MessageLimit::new(8))
            .unwrap();
        assert_eq!((summary.delivered, summary.revoked), (1, None));
        assert_eq!(seen, vec![b"to the next holder".to_vec()]);
    }

    /// karyos#1456, the close of a remote handle that moved and whose
    /// client has not served its link since: the link's slot still holds
    /// the predecessor with its cell, as a remote move leaves it. The
    /// poll that closes frees that cell with the handle's own, each by
    /// one atomic step, sends no `Detach` and neither allocates nor
    /// frees. The client's service then gives up both mappings and sends
    /// both `Detach`.
    #[test]
    fn a_close_after_a_remote_move_frees_the_cell_its_link_kept() {
        let roomy = || {
            let mut config = *buffer().config();
            config.spare_slots = 3;
            Arc::new(LogBuffer::new(config).unwrap())
        };
        let (first, second) = (roomy(), roomy());
        let mut first_conductor = first.conductor_owned().unwrap();
        let mut second_conductor = second.conductor_owned().unwrap();
        let link = GenerationLink::new_remote();
        let detached = [(); 2].map(|()| Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let sent = || {
            detached
                .each_ref()
                .map(|count| count.load(std::sync::atomic::Ordering::Relaxed))
        };
        let bin = bin();
        let inner = first_conductor.subscribe(Role::Optional).unwrap();
        let kept = inner.cell();
        let mut subscription = ClientSubscription::new(inner)
            .with_generation(Arc::clone(&link), 0)
            .unwrap()
            .with_rejoin(RejoinPolicy::Close)
            .with_export(Export::new(DropMark(Arc::clone(&detached[0]))))
            .with_bin(Arc::clone(&bin));
        // The cutover, as the driver makes it for a remote grant.
        let mut last = first.publication_owned().unwrap().unwrap();
        let _ = last.append(b"last", AppendOptions::default()).unwrap();
        first_conductor.seal_for_cutover().unwrap();
        assert_eq!(
            last.append(b"late", AppendOptions::default()).unwrap(),
            karyos_sys::log_buffer::AppendOutcome::Closed
        );
        let _ = first_conductor.duty_cycle().unwrap();
        let cell = second_conductor
            .register_subscriber(Role::Optional, 7)
            .unwrap();
        let prepared =
            Subscription::prepare_adopt(Arc::clone(&second), cell, Role::Optional, 7).unwrap();
        let scratch = vec![0u8; second.max_message_length() as usize].into_boxed_slice();
        assert!(
            link.offer(
                1 << 20,
                Successor::PreparedSubscription {
                    prepared,
                    scratch,
                    export: Export::new(DropMark(Arc::clone(&detached[1]))),
                },
            )
            .is_ok()
        );
        let mut publication = second.publication_owned().unwrap().unwrap();
        let _ = publication
            .append(b"first", AppendOptions::default())
            .unwrap();
        let mut bytes = 0usize;
        for _ in 0..3 {
            let _ = subscription
                .poll(|message, _| bytes += message.len(), MessageLimit::new(8))
                .unwrap();
        }
        assert_eq!(bytes, 9, "it moved to its successor");
        // No service ran: the slot holds the predecessor with its cell.
        assert!(first_conductor.cell_position(kept).is_some());
        assert!(second_conductor.cell_position(cell).is_some());
        let held = [Arc::strong_count(&first), Arc::strong_count(&second)];
        // Lapped on the successor.
        for _ in 0..300 {
            let _ = publication.append(&[1; 3000], AppendOptions::default());
            let _ = second_conductor.duty_cycle().unwrap();
        }
        let (summary, counts) = counted(|| subscription.poll(|_, _| {}, MessageLimit::new(8)).ok());
        assert_eq!(counts, (0, 0), "the poll's allocations and frees");
        assert!(summary.unwrap().closed_by_overrun.is_some());
        assert_eq!(
            first_conductor.cell_position(kept),
            None,
            "the cell of the predecessor the link kept"
        );
        assert_eq!(second_conductor.cell_position(cell), None);
        assert_eq!(sent(), [0, 0], "a Detach sent in the poll");
        assert_eq!(
            [Arc::strong_count(&first), Arc::strong_count(&second)],
            held
        );
        drop(link);
        serve(&bin);
        assert_eq!(sent(), [1, 1]);
        assert_eq!(
            [Arc::strong_count(&first), Arc::strong_count(&second)],
            [held[0] - 1, held[1] - 1]
        );
    }

    /// karyos#1456, revoked: a subscription of one lane whose participant
    /// the driver revoked reports it at every poll, and no poll allocates
    /// or frees.
    #[test]
    fn a_revoked_subscription_frees_nothing_in_the_poll() {
        let first = buffer();
        let mut conductor = first.conductor_owned().unwrap();
        let link = GenerationLink::new();
        let inner = conductor.subscribe_as(Role::Required, false, 7).unwrap();
        let cell = inner.cell();
        let mut subscription = ClientSubscription::new(inner)
            .with_generation(Arc::clone(&link), 0)
            .unwrap();
        assert!(
            conductor
                .revoke_participant(cell, 7, karyos_sys::log_buffer::LossPolicy::Abort)
                .is_ok()
        );
        for _ in 0..2 {
            let (summary, counts) =
                counted(|| subscription.poll(|_, _| {}, MessageLimit::new(8)).ok());
            assert_eq!(counts, (0, 0), "the revocation's allocations and frees");
            assert!(summary.unwrap().revoked.is_some());
        }
    }

    /// A holding poll never moves to a successor offered after the caller
    /// read the largest message: it stops at the seal, delivers nothing,
    /// and `advance` moves, after which the largest message grew and a
    /// message of exactly that length is delivered (item 57, FFI F4).
    #[test]
    fn a_holding_poll_leaves_a_larger_successor_to_advance() {
        let (mut subscription, mut later) = testing::at_seal();
        let before = subscription.max_message_length();
        let max = later.offer();
        assert!(max > before);
        let mut seen = Vec::new();
        let summary = subscription
            .poll_holding(|bytes, _| seen.push(bytes.len()), MessageLimit::new(8))
            .unwrap();
        assert!(summary.stopped_at_seal);
        assert_eq!((summary.delivered, summary.closed), (0, None));
        assert!(seen.is_empty());
        assert_eq!(subscription.max_message_length(), before, "not moved");
        subscription.advance();
        assert_eq!(subscription.max_message_length(), max);
        let summary = subscription
            .poll_holding(|bytes, _| seen.push(bytes.len()), MessageLimit::new(8))
            .unwrap();
        assert!(!summary.stopped_at_seal);
        assert_eq!(summary.delivered, 1);
        assert_eq!(seen, [max as usize]);
    }

    /// A moving poll still moves within the poll, as before.
    #[test]
    fn a_moving_poll_still_moves_at_the_seal() {
        let (mut subscription, mut later) = testing::at_seal();
        let max = later.offer();
        let mut seen = Vec::new();
        let summary = subscription
            .poll(|bytes, _| seen.push(bytes.len()), MessageLimit::new(8))
            .unwrap();
        assert!(!summary.stopped_at_seal);
        assert_eq!(seen, [max as usize]);
    }

    /// DESIGN's P1 on #499: a cutover fenced after a holding poll stopped
    /// at its seal ends the subscription; the next holding poll reports
    /// the close, and never holds at that seal again.
    #[test]
    fn a_fenced_cutover_is_reported_closed_by_the_holding_poll() {
        let (mut subscription, later) = testing::at_seal();
        let summary = subscription
            .poll_holding(|_, _| {}, MessageLimit::new(8))
            .unwrap();
        assert!(summary.stopped_at_seal);
        later.fence();
        subscription.advance();
        let summary = subscription
            .poll_holding(|_, _| {}, MessageLimit::new(8))
            .unwrap();
        assert!(!summary.stopped_at_seal);
        assert!(summary.closed.is_some(), "{summary:?}");
        assert!(summary.close_reason.is_some());
        // Every later poll reports it again, and still never holds.
        let again = subscription
            .poll_holding(|_, _| {}, MessageLimit::new(8))
            .unwrap();
        assert_eq!(
            (again.closed, again.stopped_at_seal),
            (summary.closed, false)
        );
    }
}
