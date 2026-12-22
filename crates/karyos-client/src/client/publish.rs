// SPDX-License-Identifier: Apache-2.0

//! The SPEC §10 publication shape (W8): offers and claims return
//! `Result<Accepted, OfferError>`, a claim borrows its publication, and a
//! claim dropped uncommitted aborts its block.
//!
//! A [`Publication`] holds one handle per lane of its stream: lane 0 from
//! the channel URI's grant and every further lane the aggregate
//! configures. [`Publication::offer`] offers on lane 0,
//! [`Publication::offer_on`] on any configured lane.

use karyos_protocol::frame::TraceExtension;
use karyos_sys::frame::{EXTENSION_LENGTH, Lane};
use karyos_sys::term_bytes::TermBytes;
use thiserror::Error;

use crate::concurrent::{
    ClientConcurrentClaim, ClientConcurrentPublication, ConcurrentClaimOutcome,
    ConcurrentOfferOutcome,
};
use crate::error::ClientError;
use crate::publication::{
    ClaimOutcome, ClientClaim, ClientPublication, CommitOutcome, OfferOutcome,
};

/// A message accepted into the local publication log at `position` in
/// `lane`. Positions are per lane, so the pair identifies the message.
/// Acceptance is local only: it does not imply backend submission, wire
/// transmission, receiver delivery, archive durability or Cluster
/// commitment (SPEC §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    lane: Lane,
    position: u64,
}

impl Accepted {
    /// The lane the message was appended to.
    #[must_use]
    #[inline]
    pub fn lane(&self) -> Lane {
        self.lane
    }

    /// The message's position in that lane.
    #[must_use]
    #[inline]
    pub fn position(&self) -> u64 {
        self.position
    }
}

/// Why an offer, a claim or a commit was not accepted (SPEC §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum OfferError {
    /// No subscriber is attached and the publication does not allow
    /// unconnected offers.
    #[error("no subscriber is connected")]
    NotConnected,
    /// The flow-control limit does not admit the message; retry later. On a
    /// guarded publication also: its quota of messages whose outcome it has
    /// not read is full. Only its outcome poll
    /// ([`Publication::poll_outcomes_on`],
    /// [`ConcurrentPublisher::poll_outcomes_on`]) frees that quota;
    /// retrying alone never does.
    #[error("back pressured")]
    BackPressured,
    /// The call only padded or rotated, or waits for the driver; retry.
    #[error("an administrative action; retry")]
    AdminAction,
    /// The stream is sealed: the publication accepts nothing again.
    #[error("the publication is closed")]
    Closed,
    /// The publication's guard closed, or a deadline was missed: the
    /// incarnation accepts nothing again.
    #[error("the publication is gated")]
    Gated,
    /// The rate limit holds no token for another message; retry later.
    #[error("rate limited")]
    RateLimited,
    /// The message exceeds the publication's maximum message length.
    #[error("message of {length} bytes exceeds the maximum of {max}")]
    MessageTooLarge {
        /// The message length.
        length: u32,
        /// The maximum message length.
        max: u32,
    },
    /// The block was aborted: an abort won over the commit, or the commit
    /// deadline passed. Subscribers skip it.
    #[error("the block at {position} of lane {lane:?} was aborted")]
    Aborted {
        /// The lane of the block.
        lane: Lane,
        /// Its position in that lane.
        position: u64,
    },
    /// A timed send was refused (`ClientError::InvalidSchedule`).
    #[error("invalid schedule: {reason}")]
    InvalidSchedule {
        /// What is wrong.
        reason: &'static str,
    },
    /// The publication does not serve the lane: the stream does not
    /// configure it, or it is another lane than lane 0 of a
    /// [`ConcurrentPublisher`], whatever the stream configures.
    #[error("lane {lane:?} is not served by this publication")]
    InvalidLane {
        /// The lane asked for.
        lane: Lane,
    },
    /// Another client error. SPEC §10's `MaxPositionExceeded`,
    /// `ResourcesUnavailable` and `UnsupportedCapability` are reported
    /// here until the publication returns them as their own outcomes.
    #[error(transparent)]
    Client(ClientError),
}

impl From<ClientError> for OfferError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::MessageTooLarge { length, max } => Self::MessageTooLarge { length, max },
            ClientError::InvalidSchedule { reason } => Self::InvalidSchedule { reason },
            other => Self::Client(other),
        }
    }
}

/// A message length of at least one byte (SPEC §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageLength(core::num::NonZeroU32);

impl MessageLength {
    /// The length `length`.
    ///
    /// # Errors
    ///
    /// [`ClientError::EmptyMessage`] for 0.
    pub const fn try_new(length: u32) -> Result<Self, ClientError> {
        match core::num::NonZeroU32::new(length) {
            Some(length) => Ok(Self(length)),
            None => Err(ClientError::EmptyMessage),
        }
    }

    /// The length in bytes.
    #[must_use]
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// The trace one logical message carries in every fragment of every
/// attempt of it: a validated, immutable [`TraceExtension`], encoded once
/// at construction (karyos#1463; `quantstratum-docs:
/// karyos/design/trace-data-path.md`).
///
/// This is the propagation primitive, not the tracing surface of SPEC.md
/// §7.3. It writes the extension the caller built; nothing samples,
/// generates ids or records a publisher observation. Those belong to the
/// hook-based surface of the design, which is not part of this API.
///
/// # The caller's contract
///
/// Ids and propagation discipline are the caller's, because the core
/// cannot enforce them even in the full design (`quantstratum-docs:
/// karyos/design/trace-sampling.md`):
///
/// - trace and span ids come from a cryptographically strong random
///   source, independent across publications and restarts; uniqueness is
///   probabilistic and is never checked.
/// - a message caused by another carries the cause's `trace_id`, a fresh
///   nonzero `span_id` and the cause's `span_id` as `parent_span_id`;
///   `MessageInfo::trace` of the causing message is the parent to pass.
/// - `message_id` is nonzero and unique per logical message of the
///   publication incarnation; reusing one merges two messages in the
///   trace's correlation.
/// - every retry of one logical message reuses the same `MessageTrace`:
///   a retry is the same message, never a new span or a fresh id. The
///   value is `Copy` for exactly that use; a new message takes a new one.
///
/// An extension with undefined feature bits, a zero trace id (an
/// extension's presence means the message is traced, and a zero trace id
/// is defined as no context), a zero message id, or a span that is its
/// own parent is refused at construction, because the design admits no
/// legitimate message in those states. A zero `span_id` is the defined
/// "unused" wire state and is admitted; a zero `parent_span_id` means no
/// parent, as in a root.
///
/// On a publication whose low-level handles carry a bound trace hook
/// (the embedded surface, not this one), writes through this API are not
/// paired with the hook's publisher observations: the trace is then
/// incomplete by construction. The hook's own decision path
/// (`trace_message` with `offer_with_trace`) is the answer there; mixing
/// the two on one handle is a misuse.
///
/// Timed lanes are not reached in this increment: `Publication`'s timed
/// offer variant carries no options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageTrace {
    extension: TraceExtension,
    bytes: [u8; EXTENSION_LENGTH as usize],
}

impl MessageTrace {
    /// The trace of a message carrying `extension`, validated and encoded
    /// once for every attempt of the message.
    ///
    /// # Errors
    ///
    /// [`ClientError::InvalidTrace`] for undefined feature bits, a zero
    /// trace id, a zero message id, or a span that is its own parent.
    pub fn try_new(extension: TraceExtension) -> Result<Self, ClientError> {
        let mut bytes = [0u8; EXTENSION_LENGTH as usize];
        extension
            .encode(&mut bytes)
            .map_err(|_| ClientError::InvalidTrace {
                reason: "the extension does not encode (undefined feature bits)",
            })?;
        if extension.trace_id == [0, 0] {
            return Err(ClientError::InvalidTrace {
                reason: "a zero trace id is no context, but an extension means traced",
            });
        }
        if extension.message_id == 0 {
            return Err(ClientError::InvalidTrace {
                reason: "a message id is never zero",
            });
        }
        if extension.span_id != 0 && extension.span_id == extension.parent_span_id {
            return Err(ClientError::InvalidTrace {
                reason: "a span is never its own parent",
            });
        }
        Ok(Self { extension, bytes })
    }

    /// The extension as constructed.
    #[must_use]
    #[inline]
    pub fn extension(&self) -> TraceExtension {
        self.extension
    }

    /// The encoded extension for `AppendOptions::extension`.
    pub(crate) fn bytes(self) -> [u8; EXTENSION_LENGTH as usize] {
        self.bytes
    }
}

/// Per-offer options ([`Publication::offer_on_with`]). The default is what
/// [`Publication::offer_on`] sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OfferOptions {
    /// The value written in every fragment's header, which subscribers
    /// read as `MessageInfo::reserved_value`. On a conflated stream it is
    /// the message's key, in `0..keys` of the stream's table; see
    /// [`Publication::offer_on_with`] and
    /// [`Publication::try_claim_on_with`].
    pub reserved_value: i64,
    /// The trace the message carries in every fragment, or none. See
    /// [`MessageTrace`] for the contract: one per logical message, reused
    /// by every retry of it.
    pub trace: Option<MessageTrace>,
}

impl OfferOptions {
    /// The default options: a reserved value of 0 and no trace.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// These options with `reserved_value`.
    #[must_use]
    pub fn with_reserved_value(mut self, reserved_value: i64) -> Self {
        self.reserved_value = reserved_value;
        self
    }

    /// These options with `trace` carried in every fragment of the
    /// message.
    #[must_use]
    pub fn with_trace(mut self, trace: MessageTrace) -> Self {
        self.trace = Some(trace);
        self
    }
}

/// An exclusive publication of a [`Client`](super::Client): one handle per
/// configured lane.
#[derive(Debug)]
pub struct Publication<T: TermBytes> {
    lanes: Vec<ClientPublication<T>>,
}

fn offered(outcome: OfferOutcome) -> Result<Accepted, OfferError> {
    match outcome {
        OfferOutcome::Accepted { lane, position } => Ok(Accepted { lane, position }),
        OfferOutcome::BackPressured => Err(OfferError::BackPressured),
        OfferOutcome::AdminAction => Err(OfferError::AdminAction),
        OfferOutcome::NotConnected => Err(OfferError::NotConnected),
        OfferOutcome::Closed => Err(OfferError::Closed),
        OfferOutcome::Gated => Err(OfferError::Gated),
        OfferOutcome::RateLimited => Err(OfferError::RateLimited),
    }
}

fn claimed<T: TermBytes>(outcome: ClaimOutcome<'_, T>) -> Result<Claim<'_, T>, OfferError> {
    match outcome {
        ClaimOutcome::Claimed(inner) => Ok(Claim { inner }),
        ClaimOutcome::BackPressured => Err(OfferError::BackPressured),
        ClaimOutcome::AdminAction => Err(OfferError::AdminAction),
        ClaimOutcome::NotConnected => Err(OfferError::NotConnected),
        ClaimOutcome::Aborted { lane, position } => Err(OfferError::Aborted { lane, position }),
        ClaimOutcome::Closed => Err(OfferError::Closed),
        ClaimOutcome::Gated => Err(OfferError::Gated),
        ClaimOutcome::RateLimited => Err(OfferError::RateLimited),
    }
}

fn committed(outcome: CommitOutcome) -> Result<Accepted, OfferError> {
    match outcome {
        CommitOutcome::Accepted { lane, position } => Ok(Accepted { lane, position }),
        CommitOutcome::Aborted { lane, position } => Err(OfferError::Aborted { lane, position }),
    }
}

impl<T: TermBytes> Publication<T> {
    /// Its grant's registration, lane 0's: what the driver's
    /// `PublicationAdmission` events name (karyos#637).
    #[must_use]
    pub fn registration(&self) -> Option<u64> {
        Some(self.lanes.first()?.origin()?.registration)
    }

    /// A publication over `lanes`, lane 0 first.
    pub(crate) fn new(lanes: Vec<ClientPublication<T>>) -> Self {
        Self { lanes }
    }

    /// A publication over the handles of an in-process driver's stream,
    /// lane 0 first, as `EmbeddedDriver::publication` returns them: the
    /// facade API over handles that no [`crate::Client`] granted. The
    /// publication then owns them; a client's
    /// [`crate::Client::remove_publication`] cannot release them to their
    /// driver, so it drops them and counts the release as failed.
    ///
    /// The handles must be of one registration of one driver. That is the
    /// caller's duty: this checks only that there is at least one, that
    /// handle `n` publishes on lane `n`, and that every one publishes to
    /// the same stream and session.
    ///
    /// # Errors
    ///
    /// The handles, untouched, when a check fails.
    pub fn from_handles(
        lanes: Vec<ClientPublication<T>>,
    ) -> Result<Self, Vec<ClientPublication<T>>> {
        let Some(first) = lanes.first() else {
            return Err(lanes);
        };
        let stream = first.stream();
        // Handle n on lane n: a handle past the last lane cannot be.
        let ordered = (0u8..)
            .zip(&lanes)
            .all(|(index, lane)| lane.lane().get() == index && lane.stream() == stream);
        if ordered {
            Ok(Self::new(lanes))
        } else {
            Err(lanes)
        }
    }

    /// The handles, lane 0 first, to release them.
    pub(crate) fn into_lanes(self) -> Vec<ClientPublication<T>> {
        self.lanes
    }

    /// The lanes the stream configures.
    #[must_use]
    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }

    /// The largest message a lane accepts; `None` for an unconfigured lane.
    #[must_use]
    pub fn max_message_length(&self, lane: Lane) -> Option<u32> {
        self.lanes
            .get(usize::from(lane.get()))
            .map(ClientPublication::max_message_length)
    }

    fn resolve_forgotten_claims(&mut self) {
        for lane in &mut self.lanes {
            lane.resolve_forgotten_claim();
        }
    }

    fn lane(&mut self, lane: Lane) -> Result<&mut ClientPublication<T>, OfferError> {
        // Resolve any outstanding forgotten claim across all lanes before
        // lane validation or any mutable operation on another lane.
        self.resolve_forgotten_claims();
        self.lanes
            .get_mut(usize::from(lane.get()))
            .ok_or(OfferError::InvalidLane { lane })
    }

    /// Offers `payload` on lane 0.
    ///
    /// # Errors
    ///
    /// See [`OfferError`].
    #[must_use = "an offer can be refused"]
    pub fn offer(&mut self, payload: &[u8]) -> Result<Accepted, OfferError> {
        self.offer_on(Lane::ZERO, payload)
    }

    /// Offers `payload` on `lane`.
    ///
    /// # Errors
    ///
    /// [`OfferError::InvalidLane`] for a lane the stream does not
    /// configure, and see [`OfferError`].
    #[must_use = "an offer can be refused"]
    pub fn offer_on(&mut self, lane: Lane, payload: &[u8]) -> Result<Accepted, OfferError> {
        offered(self.lane(lane)?.offer(payload)?)
    }

    /// Offers `payload` on `lane` with `options`: its reserved value, which
    /// on a conflated stream is its key, and its trace, which every
    /// fragment of the message carries ([`MessageTrace`], including the
    /// retry contract). The extension is part of the message's size: the
    /// largest traced message is smaller than
    /// [`Publication::max_message_length`], which is the untraced limit,
    /// and an oversized one is refused as [`OfferError::MessageTooLarge`].
    ///
    /// On a conflated stream the driver is authoritative: a key outside
    /// the table never enters the conflated view, and the driver counts it
    /// as a rejected key. Every publication also refuses such a key, or a
    /// value larger than the capacity, before it appends: the table's shape
    /// comes with the log buffer it publishes to, in process or attached.
    /// Conflation is a view over the log, not a filter on it: an appended
    /// message reaches the stream's subscribers whatever its key.
    ///
    /// # Errors
    ///
    /// As [`Publication::offer_on`]; a key or value the publication checks
    /// and refuses, as [`OfferError::Client`] with
    /// `ClientError::Conflation`.
    #[must_use = "an offer can be refused"]
    pub fn offer_on_with(
        &mut self,
        lane: Lane,
        payload: &[u8],
        options: OfferOptions,
    ) -> Result<Accepted, OfferError> {
        let append = karyos_sys::log_buffer::AppendOptions {
            reserved_value: options.reserved_value,
            extension: options.trace.map(MessageTrace::bytes),
            ..karyos_sys::log_buffer::AppendOptions::default()
        };
        offered(self.lane(lane)?.offer_with(payload, append)?)
    }

    /// Offers `payload` on the timed `lane` with its requested not-before
    /// time `tx_time`, in the lane's clock domain (`quantstratum-docs:
    /// karyos/design/timed-tx.md`). The lane's handle checks the time
    /// first, before anything is reserved; on a network route the driver's
    /// sender holds the message until its time, and local readers read it
    /// at its commit. On an IPC stream nothing sends, so the lane takes only
    /// its `schedule_capacity` timed offers, then back pressures for good.
    ///
    /// # Errors
    ///
    /// [`OfferError::InvalidLane`] for a lane the stream does not
    /// configure; [`OfferError::InvalidSchedule`] for a lane that is not
    /// timed or a time below the lane's last; `ClientError::ScheduleTooFar`
    /// and `ClientError::ScheduleOverflow` as [`OfferError::Client`]; and
    /// see [`OfferError`].
    #[must_use = "an offer can be refused"]
    pub fn offer_at_on(
        &mut self,
        lane: Lane,
        payload: &[u8],
        tx_time: u64,
    ) -> Result<Accepted, OfferError> {
        offered(self.lane(lane)?.offer_at(payload, tx_time)?)
    }

    /// Reserves one complete frame of `length` on lane 0, to encode in
    /// place.
    ///
    /// # Errors
    ///
    /// See [`OfferError`].
    #[must_use = "a claim can be refused, and dropping it aborts it"]
    pub fn try_claim(&mut self, length: MessageLength) -> Result<Claim<'_, T>, OfferError> {
        self.try_claim_on(Lane::ZERO, length)
    }

    /// Reserves one complete frame of `length` on `lane`.
    ///
    /// # Errors
    ///
    /// As [`Publication::offer_on`].
    #[must_use = "a claim can be refused, and dropping it aborts it"]
    pub fn try_claim_on(
        &mut self,
        lane: Lane,
        length: MessageLength,
    ) -> Result<Claim<'_, T>, OfferError> {
        self.try_claim_on_with(lane, length, OfferOptions::new())
    }

    /// Reserves one complete frame of `length` on `lane` with `options`:
    /// its reserved value, which on a conflated stream is the message's
    /// key exactly as in [`Publication::offer_on_with`], and its trace,
    /// written in the frame's extension and immutable once committed
    /// ([`MessageTrace`]).
    ///
    /// A claim carries one frame, so its message is one fragment; a
    /// longer message is an offer's. The extension is part of the frame's
    /// size: the largest claim with a trace is smaller than
    /// [`Publication::max_message_length`], which is the untraced limit,
    /// and an oversized one is refused as [`OfferError::MessageTooLarge`].
    ///
    /// # Errors
    ///
    /// As [`Publication::offer_on`].
    #[must_use = "a claim can be refused, and dropping it aborts it"]
    pub fn try_claim_on_with(
        &mut self,
        lane: Lane,
        length: MessageLength,
        options: OfferOptions,
    ) -> Result<Claim<'_, T>, OfferError> {
        let append = karyos_sys::log_buffer::AppendOptions {
            reserved_value: options.reserved_value,
            extension: options.trace.map(MessageTrace::bytes),
            ..karyos_sys::log_buffer::AppendOptions::default()
        };
        claimed(self.lane(lane)?.try_claim_with(length.get(), append)?)
    }

    /// Delivers up to `limit` outcome records of `lane`'s guarded handle
    /// to `handler`, in sequence order, each with its sequence
    /// (`quantstratum-docs: karyos/design/guards-and-abort.md`, "The
    /// outcome stream", G5); a lane that is not guarded has none. Returns
    /// how many were delivered.
    ///
    /// # Errors
    ///
    /// [`OfferError::InvalidLane`] for a lane the stream does not
    /// configure, and the outcome stream's errors, such as
    /// [`ClientError::OutcomesLost`], as [`OfferError::Client`].
    pub fn poll_outcomes_on(
        &mut self,
        lane: Lane,
        limit: usize,
        handler: impl FnMut(u64, karyos_sys::outcome_ring::Record),
    ) -> Result<usize, OfferError> {
        Ok(self.lane(lane)?.poll_outcomes(limit, handler)?)
    }
}

/// A claimed frame of a [`Publication`]. It mutably borrows the
/// publication, so it cannot outlive it; dropping it uncommitted aborts
/// its block, which subscribers skip.
///
/// ```compile_fail,E0505
/// # use karyos_client::{MessageLength, Publication};
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn outlive(mut publication: Publication<HeapTerms>) {
///     let claim = publication.try_claim(MessageLength::try_new(8).unwrap());
///     drop(publication);
///     let _ = claim.map(|claim| claim.commit());
/// }
/// ```
#[derive(Debug)]
#[must_use = "dropping a claim aborts it"]
pub struct Claim<'a, T: TermBytes> {
    inner: ClientClaim<'a, T>,
}

impl<T: TermBytes> Claim<'_, T> {
    /// The lane of the frame.
    #[must_use]
    pub fn lane(&self) -> Lane {
        self.inner.lane()
    }

    /// The frame's position in its lane.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.inner.position()
    }

    /// The payload: exactly the claimed length, zeroed at claim time.
    pub fn payload(&mut self) -> &mut [u8] {
        self.inner.payload()
    }

    /// Commits the frame: exactly one of commit and abort wins.
    ///
    /// # Errors
    ///
    /// [`OfferError::Aborted`] when an abort won.
    #[must_use = "a commit can lose to an abort"]
    pub fn commit(self) -> Result<Accepted, OfferError> {
        committed(self.inner.commit())
    }

    /// Aborts the frame; subscribers skip it.
    pub fn abort(self) {
        self.inner.abort();
    }
}

/// A concurrent publisher of a [`Client`](super::Client) on lane 0 of an
/// IPC stream configured for concurrent publication (SPEC §4, §10;
/// karyos#1480).
///
/// Each publisher is one writer with its own registration: it is not
/// `Clone` and not `Sync`, and every operation that publishes takes it by
/// `&mut`. The stream's mode allows several publishers, never concurrent
/// use of one. It uses lane 0 only, also on a stream with more lanes.
///
/// [`Accepted`] is local acceptance only, and no operation retries: each
/// refusal is the [`OfferError`] of one attempt.
///
/// Remove it through the client that granted it, with
/// [`Client::remove_concurrent_publisher`](super::Client::remove_concurrent_publisher).
/// Dropping it aborts any forgotten claim and frees its writer slot in the
/// log buffer, and a publisher of a driver in another process then unmaps
/// its export and sends `Detach`; no drop establishes that the driver
/// processed a release. A slot taken again shows only that a writer slot
/// was free. On a guarded stream the writers of one incarnation are also
/// bounded by its handle slots, which no removal gives back (ADR-0092).
///
/// A guarded publisher must also poll its outcomes
/// ([`ConcurrentPublisher::poll_outcomes_on`]): every block it reserves,
/// aborted ones included, counts against its message quota until it reads
/// the block's final record. With the quota full, offers and claims return
/// [`OfferError::BackPressured`] until it polls, however often they are
/// retried.
#[derive(Debug)]
pub struct ConcurrentPublisher<T: TermBytes> {
    inner: ClientConcurrentPublication<T>,
}

fn concurrent_offered(outcome: ConcurrentOfferOutcome) -> Result<Accepted, OfferError> {
    match outcome {
        ConcurrentOfferOutcome::Accepted { lane, position } => Ok(Accepted { lane, position }),
        ConcurrentOfferOutcome::BackPressured => Err(OfferError::BackPressured),
        ConcurrentOfferOutcome::AdminAction => Err(OfferError::AdminAction),
        ConcurrentOfferOutcome::NotConnected => Err(OfferError::NotConnected),
        ConcurrentOfferOutcome::Aborted { lane, position } => {
            Err(OfferError::Aborted { lane, position })
        }
        ConcurrentOfferOutcome::Closed => Err(OfferError::Closed),
        ConcurrentOfferOutcome::Gated => Err(OfferError::Gated),
        ConcurrentOfferOutcome::RateLimited => Err(OfferError::RateLimited),
    }
}

fn concurrent_claimed<T: TermBytes>(
    outcome: ConcurrentClaimOutcome<'_, T>,
) -> Result<ConcurrentPublisherClaim<'_, T>, OfferError> {
    match outcome {
        ConcurrentClaimOutcome::Claimed(inner) => Ok(ConcurrentPublisherClaim { inner }),
        ConcurrentClaimOutcome::BackPressured => Err(OfferError::BackPressured),
        ConcurrentClaimOutcome::AdminAction => Err(OfferError::AdminAction),
        ConcurrentClaimOutcome::NotConnected => Err(OfferError::NotConnected),
        ConcurrentClaimOutcome::Aborted { lane, position } => {
            Err(OfferError::Aborted { lane, position })
        }
        ConcurrentClaimOutcome::Closed => Err(OfferError::Closed),
        ConcurrentClaimOutcome::Gated => Err(OfferError::Gated),
        ConcurrentClaimOutcome::RateLimited => Err(OfferError::RateLimited),
    }
}

#[inline]
fn append_options(options: OfferOptions) -> karyos_sys::log_buffer::AppendOptions {
    karyos_sys::log_buffer::AppendOptions {
        reserved_value: options.reserved_value,
        extension: options.trace.map(MessageTrace::bytes),
        ..karyos_sys::log_buffer::AppendOptions::default()
    }
}

impl<T: TermBytes> ConcurrentPublisher<T> {
    /// Wraps one concurrent handle granted by a [`Client`](super::Client).
    pub(crate) fn new(inner: ClientConcurrentPublication<T>) -> Self {
        Self { inner }
    }

    /// Unwraps the inner handle for explicit removal submission on the
    /// granting client.
    pub(crate) fn into_inner(self) -> ClientConcurrentPublication<T> {
        self.inner
    }

    /// The handle, when `lane` is lane 0. Resolves any forgotten claim
    /// first, so that every mutable operation does, whatever it returns
    /// (ADR-0140, decision 2).
    #[inline]
    fn lane(&mut self, lane: Lane) -> Result<&mut ClientConcurrentPublication<T>, OfferError> {
        self.inner.resolve_forgotten_claim();
        if lane == Lane::ZERO {
            Ok(&mut self.inner)
        } else {
            Err(OfferError::InvalidLane { lane })
        }
    }

    /// The lanes this concurrent publisher configures: always lane 0 only.
    #[must_use]
    #[inline]
    pub fn lane_count(&self) -> usize {
        1
    }

    /// The largest message a lane accepts; `None` for any lane other than
    /// lane 0.
    #[must_use]
    #[inline]
    pub fn max_message_length(&self, lane: Lane) -> Option<u32> {
        (lane == Lane::ZERO).then(|| self.inner.max_message_length())
    }

    /// Offers `payload` on lane 0. Any claim forgotten with `mem::forget`
    /// is resolved first, even when the offer returns early with an error.
    ///
    /// # Errors
    ///
    /// See [`OfferError`].
    #[must_use = "an offer can be refused"]
    pub fn offer(&mut self, payload: &[u8]) -> Result<Accepted, OfferError> {
        self.offer_on(Lane::ZERO, payload)
    }

    /// Offers `payload` on `lane`. Any claim forgotten with `mem::forget`
    /// is resolved first, even when the call returns early with
    /// [`OfferError::InvalidLane`] or another error.
    ///
    /// # Errors
    ///
    /// [`OfferError::InvalidLane`] for any lane other than lane 0, enforced
    /// before any new reservation, guard debit, validation, or trace, and
    /// see [`OfferError`].
    #[must_use = "an offer can be refused"]
    pub fn offer_on(&mut self, lane: Lane, payload: &[u8]) -> Result<Accepted, OfferError> {
        concurrent_offered(self.lane(lane)?.offer(payload)?)
    }

    /// Offers `payload` on `lane` with `options`: its reserved value, which
    /// on a conflated stream is its key, and its trace, which every
    /// fragment of the message carries ([`MessageTrace`], including the
    /// retry contract). The extension is part of the message's size: the
    /// largest traced message is smaller than
    /// [`ConcurrentPublisher::max_message_length`], which is the untraced
    /// limit, and an oversized one is refused as
    /// [`OfferError::MessageTooLarge`]. Any claim forgotten with
    /// `mem::forget` is resolved first, even on an invalid lane or other
    /// early return.
    ///
    /// # Errors
    ///
    /// As [`ConcurrentPublisher::offer_on`]; a key or value the
    /// publication checks and refuses is reported as [`OfferError::Client`]
    /// with `ClientError::Conflation`.
    #[must_use = "an offer can be refused"]
    pub fn offer_on_with(
        &mut self,
        lane: Lane,
        payload: &[u8],
        options: OfferOptions,
    ) -> Result<Accepted, OfferError> {
        concurrent_offered(
            self.lane(lane)?
                .offer_with(payload, append_options(options))?,
        )
    }

    /// Reserves one complete block of `length` on lane 0, to encode in
    /// place. Any claim forgotten with `mem::forget` is resolved first.
    ///
    /// # Errors
    ///
    /// See [`OfferError`].
    #[must_use = "a claim can be refused, and dropping it aborts it"]
    pub fn try_claim(
        &mut self,
        length: MessageLength,
    ) -> Result<ConcurrentPublisherClaim<'_, T>, OfferError> {
        self.try_claim_on(Lane::ZERO, length)
    }

    /// Reserves one complete block of `length` on `lane`. Any claim
    /// forgotten with `mem::forget` is resolved first, even on an invalid
    /// lane or other early return.
    ///
    /// # Errors
    ///
    /// As [`ConcurrentPublisher::offer_on`].
    #[must_use = "a claim can be refused, and dropping it aborts it"]
    pub fn try_claim_on(
        &mut self,
        lane: Lane,
        length: MessageLength,
    ) -> Result<ConcurrentPublisherClaim<'_, T>, OfferError> {
        self.try_claim_on_with(lane, length, OfferOptions::new())
    }

    /// Reserves one complete block of `length` on `lane` with `options`:
    /// its reserved value, which on a conflated stream is the message's
    /// key exactly as in [`ConcurrentPublisher::offer_on_with`], and its
    /// trace, written in the block's extension and immutable once
    /// committed ([`MessageTrace`]).
    ///
    /// A claim carries one block, so its message is one fragment; a longer
    /// message is an offer's. The extension is part of the block's size:
    /// the largest claim with a trace is smaller than
    /// [`ConcurrentPublisher::max_message_length`], which is the untraced
    /// limit, and an oversized one is refused as
    /// [`OfferError::MessageTooLarge`]. Any claim forgotten with
    /// `mem::forget` is resolved first, even on an invalid lane or other
    /// early return.
    ///
    /// # Errors
    ///
    /// As [`ConcurrentPublisher::offer_on`].
    #[must_use = "a claim can be refused, and dropping it aborts it"]
    pub fn try_claim_on_with(
        &mut self,
        lane: Lane,
        length: MessageLength,
        options: OfferOptions,
    ) -> Result<ConcurrentPublisherClaim<'_, T>, OfferError> {
        concurrent_claimed(
            self.lane(lane)?
                .try_claim_with(length.get(), append_options(options))?,
        )
    }

    /// Examines up to `limit` records from `lane`'s shared outcome ring in
    /// sequence order (`quantstratum-docs: karyos/design/guards-and-abort.md`,
    /// "The outcome stream", G5) and delivers this handle's records to
    /// `handler`, each with its sequence; an unguarded handle has none.
    ///
    /// `limit` bounds the number of shared-ring records examined (read and
    /// acknowledged in this handle's consumed cell), including records
    /// belonging to other handles that are skipped. The return value is how
    /// many records were delivered to `handler` (this handle's own
    /// reserved-block final records, range-side records, and its own
    /// `OutcomesLost`), which is at most `limit` and may be `0` when all
    /// examined records belonged to other handles.
    ///
    /// A record is consumed only after `handler` returns. If `handler`
    /// panics, the next poll delivers that record again, or `OutcomesLost`
    /// if the driver has since written over it, which it does only to a
    /// publisher it already counts as lost.
    ///
    /// `OutcomesLost` ends this publisher. Once `handler` has returned from
    /// it, polls deliver nothing more and no offer or claim is accepted
    /// again: on a connected stream that is not sealed, each fails with
    /// [`ClientError::OutcomesLost`] as [`OfferError::Client`].
    ///
    /// Any claim forgotten with `mem::forget` is resolved first, even when
    /// `lane` is invalid, `limit` is 0, or the handle is unguarded.
    ///
    /// # Errors
    ///
    /// [`OfferError::InvalidLane`] for any lane other than lane 0, enforced
    /// before polling or invoking `handler`, and the outcome stream's
    /// errors, such as [`ClientError::Outcomes`], as [`OfferError::Client`].
    pub fn poll_outcomes_on(
        &mut self,
        lane: Lane,
        limit: usize,
        handler: impl FnMut(u64, karyos_sys::outcome_ring::Record),
    ) -> Result<usize, OfferError> {
        Ok(self.lane(lane)?.poll_outcomes(limit, handler)?)
    }
}

/// A claimed block of a [`ConcurrentPublisher`]. It mutably borrows the
/// publisher, so it cannot outlive it; dropping it uncommitted aborts its
/// block, which subscribers skip. A claim forgotten with `mem::forget` is
/// aborted by the publisher's next mutable operation, or when the publisher
/// is dropped.
///
/// On a guarded stream with a rate limit, a claim takes one token when it
/// is granted. The token comes back if the claim is aborted, dropped or
/// found aborted by its deadline at commit. It stays spent if the commit is
/// accepted or the claim is forgotten with `mem::forget`.
///
/// The claim cannot outlive its publisher:
///
/// ```compile_fail,E0505
/// # use karyos_client::{ConcurrentPublisher, MessageLength};
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn outlive(mut publisher: ConcurrentPublisher<HeapTerms>, length: MessageLength) {
///     let claim = publisher.try_claim(length);
///     drop(publisher);
///     let _ = claim.map(|claim| claim.commit());
/// }
/// ```
///
/// The publisher cannot be removed through
/// [`Client::remove_concurrent_publisher`](super::Client::remove_concurrent_publisher)
/// while a claim is still used:
///
/// ```compile_fail,E0505
/// # use karyos_client::{Client, ClientConductor, ConcurrentPublisher, MessageLength};
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn remove_while_claimed(
///     client: &mut Client<ClientConductor>,
///     mut publisher: ConcurrentPublisher<HeapTerms>,
///     length: MessageLength,
/// ) {
///     let claim = publisher.try_claim(length);
///     client.remove_concurrent_publisher(publisher);
///     let _ = claim.map(|claim| claim.commit());
/// }
/// ```
///
/// Once the claim is resolved, the publisher can be removed through
/// [`Client::remove_concurrent_publisher`](super::Client::remove_concurrent_publisher):
///
/// ```
/// # use karyos_client::{Client, ClientConductor, ConcurrentPublisher, MessageLength};
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn remove_after_claim(
///     client: &mut Client<ClientConductor>,
///     mut publisher: ConcurrentPublisher<HeapTerms>,
///     length: MessageLength,
/// ) {
///     let claim = publisher.try_claim(length);
///     let _ = claim.map(|claim| claim.commit());
///     client.remove_concurrent_publisher(publisher);
/// }
/// ```
///
/// The payload cannot outlive the claim:
///
/// ```compile_fail,E0597
/// # use karyos_client::{ConcurrentPublisher, MessageLength};
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn escape(publisher: &mut ConcurrentPublisher<HeapTerms>, length: MessageLength) {
///     let payload;
///     {
///         let Ok(mut claim) = publisher.try_claim(length) else {
///             return;
///         };
///         payload = claim.payload();
///     }
///     payload[0] = 1;
/// }
/// ```
///
/// The payload cannot be used after `commit`:
///
/// ```compile_fail,E0505
/// # use karyos_client::ConcurrentPublisherClaim;
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn after_commit(mut claim: ConcurrentPublisherClaim<'_, HeapTerms>) {
///     let payload = claim.payload();
///     let _ = claim.commit();
///     payload[0] = 1;
/// }
/// ```
///
/// The payload cannot be used after `abort`:
///
/// ```compile_fail,E0505
/// # use karyos_client::ConcurrentPublisherClaim;
/// # use karyos_sys::term_bytes::HeapTerms;
/// fn after_abort(mut claim: ConcurrentPublisherClaim<'_, HeapTerms>) {
///     let payload = claim.payload();
///     claim.abort();
///     payload[0] = 1;
/// }
/// ```
#[derive(Debug)]
#[must_use = "dropping a claim aborts it"]
pub struct ConcurrentPublisherClaim<'a, T: TermBytes> {
    inner: ClientConcurrentClaim<'a, T>,
}

impl<T: TermBytes> ConcurrentPublisherClaim<'_, T> {
    /// The lane of the block.
    #[must_use]
    pub fn lane(&self) -> Lane {
        self.inner.lane()
    }

    /// The block's position in its lane.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.inner.position()
    }

    /// The payload: exactly the claimed length, zeroed at claim time.
    pub fn payload(&mut self) -> &mut [u8] {
        self.inner.payload()
    }

    /// Commits the block: exactly one of commit and abort wins.
    ///
    /// # Errors
    ///
    /// [`OfferError::Aborted`] when an abort won.
    #[must_use = "a commit can lose to an abort"]
    pub fn commit(self) -> Result<Accepted, OfferError> {
        committed(self.inner.commit())
    }

    /// Aborts the block; subscribers skip it.
    pub fn abort(self) {
        self.inner.abort();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests, as ADR-0007 allows")]

    use super::*;
    use karyos_sys::term_bytes::HeapTerms;

    fn lane(index: u8) -> Lane {
        Lane::try_new(index).unwrap()
    }

    /// The exclusive handle of a new heap buffer on `lane` of `stream_id`.
    fn handle(lane: Lane, stream_id: i32) -> ClientPublication {
        use karyos_sys::log_buffer::{LogBuffer, LogBufferConfig, PublicationMode};
        use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};

        let buffer = std::sync::Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 1,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: karyos_sys::term::TermId::new(7),
                lane,
                session_id: 1,
                stream_id,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        ClientPublication::new(buffer.publication_owned().unwrap().unwrap(), true)
    }

    /// The handles of lanes 0 to n of one stream make a publication with
    /// those lanes.
    #[test]
    fn handles_of_one_stream_in_lane_order_make_a_publication() {
        let publication =
            Publication::from_handles(vec![handle(lane(0), 2), handle(lane(1), 2)]).unwrap();
        assert_eq!(publication.lane_count(), 2);
        assert!(publication.max_message_length(lane(1)).is_some());
        assert!(publication.max_message_length(lane(2)).is_none());
    }

    /// No handles, handles out of lane order, handles of two streams and
    /// more handles than lanes are refused, and handed back.
    #[test]
    fn handles_that_cannot_be_one_publication_are_handed_back() {
        let refused = |lanes: Vec<ClientPublication>| {
            let count = lanes.len();
            let back = Publication::from_handles(lanes).unwrap_err();
            assert_eq!(back.len(), count);
        };
        refused(Vec::new());
        refused(vec![handle(lane(1), 2)]);
        refused(vec![handle(lane(1), 2), handle(lane(0), 2)]);
        refused(vec![handle(lane(0), 2), handle(lane(0), 2)]);
        refused(vec![handle(lane(0), 2), handle(lane(1), 3)]);
        let mut five: Vec<ClientPublication> = (0..Lane::COUNT)
            .map(|index| handle(lane(index), 2))
            .collect();
        five.push(handle(lane(0), 2));
        refused(five);
    }

    /// Every offer outcome maps to its own result: only an acceptance is
    /// `Ok`, with its lane and position.
    #[test]
    fn every_offer_outcome_maps() {
        assert_eq!(
            offered(OfferOutcome::Accepted {
                lane: lane(1),
                position: 64
            }),
            Ok(Accepted {
                lane: lane(1),
                position: 64
            })
        );
        for (outcome, error) in [
            (OfferOutcome::BackPressured, OfferError::BackPressured),
            (OfferOutcome::AdminAction, OfferError::AdminAction),
            (OfferOutcome::NotConnected, OfferError::NotConnected),
            (OfferOutcome::Closed, OfferError::Closed),
            (OfferOutcome::Gated, OfferError::Gated),
            (OfferOutcome::RateLimited, OfferError::RateLimited),
        ] {
            assert_eq!(offered(outcome), Err(error), "{outcome:?}");
        }
    }

    /// Every claim refusal maps to its own error, an abort with its lane
    /// and position.
    #[test]
    fn every_claim_refusal_maps() {
        let refusals: [(ClaimOutcome<'_, HeapTerms>, OfferError); 7] = [
            (ClaimOutcome::BackPressured, OfferError::BackPressured),
            (ClaimOutcome::AdminAction, OfferError::AdminAction),
            (ClaimOutcome::NotConnected, OfferError::NotConnected),
            (
                ClaimOutcome::Aborted {
                    lane: lane(2),
                    position: 128,
                },
                OfferError::Aborted {
                    lane: lane(2),
                    position: 128,
                },
            ),
            (ClaimOutcome::Closed, OfferError::Closed),
            (ClaimOutcome::Gated, OfferError::Gated),
            (ClaimOutcome::RateLimited, OfferError::RateLimited),
        ];
        for (outcome, error) in refusals {
            assert_eq!(claimed(outcome).err(), Some(error));
        }
    }

    /// A commit is accepted or aborted, each with its lane and position.
    #[test]
    fn both_commit_outcomes_map() {
        assert_eq!(
            committed(CommitOutcome::Accepted {
                lane: lane(3),
                position: 32
            }),
            Ok(Accepted {
                lane: lane(3),
                position: 32
            })
        );
        assert_eq!(
            committed(CommitOutcome::Aborted {
                lane: Lane::ZERO,
                position: 96
            }),
            Err(OfferError::Aborted {
                lane: Lane::ZERO,
                position: 96
            })
        );
    }

    #[test]
    fn a_message_length_is_never_zero() {
        assert_eq!(MessageLength::try_new(0), Err(ClientError::EmptyMessage));
        assert_eq!(MessageLength::try_new(64).unwrap().get(), 64);
    }

    /// A valid extension for the tests: nonzero trace, span and message
    /// ids, the parent as given.
    fn extension(span_id: u64, parent_span_id: u64, message_id: u64) -> TraceExtension {
        TraceExtension {
            extension_flags: 0,
            trace_id: [0x1111_2222_3333_4444, 0x5555_6666_7777_8888],
            span_id,
            parent_span_id,
            message_id,
        }
    }

    /// A heap buffer of one lane with its conductor, for the round-trip
    /// tests: the high-level publication writes, the low-level reader
    /// verifies the wire.
    fn buffer_with_conductor() -> (
        std::sync::Arc<karyos_sys::log_buffer::LogBuffer>,
        karyos_sys::log_buffer::Conductor<std::sync::Arc<karyos_sys::log_buffer::LogBuffer>>,
    ) {
        use karyos_sys::log_buffer::{LogBuffer, LogBufferConfig, PublicationMode};
        use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};

        let buffer = std::sync::Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 1,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: karyos_sys::term::TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let conductor = buffer.conductor_owned().unwrap();
        (buffer, conductor)
    }

    /// The high-level publication over lane 0 of the buffer, allowing
    /// unconnected offers or not as the test needs.
    fn high_level(
        buffer: &std::sync::Arc<karyos_sys::log_buffer::LogBuffer>,
        allow_unconnected: bool,
    ) -> Publication<HeapTerms> {
        Publication::from_handles(vec![ClientPublication::new(
            buffer.publication_owned().unwrap().unwrap(),
            allow_unconnected,
        )])
        .unwrap()
    }

    /// Reads one message and returns its bytes and decoded trace context.
    fn poll_one(
        subscription: &mut crate::ClientSubscription,
    ) -> Option<(Vec<u8>, Option<TraceExtension>)> {
        let mut got = None;
        let _ = subscription
            .poll(
                |bytes, info| got = Some((bytes.to_vec(), info.trace())),
                crate::MessageLimit::new(1),
            )
            .unwrap();
        got
    }

    /// A valid extension constructs, its decoded form and its bytes are
    /// exactly the input's encoding.
    #[test]
    fn a_valid_extension_constructs_and_keeps_its_bytes() {
        let extension = extension(7, 3, 1);
        let trace = MessageTrace::try_new(extension).unwrap();
        assert_eq!(trace.extension(), extension);
        let mut bytes = [0u8; EXTENSION_LENGTH as usize];
        extension.encode(&mut bytes).unwrap();
        assert_eq!(trace.bytes(), bytes);
    }

    /// Undefined feature bits, a zero trace id, a zero message id and a
    /// self-parented span are refused; a zero span and a zero parent are
    /// the defined wire states and construct.
    #[test]
    fn incoherent_extensions_are_refused_at_construction() {
        let mut flagged = extension(7, 3, 1);
        flagged.extension_flags = 1;
        assert!(matches!(
            MessageTrace::try_new(flagged),
            Err(ClientError::InvalidTrace { .. })
        ));
        let mut zero_trace = extension(7, 3, 1);
        zero_trace.trace_id = [0, 0];
        assert!(matches!(
            MessageTrace::try_new(zero_trace),
            Err(ClientError::InvalidTrace { .. })
        ));
        let zero_message = extension(7, 3, 0);
        assert!(matches!(
            MessageTrace::try_new(zero_message),
            Err(ClientError::InvalidTrace { .. })
        ));
        let self_parented = extension(7, 7, 1);
        assert!(matches!(
            MessageTrace::try_new(self_parented),
            Err(ClientError::InvalidTrace { .. })
        ));
        // Zero span and zero parent are defined states, and a zero span
        // with a zero parent is not a self-edge.
        assert!(MessageTrace::try_new(extension(0, 3, 1)).is_ok());
        assert!(MessageTrace::try_new(extension(7, 0, 1)).is_ok());
        assert!(MessageTrace::try_new(extension(0, 0, 1)).is_ok());
    }

    /// The builder wires the trace into the options.
    #[test]
    fn offer_options_carry_the_trace() {
        let trace = MessageTrace::try_new(extension(7, 3, 1)).unwrap();
        let options = OfferOptions::new().with_reserved_value(9).with_trace(trace);
        assert_eq!(options.trace, Some(trace));
        assert_eq!(options.reserved_value, 9);
        assert_eq!(OfferOptions::new().trace, None);
    }

    /// An offer with a trace writes the extension, which the reader
    /// decodes exactly; the default offer writes none.
    #[test]
    fn an_offer_with_a_trace_carries_it_on_the_wire() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = high_level(&buffer, true);
        let trace = MessageTrace::try_new(extension(7, 3, 1)).unwrap();
        publication
            .offer_on_with(Lane::ZERO, b"traced", OfferOptions::new().with_trace(trace))
            .unwrap();
        publication.offer(b"plain").unwrap();
        assert_eq!(
            poll_one(&mut subscription),
            Some((b"traced".to_vec(), Some(trace.extension())))
        );
        assert_eq!(poll_one(&mut subscription), Some((b"plain".to_vec(), None)));
    }

    /// A claim with a trace commits it; a claim without writes none, as
    /// `try_claim_on` delegates with the default options.
    #[test]
    fn a_claim_with_a_trace_carries_it_on_the_wire() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = high_level(&buffer, true);
        let trace = MessageTrace::try_new(extension(11, 7, 2)).unwrap();
        let mut claim = publication
            .try_claim_on_with(
                Lane::ZERO,
                MessageLength::try_new(6).unwrap(),
                OfferOptions::new().with_trace(trace),
            )
            .unwrap();
        claim.payload().copy_from_slice(b"claim!");
        claim.commit().unwrap();
        let mut plain = publication
            .try_claim(MessageLength::try_new(6).unwrap())
            .unwrap();
        plain.payload().copy_from_slice(b"plain!");
        plain.commit().unwrap();
        assert_eq!(
            poll_one(&mut subscription),
            Some((b"claim!".to_vec(), Some(trace.extension())))
        );
        assert_eq!(
            poll_one(&mut subscription),
            Some((b"plain!".to_vec(), None))
        );
    }

    /// A fragmented message reassembles whole with its trace: the
    /// extension of every fragment is the one written.
    #[test]
    fn a_fragmented_offer_reassembles_with_its_trace() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = high_level(&buffer, true);
        let trace = MessageTrace::try_new(extension(13, 5, 3)).unwrap();
        let payload = vec![7u8; 5000];
        publication
            .offer_on_with(Lane::ZERO, &payload, OfferOptions::new().with_trace(trace))
            .unwrap();
        assert_eq!(
            poll_one(&mut subscription),
            Some((payload, Some(trace.extension())))
        );
    }

    /// A retry of one logical message reuses the same `MessageTrace`: the
    /// first attempt connects nobody and appends nothing, the retry lands
    /// one message whose extension is exactly the decision's.
    #[test]
    fn a_retry_reuses_the_same_trace() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut publication = high_level(&buffer, false);
        let trace = MessageTrace::try_new(extension(17, 2, 4)).unwrap();
        let options = OfferOptions::new().with_trace(trace);
        assert_eq!(
            publication.offer_on_with(Lane::ZERO, b"retry", options),
            Err(OfferError::NotConnected)
        );
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        assert!(
            publication
                .offer_on_with(Lane::ZERO, b"retry", options)
                .is_ok()
        );
        assert_eq!(
            poll_one(&mut subscription),
            Some((b"retry".to_vec(), Some(trace.extension())))
        );
        assert_eq!(poll_one(&mut subscription), None);
    }

    /// The extension is part of the message's size: a payload at the
    /// untraced maximum is accepted plain and refused with a trace.
    #[test]
    fn a_traced_message_is_refused_at_the_untraced_maximum() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = high_level(&buffer, true);
        let max = publication.max_message_length(Lane::ZERO).unwrap();
        let payload = vec![1u8; max as usize];
        publication.offer(&payload).unwrap();
        assert!(poll_one(&mut subscription).is_some());
        let trace = MessageTrace::try_new(extension(19, 2, 5)).unwrap();
        let refused =
            publication.offer_on_with(Lane::ZERO, &payload, OfferOptions::new().with_trace(trace));
        assert!(
            matches!(
                refused,
                Err(OfferError::MessageTooLarge { length, max: traced_max })
                    if length == max && traced_max < max
            ),
            "the same length is too large with the extension: {refused:?}"
        );
    }

    /// A claim on a conflated stream validates its key as an offer does:
    /// an out-of-range key is refused, an in-range key lands.
    #[test]
    fn a_claim_with_options_validates_its_conflation_key() {
        use karyos_sys::conflation::ConflationConfig;
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let handle = ClientPublication::new(buffer.publication_owned().unwrap().unwrap(), true)
            .with_conflation(ConflationConfig::new(4, 16, 1024));
        let mut publication = Publication::from_handles(vec![handle]).unwrap();
        let refused = publication
            .try_claim_on_with(
                Lane::ZERO,
                MessageLength::try_new(8).unwrap(),
                OfferOptions::new().with_reserved_value(4),
            )
            .err();
        assert!(matches!(
            refused,
            Some(OfferError::Client(ClientError::Conflation(_)))
        ));
        let mut claim = publication
            .try_claim_on_with(
                Lane::ZERO,
                MessageLength::try_new(8).unwrap(),
                OfferOptions::new().with_reserved_value(3),
            )
            .unwrap();
        claim.payload().copy_from_slice(b"keyed!00");
        claim.commit().unwrap();
        let mut got = None;
        let _ = subscription
            .poll(
                |bytes, info| got = Some((bytes.to_vec(), info.reserved_value)),
                crate::MessageLimit::new(1),
            )
            .unwrap();
        assert_eq!(got, Some((b"keyed!00".to_vec(), 3)));
    }

    /// The traced write path allocates nothing, as every data-path call.
    #[test]
    fn a_traced_offer_allocates_nothing() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publication = high_level(&buffer, true);
        let trace = MessageTrace::try_new(extension(23, 2, 6)).unwrap();
        let options = OfferOptions::new().with_trace(trace);
        let (accepted, operations) = karyos_sys::alloc_count::count(|| {
            publication.offer_on_with(Lane::ZERO, b"noalloc", options)
        });
        assert!(accepted.is_ok());
        assert_eq!(operations, 0, "the traced offer allocated or freed");
        assert!(poll_one(&mut subscription).is_some());
    }

    fn two_lane_buffer(
        lane_index: Lane,
        stream_id: i32,
    ) -> (
        std::sync::Arc<karyos_sys::log_buffer::LogBuffer>,
        karyos_sys::log_buffer::Conductor<std::sync::Arc<karyos_sys::log_buffer::LogBuffer>>,
    ) {
        use karyos_sys::log_buffer::{LogBuffer, LogBufferConfig, PublicationMode};
        use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};

        let buffer = std::sync::Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 1,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: karyos_sys::term::TermId::new(7),
                lane: lane_index,
                session_id: 1,
                stream_id,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Exclusive,
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let conductor = buffer.conductor_owned().unwrap();
        (buffer, conductor)
    }

    /// A concurrent heap buffer on lane 0 with `publishers` slots, and its
    /// conductor.
    fn concurrent_buffer(
        publishers: u8,
    ) -> (
        std::sync::Arc<karyos_sys::log_buffer::LogBuffer>,
        karyos_sys::log_buffer::Conductor<std::sync::Arc<karyos_sys::log_buffer::LogBuffer>>,
    ) {
        use karyos_sys::log_buffer::{LogBuffer, LogBufferConfig, PublicationMode};
        use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};

        let buffer = std::sync::Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 1,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: karyos_sys::term::TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 9,
                claim_deadline: karyos_sys::log_buffer::DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Concurrent {
                    publishers,
                    allow_non_lse: true,
                },
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let conductor = buffer.conductor_owned().unwrap();
        (buffer, conductor)
    }

    #[test]
    fn forgotten_control_explicit_abort_and_same_lane_offer() {
        use karyos_sys::log_buffer::Role;

        let (buffer, mut conductor) = buffer_with_conductor();
        let mut sub = crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut pub_ = high_level(&buffer, true);

        let claim = pub_.try_claim(MessageLength::try_new(8).unwrap()).unwrap();
        assert_eq!(poll_one(&mut sub), None);
        assert_eq!(sub.position(), 0);
        claim.abort();
        assert_eq!(poll_one(&mut sub), None);
        assert!(sub.position() > 0);

        let pos_after_abort = sub.position();
        let claim2 = pub_.try_claim(MessageLength::try_new(8).unwrap()).unwrap();
        core::mem::forget(claim2);
        assert_eq!(poll_one(&mut sub), None);
        assert_eq!(sub.position(), pos_after_abort);

        let accepted = pub_.offer(b"after").unwrap();
        assert!(accepted.position > pos_after_abort);
        assert_eq!(poll_one(&mut sub), None);
        assert_eq!(poll_one(&mut sub).unwrap().0, b"after");
    }

    #[test]
    fn forgotten_control_facade_invalid_lane_offer_claim_and_poll() {
        use karyos_sys::log_buffer::Role;

        let invalid = lane(3);
        // 1) invalid lane offer_on
        {
            let (buffer, mut conductor) = buffer_with_conductor();
            let mut sub =
                crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            let mut pub_ = high_level(&buffer, true);
            let claim = pub_.try_claim(MessageLength::try_new(8).unwrap()).unwrap();
            core::mem::forget(claim);
            assert_eq!(sub.position(), 0);

            assert_eq!(
                pub_.offer_on(invalid, b"bad"),
                Err(OfferError::InvalidLane { lane: invalid })
            );
            assert_eq!(poll_one(&mut sub), None);
            assert!(sub.position() > 0);
        }
        // 2) invalid lane try_claim_on
        {
            let (buffer, mut conductor) = buffer_with_conductor();
            let mut sub =
                crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            let mut pub_ = high_level(&buffer, true);
            let claim = pub_.try_claim(MessageLength::try_new(8).unwrap()).unwrap();
            core::mem::forget(claim);

            assert_eq!(
                pub_.try_claim_on(invalid, MessageLength::try_new(8).unwrap())
                    .err(),
                Some(OfferError::InvalidLane { lane: invalid })
            );
            assert_eq!(poll_one(&mut sub), None);
            assert!(sub.position() > 0);
        }
        // 3) invalid lane poll_outcomes_on
        {
            let (buffer, mut conductor) = buffer_with_conductor();
            let mut sub =
                crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            let mut pub_ = high_level(&buffer, true);
            let claim = pub_.try_claim(MessageLength::try_new(8).unwrap()).unwrap();
            core::mem::forget(claim);

            let mut called = false;
            assert_eq!(
                pub_.poll_outcomes_on(invalid, 0, |_, _| called = true),
                Err(OfferError::InvalidLane { lane: invalid })
            );
            assert!(!called);
            assert_eq!(poll_one(&mut sub), None);
            assert!(sub.position() > 0);
        }
    }

    #[test]
    fn forgotten_control_facade_second_lane_offer_resolves_first_lane() {
        use karyos_sys::log_buffer::Role;

        let (buf0, mut cond0) = two_lane_buffer(lane(0), 21);
        let (buf1, mut cond1) = two_lane_buffer(lane(1), 21);
        let mut sub0 = crate::ClientSubscription::new(cond0.subscribe(Role::Required).unwrap());
        let mut sub1 = crate::ClientSubscription::new(cond1.subscribe(Role::Required).unwrap());

        let mut pub_ = Publication::from_handles(vec![
            ClientPublication::new(buf0.publication_owned().unwrap().unwrap(), true),
            ClientPublication::new(buf1.publication_owned().unwrap().unwrap(), true),
        ])
        .unwrap();

        let claim = pub_
            .try_claim_on(lane(0), MessageLength::try_new(8).unwrap())
            .unwrap();
        core::mem::forget(claim);
        assert_eq!(poll_one(&mut sub0), None);
        assert_eq!(sub0.position(), 0);

        let accepted = pub_.offer_on(lane(1), b"lane1").unwrap();
        assert_eq!(accepted.lane, lane(1));
        assert_eq!(poll_one(&mut sub1).unwrap().0, b"lane1");
        assert_eq!(poll_one(&mut sub0), None);
        assert!(sub0.position() > 0);
    }

    #[test]
    fn forgotten_control_unguarded_zero_limit_poll_outcomes() {
        use karyos_sys::log_buffer::Role;

        // 1) Facade Publication::poll_outcomes_on
        {
            let (buffer, mut conductor) = buffer_with_conductor();
            let mut sub =
                crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            let mut pub_ = high_level(&buffer, true);
            let claim = pub_.try_claim(MessageLength::try_new(8).unwrap()).unwrap();
            core::mem::forget(claim);

            let mut called = false;
            assert_eq!(
                pub_.poll_outcomes_on(Lane::ZERO, 0, |_, _| called = true),
                Ok(0)
            );
            assert!(!called);
            assert_eq!(poll_one(&mut sub), None);
            assert!(sub.position() > 0);
        }
        // 2) ClientPublication::poll_outcomes
        {
            let (buffer, mut conductor) = buffer_with_conductor();
            let mut sub =
                crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            let mut pub_ =
                ClientPublication::new(buffer.publication_owned().unwrap().unwrap(), true);
            let ClaimOutcome::Claimed(claim) = pub_.try_claim(8).unwrap() else {
                panic!("expected claimed");
            };
            core::mem::forget(claim);

            let mut called = false;
            assert_eq!(pub_.poll_outcomes(0, |_, _| called = true), Ok(0));
            assert!(!called);
            assert_eq!(poll_one(&mut sub), None);
            assert!(sub.position() > 0);
        }
        // 3) ClientConcurrentPublication::poll_outcomes
        {
            let (_buffer, mut conductor) = concurrent_buffer(1);
            let mut sub =
                crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
            let mut pub_ = crate::ClientConcurrentPublication::new(
                conductor.concurrent_publication().unwrap().unwrap(),
                true,
            );
            let crate::ConcurrentClaimOutcome::Claimed(claim) = pub_.try_claim(8).unwrap() else {
                panic!("expected claimed");
            };
            core::mem::forget(claim);

            let mut called = false;
            assert_eq!(pub_.poll_outcomes(0, |_, _| called = true), Ok(0));
            assert!(!called);
            assert_eq!(poll_one(&mut sub), None);
            assert!(sub.position() > 0);
        }
    }

    /// One `ConcurrentPublisher` over lane 0 of a concurrent buffer.
    fn concurrent_publisher(
        conductor: &mut karyos_sys::log_buffer::Conductor<
            std::sync::Arc<karyos_sys::log_buffer::LogBuffer>,
        >,
        allow_unconnected: bool,
    ) -> ConcurrentPublisher<HeapTerms> {
        ConcurrentPublisher::new(ClientConcurrentPublication::new(
            conductor.concurrent_publication().unwrap().unwrap(),
            allow_unconnected,
        ))
    }

    /// Every concurrent offer outcome maps to its own result: only an
    /// acceptance is `Ok`, with its lane and position, and `Aborted` keeps
    /// its lane and position.
    #[test]
    fn every_concurrent_offer_outcome_maps() {
        assert_eq!(
            concurrent_offered(ConcurrentOfferOutcome::Accepted {
                lane: lane(1),
                position: 64,
            }),
            Ok(Accepted {
                lane: lane(1),
                position: 64,
            })
        );
        for (outcome, error) in [
            (
                ConcurrentOfferOutcome::BackPressured,
                OfferError::BackPressured,
            ),
            (ConcurrentOfferOutcome::AdminAction, OfferError::AdminAction),
            (
                ConcurrentOfferOutcome::NotConnected,
                OfferError::NotConnected,
            ),
            (
                ConcurrentOfferOutcome::Aborted {
                    lane: lane(2),
                    position: 192,
                },
                OfferError::Aborted {
                    lane: lane(2),
                    position: 192,
                },
            ),
            (ConcurrentOfferOutcome::Closed, OfferError::Closed),
            (ConcurrentOfferOutcome::Gated, OfferError::Gated),
            (ConcurrentOfferOutcome::RateLimited, OfferError::RateLimited),
        ] {
            assert_eq!(concurrent_offered(outcome), Err(error), "{outcome:?}");
        }
    }

    /// ADR-0140 decision 4: one call is one attempt. The offer or claim that
    /// only rotates the term says so, having appended nothing, and leaves
    /// the retry to the caller.
    #[test]
    fn a_concurrent_attempt_that_rotates_the_term_is_not_retried_inside() {
        type Attempt = fn(&mut ConcurrentPublisher<HeapTerms>) -> Result<Accepted, OfferError>;
        let attempts: [(&str, Attempt); 3] = [
            ("offer", |publisher| publisher.offer(&[1; 1000])),
            ("offer_on_with", |publisher| {
                publisher.offer_on_with(Lane::ZERO, &[1; 1000], OfferOptions::new())
            }),
            ("try_claim", |publisher| {
                publisher
                    .try_claim(MessageLength::try_new(1000).unwrap())?
                    .commit()
            }),
        ];
        for (name, attempt) in attempts {
            let (_buffer, mut conductor) = concurrent_buffer(1);
            let mut publisher = concurrent_publisher(&mut conductor, true);
            let mut last = attempt(&mut publisher).unwrap();
            // The window is less than a term: the conductor moves it on.
            let refused = (0..200).find_map(|_| match attempt(&mut publisher) {
                Ok(accepted) => {
                    // One block of at least 1000 bytes and less than 2000.
                    let step = accepted.position() - last.position();
                    assert!((1000..2000).contains(&step), "{name}: {step}");
                    last = accepted;
                    None
                }
                Err(OfferError::BackPressured) => {
                    let _ = conductor.duty_cycle().unwrap();
                    None
                }
                Err(error) => Some(error),
            });
            // A term of 64 KiB holds fewer than 200 such messages.
            assert_eq!(refused, Some(OfferError::AdminAction), "{name}");
            let next = attempt(&mut publisher).unwrap();
            assert!(next.position() > last.position(), "{name}");
        }
    }

    /// Every concurrent claim refusal maps to its own error, including
    /// `Aborted` with its lane and position.
    #[test]
    fn every_concurrent_claim_refusal_maps() {
        let refusals: [(ConcurrentClaimOutcome<'_, HeapTerms>, OfferError); 7] = [
            (
                ConcurrentClaimOutcome::BackPressured,
                OfferError::BackPressured,
            ),
            (ConcurrentClaimOutcome::AdminAction, OfferError::AdminAction),
            (
                ConcurrentClaimOutcome::NotConnected,
                OfferError::NotConnected,
            ),
            (
                ConcurrentClaimOutcome::Aborted {
                    lane: lane(3),
                    position: 256,
                },
                OfferError::Aborted {
                    lane: lane(3),
                    position: 256,
                },
            ),
            (ConcurrentClaimOutcome::Closed, OfferError::Closed),
            (ConcurrentClaimOutcome::Gated, OfferError::Gated),
            (ConcurrentClaimOutcome::RateLimited, OfferError::RateLimited),
        ];
        for (outcome, error) in refusals {
            assert_eq!(concurrent_claimed(outcome).err(), Some(error));
        }
    }

    /// `ConcurrentPublisher` propagates reserved values and validated
    /// `MessageTrace` bytes on `offer_on_with` (single and fragmented) and
    /// `try_claim_on_with`, while default `offer` and `try_claim` write
    /// none.
    #[test]
    fn concurrent_offer_and_claim_propagate_reserved_value_and_trace() {
        use karyos_sys::log_buffer::Role;

        let (_buffer, mut conductor) = concurrent_buffer(2);
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publisher = concurrent_publisher(&mut conductor, true);

        let trace_offer = MessageTrace::try_new(extension(31, 7, 11)).unwrap();
        let accepted_offer = publisher
            .offer_on_with(
                Lane::ZERO,
                b"traced-offer",
                OfferOptions::new()
                    .with_reserved_value(42)
                    .with_trace(trace_offer),
            )
            .unwrap();
        assert_eq!(accepted_offer.lane(), Lane::ZERO);

        let accepted_plain = publisher.offer(b"plain-offer").unwrap();
        assert_eq!(accepted_plain.lane(), Lane::ZERO);
        assert!(accepted_plain.position() > accepted_offer.position());

        let trace_frag = MessageTrace::try_new(extension(32, 31, 12)).unwrap();
        let fragmented = vec![9u8; 5000];
        publisher
            .offer_on_with(
                Lane::ZERO,
                &fragmented,
                OfferOptions::new()
                    .with_reserved_value(99)
                    .with_trace(trace_frag),
            )
            .unwrap();

        let trace_claim = MessageTrace::try_new(extension(33, 32, 13)).unwrap();
        let mut claim = publisher
            .try_claim_on_with(
                Lane::ZERO,
                MessageLength::try_new(6).unwrap(),
                OfferOptions::new()
                    .with_reserved_value(-5)
                    .with_trace(trace_claim),
            )
            .unwrap();
        assert_eq!(claim.lane(), Lane::ZERO);
        let claimed_pos = claim.position();
        claim.payload().copy_from_slice(b"claim!");
        let committed_claim = claim.commit().unwrap();
        assert_eq!(committed_claim.lane(), Lane::ZERO);
        assert_eq!(committed_claim.position(), claimed_pos);

        let mut plain_claim = publisher
            .try_claim(MessageLength::try_new(5).unwrap())
            .unwrap();
        plain_claim.payload().copy_from_slice(b"plain");
        plain_claim.commit().unwrap();

        let mut read = |expected_bytes: &[u8],
                        expected_reserved: i64,
                        expected_trace: Option<TraceExtension>| {
            let mut got = None;
            let _ = subscription
                .poll(
                    |bytes, info| got = Some((bytes.to_vec(), info.reserved_value, info.trace())),
                    crate::MessageLimit::new(1),
                )
                .unwrap();
            assert_eq!(
                got,
                Some((expected_bytes.to_vec(), expected_reserved, expected_trace))
            );
        };
        read(b"traced-offer", 42, Some(trace_offer.extension()));
        read(b"plain-offer", 0, None);
        read(&fragmented, 99, Some(trace_frag.extension()));
        read(b"claim!", -5, Some(trace_claim.extension()));
        read(b"plain", 0, None);
    }

    /// A retry on `ConcurrentPublisher` reuses the same `MessageTrace` and
    /// lands once connected; empty payloads, oversized traced payloads and
    /// invalid conflation keys map to typed `OfferError` refusals.
    #[test]
    fn concurrent_typed_refusals_and_retry_trace_reuse() {
        use karyos_sys::conflation::ConflationConfig;
        use karyos_sys::log_buffer::Role;

        let (_buffer, mut conductor) = concurrent_buffer(2);
        let mut publisher = concurrent_publisher(&mut conductor, false);
        let trace = MessageTrace::try_new(extension(41, 2, 14)).unwrap();
        let options = OfferOptions::new().with_trace(trace);

        assert_eq!(
            publisher.offer_on_with(Lane::ZERO, b"retry", options),
            Err(OfferError::NotConnected)
        );
        assert_eq!(
            publisher
                .try_claim_on_with(Lane::ZERO, MessageLength::try_new(5).unwrap(), options)
                .err(),
            Some(OfferError::NotConnected)
        );

        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        assert_eq!(
            publisher.offer(b""),
            Err(OfferError::Client(ClientError::EmptyMessage))
        );
        let max = publisher.max_message_length(Lane::ZERO).unwrap();
        let oversized = vec![1u8; max as usize];
        assert!(matches!(
            publisher.offer_on_with(Lane::ZERO, &oversized, options),
            Err(OfferError::MessageTooLarge { length, max: traced_max })
                if length == max && traced_max < max
        ));
        publisher
            .offer_on_with(Lane::ZERO, b"retry", options)
            .unwrap();
        assert_eq!(
            poll_one(&mut subscription),
            Some((b"retry".to_vec(), Some(trace.extension())))
        );

        // Conflation key refusal on a second writer handle of the same stream.
        let keyed_inner = ClientConcurrentPublication::new(
            conductor.concurrent_publication().unwrap().unwrap(),
            true,
        )
        .with_conflation(ConflationConfig::new(4, 16, 1024));
        let mut keyed = ConcurrentPublisher::new(keyed_inner);
        assert!(matches!(
            keyed.offer_on_with(
                Lane::ZERO,
                b"bad-key",
                OfferOptions::new().with_reserved_value(4)
            ),
            Err(OfferError::Client(ClientError::Conflation(_)))
        ));
        assert!(matches!(
            keyed
                .try_claim_on_with(
                    Lane::ZERO,
                    MessageLength::try_new(8).unwrap(),
                    OfferOptions::new().with_reserved_value(4),
                )
                .err(),
            Some(OfferError::Client(ClientError::Conflation(_)))
        ));
    }

    /// Invalid lanes are refused before any new reservation, validation,
    /// guard debit, trace, or outcome poll, while every mutable operation
    /// resolves any forgotten claim first (including invalid-lane calls,
    /// zero-limit polls, and valid unguarded polls).
    #[test]
    fn concurrent_invalid_lane_is_refused_before_mutation() {
        use karyos_sys::conflation::ConflationConfig;
        use karyos_sys::log_buffer::Role;

        let (_buffer, mut conductor) = concurrent_buffer(2);
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let inner = ClientConcurrentPublication::new(
            conductor.concurrent_publication().unwrap().unwrap(),
            true,
        )
        .with_conflation(ConflationConfig::new(4, 16, 1024));
        let mut publisher = ConcurrentPublisher::new(inner);

        assert_eq!(publisher.lane_count(), 1);
        assert!(publisher.max_message_length(Lane::ZERO).is_some());
        assert_eq!(publisher.max_message_length(lane(1)), None);

        // Invalid lane wins before empty-payload and conflation-key checks.
        assert_eq!(
            publisher.offer_on(lane(1), b""),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_eq!(
            publisher.offer_on_with(lane(1), b"x", OfferOptions::new().with_reserved_value(99)),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_eq!(
            publisher
                .try_claim_on(lane(1), MessageLength::try_new(8).unwrap())
                .err(),
            Some(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_eq!(
            publisher
                .try_claim_on_with(
                    lane(1),
                    MessageLength::try_new(8).unwrap(),
                    OfferOptions::new().with_reserved_value(99),
                )
                .err(),
            Some(OfferError::InvalidLane { lane: lane(1) })
        );
        let mut poll_calls = 0usize;
        assert_eq!(
            publisher.poll_outcomes_on(lane(1), 4, |_, _| poll_calls += 1),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_eq!(poll_calls, 0);

        let forget_claim = |pub_handle: &mut ConcurrentPublisher<HeapTerms>| -> u64 {
            let claim = pub_handle
                .try_claim_on_with(
                    Lane::ZERO,
                    MessageLength::try_new(8).unwrap(),
                    OfferOptions::new().with_reserved_value(1),
                )
                .unwrap();
            let position = claim.position();
            core::mem::forget(claim);
            position
        };

        let assert_single_abort = |sub: &mut crate::ClientSubscription, expected_pos: u64| {
            let first = sub
                .poll(
                    |_, _| panic!("no message was committed"),
                    crate::MessageLimit::new(4),
                )
                .unwrap();
            assert_eq!(first.delivered, 0);
            let aborted = first
                .aborted
                .expect("forgotten claim must be resolved before returning");
            assert_eq!(aborted.position, expected_pos);
            assert!(aborted.extent > 0);

            // Nothing else was reserved, aborted, or delivered.
            let second = sub
                .poll(
                    |_, _| panic!("no message was committed"),
                    crate::MessageLimit::new(4),
                )
                .unwrap();
            assert_eq!(second.delivered, 0);
            assert!(second.aborted.is_none());
        };

        // 1. Invalid offer_on resolves the forgotten claim first, then refuses
        //    with InvalidLane; repeated invalid-lane calls reserve nothing.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher.offer_on(lane(1), b"still-invalid"),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_single_abort(&mut subscription, pos);
        assert_eq!(
            publisher.offer_on(lane(1), b"still-invalid-2"),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        let idle = subscription
            .poll(
                |_, _| panic!("no message was committed"),
                crate::MessageLimit::new(4),
            )
            .unwrap();
        assert_eq!(idle.delivered, 0);
        assert!(idle.aborted.is_none());

        // 2. Invalid offer_on_with resolves the forgotten claim first.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher.offer_on_with(lane(1), b"bad", OfferOptions::new().with_reserved_value(99)),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_single_abort(&mut subscription, pos);

        // 3. Invalid try_claim_on resolves the forgotten claim first.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher
                .try_claim_on(lane(1), MessageLength::try_new(8).unwrap())
                .err(),
            Some(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_single_abort(&mut subscription, pos);

        // 4. Invalid try_claim_on_with resolves the forgotten claim first.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher
                .try_claim_on_with(
                    lane(1),
                    MessageLength::try_new(8).unwrap(),
                    OfferOptions::new().with_reserved_value(99),
                )
                .err(),
            Some(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_single_abort(&mut subscription, pos);

        // 5. Invalid poll_outcomes_on resolves the forgotten claim first.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher.poll_outcomes_on(lane(1), 4, |_, _| poll_calls += 1),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_eq!(poll_calls, 0);
        assert_single_abort(&mut subscription, pos);

        // 6. Zero-limit poll_outcomes_on on lane 0 resolves the forgotten claim first.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher.poll_outcomes_on(Lane::ZERO, 0, |_, _| poll_calls += 1),
            Ok(0)
        );
        assert_eq!(poll_calls, 0);
        assert_single_abort(&mut subscription, pos);

        // 7. Valid poll_outcomes_on on an unguarded publisher resolves the forgotten claim first.
        let pos = forget_claim(&mut publisher);
        assert_eq!(
            publisher.poll_outcomes_on(Lane::ZERO, 4, |_, _| poll_calls += 1),
            Ok(0)
        );
        assert_eq!(poll_calls, 0);
        assert_single_abort(&mut subscription, pos);

        // Valid follow-up on lane 0 delivers cleanly with no further abort.
        publisher
            .offer_on_with(
                Lane::ZERO,
                b"after",
                OfferOptions::new().with_reserved_value(1),
            )
            .unwrap();
        let mut received = Vec::new();
        let summary = subscription
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                crate::MessageLimit::new(4),
            )
            .unwrap();
        assert!(summary.aborted.is_none());
        assert_eq!(summary.delivered, 1);
        assert_eq!(received, vec![b"after".to_vec()]);
    }

    /// On a guarded `ConcurrentPublisher`, forgotten claims are resolved
    /// before invalid-lane refusal, zero-limit polls, and open polls, while
    /// invalid lanes never debit the guard rate copy or consume outcome
    /// records.
    #[test]
    fn concurrent_guarded_forgotten_claim_resolves_before_invalid_lane_and_poll() {
        use karyos_sys::frame::HEADER_LENGTH;
        use karyos_sys::log_buffer::Role;
        use karyos_sys::outcome_ring::shared::{
            SharedBinding, SharedOutcomeWriter, SharedProduced, init,
        };
        use karyos_sys::outcome_ring::{Kind, Record};
        use karyos_sys::rate_limit::{Rate, RatePolicy};
        use karyos_sys::sizing::align_frame;
        use std::sync::Arc;
        use std::sync::atomic::AtomicU64;

        // `AbortReason::WRITER_ABORTED` (guards-and-abort.md, G4).
        const REASON_WRITER_ABORTED: u64 = 6;

        let (_buffer, mut conductor) = concurrent_buffer(1);
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());

        let binding = SharedBinding {
            messages: 8,
            ranges: 2,
            guard_index: 0,
            epoch: 2,
            handles: 1,
        };
        let capacity = usize::try_from(binding.capacity().unwrap()).unwrap();
        let ring = Arc::new(crate::HeapWords::zeroed(
            karyos_sys::outcome_ring::ring_words(capacity).unwrap(),
        ));
        init(ring.words(), &binding).unwrap();
        let mut writer = SharedOutcomeWriter::new(&binding).unwrap();
        let after = writer.attach(0).unwrap();

        let guard = Arc::new(crate::HeapWords::zeroed(1));
        guard.words()[0].store(5, karyos_sys::sync::Ordering::Relaxed);
        let consumed = Arc::new(AtomicU64::new(after));
        // Burst of 5 messages at a frozen clock: 4 claims + 1 follow-up offer
        // fit, so any extra guard debit on invalid-lane calls would cause
        // RateLimited on the final offer.
        let policy = RatePolicy {
            messages: Rate {
                per_second: 1,
                burst: 5,
            },
            bytes: None,
        };
        let bound = crate::GuardBinding::new_shared(
            Arc::clone(&guard) as Arc<dyn crate::SharedWords>,
            0,
            2,
            Arc::clone(&ring) as Arc<dyn crate::SharedWords>,
            Arc::clone(&consumed) as Arc<dyn crate::ConsumedCell>,
            1,
            0,
            after,
        )
        .unwrap()
        .with_rate(policy, || 0);

        let mut guarded = ConcurrentPublisher::new(
            ClientConcurrentPublication::new(
                conductor.concurrent_publication().unwrap().unwrap(),
                true,
            )
            .with_guard(bound),
        );

        let expected_extent = align_frame(HEADER_LENGTH + 8).unwrap();
        let assert_single_abort = |sub: &mut crate::ClientSubscription, expected_pos: u64| -> u64 {
            let first = sub
                .poll(
                    |_, _| panic!("no message was committed"),
                    crate::MessageLimit::new(4),
                )
                .unwrap();
            assert_eq!(first.delivered, 0);
            let aborted = first
                .aborted
                .expect("forgotten claim must be resolved before returning");
            assert_eq!(aborted.position, expected_pos);
            assert_eq!(aborted.extent, expected_extent);
            let second = sub
                .poll(
                    |_, _| panic!("no message was committed"),
                    crate::MessageLimit::new(4),
                )
                .unwrap();
            assert_eq!(second.delivered, 0);
            assert!(second.aborted.is_none());
            aborted.position + u64::from(aborted.extent)
        };

        // 1. Invalid offer_on resolves the forgotten claim and does not debit
        //    the guard rate limit.
        let claim1 = guarded
            .try_claim(MessageLength::try_new(8).unwrap())
            .unwrap();
        let pos1 = claim1.position();
        core::mem::forget(claim1);
        assert_eq!(
            guarded.offer_on(lane(1), b"bad"),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert_eq!(
            guarded.offer_on(lane(1), b"bad-again"),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        let end1 = assert_single_abort(&mut subscription, pos1);

        // Queue the genuine Aborted outcome record for the forgotten claim at
        // pos1 through the shared writer with its exact aligned frame end.
        let r1 = Record {
            kind: Kind::Aborted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start: pos1,
            end: end1,
            epoch: 2,
            reason: REASON_WRITER_ABORTED,
            lost: 0,
        };
        assert_eq!(
            writer
                .produce(ring.words(), &[consumed.as_ref()], r1)
                .unwrap(),
            SharedProduced::Written(1)
        );

        // 2. Invalid poll_outcomes_on resolves the forgotten claim without
        //    consuming r1 or invoking the callback.
        let claim2 = guarded
            .try_claim(MessageLength::try_new(8).unwrap())
            .unwrap();
        let pos2 = claim2.position();
        core::mem::forget(claim2);
        let mut seen = Vec::new();
        assert_eq!(
            guarded.poll_outcomes_on(lane(1), 4, |seq, rec| seen.push((seq, rec))),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert!(seen.is_empty());
        assert_eq!(consumed.load(karyos_sys::sync::Ordering::Acquire), 0);
        let _ = assert_single_abort(&mut subscription, pos2);

        // 3. Zero-limit poll_outcomes_on on lane 0 resolves the forgotten claim
        //    without consuming r1 or invoking the callback.
        let claim3 = guarded
            .try_claim(MessageLength::try_new(8).unwrap())
            .unwrap();
        let pos3 = claim3.position();
        core::mem::forget(claim3);
        assert_eq!(
            guarded.poll_outcomes_on(Lane::ZERO, 0, |seq, rec| seen.push((seq, rec))),
            Ok(0)
        );
        assert!(seen.is_empty());
        assert_eq!(consumed.load(karyos_sys::sync::Ordering::Acquire), 0);
        let _ = assert_single_abort(&mut subscription, pos3);

        // 4. Open poll_outcomes_on on lane 0 resolves the forgotten claim and
        //    delivers the queued outcome record r1.
        let claim4 = guarded
            .try_claim(MessageLength::try_new(8).unwrap())
            .unwrap();
        let pos4 = claim4.position();
        core::mem::forget(claim4);
        assert_eq!(
            guarded.poll_outcomes_on(Lane::ZERO, 1, |seq, rec| seen.push((seq, rec))),
            Ok(1)
        );
        assert_eq!(seen, vec![(1, r1)]);
        assert_eq!(consumed.load(karyos_sys::sync::Ordering::Acquire), 1);
        let _ = assert_single_abort(&mut subscription, pos4);

        // 5. All 5 rate tokens are accounted for (4 forgotten claims + 1 offer);
        //    invalid-lane calls debited none, and the next offer hits RateLimited.
        guarded.offer(b"fifth").unwrap();
        assert_eq!(guarded.offer(b"sixth"), Err(OfferError::RateLimited));
        let mut received = Vec::new();
        let summary = subscription
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                crate::MessageLimit::new(4),
            )
            .unwrap();
        assert!(summary.aborted.is_none());
        assert_eq!(summary.delivered, 1);
        assert_eq!(received, vec![b"fifth".to_vec()]);
    }

    /// Explicit abort and dropping an uncommitted claim both abort their
    /// block, which subscribers skip while subsequent commits still land.
    #[test]
    fn concurrent_claim_explicit_abort_and_drop_abort_their_blocks() {
        use karyos_sys::log_buffer::Role;

        let (_buffer, mut conductor) = concurrent_buffer(2);
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut writer_a = concurrent_publisher(&mut conductor, true);
        let mut writer_b = concurrent_publisher(&mut conductor, true);

        let mut aborted_explicit = writer_a
            .try_claim(MessageLength::try_new(8).unwrap())
            .unwrap();
        aborted_explicit.payload().copy_from_slice(b"abort-ex");
        aborted_explicit.abort();

        {
            let mut aborted_drop = writer_b
                .try_claim(MessageLength::try_new(8).unwrap())
                .unwrap();
            aborted_drop.payload().copy_from_slice(b"abort-dr");
        }

        let mut committed = writer_a
            .try_claim(MessageLength::try_new(6).unwrap())
            .unwrap();
        let pos = committed.position();
        committed.payload().copy_from_slice(b"kept!!");
        let accepted = committed.commit().unwrap();
        assert_eq!(
            accepted,
            Accepted {
                lane: Lane::ZERO,
                position: pos
            }
        );

        let mut messages = Vec::new();
        let mut saw_aborted = false;
        for _ in 0..4 {
            let summary = subscription
                .poll(
                    |bytes, _| messages.push(bytes.to_vec()),
                    crate::MessageLimit::new(4),
                )
                .unwrap();
            if summary.aborted.is_some() {
                saw_aborted = true;
            }
        }
        assert!(saw_aborted, "aborted blocks must be reported to the reader");
        assert_eq!(messages, vec![b"kept!!".to_vec()]);
    }

    /// `poll_outcomes_on` returns 0 on an unguarded publisher, examines up to
    /// `limit` records on a shared ring while delivering only this handle's
    /// own records in sequence order (skipping foreign handles' records),
    /// and refuses invalid lanes before consuming any record.
    #[test]
    fn concurrent_poll_outcomes_on_respects_limit_and_invalid_lane() {
        use karyos_sys::frame::HEADER_LENGTH;
        use karyos_sys::log_buffer::Role;
        use karyos_sys::outcome_ring::shared::{
            SharedBinding, SharedOutcomeWriter, SharedProduced, init,
        };
        use karyos_sys::outcome_ring::{Kind, Record};
        use karyos_sys::sizing::align_frame;
        use std::sync::Arc;
        use std::sync::atomic::AtomicU64;

        // `AbortReason::WRITER_ABORTED` (guards-and-abort.md, G4).
        const REASON_WRITER_ABORTED: u64 = 6;

        let (_buffer, mut conductor) = concurrent_buffer(2);
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());

        // Unguarded publisher reports 0 outcomes on lane 0; drop it to free
        // its raw publisher slot before attaching the two guarded handles.
        {
            let mut unguarded = concurrent_publisher(&mut conductor, true);
            assert_eq!(unguarded.poll_outcomes_on(Lane::ZERO, 8, |_, _| {}), Ok(0));
        }

        // Two guarded publishers attached to one shared outcome ring.
        let binding = SharedBinding {
            messages: 4,
            ranges: 2,
            guard_index: 0,
            epoch: 2,
            handles: 2,
        };
        let capacity = usize::try_from(binding.capacity().unwrap()).unwrap();
        let ring = Arc::new(crate::HeapWords::zeroed(
            karyos_sys::outcome_ring::ring_words(capacity).unwrap(),
        ));
        init(ring.words(), &binding).unwrap();
        let mut writer = SharedOutcomeWriter::new(&binding).unwrap();
        let after_a = writer.attach(0).unwrap();
        let after_b = writer.attach(1).unwrap();

        let guard = Arc::new(crate::HeapWords::zeroed(1));
        guard.words()[0].store(5, karyos_sys::sync::Ordering::Relaxed);
        let consumed_a = Arc::new(AtomicU64::new(after_a));
        let consumed_b = Arc::new(AtomicU64::new(after_b));

        let bound_a = crate::GuardBinding::new_shared(
            Arc::clone(&guard) as Arc<dyn crate::SharedWords>,
            0,
            2,
            Arc::clone(&ring) as Arc<dyn crate::SharedWords>,
            Arc::clone(&consumed_a) as Arc<dyn crate::ConsumedCell>,
            1,
            0,
            after_a,
        )
        .unwrap();
        let bound_b = crate::GuardBinding::new_shared(
            Arc::clone(&guard) as Arc<dyn crate::SharedWords>,
            0,
            2,
            Arc::clone(&ring) as Arc<dyn crate::SharedWords>,
            Arc::clone(&consumed_b) as Arc<dyn crate::ConsumedCell>,
            1,
            1,
            after_b,
        )
        .unwrap();

        let mut guarded_a = ConcurrentPublisher::new(
            ClientConcurrentPublication::new(
                conductor.concurrent_publication().unwrap().unwrap(),
                true,
            )
            .with_guard(bound_a),
        );
        let mut guarded_b = ConcurrentPublisher::new(
            ClientConcurrentPublication::new(
                conductor.concurrent_publication().unwrap().unwrap(),
                true,
            )
            .with_guard(bound_b),
        );

        let aligned_len = |payload_len: u32| -> u64 {
            u64::from(align_frame(HEADER_LENGTH + payload_len).unwrap())
        };

        // Real distinguishable claims and offers across both handles:
        // seq 1: foreign (b) committed 8-byte claim (64-byte frame)
        let mut claim_b1 = guarded_b
            .try_claim(MessageLength::try_new(8).unwrap())
            .unwrap();
        claim_b1.payload().copy_from_slice(b"foreign1");
        let b1 = claim_b1.commit().unwrap();
        let b1_end = b1.position() + aligned_len(8);

        // seq 2: own (a) committed 12-byte claim (64-byte frame)
        let mut claim_a1 = guarded_a
            .try_claim(MessageLength::try_new(12).unwrap())
            .unwrap();
        claim_a1.payload().copy_from_slice(b"own-commit-1");
        let a1 = claim_a1.commit().unwrap();
        assert_eq!(a1.position(), b1_end);
        let a1_end = a1.position() + aligned_len(12);

        // seq 3: foreign (b) aborted 40-byte claim (96-byte frame)
        let mut claim_b2 = guarded_b
            .try_claim(MessageLength::try_new(40).unwrap())
            .unwrap();
        let b2_pos = claim_b2.position();
        assert_eq!(b2_pos, a1_end);
        claim_b2.payload().fill(0xB2);
        claim_b2.abort();
        let b2_end = b2_pos + aligned_len(40);

        // seq 4: own (a) aborted 40-byte claim (96-byte frame)
        let mut claim_a2 = guarded_a
            .try_claim(MessageLength::try_new(40).unwrap())
            .unwrap();
        let a2_pos = claim_a2.position();
        assert_eq!(a2_pos, b2_end);
        claim_a2.payload().fill(0xA2);
        claim_a2.abort();
        let a2_end = a2_pos + aligned_len(40);

        // seq 5: own (a) committed 11-byte offer (64-byte frame)
        let a3 = guarded_a.offer(b"own-offer-3").unwrap();
        assert_eq!(a3.position(), a2_end);
        let a3_end = a3.position() + aligned_len(11);

        // Confirm the log buffer actually holds the committed messages and
        // exact aligned aborted extents.
        let mut received = Vec::new();
        let s1 = subscription
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                crate::MessageLimit::new(8),
            )
            .unwrap();
        assert_eq!(s1.delivered, 2);
        let ab_b2 = s1.aborted.expect("aborted claim_b2 must be reported");
        assert_eq!(ab_b2.position, b2_pos);
        assert_eq!(ab_b2.position + u64::from(ab_b2.extent), b2_end);
        let s2 = subscription
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                crate::MessageLimit::new(8),
            )
            .unwrap();
        assert_eq!(s2.delivered, 0);
        let ab_a2 = s2.aborted.expect("aborted claim_a2 must be reported");
        assert_eq!(ab_a2.position, a2_pos);
        assert_eq!(ab_a2.position + u64::from(ab_a2.extent), a2_end);
        let s3 = subscription
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                crate::MessageLimit::new(8),
            )
            .unwrap();
        assert_eq!(s3.delivered, 1);
        assert!(s3.aborted.is_none());
        assert_eq!(
            received,
            vec![
                b"foreign1".to_vec(),
                b"own-commit-1".to_vec(),
                b"own-offer-3".to_vec()
            ]
        );

        let r_b1 = Record {
            kind: Kind::Submitted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start: b1.position(),
            end: b1_end,
            epoch: 2,
            reason: 0,
            lost: 0,
        };
        let r_a1 = Record {
            kind: Kind::Submitted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start: a1.position(),
            end: a1_end,
            epoch: 2,
            reason: 0,
            lost: 0,
        };
        let r_b2 = Record {
            kind: Kind::Aborted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start: b2_pos,
            end: b2_end,
            epoch: 2,
            reason: REASON_WRITER_ABORTED,
            lost: 0,
        };
        let r_a2 = Record {
            kind: Kind::Aborted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start: a2_pos,
            end: a2_end,
            epoch: 2,
            reason: REASON_WRITER_ABORTED,
            lost: 0,
        };
        let r_a3 = Record {
            kind: Kind::Submitted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start: a3.position(),
            end: a3_end,
            epoch: 2,
            reason: 0,
            lost: 0,
        };

        let cells = [consumed_a.as_ref(), consumed_b.as_ref()];
        for (idx, rec) in [r_b1, r_a1, r_b2, r_a2, r_a3].into_iter().enumerate() {
            let expected_seq = u64::try_from(idx + 1).unwrap();
            assert_eq!(
                writer.produce(ring.words(), &cells, rec).unwrap(),
                SharedProduced::Written(expected_seq)
            );
        }

        // Invalid lane does not consume or deliver any record.
        let mut seen_a = Vec::new();
        assert_eq!(
            guarded_a.poll_outcomes_on(lane(1), 4, |seq, rec| seen_a.push((seq, rec))),
            Err(OfferError::InvalidLane { lane: lane(1) })
        );
        assert!(seen_a.is_empty());
        assert_eq!(consumed_a.load(karyos_sys::sync::Ordering::Acquire), 0);

        // Limit 0 examines and delivers nothing.
        assert_eq!(
            guarded_a.poll_outcomes_on(Lane::ZERO, 0, |seq, rec| seen_a.push((seq, rec))),
            Ok(0)
        );
        assert!(seen_a.is_empty());
        assert_eq!(consumed_a.load(karyos_sys::sync::Ordering::Acquire), 0);

        // Limit 1 examines seq 1 (foreign record r_b1), skips it, advances
        // consumed_a to 1, invokes callback 0 times, and returns Ok(0).
        assert_eq!(
            guarded_a.poll_outcomes_on(Lane::ZERO, 1, |seq, rec| seen_a.push((seq, rec))),
            Ok(0)
        );
        assert!(seen_a.is_empty());
        assert_eq!(consumed_a.load(karyos_sys::sync::Ordering::Acquire), 1);

        // Limit 1 examines seq 2 (own record r_a1), delivers it, and returns Ok(1).
        assert_eq!(
            guarded_a.poll_outcomes_on(Lane::ZERO, 1, |seq, rec| seen_a.push((seq, rec))),
            Ok(1)
        );
        assert_eq!(seen_a, vec![(2, r_a1)]);
        assert_eq!(consumed_a.load(karyos_sys::sync::Ordering::Acquire), 2);

        // Limit 3 examines seqs 3, 4, 5: skips foreign seq 3 (r_b2) and
        // delivers own seq 4 (r_a2) then own seq 5 (r_a3) in sequence order,
        // returning 2 delivered out of 3 examined.
        assert_eq!(
            guarded_a.poll_outcomes_on(Lane::ZERO, 3, |seq, rec| seen_a.push((seq, rec))),
            Ok(2)
        );
        assert_eq!(seen_a, vec![(2, r_a1), (4, r_a2), (5, r_a3)]);
        assert_eq!(consumed_a.load(karyos_sys::sync::Ordering::Acquire), 5);

        // Peer handle b examines all 5 records, skips a's records (seqs 2, 4, 5),
        // and delivers its own records (seqs 1 and 3) in sequence order.
        let mut seen_b = Vec::new();
        assert_eq!(
            guarded_b.poll_outcomes_on(Lane::ZERO, 5, |seq, rec| seen_b.push((seq, rec))),
            Ok(2)
        );
        assert_eq!(seen_b, vec![(1, r_b1), (3, r_b2)]);
        assert_eq!(consumed_b.load(karyos_sys::sync::Ordering::Acquire), 5);

        // Corrupting the next expected slot (sequence 6) in the shared
        // outcome ring surfaces `ClientError::Outcomes(OutcomeError::Corrupt)`
        // through `OfferError::Client` without invoking the handler.
        let corrupt_slot = karyos_sys::outcome_ring::HEADER_WORDS
            + (5 % capacity) * karyos_sys::outcome_ring::RECORD_WORDS;
        ring.words()[corrupt_slot].store(99, karyos_sys::sync::Ordering::Release);
        assert_eq!(
            guarded_a.poll_outcomes_on(Lane::ZERO, 4, |seq, rec| seen_a.push((seq, rec))),
            Err(OfferError::Client(ClientError::Outcomes(
                karyos_sys::outcome_ring::OutcomeError::Corrupt { sequence: 6 },
            )))
        );
        assert_eq!(seen_a.len(), 3);
    }

    /// Data-path calls on `ConcurrentPublisher` allocate nothing on happy
    /// paths, claims, aborts, invalid lanes and outcome polls.
    #[test]
    fn concurrent_publisher_data_path_allocates_nothing() {
        use karyos_sys::log_buffer::Role;

        let (_buffer, mut conductor) = concurrent_buffer(1);
        let mut subscription =
            crate::ClientSubscription::new(conductor.subscribe(Role::Required).unwrap());
        let mut publisher = concurrent_publisher(&mut conductor, true);
        let trace = MessageTrace::try_new(extension(51, 2, 15)).unwrap();
        let options = OfferOptions::new().with_reserved_value(7).with_trace(trace);
        let length = MessageLength::try_new(8).unwrap();

        let (res, ops) = karyos_sys::alloc_count::count(|| publisher.offer(b"zero-alloc"));
        assert!(res.is_ok());
        assert_eq!(ops, 0, "offer allocated or freed");

        let (res, ops) = karyos_sys::alloc_count::count(|| {
            publisher.offer_on_with(Lane::ZERO, b"traced", options)
        });
        assert!(res.is_ok());
        assert_eq!(ops, 0, "offer_on_with allocated or freed");

        let (res, ops) = karyos_sys::alloc_count::count(|| {
            let mut claim = publisher.try_claim_on_with(Lane::ZERO, length, options)?;
            claim.payload().copy_from_slice(b"claimed!");
            claim.commit()
        });
        assert!(res.is_ok());
        assert_eq!(ops, 0, "try_claim_on_with + commit allocated or freed");

        let (res, ops) = karyos_sys::alloc_count::count(|| {
            let claim = publisher.try_claim(length)?;
            let pos = claim.position();
            claim.abort();
            Ok::<u64, OfferError>(pos)
        });
        let aborted_pos = res.expect("try_claim must succeed");
        assert_eq!(ops, 0, "try_claim + abort allocated or freed");

        let (res, ops) = karyos_sys::alloc_count::count(|| publisher.offer_on(lane(1), b"bad"));
        assert_eq!(res, Err(OfferError::InvalidLane { lane: lane(1) }));
        assert_eq!(ops, 0, "invalid lane allocated or freed");

        let (res, ops) =
            karyos_sys::alloc_count::count(|| publisher.poll_outcomes_on(Lane::ZERO, 4, |_, _| {}));
        assert_eq!(res, Ok(0));
        assert_eq!(ops, 0, "poll_outcomes_on allocated or freed");

        let mut received = Vec::new();
        let summary = subscription
            .poll(
                |bytes, _| received.push(bytes.to_vec()),
                crate::MessageLimit::new(8),
            )
            .unwrap();
        assert_eq!(summary.delivered, 3);
        assert_eq!(
            received,
            vec![
                b"zero-alloc".to_vec(),
                b"traced".to_vec(),
                b"claimed!".to_vec(),
            ]
        );
        let aborted = summary
            .aborted
            .expect("aborted claim must be observed by the subscriber");
        assert_eq!(aborted.position, aborted_pos);
        assert!(aborted.extent > 0);
    }
}
