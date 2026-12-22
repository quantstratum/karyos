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
    /// The flow-control limit does not admit the message; retry later.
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
    /// The lane is not one the stream configures.
    #[error("lane {lane:?} is not configured")]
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

    fn concurrent_buffer() -> (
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
                    publishers: 1,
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
            let (_buffer, mut conductor) = concurrent_buffer();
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
}
