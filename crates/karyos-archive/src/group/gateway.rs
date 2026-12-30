// SPDX-License-Identifier: Apache-2.0

//! The trait an event loop runs through, under capture and under replay
//! (quantstratum-docs: karyos/design/recording-group-gateway.md, sections
//! 3 to 6).
//!
//! The event loop is written once against [`GroupGateway`]. The live
//! Gateway implements it in A7d-2; `ReplayGateway` implements it in A8.
//! The handler sees an [`Event`] and acts only through [`Effects`]. Each
//! `Effects` call is one observation, in call order: performed and
//! recorded under capture, returned from the recording and checked
//! under replay. `clock` is the exception: it returns the event's
//! `logical_time` and is not recorded.

use thiserror::Error;

use super::capture::Refusal;

use karyos_client::{OutcomeKind, OutcomeRecord};
use karyos_sys::frame::Lane;

use super::record::{EXTENSION, Freshness, LifecycleKind, Loss, MAX_INLINE, Outcome};

// `Effects::external` takes its bound as a `u16`: exactly what one record
// holds, so a caller cannot ask for a value that no record could.
const _: () = assert!(MAX_INLINE == u16::MAX as usize);

/// A publication added to a Gateway at configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicationId(pub u16);

/// A subscription added to a Gateway at configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriptionId(pub u16);

/// A conflated view added to a Gateway at configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConflatedId(pub u16);

/// A slot in a Gateway's timer table, from 1: template 12 records no
/// timer 0, so strict capture refuses its operations and best effort
/// performs them unrecorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimerId(pub u16);

/// The event a dispatch delivers to the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<'a> {
    /// A subscription's message.
    Message {
        /// The subscription.
        source: SubscriptionId,
        /// The message's lane.
        lane: Lane,
        /// Its position.
        position: u64,
        /// The bytes it takes in the stream: the next message starts at
        /// `position + extent`.
        extent: u32,
        /// Its payload's length, also when the payload is unavailable.
        length: u32,
        /// The frame's reserved value.
        reserved_value: i64,
        /// Whether it ended its stream.
        end_of_stream: bool,
        /// Its trace extension, if it had one.
        extension: Option<&'a [u8; EXTENSION]>,
        /// Its payload.
        payload: MessagePayload<'a>,
        /// The registration of the network image it came from, 0 for a
        /// source that is no network image (ADR-0089): two images of one
        /// alias are two.
        image: u64,
    },
    /// What a subscription's poll reported instead of a message: an
    /// overrun, a skipped range or an aborted block (section 5).
    Loss {
        /// The subscription.
        source: SubscriptionId,
        /// What was lost, and how the source resolved it.
        loss: Loss,
        /// The first position not delivered.
        from: u64,
        /// The end known lost.
        lost_to: u64,
        /// Where delivery resumed.
        resume: u64,
        /// The registration of the network image the loss was on, 0 for
        /// none (ADR-0089).
        image: u64,
    },
    /// A conflated view's value.
    Conflated {
        /// The view.
        source: ConflatedId,
        /// The value's key in the view.
        key: u32,
        /// The value's version.
        version: u64,
        /// Its freshness.
        freshness: Freshness,
        /// The value.
        value: &'a [u8],
    },
    /// A timer at its deadline.
    Timer {
        /// The timer.
        timer: TimerId,
    },
    /// A subscription's end, as its poll reported it.
    Lifecycle {
        /// The subscription.
        source: SubscriptionId,
        /// What it announced.
        kind: LifecycleKind,
        /// The registration of the network image it names, 0 for none
        /// (ADR-0089).
        image: u64,
    },
    /// An input from outside Karyos, delivered by
    /// [`GroupGateway::deliver_external`].
    External {
        /// The application's kind.
        kind: u32,
        /// The value.
        value: &'a [u8],
    },
}

/// A message's payload as the handler gets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessagePayload<'a> {
    /// The payload's bytes.
    Bytes(&'a [u8]),
    /// The payload cannot be given: under replay, one not captured
    /// (payload 3), a reference unavailable, or a recording it cannot
    /// read. The event's `length`, `position` and `extent` describe it.
    /// Capture always gives the bytes.
    Unavailable,
}

/// What a scoped [`Effects::claim`] did: the claim's outcome, and the
/// commit's (or abort's) when the claim reserved bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClaimCommit {
    /// The claim's outcome, as the client returned it.
    pub claim: Outcome,
    /// The commit's outcome, or `Aborted` when `write` returned false;
    /// `None` when the claim reserved nothing.
    pub commit: Option<Outcome>,
}

impl ClaimCommit {
    /// A claim's outcome and its commit's (or abort's), if it reserved.
    #[must_use]
    pub const fn new(claim: Outcome, commit: Option<Outcome>) -> Self {
        Self { claim, commit }
    }
}

/// What [`Effects::external`] did with a value (karyos#1744). Exhaustive on
/// purpose: a later variant is a compile error for a `match` without a
/// wildcard.
///
/// No answer gives the right to perform an effect outside Karyos: a replay
/// can give the same [`External::Admitted`]. See [`Effects`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a value that was not admitted is not in the recording"]
pub enum External<'a> {
    /// The value: exactly these bytes are in the event's recording. Whether
    /// the recording reaches the journal is a later question
    /// ([`Dispatched::Event`]).
    Admitted(&'a [u8]),
    /// Best effort capture, live only: the value was read and is not
    /// recorded, for lack of room or because the event is not recorded.
    Unrecorded(&'a [u8]),
    /// No value was returned or recorded. `read` may already have run if it
    /// reported more than `max`. This answer does not establish that
    /// retrying is safe.
    Refused,
    /// Replay only: the recording cannot tell. It establishes no refusal
    /// and permits no effect.
    Unknown,
}

/// The handler's only way to act during an event. Each call but
/// [`clock`](Effects::clock) is one observation.
///
/// **No answer of these calls, and no result of a dispatch, gives the right
/// to perform an effect outside Karyos.** A replay can give the same
/// [`External::Admitted`] and the same complete [`Dispatched::Event`] as the
/// live run, also with a shadow capture. That right lies outside the handler:
/// only the code that made the live Gateway holds the destination, and a
/// replay is built without one.
///
/// **A request to the outside under strict capture** is staged and then
/// released, by the code around the dispatch:
///
/// 1. In the handler, read the request through
///    [`external`](Effects::external), with its exact length as `max`. Stage
///    it, for this dispatch only, on [`External::Admitted`] with equal bytes.
///    On every other answer stage nothing.
/// 2. After the dispatch, perform what it staged only on
///    [`Dispatched::Event`] with `complete: true`. On `complete: false` or an
///    error drop it, and stop.
///
/// A request performed so was admitted, and its whole event was submitted to
/// the capture ring. It can still have left although the append to the
/// journal fails later, and then no journal holds it. A caller that needs more
/// waits, before it performs the request, until the event is durable
/// ([`GroupWaiter::wait_durable`](super::capture::GroupWaiter::wait_durable),
/// on a thread other than the event loop). Best effort capture needs a rule
/// of the caller's own.
pub trait Effects {
    /// The event's `logical_time`, however often it is called.
    fn clock(&self) -> u64;

    /// Offers `payload` on `publication`.
    fn offer(&mut self, publication: PublicationId, payload: &[u8]) -> Outcome;

    /// Claims `length` bytes on `publication`, scoped: on a reservation,
    /// `write` fills the claimed bytes, then the claim is committed when
    /// it returns true and aborted when it returns false. Two
    /// observations, consecutive: the claim (template 11, operation 2),
    /// then its commit (operation 3, with the length and crc32c of the
    /// bytes as written, also for an abort), only when bytes were
    /// reserved. `write` gets exactly `length` bytes. No other effect can run
    /// between them: the client's claim borrows its publication until it
    /// is committed. Under replay `write` gets a scratch slice, whose
    /// digest is checked at its commit or abort.
    fn claim(
        &mut self,
        publication: PublicationId,
        length: usize,
        write: &mut dyn FnMut(&mut [u8]) -> bool,
    ) -> ClaimCommit;

    /// Presents a guarded publication's next delivery outcomes, at most
    /// `max`, to `each`. Returns how many it presented. Strict capture
    /// reserves room for `max` outcomes before it polls, so a `max` past
    /// the event's remaining room is refused, presenting nothing: poll
    /// with a `max` the event budget holds.
    fn poll_outcomes(
        &mut self,
        publication: PublicationId,
        max: u32,
        each: &mut dyn FnMut(&DeliveryOutcome),
    ) -> u32;

    /// Schedules `timer` at `deadline`, replacing a pending deadline.
    fn schedule(&mut self, timer: TimerId, deadline: u64);

    /// Cancels `timer`, if it is pending. Nothing is returned: template
    /// 12 records the call, not whether the timer was pending.
    fn cancel(&mut self, timer: TimerId);

    /// A value read from outside Karyos, of at most `max` bytes; for a value
    /// whose length is known, that length. 0 is valid, and records an empty
    /// value. Under capture `read` gets a zeroed buffer of `max` bytes,
    /// writes the value at its start and returns its length; what it reports
    /// and did not write is zeros. `read` only supplies the bytes: it must not
    /// perform the effect that they describe.
    ///
    /// - **Strict capture** checks that a value of `max` bytes fits the event
    ///   before it runs `read`: [`External::Admitted`], or
    ///   [`External::Refused`] without running it, which ends the event
    ///   incomplete, also when the value would have been shorter.
    /// - **Best effort** always runs `read`, and records the value if it fits:
    ///   [`External::Admitted`], else [`External::Unrecorded`].
    /// - A length above `max` is a fault of the caller, in either mode:
    ///   [`External::Refused`], nothing recorded, the event incomplete. The
    ///   bytes are never cut and then admitted.
    /// - **Replay** never runs `read` and answers from the recording alone,
    ///   whatever its own budgets: the recorded value of this `kind`, if it is
    ///   not longer than `max`; past the recorded part of an incomplete event,
    ///   [`External::Refused`] under strict capture and [`External::Unknown`]
    ///   under best effort; after a divergence, [`External::Unknown`]. It
    ///   cannot verify which calls were refused, their kinds or their number.
    fn external(
        &mut self,
        kind: u32,
        max: u16,
        read: &mut dyn FnMut(&mut [u8]) -> usize,
    ) -> External<'_>;
}

/// A delivery outcome as the outcome ring presented it. A
/// [`Port`](live::Port) makes it from the client's record with
/// [`DeliveryOutcome::from_record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeliveryOutcome {
    /// The ring's kind code.
    pub kind: u8,
    /// The publication incarnation.
    pub incarnation: u64,
    /// The lost count, for outcomes lost.
    pub lost: u64,
    /// The lane.
    pub lane: Lane,
    /// The receiver index, for range kinds; else 0.
    pub receiver: u16,
    /// The message's start, or a receiver's delivered prefix.
    pub start: u64,
    /// The message's end, or the unresolved range's end.
    pub end: u64,
    /// The guard epoch at the decision.
    pub epoch: u64,
    /// The reason, for the kinds that carry one.
    pub reason: u64,
}

impl DeliveryOutcome {
    /// The delivery outcome of `record`, as a publication's
    /// `poll_outcomes_on` hands it to its handler, or as a test writes
    /// it. This is how a [`Port`](live::Port) outside this crate makes the
    /// outcomes it presents.
    ///
    /// It takes the records the outcome ring takes, which are those a
    /// recording holds: a record a client polled is never refused. The
    /// positions, the epoch and the reason are kept as they are, for every
    /// kind.
    ///
    /// ```
    /// use karyos_archive::group::gateway::{DeliveryOutcome, DeliveryOutcomeError};
    /// use karyos_client::{OutcomeKind, OutcomeRecord};
    ///
    /// let mut record = OutcomeRecord {
    ///     kind: OutcomeKind::Submitted,
    ///     lane: 0,
    ///     receiver: 0,
    ///     incarnation: 3,
    ///     start: 64,
    ///     end: 128,
    ///     epoch: 1,
    ///     reason: 0,
    ///     lost: 0,
    /// };
    /// let outcome = DeliveryOutcome::from_record(&record)?;
    /// assert_eq!((outcome.kind, outcome.start, outcome.end), (1, 64, 128));
    ///
    /// // Only the outcomes lost kind has a lost count.
    /// record.lost = 5;
    /// assert_eq!(
    ///     DeliveryOutcome::from_record(&record),
    ///     Err(DeliveryOutcomeError::Lost {
    ///         kind: OutcomeKind::Submitted,
    ///         lost: 5,
    ///     })
    /// );
    /// # Ok::<(), DeliveryOutcomeError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// In this order: [`DeliveryOutcomeError::Lane`] for a lane no stream
    /// has, [`DeliveryOutcomeError::Receiver`] for a receiver on a message
    /// kind, and [`DeliveryOutcomeError::Lost`] for a lost count on a kind
    /// other than outcomes lost.
    pub const fn from_record(record: &OutcomeRecord) -> Result<Self, DeliveryOutcomeError> {
        let Ok(lane) = Lane::try_new(record.lane) else {
            return Err(DeliveryOutcomeError::Lane(record.lane));
        };
        if !record.kind.is_range() && record.receiver != 0 {
            return Err(DeliveryOutcomeError::Receiver {
                kind: record.kind,
                receiver: record.receiver,
            });
        }
        if !matches!(record.kind, OutcomeKind::OutcomesLost) && record.lost != 0 {
            return Err(DeliveryOutcomeError::Lost {
                kind: record.kind,
                lost: record.lost,
            });
        }
        Ok(Self {
            kind: record.kind as u8,
            incarnation: record.incarnation,
            lost: record.lost,
            lane,
            receiver: record.receiver,
            start: record.start,
            end: record.end,
            epoch: record.epoch,
            reason: record.reason,
        })
    }
}

/// Why a record is not a delivery outcome
/// ([`DeliveryOutcome::from_record`]): a combination the outcome ring
/// refuses too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DeliveryOutcomeError {
    /// The lane is not below `Lane::COUNT`.
    #[error("no stream has lane {0}")]
    Lane(u8),
    /// A receiver index on a message's kind: only the range kinds, ended
    /// and outcomes lost included, name one.
    #[error("a {kind:?} outcome names receiver {receiver}")]
    Receiver {
        /// The record's kind.
        kind: OutcomeKind,
        /// Its receiver index.
        receiver: u16,
    },
    /// A lost count on a kind other than outcomes lost.
    #[error("a {kind:?} outcome counts {lost} lost")]
    Lost {
        /// The record's kind.
        kind: OutcomeKind,
        /// Its lost count.
        lost: u64,
    },
}

/// The application's code for one event.
pub trait Handler {
    /// Handles `event`, acting only through `effects`.
    fn on_event(&mut self, event: &Event<'_>, effects: &mut dyn Effects);

    /// The application's state at a checkpoint, written into `out`: its
    /// length, or `None` when it keeps none or `out` is too small (A9).
    fn checkpoint(&mut self, out: &mut [u8]) -> Option<usize> {
        let _ = out;
        None
    }

    /// Restores the state a checkpoint holds; `false` when the bytes are
    /// not this application's (A9).
    fn restore(&mut self, state: &[u8]) -> bool {
        let _ = state;
        false
    }
}

impl<F: FnMut(&Event<'_>, &mut dyn Effects)> Handler for F {
    fn on_event(&mut self, event: &Event<'_>, effects: &mut dyn Effects) {
        self(event, effects)
    }
}

/// What a dispatch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dispatched {
    /// An event ran, as `group_seq`. Live, its records were submitted whole
    /// to the capture ring; a crash or a journal error after that can still
    /// lose them, so ask the group for the event's durability.
    Event {
        /// Its sequence in the group.
        group_seq: u64,
        /// Its end reports that all its observations were captured. It says
        /// nothing of the append, a payload by reference, the prefixes or
        /// durability. An incomplete event is in no complete prefix, so its
        /// admitted values never count as durable.
        complete: bool,
    },
    /// No event was ready.
    Idle,
    /// Best effort: the event could not be captured; it ran unrecorded
    /// and joins the pending gap.
    Uncaptured,
    /// Replay: the complete prefix has no event left.
    End,
}

/// Where a replay first differed from its recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Divergence {
    /// The event.
    pub group_seq: u64,
    /// The observation's index within it: the first that differs, the
    /// first the handler did not make, or, for a call past the recorded
    /// observations, their count.
    pub index: u32,
    /// What the recording holds there, as its template id (0 for none).
    pub expected: u16,
    /// What the handler did, as the template id it would record (0 for
    /// none).
    pub found: u16,
}

/// Why a Gateway call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum GatewayError {
    /// The group ended: strict capture could not record an event, or its
    /// journal failed.
    #[error("the recording group ended")]
    Ended,
    /// Strict capture could not record the event, so it was not taken:
    /// its reason, counted in the Gateway's statistics.
    #[error("the event was refused: {0}")]
    Refused(Refusal),
    /// `deliver_external` under replay: external inputs come from the
    /// recording.
    #[error("external events are not delivered in replay")]
    ExternalInReplay,
    /// Replay's state buffer ([`super::replay::gateway::ReplayGateway::with_state`])
    /// is smaller than a recorded checkpoint's snapshot: its configuration,
    /// not the handler's state.
    #[error("checkpoint {group_seq}: a snapshot of {length} bytes, above the state buffer")]
    StateBuffer {
        /// The event the checkpoint follows.
        group_seq: u64,
        /// The recorded snapshot's length.
        length: u64,
    },
    /// A restore out of order: after the first dispatch, a second one,
    /// or at a checkpoint the replay was not opened at.
    #[error("restore at group_seq {group_seq} out of order")]
    RestoreOrder {
        /// The restored checkpoint's event.
        group_seq: u64,
    },
    /// A snapshot whose length or crc32c differs from its checkpoint
    /// record: not comparable.
    #[error("checkpoint {group_seq}: the snapshot differs from its record")]
    CheckpointCorrupt {
        /// The event the checkpoint follows.
        group_seq: u64,
    },
    /// A replay's handler diverged from its recording.
    #[error("replay diverged at group_seq {}, observation {}", .0.group_seq, .0.index)]
    Diverged(Divergence),
    /// Replay reached an event it cannot reproduce: an incomplete event, a
    /// gap, or a payload or reference unavailable.
    #[error("event {group_seq} cannot be reproduced")]
    NotReproducible {
        /// The event.
        group_seq: u64,
    },
    /// Replay's manifest differs from the journal's and was not accepted.
    #[error("the manifest differs from the journal's")]
    Manifest,
    /// An external value strict capture cannot record: over `MAX_INLINE`,
    /// or its event over the event budget.
    #[error("value too large: {0} bytes")]
    TooLarge(usize),
    /// A second source of the same stream, session and lane, or of a
    /// network subscription's stream: replay names a source by its
    /// stream, session and lane (a network subscription by its stream),
    /// so each is added once.
    #[error("stream {stream_id} session {session_id} lane {lane:?} already has a source")]
    DuplicateSource {
        /// The stream.
        stream_id: i32,
        /// The session.
        session_id: i32,
        /// The lane.
        lane: karyos_sys::frame::Lane,
    },
    /// A source added under an identity whose lane is not the one it
    /// reads: its messages would be recorded, and replayed, under another
    /// source's key.
    #[error("the identity names lane {named:?}, the source reads lane {read:?}")]
    WrongLane {
        /// The identity's lane.
        named: karyos_sys::frame::Lane,
        /// The source's.
        read: karyos_sys::frame::Lane,
    },
    /// A source reported a rejoin outcome this build has no record code
    /// for (a client newer than the Archive's record format): the loss is
    /// not recorded under another outcome's code.
    #[error("a rejoin outcome with no record code")]
    UnknownOutcome,
}

/// Seals [`GroupGateway`]: only this crate's gateways implement it, so it
/// can gain methods without a breaking version (owner item 41).
pub(crate) mod sealed {
    /// Implemented by this crate's gateways only.
    pub trait Sealed {}
}

/// The trait both the live Gateway and `ReplayGateway` implement. Sealed:
/// it is implemented in this crate only.
pub trait GroupGateway: sealed::Sealed {
    /// Takes the next event, if any, and runs `handler` on it.
    fn dispatch(&mut self, handler: &mut dyn Handler) -> Result<Dispatched, GatewayError>;

    /// Dispatches an input from outside Karyos, recorded inline. Replay
    /// refuses it with [`GatewayError::ExternalInReplay`].
    fn deliver_external(
        &mut self,
        kind: u32,
        value: &[u8],
        handler: &mut dyn Handler,
    ) -> Result<Dispatched, GatewayError>;
}

pub mod live;

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::panic,
        reason = "test helpers, as ADR-0007 allows in tests"
    )]

    use super::*;

    /// Effects over one scratch buffer, enough to drive a handler.
    struct Scratch {
        buffer: Vec<u8>,
        committed: Vec<u8>,
    }

    impl Effects for Scratch {
        fn clock(&self) -> u64 {
            7
        }
        fn offer(&mut self, _: PublicationId, _: &[u8]) -> Outcome {
            Outcome::BackPressured
        }
        fn claim(
            &mut self,
            _: PublicationId,
            length: usize,
            write: &mut dyn FnMut(&mut [u8]) -> bool,
        ) -> ClaimCommit {
            let bytes = &mut self.buffer[..length];
            let commit = if write(bytes) {
                self.committed = bytes.to_vec();
                Outcome::BackPressured
            } else {
                Outcome::Closed
            };
            ClaimCommit {
                claim: Outcome::BackPressured,
                commit: Some(commit),
            }
        }
        fn poll_outcomes(
            &mut self,
            _: PublicationId,
            _: u32,
            _: &mut dyn FnMut(&DeliveryOutcome),
        ) -> u32 {
            0
        }
        fn schedule(&mut self, _: TimerId, _: u64) {}
        fn cancel(&mut self, _: TimerId) {}
        fn external(
            &mut self,
            _: u32,
            _: u16,
            _: &mut dyn FnMut(&mut [u8]) -> usize,
        ) -> External<'_> {
            External::Unknown
        }
    }

    /// A handler writes a claim inside its scope, and the claim commits
    /// when the scope returns true.
    #[test]
    fn a_handler_writes_its_claim_in_scope() {
        let mut handler = |_: &Event<'_>, effects: &mut dyn Effects| {
            let claimed = effects.claim(PublicationId(1), 4, &mut |bytes| {
                bytes.fill(9);
                true
            });
            assert!(claimed.commit.is_some());
            let _ = effects.offer(PublicationId(2), b"x");
        };
        let mut effects = Scratch {
            buffer: vec![0; 8],
            committed: Vec::new(),
        };
        handler.on_event(&Event::Timer { timer: TimerId(0) }, &mut effects);
        assert_eq!(effects.committed, [9; 4]);
    }
}
