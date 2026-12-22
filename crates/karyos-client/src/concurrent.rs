// SPDX-License-Identifier: Apache-2.0

//! The embedded concurrent publication (SPEC.md §4 concurrent publication;
//! `quantstratum-docs: karyos/design/client-concurrent-publication.md`).

use std::sync::Arc;

use karyos_sys::conflation::{ConflationConfig, ConflationError};
use karyos_sys::frame::Lane;
use karyos_sys::log_buffer::ConflationShape;
use karyos_sys::log_buffer::{
    AppendOptions, CommitOutcome as SysCommitOutcome, ConcurrentClaim,
    ConcurrentClaimOutcome as SysClaimOutcome, ConcurrentOfferOutcome as SysOfferOutcome,
    ConcurrentPublication, LogBuffer,
};
use karyos_sys::term_bytes::{HeapTerms, TermBytes};

use karyos_protocol::frame::TraceExtension;
use karyos_protocol::trace_hook::{PublicationIdentity, TraceHook};

use crate::error::ClientError;
use crate::generation::{
    End, GenerationLink, Next, Retired, RetiredHandle, Successor, representable,
};
use crate::guarded::{Admission, GuardBinding, RateRefund};
use crate::link::{Export, Lease, Origin};
use crate::publication::CommitOutcome;
use crate::trace::{PublishTrace, TraceDecision};

/// Result of [`ClientConcurrentPublication::offer`]. Each call performs at
/// most one reservation attempt and one rotation attempt; nothing is
/// retried silently. Embedded API, provisional, as
/// [`crate::OfferOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "back pressure, aborts and admin actions must be handled"]
#[non_exhaustive]
pub enum ConcurrentOfferOutcome {
    /// The message was accepted into the local publication log, with the
    /// meaning of [`crate::OfferOutcome::Accepted`].
    Accepted {
        /// The lane the message was appended to.
        lane: Lane,
        /// Position of the message in that lane.
        position: u64,
    },
    /// The flow-control limit does not admit the message; retry later.
    BackPressured,
    /// The handle waits for a later term, or its reservation crossed or
    /// landed past the term end; retry.
    AdminAction,
    /// No subscriber is attached and the publication does not allow
    /// unconnected offers (SPEC.md §4 connection rule); nothing reserved.
    NotConnected,
    /// The commit deadline abort won the reserved block before its mark or
    /// its commit: the message was not published and may be offered again.
    Aborted {
        /// The lane of the reservation.
        lane: Lane,
        /// Its position in that lane.
        position: u64,
    },
    /// The stream is sealed: the handle accepts nothing again
    /// (`quantstratum-docs: karyos/design/publication-seal.md`).
    Closed,
    /// A guarded handle's guard is not open at the epoch it was admitted
    /// under, or a guard close sealed the stream: nothing reserved
    /// (GC-8, ADR-0092). Pre-1.0 addition.
    Gated,
    /// A guarded handle's copy of its publication's rate limit holds no
    /// message token: nothing reserved, retry later (as
    /// [`crate::OfferOutcome::RateLimited`]). Pre-1.0 addition.
    RateLimited,
}

/// Result of [`ClientConcurrentPublication::try_claim`]. Embedded API,
/// provisional, as [`ConcurrentOfferOutcome`].
#[derive(Debug)]
#[must_use = "back pressure, aborts and admin actions must be handled"]
#[non_exhaustive]
pub enum ConcurrentClaimOutcome<'a, T: TermBytes = HeapTerms> {
    /// A block was reserved and marked; write the payload, then commit.
    Claimed(ClientConcurrentClaim<'a, T>),
    /// The flow-control limit does not admit the claim; retry later.
    BackPressured,
    /// The handle waits for a later term, or its reservation crossed or
    /// landed past the term end; retry.
    AdminAction,
    /// No subscriber is attached and the publication does not allow
    /// unconnected claims (SPEC.md §4 connection rule); nothing reserved.
    NotConnected,
    /// The reservation was consumed but aborted at its deadline before it
    /// could be marked; nothing was written.
    Aborted {
        /// The lane of the reservation.
        lane: Lane,
        /// Its position in that lane.
        position: u64,
    },
    /// The stream is sealed: the handle reserves nothing again
    /// (`quantstratum-docs: karyos/design/publication-seal.md`).
    Closed,
    /// As [`ConcurrentOfferOutcome::Gated`]. Pre-1.0 addition.
    Gated,
    /// As [`ConcurrentOfferOutcome::RateLimited`]. Pre-1.0 addition.
    RateLimited,
}

/// A claimed block of a [`ClientConcurrentPublication`]. It mutably
/// borrows the publication; [`ClientConcurrentClaim::commit`] publishes it,
/// and [`ClientConcurrentClaim::abort`] or dropping it uncommitted aborts
/// it. A claim forgotten with `mem::forget` is aborted by the publication's
/// next mutable operation, or when the publication is dropped.
///
/// On a rate-limited guarded handle, the claim takes one local rate token at
/// `try_claim`. An accepted commit or a claim leaked with `mem::forget` keeps
/// that token spent. An explicit [`ClientConcurrentClaim::abort`], dropping
/// the claim uncommitted, or a commit rejected as [`CommitOutcome::Aborted`]
/// (for example when its deadline expires) refunds that token once, matching
/// [`GuardBinding::with_rate`] while keeping the claim's outcome reservation.
/// Sealing the stream blocks new reservations without aborting an already
/// claimed block.
///
/// The payload cannot outlive the claim:
///
/// ```compile_fail,E0597
/// # use karyos_client::{ClientConcurrentPublication, ConcurrentClaimOutcome};
/// fn escape(publication: &mut ClientConcurrentPublication) {
///     let payload;
///     {
///         let Ok(ConcurrentClaimOutcome::Claimed(mut claim)) = publication.try_claim(8) else {
///             return;
///         };
///         payload = claim.payload();
///     }
///     payload[0] = 1;
/// }
/// ```
///
/// nor be used after `commit`:
///
/// ```compile_fail,E0505
/// # use karyos_client::ClientConcurrentClaim;
/// fn after_commit(mut claim: ClientConcurrentClaim<'_>) {
///     let payload = claim.payload();
///     let _ = claim.commit();
///     payload[0] = 1;
/// }
/// ```
#[derive(Debug)]
pub struct ClientConcurrentClaim<'a, T: TermBytes = HeapTerms> {
    inner: ConcurrentClaim<'a, Arc<LogBuffer<T>>>,
    lane: Lane,
    /// The base of the claim's mapping generation.
    base: u64,
    /// The handle's trace and the claim's extension, for a traced claim.
    trace: Option<(&'a mut PublishTrace, TraceExtension)>,
    /// The rate copy's token the claim took, given back unless its commit
    /// is accepted.
    refund: RateRefund<'a>,
}

impl<T: TermBytes> ClientConcurrentClaim<'_, T> {
    /// The lane of the block.
    #[must_use]
    pub fn lane(&self) -> Lane {
        self.lane
    }

    /// The block's position in its lane.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.base + self.inner.position()
    }

    /// The payload: exactly the claimed length, zeroed at claim time.
    pub fn payload(&mut self) -> &mut [u8] {
        self.inner.payload()
    }

    /// Commits the block: exactly one of commit and abort wins. A traced
    /// claim records its `Publish` observation after a winning commit; an
    /// aborted one records nothing. On a rate-limited guarded handle, an
    /// accepted commit keeps its rate token spent and an aborted commit
    /// refunds it once.
    pub fn commit(self) -> CommitOutcome {
        let (lane, base) = (self.lane, self.base);
        match self.inner.commit() {
            SysCommitOutcome::Committed { position } => {
                self.refund.keep();
                let position = base + position;
                if let Some((trace, extension)) = self.trace {
                    trace.committed(&extension, lane, position);
                }
                CommitOutcome::Accepted { lane, position }
            }
            SysCommitOutcome::Aborted { position } => CommitOutcome::Aborted {
                lane,
                position: base + position,
            },
        }
    }

    /// Aborts the block; subscribers skip it. On a rate-limited guarded
    /// handle, the claim's local rate token is refunded once.
    pub fn abort(self) {
        self.inner.abort();
    }
}

/// One concurrent publication handle on a stream: one of the stream's `P`
/// publisher slots. Each publishing thread holds its own handle.
#[derive(Debug)]
pub struct ClientConcurrentPublication<T: TermBytes = HeapTerms> {
    // Declared first: the sys handle frees its publisher slot before the
    // stream lease below ends.
    inner: ConcurrentPublication<Arc<LogBuffer<T>>>,
    allow_unconnected: bool,
    origin: Option<Origin>,
    /// The link to the stream's successor mappings, if the driver gave one
    /// (`quantstratum-docs: karyos/design/mapping-generations.md`).
    link: Option<Arc<GenerationLink<T>>>,
    /// The stream position where this handle's mapping starts.
    base: u64,
    /// The trace hook and publication identity, for a traced handle.
    trace: Option<PublishTrace>,
    /// Limits for the stream's conflated view, when configured by the driver.
    /// The table's shape, or why the one `with_conflation` was given has
    /// none: every keyed offer and claim then fails with it.
    conflation: Option<Result<ConflationShape, ConflationError>>,
    /// The guard and shared outcome ring slot of a guarded handle
    /// (ADR-0092).
    guard: Option<GuardBinding>,
    /// The stream lease of a handle from the direct driver API, held only
    /// for its drop.
    _lease: Option<Lease>,
    /// The export of a handle adopted from another process's grant. Last:
    /// it is dropped after the mapping, and its drop sends `Detach`.
    _export: Option<Export>,
}

impl<T: TermBytes> ClientConcurrentPublication<T> {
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

    /// Wraps a concurrent handle. Connectivity, limits and the lane are
    /// read from the buffer the handle publishes to.
    #[must_use]
    pub fn new(inner: ConcurrentPublication<Arc<LogBuffer<T>>>, allow_unconnected: bool) -> Self {
        let conflation = inner.buffer().conflation().map(Ok);
        Self {
            inner,
            allow_unconnected,
            origin: None,
            link: None,
            base: 0,
            trace: None,
            conflation,
            guard: None,
            _lease: None,
            _export: None,
        }
    }

    /// Binds keyed conflation limits to this publication, in place of the
    /// table its buffer carries: every publication of a conflated stream
    /// already reads its stream's from the buffer (F7b-2c-2), in process
    /// or attached, so this is for tests and for buffers built without one.
    /// A `config` whose value capacity has no shape (past `u32`) is kept as
    /// its refusal: every later offer and claim fails with it.
    #[must_use]
    pub fn with_conflation(mut self, config: ConflationConfig) -> Self {
        self.conflation = Some(config.shape());
        self
    }

    /// Why the stream was sealed, once an attempt returned `Closed`; `None`
    /// while the handle is open.
    #[must_use]
    pub fn seal_reason(&self) -> Option<karyos_sys::log_buffer::SealReason> {
        self.inner.seal_reason()
    }

    /// Binds the handle to its guard and its slot of the incarnation's
    /// shared outcome ring ([`GuardBinding::new_shared`]). The driver calls
    /// this while issuing a guarded concurrent handle.
    #[must_use]
    pub fn with_guard(mut self, binding: GuardBinding) -> Self {
        self.guard = Some(binding);
        self
    }

    /// The guard binding of a guarded handle.
    #[must_use]
    pub fn guard(&self) -> Option<&GuardBinding> {
        self.guard.as_ref()
    }

    /// Reads up to `limit` of a guarded handle's outcome records in
    /// sequence order: the final records of the blocks it reserved, every
    /// range-side record, and its own `OutcomesLost`, which ends its
    /// stream; other handles' records are skipped. 0 for an unguarded one.
    /// Resolves any forgotten claim on this handle first, even when
    /// unguarded or open with `limit == 0`. A guarded handle whose
    /// admission is not open first releases if its buffer is sealed, as an
    /// exclusive guarded handle does.
    ///
    /// # Errors
    ///
    /// [`ClientError::Outcomes`] for a corrupt record.
    pub fn poll_outcomes(
        &mut self,
        limit: usize,
        handler: impl FnMut(u64, karyos_sys::outcome_ring::Record),
    ) -> Result<usize, ClientError> {
        self.inner.resolve_forgotten_claim();
        let Some(binding) = &mut self.guard else {
            return Ok(0);
        };
        if binding.admission() != Admission::Open {
            let _ = self.inner.close_if_sealed();
        }
        binding.poll_outcomes(limit, handler)
    }

    /// A guarded handle's admission: `None` when it may reserve, else what
    /// to report. A sealed handle releases first and reports its seal
    /// (GC-8), whatever the guard check says; the rate copy is asked last.
    fn guard_refusal(&mut self) -> Result<Option<Refused>, ClientError> {
        let Some(binding) = &mut self.guard else {
            return Ok(None);
        };
        let refused = match binding.admission() {
            Admission::Open if binding.rate_admits() => return Ok(None),
            Admission::Open => Refused::RateLimited,
            Admission::Lost => Refused::Lost,
            Admission::BackPressured => Refused::BackPressured,
            Admission::Gated => Refused::Gated,
        };
        match self.inner.close_if_sealed() {
            Some(reason) if reason.is_gate() => Ok(Some(Refused::Gated)),
            Some(_) => Ok(Some(Refused::Ended)),
            None if refused == Refused::Lost => Err(ClientError::OutcomesLost),
            None => Ok(Some(refused)),
        }
    }

    /// A guarded handle's gate while it is not connected: `Gated` when the
    /// guard is closed, so a closed guard is reported before connectivity.
    fn unconnected_guard(&self) -> Option<Refused> {
        self.guard
            .as_ref()
            .filter(|binding| binding.admission() == Admission::Gated)
            .map(|_| Refused::Gated)
    }

    /// Records a guarded handle's block at stream position `position`:
    /// its final record is this handle's. `accepted` takes a token of the
    /// rate copy.
    fn reserved(&mut self, position: u64, accepted: bool) {
        let lane = self.inner.buffer().lane().get();
        if let Some(binding) = &mut self.guard {
            binding.reserve_block(lane, position);
            if accepted {
                binding.charge_rate();
            }
        }
    }

    /// Attaches the generation link the driver keeps for this handle, and
    /// the base of the mapping it uses.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::PositionsExhausted`] when the mapping starting
    /// at `base` could report a position at or above `2^63`; the handle is
    /// then dropped, releasing what it holds.
    pub fn with_generation(
        mut self,
        link: Arc<GenerationLink<T>>,
        base: u64,
    ) -> Result<Self, ClientError> {
        if !representable(base, self.inner.buffer()) {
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

    /// Wraps a handle from the direct driver API; it keeps the stream's
    /// lease until it is dropped.
    #[must_use]
    pub fn with_lease(
        inner: ConcurrentPublication<Arc<LogBuffer<T>>>,
        allow_unconnected: bool,
        lease: Lease,
    ) -> Self {
        Self {
            _lease: Some(lease),
            ..Self::new(inner, allow_unconnected)
        }
    }

    /// Wraps a handle handed over through a client conductor; it keeps the
    /// stream's lease until it is dropped.
    #[must_use]
    pub fn from_hand_over(
        inner: ConcurrentPublication<Arc<LogBuffer<T>>>,
        allow_unconnected: bool,
        origin: Origin,
    ) -> Self {
        Self {
            origin: Some(origin),
            ..Self::new(inner, allow_unconnected)
        }
    }

    /// The owner and registration, for a handle from a client conductor.
    #[must_use]
    pub fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }

    /// Largest message accepted without a trace extension.
    #[inline]
    #[must_use]
    pub fn max_message_length(&self) -> u32 {
        self.inner.buffer().max_message_length()
    }

    /// Aborts any claim forgotten with `mem::forget` on the underlying
    /// concurrent handle; a no-op without one.
    #[inline]
    pub(crate) fn resolve_forgotten_claim(&mut self) {
        self.inner.resolve_forgotten_claim();
    }

    /// Offers one message.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::EmptyMessage`], [`ClientError::MessageTooLarge`]
    /// and lower-layer errors. A validation error makes no new reservation;
    /// a forgotten claim resolved first may still have published its
    /// `ABORTED` word.
    pub fn offer(&mut self, payload: &[u8]) -> Result<ConcurrentOfferOutcome, ClientError> {
        self.offer_with(payload, AppendOptions::default())
    }

    /// Offers one message with header options (EOS, reserved value, an
    /// opaque trace extension). A forgotten claim is aborted first, even
    /// when the offer then returns `NotConnected` or an error.
    ///
    /// # Errors
    ///
    /// As [`ClientConcurrentPublication::offer`].
    pub fn offer_with(
        &mut self,
        payload: &[u8],
        options: AppendOptions,
    ) -> Result<ConcurrentOfferOutcome, ClientError> {
        // A forgotten claim is resolved before any early return.
        self.inner.resolve_forgotten_claim();
        if !self.connected() {
            // A sealed handle still releases (publication-seal.md); a
            // guarded one reports its guard first (GC-8), never
            // `NotConnected` for a closed guard.
            if self.inner.close_if_sealed().is_some() {
                return Ok(self.ended_offer());
            }
            if let Some(refused) = self.unconnected_guard() {
                return Ok(refused.offer());
            }
            return Ok(ConcurrentOfferOutcome::NotConnected);
        }
        if let Some(shape) = self.conflation {
            shape?.validate_publication(options.reserved_value, payload.len())?;
        }
        if let Some(refused) = self.guard_refusal()? {
            return Ok(match refused {
                Refused::Ended => self.ended_offer(),
                refused => refused.offer(),
            });
        }
        let lane = self.inner.buffer().lane();
        let guarded = self.guard.is_some();
        match offer_outcome(
            self.inner.offer(payload, options)?,
            lane,
            self.base,
            guarded,
        ) {
            ConcurrentOfferOutcome::Closed => Ok(self.ended_offer()),
            outcome => {
                match outcome {
                    ConcurrentOfferOutcome::Accepted { position, .. } => {
                        self.reserved(position, true);
                    }
                    ConcurrentOfferOutcome::Aborted { position, .. } => {
                        self.reserved(position, false);
                    }
                    _ => {}
                }
                Ok(outcome)
            }
        }
    }

    /// Traces this handle's messages through `hook`, which records them for
    /// the publication `identity` (control path).
    #[must_use]
    pub fn with_trace(mut self, hook: Box<dyn TraceHook>, identity: PublicationIdentity) -> Self {
        self.trace = Some(PublishTrace::new(hook, identity));
        self
    }

    /// Whether the handle has a trace hook.
    #[must_use]
    pub fn is_traced(&self) -> bool {
        self.trace.is_some()
    }

    /// Control path: lets the hook refill what the data path consumes.
    pub fn trace_maintenance(&mut self) {
        if let Some(trace) = &mut self.trace {
            trace.maintain();
        }
    }

    /// Decides once whether to trace a logical message caused by `parent`;
    /// pass the decision to every attempt of that message.
    pub fn trace_message(&mut self, parent: Option<&TraceExtension>) -> TraceDecision {
        let lane = self.inner.buffer().lane();
        match &mut self.trace {
            Some(trace) => trace.decide(parent, lane),
            None => TraceDecision::UNTRACED,
        }
    }

    /// Offers one message with `decision`'s extension in every fragment; an
    /// accepted traced message records its `Publish` observation. Any other
    /// return appended nothing: retry with the same decision.
    ///
    /// # Errors
    ///
    /// As [`ClientConcurrentPublication::offer`].
    pub fn offer_with_trace(
        &mut self,
        payload: &[u8],
        decision: &TraceDecision,
    ) -> Result<ConcurrentOfferOutcome, ClientError> {
        let options = AppendOptions {
            extension: decision.bytes(),
            ..AppendOptions::default()
        };
        let outcome = self.offer_with(payload, options)?;
        if let (ConcurrentOfferOutcome::Accepted { lane, position }, Some(extension), Some(trace)) =
            (outcome, decision.extension(), &mut self.trace)
        {
            trace.committed(&extension, lane, position);
        }
        Ok(outcome)
    }

    /// Claims with `decision`'s extension; the claim records the `Publish`
    /// observation when its commit wins.
    ///
    /// # Errors
    ///
    /// As [`ClientConcurrentPublication::try_claim`].
    pub fn try_claim_with_trace(
        &mut self,
        length: u32,
        decision: &TraceDecision,
    ) -> Result<ConcurrentClaimOutcome<'_, T>, ClientError> {
        let options = AppendOptions {
            extension: decision.bytes(),
            ..AppendOptions::default()
        };
        self.claim(length, options, decision.extension())
    }

    /// Claims one unfragmented block of `length` payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::EmptyMessage`], [`ClientError::MessageTooLarge`]
    /// (above `max_message_length`, one fragment or the reservation limit)
    /// and lower-layer errors. A validation error makes no new
    /// reservation; a forgotten claim is still resolved first.
    pub fn try_claim(&mut self, length: u32) -> Result<ConcurrentClaimOutcome<'_, T>, ClientError> {
        self.try_claim_with(length, AppendOptions::default())
    }

    /// Claims with header options (EOS, reserved value, an opaque trace
    /// extension).
    ///
    /// # Errors
    ///
    /// As [`ClientConcurrentPublication::try_claim`].
    pub fn try_claim_with(
        &mut self,
        length: u32,
        options: AppendOptions,
    ) -> Result<ConcurrentClaimOutcome<'_, T>, ClientError> {
        self.claim(length, options, None)
    }

    /// One claim attempt; a traced claim carries the handle's trace.
    fn claim(
        &mut self,
        length: u32,
        options: AppendOptions,
        extension: Option<TraceExtension>,
    ) -> Result<ConcurrentClaimOutcome<'_, T>, ClientError> {
        // A forgotten claim is resolved before any early return; the
        // connection check only prevents a new reservation.
        self.inner.resolve_forgotten_claim();
        if !self.connected() {
            if self.inner.close_if_sealed().is_some() {
                return Ok(self.ended_claim());
            }
            if let Some(refused) = self.unconnected_guard() {
                return Ok(refused.claim());
            }
            return Ok(ConcurrentClaimOutcome::NotConnected);
        }
        // A handle closed by an earlier call moves (or reports the end)
        // here, before the attempt borrows it.
        if self.inner.is_closed() {
            return Ok(self.ended_claim());
        }
        if let Some(shape) = self.conflation {
            let shape = shape?;
            // A claim length no usize of this target holds is no value it
            // can carry.
            let value_length =
                usize::try_from(length).map_err(|_| ConflationError::InvalidConfig)?;
            shape.validate_publication(options.reserved_value, value_length)?;
        }
        if let Some(refused) = self.guard_refusal()? {
            return Ok(match refused {
                Refused::Ended => self.ended_claim(),
                refused => refused.claim(),
            });
        }
        let lane = self.inner.buffer().lane();
        let base = self.base;
        let end = End::peek(self.link.as_deref());
        let mut guard = self.guard.as_mut();
        let trace = match (extension, &mut self.trace) {
            (Some(extension), Some(trace)) => Some((trace, extension)),
            _ => None,
        };
        let outcome = self.inner.try_claim(length, options)?;
        // A guarded handle's claimed or aborted block gets its final
        // record; a claim takes its rate token when it is claimed.
        if let Some(binding) = guard.as_deref_mut() {
            match &outcome {
                SysClaimOutcome::Claimed(claim) => {
                    binding.reserve_block(lane.get(), base + claim.position());
                    binding.charge_rate();
                }
                SysClaimOutcome::Aborted { position } => {
                    binding.reserve_block(lane.get(), base + position);
                }
                _ => {}
            }
        }
        Ok(claim_outcome(outcome, lane, base, end, trace, guard))
    }

    /// What an ended handle's offer reports: `Gated` for a guarded handle
    /// whose buffer a gate sealed (GC-8), whichever call observed the seal
    /// first, else as [`Self::after_end`] says.
    fn ended_offer(&mut self) -> ConcurrentOfferOutcome {
        if self.gate_sealed() {
            return ConcurrentOfferOutcome::Gated;
        }
        self.after_end().concurrent_offer()
    }

    /// What an ended handle's claim reports, as [`Self::ended_offer`].
    fn ended_claim<'a>(&mut self) -> ConcurrentClaimOutcome<'a, T> {
        if self.gate_sealed() {
            return ConcurrentClaimOutcome::Gated;
        }
        self.after_end().concurrent_claim()
    }

    /// Whether this is a guarded handle closed by a gate seal: a closed
    /// handle's terminal seal reason, read from its buffer.
    fn gate_sealed(&self) -> bool {
        self.guard.is_some()
            && self
                .inner
                .seal_reason()
                .is_some_and(|reason| reason.is_gate())
    }

    /// The handle's mapping ended (its sys handle is closed). With a link,
    /// moves to an offered successor, or waits for a pending one; both
    /// report `AdminAction` (SPEC.md §4). Otherwise the handle is closed.
    fn after_end(&mut self) -> End {
        let Some(link) = &self.link else {
            return End::Closed;
        };
        match link.next(self.inner.buffer().sealed_with_successor()) {
            Next::Wait => End::Retry,
            Next::Moved {
                base,
                successor: Successor::Concurrent(inner),
            } => {
                self.inner = inner;
                self.base = base;
                End::Retry
            }
            // A remote successor is activated here, without allocating; the
            // predecessor waits in the link for the control path.
            Next::Moved {
                base,
                successor: Successor::PreparedConcurrent { prepared, export },
            } => match prepared.activate() {
                Ok(inner) => {
                    let predecessor = core::mem::replace(&mut self.inner, inner);
                    let predecessor_export = self._export.replace(export);
                    self.base = base;
                    link.retire(Retired {
                        _handle: Some(RetiredHandle::Concurrent(predecessor)),
                        _export: predecessor_export,
                    });
                    End::Retry
                }
                // The driver's fence won: this mapping is the last.
                Err(refused) => {
                    link.fail_activation(match refused.prepared {
                        Some(prepared) => Retired {
                            _handle: Some(RetiredHandle::Successor(
                                Successor::PreparedConcurrent { prepared, export },
                            )),
                            _export: None,
                        },
                        None => Retired {
                            _handle: None,
                            _export: Some(export),
                        },
                    });
                    End::Closed
                }
            },
            // A successor of another kind is a driver bug: never used.
            Next::Moved { .. } | Next::End => End::Closed,
        }
    }

    /// The connection rule (SPEC.md §4): one advisory load of the attached
    /// subscriber count, any role counting, unless unconnected use is
    /// allowed.
    fn connected(&self) -> bool {
        self.allow_unconnected || self.inner.buffer().attached_subscribers() > 0
    }
}

impl End {
    fn concurrent_offer(self) -> ConcurrentOfferOutcome {
        match self {
            End::Retry => ConcurrentOfferOutcome::AdminAction,
            End::Closed => ConcurrentOfferOutcome::Closed,
        }
    }

    fn concurrent_claim<'a, T: TermBytes>(self) -> ConcurrentClaimOutcome<'a, T> {
        match self {
            End::Retry => ConcurrentClaimOutcome::AdminAction,
            End::Closed => ConcurrentClaimOutcome::Closed,
        }
    }
}

/// Why a guarded handle reserved nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    Gated,
    BackPressured,
    RateLimited,
    Lost,
    /// Sealed by something other than a gate: the handle's mapping ended.
    Ended,
}

impl Refused {
    fn offer(self) -> ConcurrentOfferOutcome {
        match self {
            Self::BackPressured => ConcurrentOfferOutcome::BackPressured,
            Self::RateLimited => ConcurrentOfferOutcome::RateLimited,
            Self::Gated | Self::Lost | Self::Ended => ConcurrentOfferOutcome::Gated,
        }
    }

    fn claim<'a, T: TermBytes>(self) -> ConcurrentClaimOutcome<'a, T> {
        match self {
            Self::BackPressured => ConcurrentClaimOutcome::BackPressured,
            Self::RateLimited => ConcurrentClaimOutcome::RateLimited,
            Self::Gated | Self::Lost | Self::Ended => ConcurrentClaimOutcome::Gated,
        }
    }
}

/// The sys offer outcome on the buffer's lane. A gate seal is `Gated` for
/// a guarded handle and ends an unguarded one as any seal does.
fn offer_outcome(
    outcome: SysOfferOutcome,
    lane: Lane,
    base: u64,
    guarded: bool,
) -> ConcurrentOfferOutcome {
    match outcome {
        SysOfferOutcome::Appended { position } => ConcurrentOfferOutcome::Accepted {
            lane,
            position: base + position,
        },
        SysOfferOutcome::Aborted { position } => ConcurrentOfferOutcome::Aborted {
            lane,
            position: base + position,
        },
        SysOfferOutcome::BackPressured => ConcurrentOfferOutcome::BackPressured,
        SysOfferOutcome::AdminAction => ConcurrentOfferOutcome::AdminAction,
        SysOfferOutcome::Gated if guarded => ConcurrentOfferOutcome::Gated,
        SysOfferOutcome::Closed | SysOfferOutcome::Gated => ConcurrentOfferOutcome::Closed,
    }
}

/// The sys claim outcome on the buffer's lane.
/// `end` is what a just-closed handle reports: the next call moves.
fn claim_outcome<'a, T: TermBytes>(
    outcome: SysClaimOutcome<'a, Arc<LogBuffer<T>>>,
    lane: Lane,
    base: u64,
    end: End,
    trace: Option<(&'a mut PublishTrace, TraceExtension)>,
    guard: Option<&'a mut GuardBinding>,
) -> ConcurrentClaimOutcome<'a, T> {
    let guarded = guard.is_some();
    match outcome {
        SysClaimOutcome::Claimed(inner) => ConcurrentClaimOutcome::Claimed(ClientConcurrentClaim {
            inner,
            lane,
            base,
            trace,
            refund: RateRefund::new(guard),
        }),
        SysClaimOutcome::BackPressured => ConcurrentClaimOutcome::BackPressured,
        SysClaimOutcome::AdminAction => ConcurrentClaimOutcome::AdminAction,
        SysClaimOutcome::Aborted { position } => ConcurrentClaimOutcome::Aborted {
            lane,
            position: base + position,
        },
        SysClaimOutcome::Gated if guarded => ConcurrentClaimOutcome::Gated,
        SysClaimOutcome::Closed | SysClaimOutcome::Gated => end.concurrent_claim(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ConcurrentPublisher, MessageLength, OfferError};
    use crate::guarded::HeapWords;
    use karyos_sys::log_buffer::{
        Conductor, DEFAULT_CLAIM_DEADLINE, LogBufferConfig, PublicationMode, Role,
    };
    use karyos_sys::outcome_ring::Record as SysRecord;
    use karyos_sys::sizing::{DEFAULT_MTU, MIN_TERM_LENGTH, TermLength};
    use karyos_sys::term::TermId;

    // The `Aborted` arms are reached only when the conductor's deadline
    // abort wins between a writer's `fetch_add` and its mark or commit,
    // which the sys tests drive with pause points; the mapping is checked
    // here, the race in karyos-sys.
    #[test]
    fn every_sys_outcome_gains_the_base_and_the_lane() {
        let lane = Lane::try_new(3).unwrap();
        assert_eq!(
            offer_outcome(
                SysOfferOutcome::Appended { position: 64 },
                lane,
                1000,
                false
            ),
            ConcurrentOfferOutcome::Accepted {
                lane,
                position: 1064
            }
        );
        assert_eq!(
            offer_outcome(SysOfferOutcome::Aborted { position: 96 }, lane, 1000, false),
            ConcurrentOfferOutcome::Aborted {
                lane,
                position: 1096
            }
        );
        assert_eq!(
            offer_outcome(SysOfferOutcome::BackPressured, lane, 1000, false),
            ConcurrentOfferOutcome::BackPressured
        );
        assert_eq!(
            offer_outcome(SysOfferOutcome::AdminAction, lane, 1000, false),
            ConcurrentOfferOutcome::AdminAction
        );
        assert!(matches!(
            claim_outcome::<HeapTerms>(
                SysClaimOutcome::Aborted { position: 128 },
                lane,
                1000,
                End::Closed,
                None,
                None
            ),
            ConcurrentClaimOutcome::Aborted { lane: l, position: 1128 } if l == lane
        ));
        assert!(matches!(
            claim_outcome::<HeapTerms>(
                SysClaimOutcome::BackPressured,
                lane,
                1000,
                End::Closed,
                None,
                None
            ),
            ConcurrentClaimOutcome::BackPressured
        ));
        assert!(matches!(
            claim_outcome::<HeapTerms>(
                SysClaimOutcome::AdminAction,
                lane,
                1000,
                End::Closed,
                None,
                None
            ),
            ConcurrentClaimOutcome::AdminAction
        ));
        assert_eq!(
            offer_outcome(SysOfferOutcome::Closed, lane, 1000, false),
            ConcurrentOfferOutcome::Closed
        );
        assert!(matches!(
            claim_outcome::<HeapTerms>(
                SysClaimOutcome::Closed,
                lane,
                1000,
                End::Closed,
                None,
                None
            ),
            ConcurrentClaimOutcome::Closed
        ));
        // A gate seal is `Gated` for a guarded handle only (GC-8).
        assert_eq!(
            offer_outcome(SysOfferOutcome::Gated, lane, 1000, true),
            ConcurrentOfferOutcome::Gated
        );
        assert_eq!(
            offer_outcome(SysOfferOutcome::Gated, lane, 1000, false),
            ConcurrentOfferOutcome::Closed
        );
        let (_rig, mut guarded_publication) = guarded_concurrent_with_rate(None);
        assert!(matches!(
            claim_outcome::<HeapTerms>(
                SysClaimOutcome::Gated,
                lane,
                1000,
                End::Closed,
                None,
                guarded_publication.guard.as_mut()
            ),
            ConcurrentClaimOutcome::Gated
        ));
        assert!(matches!(
            claim_outcome::<HeapTerms>(SysClaimOutcome::Gated, lane, 1000, End::Closed, None, None),
            ConcurrentClaimOutcome::Closed
        ));
        // A cutover is coming: the just-closed handle retries.
        assert!(matches!(
            claim_outcome::<HeapTerms>(SysClaimOutcome::Closed, lane, 1000, End::Retry, None, None),
            ConcurrentClaimOutcome::AdminAction
        ));
    }

    #[test]
    fn handles_can_move_to_publishing_threads() {
        fn send<T: Send>() {}
        send::<ClientConcurrentPublication>();
    }

    #[test]
    fn conflated_concurrent_offers_validate_before_reserving() {
        let buffer = Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 3,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Concurrent {
                    publishers: 1,
                    allow_non_lse: true,
                },
                schedule_capacity: 0,
            })
            .unwrap(),
        );
        let mut conductor: Conductor<Arc<LogBuffer>> = buffer.conductor_owned().unwrap();
        let inner = conductor.concurrent_publication().unwrap().unwrap();
        let mut publication =
            ClientConcurrentPublication::new(inner, true).with_conflation(ConflationConfig {
                keys: 2,
                value_capacity: 4,
                journal_capacity: 1024,
                refresh: false,
            });
        let subscription = conductor.subscribe(Role::Required).unwrap();
        let client_subscription = crate::ClientSubscription::new(subscription);

        assert!(matches!(
            publication.offer_with(
                b"x",
                AppendOptions {
                    reserved_value: i64::from(u32::MAX) + 1,
                    ..AppendOptions::default()
                }
            ),
            Err(ClientError::Conflation(
                karyos_sys::conflation::ConflationError::KeyOutOfRange { .. }
            ))
        ));
        assert!(matches!(
            publication.offer_with(
                b"oversize",
                AppendOptions {
                    reserved_value: 1,
                    ..AppendOptions::default()
                }
            ),
            Err(ClientError::Conflation(
                karyos_sys::conflation::ConflationError::ValueTooLarge { length: 8, max: 4 }
            ))
        ));
        assert_eq!(client_subscription.position(), 0);
        assert!(matches!(
            publication
                .offer_with(
                    b"ok",
                    AppendOptions {
                        reserved_value: 1,
                        ..AppendOptions::default()
                    }
                )
                .unwrap(),
            ConcurrentOfferOutcome::Accepted { position: 0, .. }
        ));
    }

    fn concurrent_buffer() -> Arc<LogBuffer> {
        Arc::new(
            LogBuffer::new(LogBufferConfig {
                term_length: TermLength::try_new(MIN_TERM_LENGTH).unwrap(),
                spare_slots: 3,
                max_subscribers: 3,
                mtu: DEFAULT_MTU,
                max_reserved: MIN_TERM_LENGTH / 8,
                initial_term_id: TermId::new(7),
                lane: Lane::ZERO,
                session_id: 1,
                stream_id: 2,
                claim_deadline: DEFAULT_CLAIM_DEADLINE,
                publication: PublicationMode::Concurrent {
                    publishers: 2,
                    allow_non_lse: true,
                },
                schedule_capacity: 0,
            })
            .unwrap(),
        )
    }

    /// Counts the drops of the exports it marks.
    struct DropMark(Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for DropMark {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn a_remote_concurrent_publication_activates_or_closes_at_the_seal() {
        for fenced in [false, true] {
            let predecessor = concurrent_buffer();
            let mut conductor: Conductor<Arc<LogBuffer>> = predecessor.conductor_owned().unwrap();
            let link = GenerationLink::new_remote();
            let detached = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut publication = ClientConcurrentPublication::new(
                conductor.concurrent_publication().unwrap().unwrap(),
                true,
            )
            .with_generation(Arc::clone(&link), 0)
            .unwrap()
            .with_export(crate::link::Export::new(DropMark(Arc::clone(&detached))));
            conductor.seal_for_cutover().unwrap();
            assert_eq!(
                publication.offer(b"late").unwrap(),
                ConcurrentOfferOutcome::AdminAction,
                "an unresolved seal is pending"
            );
            let successor = concurrent_buffer();
            let mut successor_conductor: Conductor<Arc<LogBuffer>> =
                successor.conductor_owned().unwrap();
            let slot = successor_conductor
                .register_concurrent_publication(7)
                .unwrap()
                .unwrap();
            let prepared =
                ConcurrentPublication::prepare_adopt(Arc::clone(&successor), slot, 7).unwrap();
            if fenced {
                assert!(successor_conductor.fence_concurrent_publication(slot, 7));
            }
            link.offer(
                1 << 20,
                Successor::PreparedConcurrent {
                    prepared,
                    export: crate::link::Export::new(DropMark(Arc::clone(&detached))),
                },
            )
            .unwrap();
            if fenced {
                assert_eq!(
                    publication.offer(b"late").unwrap(),
                    ConcurrentOfferOutcome::Closed
                );
                assert_eq!(link.status(), crate::LinkStatus::Closed);
            } else {
                // Neither the move nor the first offer on the successor
                // allocates or frees.
                let (moved, operations) =
                    karyos_sys::alloc_count::count(|| publication.offer(b"late"));
                assert_eq!(moved.unwrap(), ConcurrentOfferOutcome::AdminAction);
                assert_eq!(operations, 0, "the move allocated or freed");
                let (accepted, operations) =
                    karyos_sys::alloc_count::count(|| publication.offer(b"late"));
                assert!(matches!(
                    accepted.unwrap(),
                    ConcurrentOfferOutcome::Accepted { position, .. } if position == 1 << 20
                ));
                assert_eq!(operations, 0);
            }
            assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 0);
            drop(link.take_retired());
            assert_eq!(detached.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }

    thread_local! {
        /// The rate copy's clock in these tests, per test thread: it moves
        /// only by [`advance`].
        static NOW: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
    }

    fn now() -> u64 {
        NOW.with(core::cell::Cell::get)
    }

    fn advance(nanos: u64) {
        NOW.with(|now| now.set(now.get() + nanos));
    }

    /// The driver's side of a guarded handle: its conductor and the outcome
    /// ring the handle reads, at slot 0.
    struct GuardedRig {
        conductor: Conductor<Arc<LogBuffer>>,
        binding: karyos_sys::outcome_ring::shared::SharedBinding,
        /// The guard words; the handle's guard is word 1.
        guard: Arc<HeapWords>,
        ring: Arc<HeapWords>,
        consumed: Arc<karyos_sys::sync::AtomicU64>,
    }

    fn guarded_concurrent_with_quota_and_rate(
        messages: u64,
        policy: Option<karyos_sys::rate_limit::RatePolicy>,
    ) -> (GuardedRig, ClientConcurrentPublication) {
        use crate::guarded::{ConsumedCell, SharedWords};
        use karyos_sys::guard;
        use karyos_sys::outcome_ring::ring_words;
        use karyos_sys::outcome_ring::shared::{SharedBinding, init};
        use karyos_sys::sync::{AtomicU64, Ordering};

        let shared_binding = SharedBinding {
            messages,
            ranges: 4,
            guard_index: 1,
            epoch: 2,
            handles: 2,
        };
        let capacity = usize::try_from(shared_binding.capacity().unwrap()).unwrap();
        let ring = Arc::new(HeapWords::zeroed(ring_words(capacity).unwrap()));
        init(ring.words(), &shared_binding).unwrap();

        let guard_words = Arc::new(HeapWords::zeroed(2));
        guard_words.words()[1].store(guard::created(), Ordering::Relaxed);
        assert_eq!(guard::reopen(&guard_words.words()[1], 1), Ok(2));

        let consumed = Arc::new(AtomicU64::new(0));
        let mut binding = GuardBinding::new_shared(
            Arc::clone(&guard_words) as Arc<dyn SharedWords>,
            1,
            2,
            Arc::clone(&ring) as Arc<dyn SharedWords>,
            Arc::clone(&consumed) as Arc<dyn ConsumedCell>,
            1,
            0,
            0,
        )
        .unwrap();
        if let Some(policy) = policy {
            binding = binding.with_rate(policy, now);
        }

        let buffer = concurrent_buffer();
        let mut conductor: Conductor<Arc<LogBuffer>> = buffer.conductor_owned().unwrap();
        let inner = conductor.concurrent_publication().unwrap().unwrap();
        let publication = ClientConcurrentPublication::new(inner, true).with_guard(binding);
        let rig = GuardedRig {
            conductor,
            binding: shared_binding,
            guard: guard_words,
            ring,
            consumed,
        };
        (rig, publication)
    }

    fn guarded_concurrent_with_rate(
        policy: Option<karyos_sys::rate_limit::RatePolicy>,
    ) -> (GuardedRig, ClientConcurrentPublication) {
        guarded_concurrent_with_quota_and_rate(16, policy)
    }

    fn guarded_concurrent_single_token() -> (GuardedRig, ClientConcurrentPublication) {
        use karyos_sys::rate_limit::{Rate, RatePolicy};

        guarded_concurrent_with_rate(Some(RatePolicy {
            messages: Rate {
                per_second: 1,
                burst: 1,
            },
            bytes: None,
        }))
    }

    #[test]
    fn concurrent_refund_control_explicit_abort_refunds_token_and_admits_next_call() {
        let (_rig, mut publication) = guarded_concurrent_single_token();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));

        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        claim.abort();

        let tokens_after = publication.guard().unwrap().rate_tokens();
        let next = publication.offer(b"next").unwrap();
        assert_eq!(
            tokens_after,
            Some(1),
            "explicit abort must refund rate token; next offer returned {next:?}"
        );
        assert!(
            matches!(next, ConcurrentOfferOutcome::Accepted { .. }),
            "next call must be admitted after explicit abort, got {next:?}"
        );
    }

    #[test]
    fn concurrent_refund_control_dropped_claim_refunds_token_and_admits_next_call() {
        let (_rig, mut publication) = guarded_concurrent_single_token();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));

        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        drop(claim);

        let tokens_after = publication.guard().unwrap().rate_tokens();
        let next = publication.offer(b"next").unwrap();
        assert_eq!(
            tokens_after,
            Some(1),
            "dropping uncommitted claim must refund rate token; next offer returned {next:?}"
        );
        assert!(
            matches!(next, ConcurrentOfferOutcome::Accepted { .. }),
            "next call must be admitted after dropped claim, got {next:?}"
        );
    }

    #[test]
    fn concurrent_refund_control_deadline_abort_at_commit_refunds_token_and_admits_next_call() {
        let (GuardedRig { mut conductor, .. }, mut publication) = guarded_concurrent_single_token();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));

        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        let observed = conductor.service_deadlines(&mut || 0).unwrap();
        assert!(observed.waiting, "deadline service should observe claim");
        assert_eq!(observed.aborted, 0);

        let expired = conductor
            .service_deadlines(&mut || DEFAULT_CLAIM_DEADLINE)
            .unwrap();
        assert_eq!(expired.aborted, 1, "deadline service should abort claim");

        let commit_outcome = claim.commit();
        assert!(
            matches!(commit_outcome, CommitOutcome::Aborted { .. }),
            "commit should observe deadline abort, got {commit_outcome:?}"
        );

        let tokens_after = publication.guard().unwrap().rate_tokens();
        let next = publication.offer(b"next").unwrap();
        assert_eq!(
            tokens_after,
            Some(1),
            "deadline abort observed at commit must refund rate token; next offer returned {next:?}"
        );
        assert!(
            matches!(next, ConcurrentOfferOutcome::Accepted { .. }),
            "next call must be admitted after deadline abort, got {next:?}"
        );
    }

    #[test]
    fn concurrent_refund_control_accepted_commit_keeps_token_spent() {
        let (_rig, mut publication) = guarded_concurrent_single_token();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));

        let ConcurrentClaimOutcome::Claimed(mut claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        claim.payload().fill(1);
        let commit_outcome = claim.commit();
        assert!(
            matches!(commit_outcome, CommitOutcome::Accepted { .. }),
            "commit should succeed, got {commit_outcome:?}"
        );

        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(0));
        assert_eq!(
            publication.offer(b"next").unwrap(),
            ConcurrentOfferOutcome::RateLimited
        );
        assert!(matches!(
            publication.try_claim(8).unwrap(),
            ConcurrentClaimOutcome::RateLimited
        ));
    }

    #[test]
    fn concurrent_refund_control_forgotten_claim_keeps_token_spent() {
        let (_rig, mut publication) = guarded_concurrent_single_token();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));

        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        core::mem::forget(claim);

        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(0));
        assert_eq!(
            publication.offer(b"next").unwrap(),
            ConcurrentOfferOutcome::RateLimited
        );
        assert!(matches!(
            publication.try_claim(8).unwrap(),
            ConcurrentClaimOutcome::RateLimited
        ));
    }

    #[test]
    fn concurrent_refund_gives_back_one_token_exactly_with_zero_allocations_and_preserves_reservations()
     {
        use karyos_sys::rate_limit::{Rate, RatePolicy};

        let (GuardedRig { mut conductor, .. }, mut publication) =
            guarded_concurrent_with_rate(Some(RatePolicy {
                messages: Rate {
                    per_second: 10,
                    burst: 3,
                },
                bytes: None,
            }));
        assert!(matches!(
            publication.offer(b"spend-one").unwrap(),
            ConcurrentOfferOutcome::Accepted { .. }
        ));
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(2));
        assert_eq!(publication.guard().unwrap().outstanding(), 1);

        // Explicit abort refunds exactly one token, allocates nothing, and
        // preserves the aborted block's outcome reservation.
        let ((), ops) = karyos_sys::alloc_count::count(|| {
            let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
                panic!("expected Claimed");
            };
            claim.abort();
        });
        assert_eq!(ops, 0, "claim + abort allocated or freed");
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(2));
        assert_eq!(publication.guard().unwrap().outstanding(), 2);

        // Dropping an uncommitted claim refunds exactly one token, allocates
        // nothing, and preserves the outcome reservation.
        let ((), ops) = karyos_sys::alloc_count::count(|| {
            let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
                panic!("expected Claimed");
            };
            drop(claim);
        });
        assert_eq!(ops, 0, "claim + drop allocated or freed");
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(2));
        assert_eq!(publication.guard().unwrap().outstanding(), 3);

        // A deadline-aborted commit refunds exactly one token, allocates
        // nothing, and preserves the outcome reservation.
        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        let observed = conductor.service_deadlines(&mut || 0).unwrap();
        assert!(observed.waiting);
        let expired = conductor
            .service_deadlines(&mut || DEFAULT_CLAIM_DEADLINE)
            .unwrap();
        assert_eq!(expired.aborted, 1);
        let (outcome, ops) = karyos_sys::alloc_count::count(|| claim.commit());
        assert_eq!(ops, 0, "aborted commit refund allocated or freed");
        assert!(matches!(outcome, CommitOutcome::Aborted { .. }));
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(2));
        assert_eq!(publication.guard().unwrap().outstanding(), 4);
    }

    #[test]
    fn concurrent_refund_sealed_deadline_aborted_commit_refunds_token_and_reports_seal() {
        use karyos_sys::log_buffer::SealReason;

        let (GuardedRig { mut conductor, .. }, mut publication) = guarded_concurrent_single_token();
        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        conductor.seal_with_reason(SealReason::GuardClosed).unwrap();
        let observed = conductor.service_deadlines(&mut || 0).unwrap();
        assert!(observed.waiting);
        let expired = conductor
            .service_deadlines(&mut || DEFAULT_CLAIM_DEADLINE)
            .unwrap();
        assert_eq!(expired.aborted, 1);

        assert!(matches!(claim.commit(), CommitOutcome::Aborted { .. }));
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 1);
        assert_eq!(
            publication.offer(b"after-seal").unwrap(),
            ConcurrentOfferOutcome::Gated
        );
    }

    #[test]
    fn concurrent_refund_seal_without_deadline_abort_still_commits_and_keeps_token_spent() {
        use karyos_sys::log_buffer::SealReason;

        let (GuardedRig { mut conductor, .. }, mut publication) = guarded_concurrent_single_token();
        let ConcurrentClaimOutcome::Claimed(mut claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        claim.payload().fill(3);
        conductor.seal_with_reason(SealReason::GuardClosed).unwrap();

        // Without an expired deadline, an already marked claim still commits
        // and keeps its local rate token charged while new reservations report
        // the gate seal.
        assert!(matches!(claim.commit(), CommitOutcome::Accepted { .. }));
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(0));
        assert_eq!(publication.guard().unwrap().outstanding(), 1);
        assert_eq!(
            publication.offer(b"after-seal").unwrap(),
            ConcurrentOfferOutcome::Gated
        );
        assert!(matches!(
            publication.try_claim(8).unwrap(),
            ConcurrentClaimOutcome::Gated
        ));
        assert_eq!(publication.seal_reason(), Some(SealReason::GuardClosed));
    }

    #[test]
    fn concurrent_refund_quota_remaining_after_rate_refund_admits_until_backpressured() {
        use karyos_sys::rate_limit::{Rate, RatePolicy};

        let (_rig, mut publication) = guarded_concurrent_with_quota_and_rate(
            2,
            Some(RatePolicy {
                messages: Rate {
                    per_second: 1,
                    burst: 1,
                },
                bytes: None,
            }),
        );
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 0);

        // First abort refunds the rate token and leaves one quota slot open.
        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        claim.abort();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 1);

        // Second claim is admitted using the refunded token and the remaining
        // quota slot. Dropping it refunds the token again while filling the
        // outcome reservation quota.
        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        drop(claim);
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 2);

        // With the outcome reservation quota full, new calls report
        // BackPressured even though the rate token was refunded.
        assert_eq!(
            publication.offer(b"over-quota").unwrap(),
            ConcurrentOfferOutcome::BackPressured
        );
        assert!(matches!(
            publication.try_claim(8).unwrap(),
            ConcurrentClaimOutcome::BackPressured
        ));
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 2);
    }

    #[test]
    fn concurrent_refund_panicking_trace_hook_after_accepted_commit_keeps_token_spent() {
        use karyos_protocol::trace_hook::{Committed, Delivered, PublishContext};

        struct PanickingCommitHook;

        #[allow(clippy::panic, reason = "tests, as ADR-0007 allows")]
        impl TraceHook for PanickingCommitHook {
            fn on_publish(
                &mut self,
                _incoming: Option<&TraceExtension>,
                _message: &PublishContext,
            ) -> Option<TraceExtension> {
                Some(TraceExtension {
                    trace_id: [1, 1],
                    span_id: 101,
                    parent_span_id: 0,
                    message_id: 1,
                    ..TraceExtension::default()
                })
            }

            fn on_committed(&mut self, _ext: &TraceExtension, _at: &Committed) {
                panic!("trace hook panic after accepted commit");
            }

            fn on_delivered(&mut self, _ext: &TraceExtension, _at: &Delivered) {}

            fn maintain(&mut self) {}
        }

        let identity = PublicationIdentity {
            driver: [1, 2],
            registration: 3,
            stream_id: 2,
            session_id: 1,
            incarnation: 1,
        };
        let (_rig, publication) = guarded_concurrent_single_token();
        let mut publication = publication.with_trace(Box::new(PanickingCommitHook), identity);

        let decision = publication.trace_message(None);
        assert!(decision.is_traced());

        let ConcurrentClaimOutcome::Claimed(mut claim) =
            publication.try_claim_with_trace(8, &decision).unwrap()
        else {
            panic!("expected Claimed");
        };
        claim.payload().fill(5);

        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = claim.commit();
        }));
        assert!(caught.is_err(), "trace hook should panic after commit");
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(0));
        assert_eq!(publication.guard().unwrap().outstanding(), 1);
        assert_eq!(
            publication.offer(b"after-panic").unwrap(),
            ConcurrentOfferOutcome::RateLimited
        );
    }

    /// Every way a claim ends.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ending {
        Abort,
        Drop,
        Deadline,
        Commit,
        Forget,
    }

    impl Ending {
        const ALL: [Self; 5] = [
            Self::Abort,
            Self::Drop,
            Self::Deadline,
            Self::Commit,
            Self::Forget,
        ];

        /// Ends `claim` this way and returns the allocator operations of
        /// the ending itself.
        fn end(
            self,
            conductor: &mut Conductor<Arc<LogBuffer>>,
            claim: ClientConcurrentClaim<'_>,
        ) -> u64 {
            if self == Self::Deadline {
                assert!(conductor.service_deadlines(&mut || 0).unwrap().waiting);
                let expired = conductor
                    .service_deadlines(&mut || DEFAULT_CLAIM_DEADLINE)
                    .unwrap();
                assert_eq!(expired.aborted, 1);
            }
            let (outcome, operations) = karyos_sys::alloc_count::count(|| match self {
                Self::Abort => {
                    claim.abort();
                    None
                }
                Self::Drop => {
                    drop(claim);
                    None
                }
                Self::Deadline | Self::Commit => Some(claim.commit()),
                Self::Forget => {
                    core::mem::forget(claim);
                    None
                }
            });
            assert_eq!(
                outcome.map(|outcome| matches!(outcome, CommitOutcome::Accepted { .. })),
                match self {
                    Self::Commit => Some(true),
                    Self::Deadline => Some(false),
                    Self::Abort | Self::Drop | Self::Forget => None,
                },
                "{self:?}"
            );
            operations
        }
    }

    /// Ordinary and traced claims refund alike, without allocating, and the
    /// rate copy changes nothing else: the claim's position, its trace
    /// observation, its reservation and the next message's position are
    /// those of a guarded handle with no rate policy and, the reservation
    /// aside, of an unguarded handle.
    #[test]
    fn concurrent_refund_leaves_everything_but_the_token_as_without_a_rate_or_a_guard() {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Limit {
            NoGuard,
            NoRate,
            OneToken,
        }
        let run = |limit: Limit, traced: bool, ending: Ending| {
            let (mut conductor, publication) = match limit {
                Limit::NoGuard => {
                    let mut conductor = concurrent_buffer().conductor_owned().unwrap();
                    let inner = conductor.concurrent_publication().unwrap().unwrap();
                    (conductor, ClientConcurrentPublication::new(inner, true))
                }
                Limit::NoRate => {
                    let (rig, publication) = guarded_concurrent_with_rate(None);
                    (rig.conductor, publication)
                }
                Limit::OneToken => {
                    let (rig, publication) = guarded_concurrent_single_token();
                    (rig.conductor, publication)
                }
            };
            let (hook, seen) = crate::trace::test_hook::recording(true);
            seen.lock().unwrap().committed.reserve(1);
            let mut publication = publication.with_trace(
                hook,
                PublicationIdentity {
                    driver: [1, 2],
                    registration: 3,
                    stream_id: 2,
                    session_id: 1,
                    incarnation: 1,
                },
            );
            let decision = if traced {
                publication.trace_message(None)
            } else {
                TraceDecision::UNTRACED
            };
            assert_eq!(decision.is_traced(), traced);
            let (claimed, claiming) = karyos_sys::alloc_count::count(|| {
                if traced {
                    publication.try_claim_with_trace(8, &decision)
                } else {
                    publication.try_claim(8)
                }
            });
            let ConcurrentClaimOutcome::Claimed(claim) = claimed.unwrap() else {
                panic!("expected Claimed");
            };
            let position = claim.position();
            let ending_operations = ending.end(&mut conductor, claim);
            let case = format!("{limit:?}, traced {traced}, {ending:?}");
            assert_eq!((claiming, ending_operations), (0, 0), "{case}: allocated");
            let tokens = publication.guard().and_then(GuardBinding::rate_tokens);
            let outstanding = publication.guard().map(GuardBinding::outstanding);
            let observed = seen.lock().unwrap().committed.len();
            assert_eq!(
                observed,
                usize::from(traced && ending == Ending::Commit),
                "{case}"
            );
            let next = publication.offer(b"next").unwrap();
            (tokens, outstanding, position, next)
        };
        for traced in [false, true] {
            for ending in Ending::ALL {
                let case = format!("traced {traced}, {ending:?}");
                let (tokens, outstanding, position, next) = run(Limit::NoGuard, traced, ending);
                assert_eq!((tokens, outstanding), (None, None), "{case}");
                assert!(
                    matches!(next, ConcurrentOfferOutcome::Accepted { position: after, .. }
                        if after > position),
                    "{case}: {next:?}"
                );
                assert_eq!(
                    run(Limit::NoRate, traced, ending),
                    (None, Some(1), position, next),
                    "{case}"
                );
                let limited = if matches!(ending, Ending::Commit | Ending::Forget) {
                    (
                        Some(0),
                        Some(1),
                        position,
                        ConcurrentOfferOutcome::RateLimited,
                    )
                } else {
                    (Some(1), Some(1), position, next)
                };
                assert_eq!(run(Limit::OneToken, traced, ending), limited, "{case}");
            }
        }
    }

    /// karyos#1494 with karyos#1492: the operation that resolves a forgotten
    /// claim aborts its block and refunds nothing, however it returns; only
    /// the clock earns the token again.
    #[test]
    fn a_forgotten_claim_stays_charged_when_a_later_operation_resolves_it() {
        type Resolve = fn(&mut ClientConcurrentPublication);
        let resolvers: [(&str, Resolve); 4] = [
            ("poll_outcomes", |publication| {
                assert_eq!(publication.poll_outcomes(0, |_, _| {}).unwrap(), 0);
            }),
            ("offer", |publication| {
                assert_eq!(
                    publication.offer(b"held").unwrap(),
                    ConcurrentOfferOutcome::RateLimited
                );
            }),
            ("try_claim", |publication| {
                assert!(matches!(
                    publication.try_claim(8).unwrap(),
                    ConcurrentClaimOutcome::RateLimited
                ));
            }),
            ("try_claim_with_trace", |publication| {
                assert!(matches!(
                    publication
                        .try_claim_with_trace(8, &TraceDecision::UNTRACED)
                        .unwrap(),
                    ConcurrentClaimOutcome::RateLimited
                ));
            }),
        ];
        for (name, resolve) in resolvers {
            let (mut rig, mut publication) = guarded_concurrent_single_token();
            let mut subscription =
                crate::ClientSubscription::new(rig.conductor.subscribe(Role::Required).unwrap());
            let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
                panic!("expected Claimed");
            };
            core::mem::forget(claim);
            let _ = subscription
                .poll(|_, _| {}, crate::MessageLimit::new(8))
                .unwrap();
            assert_eq!(subscription.position(), 0, "{name}: still claimed");

            resolve(&mut publication);
            let _ = subscription
                .poll(|_, _| {}, crate::MessageLimit::new(8))
                .unwrap();
            assert!(subscription.position() > 0, "{name}: resolved");
            let guard = publication.guard().unwrap();
            assert_eq!(guard.rate_tokens(), Some(0), "{name}: stays charged");
            assert_eq!(guard.outstanding(), 1, "{name}: keeps its reservation");

            // One second earns one token, not the forgotten one beside it.
            advance(1_000_000_000);
            assert!(
                matches!(
                    publication.offer(b"earned").unwrap(),
                    ConcurrentOfferOutcome::Accepted { .. }
                ),
                "{name}"
            );
            assert_eq!(
                publication.offer(b"over").unwrap(),
                ConcurrentOfferOutcome::RateLimited,
                "{name}"
            );
        }
    }

    /// A refund never lifts the copy above its burst: not when the clock
    /// earned the token back while the claim was held, and not on a full
    /// bucket.
    #[test]
    fn concurrent_refund_saturates_at_the_burst() {
        let (_rig, mut publication) = guarded_concurrent_single_token();
        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        advance(10_000_000_000);
        claim.abort();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        drop(RateRefund::new(publication.guard.as_mut()));
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert!(matches!(
            publication.offer(b"one").unwrap(),
            ConcurrentOfferOutcome::Accepted { .. }
        ));
        assert_eq!(
            publication.offer(b"two").unwrap(),
            ConcurrentOfferOutcome::RateLimited
        );
    }

    /// The refunded claim's block still gets its one final record, which
    /// releases its reservation and moves no token.
    #[test]
    fn a_refunded_claims_final_record_releases_its_reservation_once() {
        use karyos_sys::outcome_ring::shared::{SharedOutcomeWriter, SharedProduced};
        use karyos_sys::outcome_ring::{Kind, Record};

        let (rig, mut publication) = guarded_concurrent_single_token();
        let mut writer = SharedOutcomeWriter::new(&rig.binding).unwrap();
        assert_eq!(writer.attach(0).unwrap(), 0);
        let ConcurrentClaimOutcome::Claimed(claim) = publication.try_claim(8).unwrap() else {
            panic!("expected Claimed");
        };
        let start = claim.position();
        claim.abort();
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 1);

        let record = Record {
            kind: Kind::Aborted,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start,
            end: start + 64,
            epoch: 2,
            reason: 0,
            lost: 0,
        };
        let unused = karyos_sys::sync::AtomicU64::new(0);
        assert_eq!(
            writer
                .produce(rig.ring.words(), &[&rig.consumed, &unused], record)
                .unwrap(),
            SharedProduced::Written(1)
        );
        let mut records = Vec::new();
        for _ in 0..2 {
            let _ = publication
                .poll_outcomes(8, |sequence, record| records.push((sequence, record)))
                .unwrap();
        }
        assert_eq!(records, [(1, record)]);
        assert_eq!(publication.guard().unwrap().rate_tokens(), Some(1));
        assert_eq!(publication.guard().unwrap().outstanding(), 0);
    }

    /// A message's final record on the rig's ring, for the block at `start`.
    fn final_record(kind: karyos_sys::outcome_ring::Kind, start: u64) -> SysRecord {
        SysRecord {
            kind,
            lane: 0,
            receiver: 0,
            incarnation: 1,
            start,
            end: start + 64,
            epoch: 2,
            reason: 0,
            lost: 0,
        }
    }

    /// ADR-0140: with a one token burst, the supported publisher gives the
    /// token back for a claim that is never sent (an explicit abort, a drop,
    /// a deadline abort its commit observes) and keeps it for an accepted
    /// message and for a claim leaked with `mem::forget`, also once a later
    /// call resolved that claim. `Aborted` names the claim's position.
    #[test]
    fn a_concurrent_publisher_returns_the_token_only_of_a_claim_never_sent() {
        let (mut rig, handle) = guarded_concurrent_single_token();
        let mut publisher = ConcurrentPublisher::new(handle);
        let length = MessageLength::try_new(8).unwrap();

        publisher.try_claim(length).unwrap().abort();
        drop(publisher.try_claim(length).unwrap());
        let claim = publisher.try_claim(length).unwrap();
        let position = claim.position();
        assert!(rig.conductor.service_deadlines(&mut || 0).unwrap().waiting);
        let expired = rig
            .conductor
            .service_deadlines(&mut || DEFAULT_CLAIM_DEADLINE)
            .unwrap();
        assert_eq!(expired.aborted, 1);
        assert_eq!(
            claim.commit(),
            Err(OfferError::Aborted {
                lane: Lane::ZERO,
                position,
            })
        );

        // An accepted offer keeps the one token spent, a commit too.
        let _ = publisher.offer(b"accepted").unwrap();
        assert_eq!(publisher.offer(b"over"), Err(OfferError::RateLimited));
        assert_eq!(
            publisher.try_claim(length).err(),
            Some(OfferError::RateLimited)
        );
        advance(1_000_000_000);
        let _ = publisher.try_claim(length).unwrap().commit().unwrap();
        assert_eq!(publisher.offer(b"over"), Err(OfferError::RateLimited));

        // So does a forgotten claim, before and after it is resolved.
        advance(1_000_000_000);
        core::mem::forget(publisher.try_claim(length).unwrap());
        assert_eq!(
            publisher.offer_on(Lane::try_new(1).unwrap(), b"resolves"),
            Err(OfferError::InvalidLane {
                lane: Lane::try_new(1).unwrap()
            })
        );
        assert_eq!(publisher.offer(b"over"), Err(OfferError::RateLimited));
        advance(1_000_000_000);
        let _ = publisher.offer(b"earned").unwrap();
    }

    /// ADR-0140: a callback that panics leaves its record unconsumed, and
    /// the next poll of the supported publisher delivers it again: a
    /// message's final record, the `Ended` record of the incarnation and
    /// the handle's own `OutcomesLost`, after which offers and claims fail
    /// with `ClientError::OutcomesLost`.
    #[test]
    fn a_concurrent_publisher_delivers_again_every_record_its_callback_panicked_on() {
        use karyos_sys::outcome_ring::Kind;
        use karyos_sys::outcome_ring::shared::SharedOutcomeWriter;
        use karyos_sys::sync::Ordering;

        struct CallbackPanic;

        let (rig, handle) = guarded_concurrent_with_rate(None);
        let mut publisher = ConcurrentPublisher::new(handle);
        let mut writer = SharedOutcomeWriter::new(&rig.binding).unwrap();
        assert_eq!(writer.attach(0), Ok(0));
        let unused = karyos_sys::sync::AtomicU64::new(0);
        let start = publisher.offer(b"message").unwrap().position();
        let submitted = final_record(Kind::Submitted, start);
        let ended = SysRecord {
            start: start + 64,
            ..final_record(Kind::Ended, start)
        };
        for record in [submitted, ended] {
            let _ = writer
                .produce(rig.ring.words(), &[&rig.consumed, &unused], record)
                .unwrap();
        }
        writer.abandon(rig.ring.words()).unwrap();

        for (sequence, kind) in [
            (1, Kind::Submitted),
            (2, Kind::Ended),
            (3, Kind::OutcomesLost),
        ] {
            let mut panicked = None;
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                publisher.poll_outcomes_on(Lane::ZERO, 1, |sequence, record| {
                    panicked = Some((sequence, record));
                    std::panic::panic_any(CallbackPanic);
                })
            }));
            assert!(caught.is_err_and(|payload| payload.is::<CallbackPanic>()));
            assert_eq!(rig.consumed.load(Ordering::Acquire), sequence - 1);
            // Its handle still admits: the end was not consumed either.
            let _ = publisher.offer(b"still open").unwrap();

            let mut again = None;
            assert_eq!(
                publisher.poll_outcomes_on(Lane::ZERO, 1, |sequence, record| {
                    again = Some((sequence, record));
                }),
                Ok(1)
            );
            assert_eq!(again, panicked);
            assert_eq!(
                again.map(|(sequence, record)| (sequence, record.kind)),
                Some((sequence, kind))
            );
            assert_eq!(rig.consumed.load(Ordering::Acquire), sequence);
        }

        assert_eq!(
            publisher.poll_outcomes_on(Lane::ZERO, 8, |_, _| panic!("delivered after the end")),
            Ok(0)
        );
        assert_eq!(
            publisher.offer(b"late"),
            Err(OfferError::Client(ClientError::OutcomesLost))
        );
        assert_eq!(
            publisher
                .try_claim(MessageLength::try_new(8).unwrap())
                .err(),
            Some(OfferError::Client(ClientError::OutcomesLost))
        );
    }

    /// ADR-0140 decision 6: while admission is open an outcome poll does not
    /// look for a seal; gated, back pressured or lost, it does, and before
    /// it reads the ring: a corrupt record still leaves the handle released.
    #[test]
    fn a_concurrent_publishers_outcome_poll_looks_for_a_seal_unless_admission_is_open() {
        use karyos_sys::log_buffer::SealReason;
        use karyos_sys::outcome_ring::shared::SharedOutcomeWriter;
        use karyos_sys::outcome_ring::{HEADER_WORDS, OutcomeError};
        use karyos_sys::sync::Ordering;

        for admission in [
            Admission::Open,
            Admission::Gated,
            Admission::BackPressured,
            Admission::Lost,
        ] {
            let (mut rig, handle) = guarded_concurrent_with_quota_and_rate(1, None);
            let mut publisher = ConcurrentPublisher::new(handle);
            match admission {
                Admission::Open => {}
                Admission::Gated => {
                    let _ = karyos_sys::guard::close(&rig.guard.words()[1]).unwrap();
                }
                Admission::BackPressured => {
                    let _ = publisher.offer(b"fills the quota").unwrap();
                    assert_eq!(publisher.offer(b"over"), Err(OfferError::BackPressured));
                }
                Admission::Lost => {
                    let mut writer = SharedOutcomeWriter::new(&rig.binding).unwrap();
                    assert_eq!(writer.attach(0), Ok(0));
                    writer.abandon(rig.ring.words()).unwrap();
                    assert_eq!(publisher.poll_outcomes_on(Lane::ZERO, 1, |_, _| {}), Ok(1));
                }
            }
            if admission != Admission::Lost {
                // No record has sequence 1 here: this head is corrupt.
                rig.ring.words()[HEADER_WORDS].store(99, Ordering::Release);
            }
            rig.conductor
                .seal_with_reason(SealReason::GuardClosed)
                .unwrap();
            let polled = publisher.poll_outcomes_on(Lane::ZERO, 1, |_, _| {});
            if admission == Admission::Lost {
                assert_eq!(polled, Ok(0));
            } else {
                assert_eq!(
                    polled,
                    Err(OfferError::Client(ClientError::Outcomes(
                        OutcomeError::Corrupt { sequence: 1 }
                    ))),
                    "{admission:?}"
                );
            }
            let handle = publisher.into_inner();
            assert_eq!(handle.guard().unwrap().admission(), admission);
            assert_eq!(
                handle.seal_reason(),
                (admission != Admission::Open).then_some(SealReason::GuardClosed),
                "{admission:?}"
            );
        }
    }

    /// ADR-0140, "Consequences": no operation of a guarded supported
    /// publisher allocates or frees, on its refusals and on the polls that
    /// deliver, skip or end too.
    #[test]
    fn a_guarded_concurrent_publishers_data_path_allocates_nothing() {
        use karyos_sys::alloc_count::count;
        use karyos_sys::outcome_ring::Kind;
        use karyos_sys::outcome_ring::shared::SharedOutcomeWriter;
        use karyos_sys::rate_limit::{Rate, RatePolicy};

        let (rig, handle) = guarded_concurrent_with_quota_and_rate(
            6,
            Some(RatePolicy {
                messages: Rate {
                    per_second: 1,
                    burst: 3,
                },
                bytes: None,
            }),
        );
        let mut publisher = ConcurrentPublisher::new(handle);
        let mut writer = SharedOutcomeWriter::new(&rig.binding).unwrap();
        assert_eq!(writer.attach(0), Ok(0));
        let length = MessageLength::try_new(8).unwrap();
        let other = Lane::try_new(1).unwrap();
        let mut nothing =
            |what: &str, call: &mut dyn FnMut(&mut ConcurrentPublisher<HeapTerms>)| {
                let ((), operations) = count(|| call(&mut publisher));
                assert_eq!(operations, 0, "{what} allocated or freed");
            };

        let mut first = 0;
        nothing("an offer", &mut |publisher| {
            first = publisher.offer(b"offered").unwrap().position();
        });
        nothing("a commit", &mut |publisher| {
            let mut claim = publisher.try_claim(length).unwrap();
            claim.payload().fill(1);
            let _ = claim.commit().unwrap();
        });
        nothing("an abort", &mut |publisher| {
            publisher.try_claim(length).unwrap().abort();
        });
        nothing("a dropped claim", &mut |publisher| {
            drop(publisher.try_claim(length).unwrap());
        });
        nothing("a forgotten claim and its resolution", &mut |publisher| {
            core::mem::forget(publisher.try_claim(length).unwrap());
            assert_eq!(
                publisher.poll_outcomes_on(other, 1, |_, _| {}),
                Err(OfferError::InvalidLane { lane: other })
            );
        });
        nothing("a rate limited offer", &mut |publisher| {
            assert_eq!(publisher.offer(b"over"), Err(OfferError::RateLimited));
        });

        // A foreign record, then its own, then its end.
        let unused = karyos_sys::sync::AtomicU64::new(0);
        for start in [1 << 20, first] {
            let _ = writer
                .produce(
                    rig.ring.words(),
                    &[&rig.consumed, &unused],
                    final_record(Kind::Submitted, start),
                )
                .unwrap();
        }
        writer.abandon(rig.ring.words()).unwrap();
        for (what, delivered) in [
            ("a skip", 0),
            ("a delivery", 1),
            ("an end", 1),
            ("a poll", 0),
        ] {
            nothing(what, &mut |publisher| {
                assert_eq!(
                    publisher.poll_outcomes_on(Lane::ZERO, 1, |_, _| {}),
                    Ok(delivered),
                    "{what}"
                );
            });
        }
        nothing("a lost stream's offer", &mut |publisher| {
            assert_eq!(
                publisher.offer(b"late"),
                Err(OfferError::Client(ClientError::OutcomesLost))
            );
        });
    }
}
