// SPDX-License-Identifier: Apache-2.0

//! [`TraceAgent`], the [`TraceHook`] of `karyos-trace`
//! (`quantstratum-docs: karyos/design/trace-data-path.md`, batch p6a): a
//! [`Sampler`], an [`IdSource`], a [`TraceClock`] and a [`TraceWriter`].

use std::collections::VecDeque;

use karyos_protocol::frame::TraceExtension;
use karyos_protocol::journal::{Append, Stamp};
use karyos_protocol::trace_hook::{
    Committed, Delivered, PublicationIdentity, PublishContext, SubscriberIdentity, TraceHook,
};

use crate::error::TraceError;
use crate::ids::{BufferedIds, OsRandom, RandomSource};
use crate::journal::TraceWriter;
use crate::record::{
    ObservedTime, Point, PublicationId, PublishSampling, SamplingClass, SubscriberId, TraceIds,
    TraceRecord,
};
use crate::sampling::{Decision, IdSource, Sampler, Sampling};
use crate::trace_clock::{MonotonicClock, TraceClock};

impl From<TraceExtension> for TraceIds {
    fn from(ext: TraceExtension) -> Self {
        Self {
            trace_id: ext.trace_id,
            span_id: ext.span_id,
            parent_span_id: ext.parent_span_id,
            message_id: ext.message_id,
        }
    }
}

impl From<TraceIds> for TraceExtension {
    fn from(ids: TraceIds) -> Self {
        Self {
            extension_flags: 0,
            trace_id: ids.trace_id,
            span_id: ids.span_id,
            parent_span_id: ids.parent_span_id,
            message_id: ids.message_id,
        }
    }
}

impl From<PublicationIdentity> for PublicationId {
    fn from(identity: PublicationIdentity) -> Self {
        Self {
            driver: identity.driver,
            registration: identity.registration,
            stream_id: identity.stream_id,
            session_id: identity.session_id,
            incarnation: identity.incarnation,
        }
    }
}

impl From<SubscriberIdentity> for SubscriberId {
    fn from(identity: SubscriberIdentity) -> Self {
        Self {
            driver: identity.driver,
            registration: identity.registration,
            incarnation: identity.incarnation,
        }
    }
}

/// One of the [`AgentCounts`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentCounter {
    /// [`AgentCounts::stored`].
    Stored,
    /// [`AgentCounts::dropped`].
    Dropped,
    /// [`AgentCounts::refused`].
    Refused,
}

/// What the agent's records did, for the report and for tests. Counters are
/// checked: a counter that would overflow keeps its value, never wraps or
/// saturates silently, and the first such counter is reported in
/// `overflowed` (SPEC.md §14, ADR-0007). An overflow never changes the
/// observation itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgentCounts {
    /// Records stored in the journal.
    pub stored: u64,
    /// Records the full journal dropped (also counted in its drop ranges).
    pub dropped: u64,
    /// Records the journal or its writer refused: closed, exhausted, a stamp
    /// regression, or a collection clock other than the writer's. A
    /// `Publish` whose sampling declaration matched counts here too when it
    /// is refused this way, and in none of [`SamplingEvidenceCounts`].
    pub refused: u64,
    /// The first counter that would have overflowed; it stays set.
    pub overflowed: Option<AgentCounter>,
}

impl AgentCounts {
    fn count(&mut self, counter: AgentCounter) {
        let value = match counter {
            AgentCounter::Stored => &mut self.stored,
            AgentCounter::Dropped => &mut self.dropped,
            AgentCounter::Refused => &mut self.refused,
        };
        match value.checked_add(1) {
            Some(next) => *value = next,
            None => {
                self.overflowed.get_or_insert(counter);
            }
        }
    }
}

/// One of the [`SamplingEvidenceCounts`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SamplingEvidenceCounter {
    /// [`SamplingEvidenceCounts::evicted`].
    Evicted,
    /// [`SamplingEvidenceCounts::missing_or_ambiguous`].
    MissingOrAmbiguous,
    /// [`SamplingEvidenceCounts::encode_refused`].
    EncodeRefused,
}

/// Accounting for an opted-in [`TraceAgent`]'s pending sampling-evidence
/// table (unstable instrumentation, as
/// [`TraceAgent::new_with_sampling_evidence`]).
///
/// On an opted-in agent every commit that carries an extension ends in
/// exactly one of four ways (`quantstratum-docs:
/// karyos/design/trace-records.md`, layout version 5, "Counts"):
///
/// 1. its version 5 record is appended: [`AgentCounts::stored`] or
///    [`AgentCounts::dropped`] moves and none of these counts does;
/// 2. the journal or its writer refuses its version 5 record (closed,
///    exhausted, a stamp regression, another collection clock):
///    [`AgentCounts::refused`] moves and none of these counts does. The
///    declaration is consumed and nothing is written in its place;
/// 3. the version 5 encoding is refused: [`Self::encode_refused`] moves and
///    the `Publish` is written as version 3;
/// 4. no usable decision is found: [`Self::missing_or_ambiguous`] moves and
///    the `Publish` is written as version 3.
///
/// The version 3 record of the last two moves [`AgentCounts`] as any record
/// does, so `stored`, `dropped` and `refused` equal those of a default agent
/// for the same input. `refused` alone therefore does not tell the second
/// way from a refused version 3 record. [`Self::evicted`] moves at the
/// decision that overflows the table, never at a commit.
///
/// Counters are checked: a counter that would overflow keeps its
/// value, never wraps or saturates silently, and the first such counter is
/// reported in `overflowed` (SPEC.md §14, ADR-0007).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SamplingEvidenceCounts {
    /// Pending decision entries evicted when the bounded table overflowed.
    pub evicted: u64,
    /// `Publish` commits on an opted-in agent whose declaration was missing
    /// (evicted, repeated commit, foreign extension, mismatched publication
    /// or lane, or invalidated after a sampler sequence rewind) or ambiguous
    /// (including a `root` or `parent_span_id` disagreement with the pending
    /// class), and therefore emitted as a legacy layout version 3 record.
    pub missing_or_ambiguous: u64,
    /// Commits whose matched declaration the layout version 5 encoding
    /// refused, before the journal assigned a sequence. The agent then writes
    /// the `Publish` as an ordinary layout version 3 record. The agent builds
    /// declarations only from its sampler's decisions, so a nonzero count is
    /// a defect.
    pub encode_refused: u64,
    /// The first counter that would have overflowed; it stays set.
    pub overflowed: Option<SamplingEvidenceCounter>,
}

impl SamplingEvidenceCounts {
    fn count(&mut self, counter: SamplingEvidenceCounter) {
        let value = match counter {
            SamplingEvidenceCounter::Evicted => &mut self.evicted,
            SamplingEvidenceCounter::MissingOrAmbiguous => &mut self.missing_or_ambiguous,
            SamplingEvidenceCounter::EncodeRefused => &mut self.encode_refused,
        };
        match value.checked_add(1) {
            Some(next) => *value = next,
            None => {
                self.overflowed.get_or_insert(counter);
            }
        }
    }
}

/// Fresh traces decided by [`TraceHook::on_publish`] whose `Publish` was
/// not recorded yet. A handle commits a message soon after deciding it, so
/// a few suffice; past this the oldest is forgotten and its `Publish`
/// records without the `root` flag, which only narrows a tool's scope.
const PENDING_ROOTS: usize = 16;

/// Bounded preallocated capacity of the opt-in sampling-evidence table.
const PENDING_SAMPLING: usize = 16;

/// One outstanding sampling decision awaiting its `Publish` commit, bound to
/// the exact four-field `EXT` identity and [`PublishContext`] (full
/// [`PublicationIdentity`] and [`karyos_protocol::frame::Lane`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingSampling {
    ids: TraceIds,
    context: PublishContext,
    sampling: PublishSampling,
}

/// Opt-in publisher-declared sampling-evidence state owned by a
/// [`TraceAgent`]. Allocated once on construction only for opted-in agents.
#[derive(Debug)]
struct SamplingEvidence {
    pending: VecDeque<PendingSampling>,
    /// Monotonic high-water mark of [`Sampler::next_message_id`], used to
    /// detect sequence rewinds or repeats after `*sampler_mut() =
    /// Sampler::resume(...)`.
    high_water_mark: u64,
    counts: SamplingEvidenceCounts,
}

impl SamplingEvidence {
    fn new(next_message_id: u64) -> Self {
        Self {
            pending: VecDeque::with_capacity(PENDING_SAMPLING),
            high_water_mark: next_message_id,
            counts: SamplingEvidenceCounts::default(),
        }
    }

    fn record_decision(
        &mut self,
        ids: TraceIds,
        context: PublishContext,
        policy: Sampling,
        class: SamplingClass,
    ) {
        // Only `Off` is refused, and it traces nothing. A decision without an
        // entry is counted once, as a miss, when it commits.
        if let Ok(sampling) = PublishSampling::new(policy, class) {
            self.insert(ids, context, sampling);
        }
    }

    fn insert(&mut self, ids: TraceIds, context: PublishContext, sampling: PublishSampling) {
        // If an entry with the exact same `TraceIds` is already pending,
        // both are ambiguous: drop the existing entry and refuse to store
        // the duplicate so commit falls back to legacy version 3.
        let mut duplicate = false;
        let mut index = 0;
        while index < self.pending.len() {
            if self
                .pending
                .get(index)
                .is_some_and(|entry| entry.ids == ids)
            {
                let _ = self.pending.remove(index);
                duplicate = true;
            } else {
                index += 1;
            }
        }
        if duplicate {
            return;
        }
        if self.pending.len() == PENDING_SAMPLING {
            let _ = self.pending.pop_front();
            self.counts.count(SamplingEvidenceCounter::Evicted);
        }
        self.pending.push_back(PendingSampling {
            ids,
            context,
            sampling,
        });
    }

    fn take(&mut self, ids: TraceIds, context: PublishContext) -> Option<PublishSampling> {
        let mut found = None;
        let mut matches = 0usize;
        let mut context_mismatch = false;
        let mut index = 0;
        while index < self.pending.len() {
            if self
                .pending
                .get(index)
                .is_some_and(|entry| entry.ids == ids)
            {
                if let Some(entry) = self.pending.remove(index) {
                    if entry.context == context {
                        found = Some(entry.sampling);
                    } else {
                        context_mismatch = true;
                    }
                    matches += 1;
                }
            } else {
                index += 1;
            }
        }
        if matches == 1 && !context_mismatch {
            found
        } else {
            self.counts
                .count(SamplingEvidenceCounter::MissingOrAmbiguous);
            None
        }
    }
}

/// The trace hook of one client handle. It owns its journal's writer; its
/// clock's domain is the writer's collection clock.
///
/// It sets the `root` flag (`quantstratum-docs:
/// karyos/design/trace-records.md`, "Root flag") on the `Publish` record of
/// a message it decided as a fresh trace, one without incoming context,
/// never on a child or a parentless join.
#[derive(Debug)]
pub struct TraceAgent<R = OsRandom, C = MonotonicClock> {
    sampler: Sampler,
    ids: BufferedIds<R>,
    clock: C,
    writer: TraceWriter,
    counts: AgentCounts,
    /// `(trace_id, span_id)` of fresh traces awaiting their `Publish`.
    roots: Vec<([u64; 2], u64)>,
    /// Opt-in layout version 5 sampling-evidence table; `None` for default
    /// writers.
    sampling_evidence: Option<SamplingEvidence>,
}

impl<R: RandomSource, C: TraceClock> TraceAgent<R, C> {
    /// An agent deciding with `policy`, taking ids from `ids`, stamping with
    /// `clock` and recording into `writer` (control path). The writer's
    /// collection clock must be `clock`'s domain: every stamp is taken from
    /// `clock`, so with another collection clock every record is refused
    /// and counted in [`AgentCounts::refused`].
    ///
    /// Emits default layout version 3 records and allocates no sampling
    /// evidence table.
    #[must_use]
    pub fn new(policy: Sampling, ids: BufferedIds<R>, clock: C, writer: TraceWriter) -> Self {
        Self {
            sampler: Sampler::new(policy),
            ids,
            clock,
            writer,
            counts: AgentCounts::default(),
            roots: Vec::with_capacity(PENDING_ROOTS),
            sampling_evidence: None,
        }
    }

    /// An opted-in agent that attaches publisher-declared layout version 5
    /// [`PublishSampling`] evidence to `Publish` records when an exact
    /// decision match is available, falling back to legacy version 3 on any
    /// miss or ambiguity (control path).
    ///
    /// Preallocates a bounded 16-entry pending table on construction so the
    /// data path allocates nothing. The choice is fixed here: opting in or
    /// out rebuilds the agent, and a rebuild within one publication
    /// incarnation continues the message ids with [`Sampler::resume`].
    ///
    /// # Unstable instrumentation
    ///
    /// Unsupported, with no compatibility promise and outside the crate's
    /// supported analysis surface. The same holds for
    /// [`TraceAgent::sampling_evidence_counts`], the version 5 encoders and
    /// [`SamplingTraceCollector`](crate::SamplingTraceCollector). Nothing in
    /// the crate enforces the preconditions below: they are the operator's.
    ///
    /// # Preconditions for a deployment
    ///
    /// ADR-0138 (decision 10 and Follow-ups) forbids opting in within a
    /// deployment until all of these hold. No released reader or export
    /// meets them today:
    ///
    /// - every running process that decodes records of this journal, from the
    ///   mirror, the trace export or a recording, runs a decoder that accepts
    ///   layout version 5, against an inventory of those processes. A release
    ///   that contains the decoder is not enough. An older reader refuses
    ///   each version 5 `Publish`, and a `karyosd` without the decoder loses
    ///   complete capture of the sealed ranges that hold one, for good;
    /// - the old reader cursor check is recorded for each reader kind and
    ///   cursor position, and every reader that fails it is replaced;
    /// - the page binding checks are recorded on the released candidate;
    /// - the trace export members that bind a record to its journal (`epoch`,
    ///   `kind`, `registration`, `stream`, `lane` and `incarnation`) have an
    ///   accepted definition;
    /// - the driver's statement of the wire stream id and the session id of a
    ///   publication, the `wire` member of its live journal entry in the
    ///   trace export (ADR-0144), is accepted, and both the driver and the
    ///   management agent run a release that carries it. Without it a
    ///   consumer must treat every declaration as unattested;
    /// - the full live check, from a client through a running daemon to an
    ///   independent consumer with a recording and its replay, is recorded.
    #[must_use]
    pub fn new_with_sampling_evidence(
        policy: Sampling,
        ids: BufferedIds<R>,
        clock: C,
        writer: TraceWriter,
    ) -> Self {
        let sampler = Sampler::new(policy);
        let evidence = SamplingEvidence::new(sampler.next_message_id());
        Self {
            sampler,
            ids,
            clock,
            writer,
            counts: AgentCounts::default(),
            roots: Vec::with_capacity(PENDING_ROOTS),
            sampling_evidence: Some(evidence),
        }
    }

    /// The sampler, to change the policy on the control path.
    pub fn sampler_mut(&mut self) -> &mut Sampler {
        &mut self.sampler
    }

    /// What the records did so far.
    #[must_use]
    pub fn counts(&self) -> AgentCounts {
        self.counts
    }

    /// Sampling-evidence accounting for an opted-in agent, or `None` for a
    /// default agent constructed with [`TraceAgent::new`]. Unstable
    /// instrumentation, as [`TraceAgent::new_with_sampling_evidence`].
    #[must_use]
    pub fn sampling_evidence_counts(&self) -> Option<SamplingEvidenceCounts> {
        self.sampling_evidence.as_ref().map(|e| e.counts)
    }

    /// The clock.
    #[must_use]
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// Closes the journal when the handle closes; the collector drains it.
    pub fn close(&mut self) {
        self.writer.close();
    }

    fn record(&mut self, record: TraceRecord, observed: ObservedTime) {
        let collected = Stamp {
            time: observed.time,
            clock: observed.clock,
            epoch: observed.epoch,
        };
        match self.writer.record(&record, collected) {
            Ok(Append::Stored { .. }) => self.counts.count(AgentCounter::Stored),
            Ok(Append::Dropped { .. }) => self.counts.count(AgentCounter::Dropped),
            Err(_) => self.counts.count(AgentCounter::Refused),
        }
    }

    fn record_publish_with_sampling(
        &mut self,
        record: TraceRecord,
        sampling: PublishSampling,
        observed: ObservedTime,
    ) {
        let collected = Stamp {
            time: observed.time,
            clock: observed.clock,
            epoch: observed.epoch,
        };
        match self
            .writer
            .record_publish_with_sampling(&record, sampling, collected)
        {
            Ok(Append::Stored { .. }) => self.counts.count(AgentCounter::Stored),
            Ok(Append::Dropped { .. }) => self.counts.count(AgentCounter::Dropped),
            // The journal or its writer refused an encoded record. The
            // matched declaration is gone with it: no version 3 record is
            // tried, and no sampling-evidence count moves.
            Err(TraceError::CollectionClock | TraceError::Journal(_)) => {
                self.counts.count(AgentCounter::Refused);
            }
            // Every other error is the version 5 encoding's, before a
            // sequence was assigned.
            Err(_) => {
                if let Some(evidence) = self.sampling_evidence.as_mut() {
                    evidence
                        .counts
                        .count(SamplingEvidenceCounter::EncodeRefused);
                }
                self.record(record, observed);
            }
        }
    }
}

impl<R: RandomSource, C: TraceClock> TraceHook for TraceAgent<R, C>
where
    BufferedIds<R>: IdSource,
{
    fn on_publish(
        &mut self,
        incoming: Option<&TraceExtension>,
        message: &PublishContext,
    ) -> Option<TraceExtension> {
        // No context, or one whose trace id is zero: a fresh trace.
        let fresh = incoming.is_none_or(|ext| ext.trace_id == [0, 0]);
        // Detect sampler replacement with a rewound message-id sequence
        // before deciding, conservatively invalidating pre-rewind entries.
        let rewound = if let Some(evidence) = self.sampling_evidence.as_mut() {
            let current_next = self.sampler.next_message_id();
            if current_next < evidence.high_water_mark {
                evidence.pending.clear();
                true
            } else {
                evidence.high_water_mark = current_next;
                false
            }
        } else {
            false
        };
        let policy = self.sampler.policy();
        match self
            .sampler
            .decide(incoming.map(|ext| TraceIds::from(*ext)), &mut self.ids)
        {
            Decision::Traced(ids) => {
                if fresh {
                    if self.roots.len() == PENDING_ROOTS {
                        let _ = self.roots.remove(0);
                    }
                    self.roots.push((ids.trace_id, ids.span_id));
                }
                if let Some(evidence) = self.sampling_evidence.as_mut() {
                    let after_next = self.sampler.next_message_id();
                    if !rewound && ids.message_id >= evidence.high_water_mark {
                        evidence.high_water_mark = after_next;
                        let class = if fresh {
                            SamplingClass::RootSelected
                        } else {
                            SamplingClass::ChildForced
                        };
                        evidence.record_decision(ids, *message, policy, class);
                    } else if after_next > evidence.high_water_mark {
                        evidence.high_water_mark = after_next;
                    }
                }
                Some(TraceExtension::from(ids))
            }
            Decision::Untraced | Decision::IdsUnavailable | Decision::MessageIdsExhausted => None,
        }
    }

    fn on_committed(&mut self, ext: &TraceExtension, at: &Committed) {
        let observed = self.clock.now();
        // Legacy `self.roots` stays keyed by `(trace_id, span_id)` so default
        // layout version 3 `root` semantics are preserved unchanged. When an
        // opt-in agent sees a `PublishContext` mismatch on commit, `evidence.take`
        // refuses layout version 5 and invalidates the pending entry because a
        // fallback cannot attest the mismatched declaration for a different
        // publication or lane; the emitted v3 record therefore matches
        // `TraceAgent::new` identically without carrying sampling evidence.
        let pending = self
            .roots
            .iter()
            .position(|root| *root == (ext.trace_id, ext.span_id));
        if let Some(index) = pending {
            let _ = self.roots.remove(index);
        }
        let ids = TraceIds::from(*ext);
        let root = pending.is_some();
        let record = TraceRecord {
            point: Point::Publish,
            publication: at.publication.into(),
            lane: at.lane.get(),
            position: at.position,
            ids,
            observed,
            subscriber: None,
            packet: None,
            network: None,
            root,
        };
        let commit_context = PublishContext {
            publication: at.publication,
            lane: at.lane,
        };
        let sampling = match self.sampling_evidence.as_mut() {
            Some(evidence) => {
                if self.sampler.next_message_id() < evidence.high_water_mark {
                    evidence.pending.clear();
                }
                match evidence.take(ids, commit_context) {
                    Some(sampling)
                        if sampling.matches_publish_context(root, ids.parent_span_id) =>
                    {
                        Some(sampling)
                    }
                    Some(_) => {
                        evidence
                            .counts
                            .count(SamplingEvidenceCounter::MissingOrAmbiguous);
                        None
                    }
                    None => None,
                }
            }
            None => None,
        };
        if let Some(sampling) = sampling {
            self.record_publish_with_sampling(record, sampling, observed);
        } else {
            self.record(record, observed);
        }
    }

    fn on_delivered(&mut self, ext: &TraceExtension, at: &Delivered) {
        let observed = self.clock.now();
        self.record(
            TraceRecord {
                point: Point::SubscriberPoll,
                publication: at.publication.into(),
                lane: at.lane.get(),
                position: at.position,
                ids: TraceIds::from(*ext),
                observed,
                subscriber: Some(at.subscriber.into()),
                packet: None,
                network: None,
                root: false,
            },
            observed,
        );
    }

    fn maintain(&mut self) {
        // A failed refill leaves the buffer as it was: later messages are
        // published untraced until a refill succeeds.
        let _ = self.ids.refill();
    }
}

#[cfg(test)]
mod tests;
