// SPDX-License-Identifier: Apache-2.0

//! From a host-monotonic trace time to Unix `CLOCK_REALTIME`, from evidence
//! that the driver measured (quantstratum/karyos#1726; `quantstratum-docs:
//! karyos/design/trace-clocks.md`, "Realtime evidence").
//!
//! A driver measures its own `CLOCK_MONOTONIC` against `CLOCK_REALTIME` and
//! states the past in numbered records: a **segment** is one calibration that
//! held from its first to its last nanosecond, and a **gap** is a time for
//! which the driver proved nothing. [`RealtimeEvidence`] is what a consumer
//! kept of them, and [`RealtimeEvidence::resolve`] converts one interval
//! through exactly one segment, or says why not. It never guesses an offset,
//! joins two segments or picks one of several.
//!
//! - **Whose clock.** The segments are of the driver's clock,
//!   [`driver_monotonic`]. A journal's clock is that same clock only when the
//!   driver itself recorded the journal's provenance as
//!   [`ClockProvenance::HostMonotonic`] and its writer in the driver's time
//!   namespace. [`JournalFacts`] carries that statement, from the trace page
//!   that delivered the record. The answer names the journal's own clock in
//!   its calibration. The clock of the process that asks plays no part.
//! - **Loss.** The records are numbered from 0, and every number below the
//!   cursor that the consumer does not hold is lost, whether or not an export
//!   said so. The records are in order of time and state every nanosecond from
//!   the first one on, so a lost run of numbers is the time between its
//!   neighbours. Without a neighbour it reaches as far as the evidence does.
//! - **The same answer again.** The result depends on the evidence, the facts
//!   and the interval alone. A consumer that keeps them gets it again. The cursor
//!   and its `covered_to` are kept together: when the cursor's last record is
//!   lost, no check can tell a later `covered_to` from the right one.
//! - **Closing with a rest unread.** A consumer keeps the highest number that
//!   the export named as the next one of this driver. When the collection ends,
//!   or the consumer closes it, before the consumer has read up to there, the
//!   cursor is that number and `covered_to` is `None`: the records in between
//!   existed, so their time is lost and not missing. [`RealtimePages`] takes the
//!   pages of an export and gives the snapshot by this rule.
//! - **What it does not say.** `CLOCK_REALTIME` is what that kernel said. It
//!   is no statement about UTC. The evidence assumes that no clock is set
//!   while the driver's detector starts, and that afterwards the kernel's
//!   notice of a clock set runs before the driver's next check, while the set
//!   still holds. A set outside of that can escape detection.
//!
//! A driver writes the records into its trace mirror, on Linux only
//! (`karyos_protocol::realtime`), and [`RealtimeRecord::decode`] reads their
//! words. The management agent's request `trace-calibrations` delivers them. The API may
//! still change in alpha.

mod pages;

pub use pages::{EvidencePage, PageError, RealtimePages};

use karyos_protocol::realtime;
pub use karyos_protocol::realtime::{
    DRIVER_JOURNAL, DRIVER_MONOTONIC_DOMAIN, DRIVER_REALTIME_DOMAIN, GapReason,
    RECORD_WORDS as REALTIME_RECORD_WORDS,
};

use super::{CALIBRATION_VERSION, CALIBRATION_WORDS, Calibration, ClockKey, Observation};
use crate::journal::ObserverId;
use crate::trace_clock::{ClockProvenance, HostMonotonicClock};

/// The version of the evidence this build resolves.
pub const REALTIME_EVIDENCE_VERSION: u64 = 1;

// What the driver writes is what this crate reads.
const _: () = assert!(REALTIME_RECORD_WORDS == 1 + CALIBRATION_WORDS);
const _: () = assert!(realtime::CALIBRATION_VERSION == CALIBRATION_VERSION);
const _: () = assert!(realtime::DRIVER_MONOTONIC_EPOCH == HostMonotonicClock::EPOCH);

const fn driver_clock(instance: [u64; 2], domain: u64, epoch: u64) -> ClockKey {
    ClockKey {
        observer: ObserverId {
            driver: instance,
            journal: DRIVER_JOURNAL,
        },
        domain,
        epoch,
    }
}

/// The `CLOCK_MONOTONIC` of driver `instance`: what every segment converts
/// from.
#[must_use]
pub const fn driver_monotonic(instance: [u64; 2]) -> ClockKey {
    driver_clock(instance, DRIVER_MONOTONIC_DOMAIN, HostMonotonicClock::EPOCH)
}

/// `CLOCK_REALTIME` in Unix nanoseconds as driver `instance` read it: what
/// every segment converts to. The driver starts a new `epoch` after every
/// interval for which it proved no continuity.
#[must_use]
pub const fn driver_realtime(instance: [u64; 2], epoch: u64) -> ClockKey {
    driver_clock(instance, DRIVER_REALTIME_DOMAIN, epoch)
}

/// What one record states of a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RealtimeRecord {
    /// One calibration from [`driver_monotonic`] to [`driver_realtime`] that
    /// held over its whole validity.
    Segment(Calibration),
    /// Nothing is proved from `first` to `last`, both included.
    Gap {
        /// Its first nanosecond, of the driver's `CLOCK_MONOTONIC`.
        first: u64,
        /// Its last nanosecond.
        last: u64,
        /// Why.
        reason: GapReason,
    },
}

impl RealtimeRecord {
    /// The record of `words`. `None` for a kind, a version or a reason this
    /// build does not know and for words that are no record: a consumer
    /// leaves such a number out, and so has its time as lost.
    #[must_use]
    pub fn decode(words: &[u64; REALTIME_RECORD_WORDS]) -> Option<Self> {
        let (kind, rest) = words.split_first()?;
        match *kind {
            realtime::SEGMENT => Calibration::decode(rest.try_into().ok()?)
                .ok()
                .map(Self::Segment),
            realtime::GAP => {
                let [first, last, reason, zero @ ..] = rest else {
                    return None;
                };
                if last < first || zero.iter().any(|word| *word != 0) {
                    return None;
                }
                Some(Self::Gap {
                    first: *first,
                    last: *last,
                    reason: GapReason::from_code(*reason)?,
                })
            }
            _ => None,
        }
    }

    /// The first and the last nanosecond it states.
    fn span(&self) -> (u64, u64) {
        match self {
            Self::Segment(calibration) => (calibration.valid_from, calibration.valid_to),
            Self::Gap { first, last, .. } => (*first, *last),
        }
    }

    /// Whether it is a record that driver `instance` writes.
    fn is_of(&self, instance: [u64; 2]) -> bool {
        match self {
            Self::Segment(calibration) => {
                calibration.validate().is_ok()
                    && calibration.from == driver_monotonic(instance)
                    && calibration.to == driver_realtime(instance, calibration.to.epoch)
            }
            Self::Gap { first, last, .. } => first <= last,
        }
    }
}

/// A record with its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumberedRecord {
    /// Its number: from 0, one more for each record of a driver instance.
    pub sequence: u64,
    /// What it states.
    pub record: RealtimeRecord,
}

/// What is known of the driver's collection at the cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Collection {
    /// It goes on: a later record can state a later time.
    Running,
    /// It ended with the driver, as the driver or its agent said: no later
    /// record comes. An agent that only detached says no such thing.
    Ended,
    /// The consumer closed it for itself, without proof that the driver ended.
    Closed,
    /// The driver's platform cannot give this evidence.
    Unsupported,
    /// The driver cannot learn of clock sets, so it proves nothing.
    NoDetector,
    /// The driver or its management agent predates this evidence.
    Absent,
}

/// Why records are no evidence that can be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EvidenceError {
    /// Another version of the evidence.
    #[error("unsupported realtime evidence version {version}")]
    Version {
        /// The version found.
        version: u64,
    },
    /// A record is not one that this driver instance writes. A consumer that
    /// leaves it out gets its time as lost.
    #[error("realtime record at index {index} is not one of this driver instance")]
    Record {
        /// Its index.
        index: usize,
    },
    /// A record's number is below the one before it, or not below the cursor.
    #[error("realtime record at index {index} is out of order or past the cursor")]
    Order {
        /// Its index.
        index: usize,
    },
    /// Records contradict each other: one number with two contents, or a time
    /// that is not after that of the record before it. More than one
    /// calibration could then apply to one time, so none is used.
    #[error("realtime record at index {index} contradicts the one before it")]
    Contradiction {
        /// Its index.
        index: usize,
    },
    /// The time between a record and the one before it does not fit the
    /// numbers between them: a hole with no number lost, or less than one
    /// nanosecond for each lost one.
    #[error("realtime record at index {index} does not fit the time after the one before it")]
    Spacing {
        /// Its index.
        index: usize,
    },
    /// A realtime epoch of 0, one that does not grow over a gap or that goes
    /// back, or one that changes without a gap.
    #[error("realtime record at index {index} has an impossible realtime epoch")]
    Epoch {
        /// Its index.
        index: usize,
    },
    /// The cursor says that more records follow the last one held than the
    /// nanoseconds left after it.
    #[error("no time is left for the records below cursor {cursor}")]
    Cursor {
        /// The cursor.
        cursor: u64,
    },
    /// The cursor counts records of a driver that writes none.
    #[error("records below cursor {cursor} of a driver that writes none: {collection:?}")]
    Collection {
        /// The cursor.
        cursor: u64,
        /// The collection.
        collection: Collection,
    },
    /// The coverage cannot be that of the cursor: it is not the end of the
    /// cursor's last record, or has no room for the records lost after the
    /// last one held.
    #[error("covered_to {covered_to} is not the coverage at the cursor")]
    CoveredTo {
        /// The coverage given.
        covered_to: u64,
    },
}

/// The evidence as a caller kept it, to be checked by
/// [`RealtimeEvidence::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeSnapshot<'a> {
    /// The version of the evidence.
    pub version: u64,
    /// The driver instance, as words 1 and 2 of its trace records.
    pub instance: [u64; 2],
    /// The cursor: records with a number below it belong to the snapshot.
    pub cursor: u64,
    /// The last nanosecond that the records below the cursor state, as the
    /// export gave it with this cursor; `None` when it gave none.
    pub covered_to: Option<u64>,
    /// The driver's collection, as known at this cursor.
    pub collection: Collection,
    /// The records held, by number. The same record may be there twice.
    pub records: &'a [NumberedRecord],
}

/// Checked evidence of one driver instance up to a cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeEvidence<'a> {
    snapshot: RealtimeSnapshot<'a>,
}

/// Whether the driver found a journal's writer in its own time namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriterNamespace {
    /// The driver's own.
    Same,
    /// Another one.
    Different,
    /// The driver could not tell.
    Unknown,
}

/// What a trace page says of a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JournalTable {
    /// It is in the journal table.
    Live {
        /// The provenance of its clock.
        provenance: ClockProvenance,
        /// Its writer's time namespace.
        namespace: WriterNamespace,
    },
    /// The page has no table entry for it: it was recycled, unknown or
    /// unreadable.
    Unattested,
}

/// The driver's facts about a journal, from the page that delivered the
/// record whose time is converted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalFacts {
    /// The journal and the driver instance of the page.
    pub observer: ObserverId,
    /// What the page says of it.
    pub table: JournalTable,
}

/// An interval of one clock, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceInterval {
    /// Its clock, as the trace record states it.
    pub clock: ClockKey,
    /// Its first nanosecond, uncertainty included.
    pub low: i128,
    /// Its last nanosecond, uncertainty included.
    pub high: i128,
}

impl From<&Observation> for SourceInterval {
    fn from(observation: &Observation) -> Self {
        let (low, high) = observation.interval();
        Self {
            clock: observation.clock,
            low,
            high,
        }
    }
}

/// An interval of Unix `CLOCK_REALTIME`, with the evidence it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeInterval {
    /// Its first nanosecond since the Unix epoch.
    pub low: i64,
    /// Its last nanosecond since the Unix epoch.
    pub high: i64,
    /// The one calibration used, from the journal's own clock.
    pub calibration: Calibration,
    /// The number of the record that holds it.
    pub sequence: u64,
}

/// Why a journal's clock is not the driver's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unbound {
    /// The clock or the facts are of another driver instance.
    Instance,
    /// The facts are of another journal, or the clock is of no journal.
    Journal,
    /// The page did not attest the journal.
    Unattested,
    /// Its provenance is not the host's `CLOCK_MONOTONIC`.
    Provenance,
    /// Its writer is in another time namespace.
    OtherNamespace,
    /// Its writer's time namespace is not known.
    UnknownNamespace,
    /// Its epoch is not that of a host clock.
    Epoch,
}

/// Why no record can ever convert an interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Missing {
    /// The driver proved nothing for it. With several gaps, the first one.
    Gap(GapReason),
    /// It is before the driver's first record.
    NotCollected,
    /// The collection ended before it.
    CollectionEnded,
    /// The consumer closed the collection before it.
    CollectionClosed,
    /// The driver's platform cannot give this evidence.
    Unsupported,
    /// The driver cannot learn of clock sets.
    NoDetector,
    /// The driver or its management agent predates this evidence.
    NoProducer,
}

/// Why an interval has no Unix time. When several reasons hold, the answer is
/// the first of these:
///
/// 1. [`InvalidInterval`](Self::InvalidInterval).
/// 2. [`Unbound`](Self::Unbound).
/// 3. [`ExportLost`](Self::ExportLost).
/// 4. The interval ends after the evidence: [`Pending`](Self::Pending) while
///    the collection goes on, or else [`Missing`](Self::Missing) with what the
///    [`Collection`] says.
/// 5. [`NotValid`](Self::NotValid).
/// 6. [`Missing`](Self::Missing) with a gap, or before the first record.
/// 7. [`Overflow`](Self::Overflow).
///
/// There is no ambiguous interval: evidence in which more than one calibration
/// could apply is refused by [`RealtimeEvidence::new`], with
/// [`EvidenceError::Contradiction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RealtimeUnavailable {
    /// The interval ends before it starts.
    #[error("the interval ends before it starts")]
    InvalidInterval,
    /// The journal's clock is not the clock that the driver measured.
    #[error("the clock is not the driver's: {0:?}")]
    Unbound(Unbound),
    /// A record that could decide is lost.
    #[error("evidence for the interval is lost")]
    ExportLost,
    /// The evidence does not reach the end of the interval yet.
    #[error("the evidence does not reach the interval yet")]
    Pending,
    /// No calibration covers any of it, and none will.
    #[error("no calibration for the interval: {0:?}")]
    Missing(Missing),
    /// Calibrations cover parts of it, and none covers all of it.
    #[error("no single calibration covers the whole interval")]
    NotValid,
    /// The result does not fit.
    #[error("the result does not fit")]
    Overflow,
}

/// The nanoseconds that both `[low, high]` and the span hold, if any.
fn touches(low: i128, high: i128, first: i128, last: i128) -> bool {
    low.max(first) <= high.min(last)
}

/// The last record before the one being checked.
#[derive(Clone, Copy)]
struct Before {
    held: NumberedRecord,
    /// The last nanosecond it states.
    end: u64,
}

/// What the checked records say of the realtime epoch.
#[derive(Clone, Copy, Default)]
struct Epochs {
    /// The epoch of the last segment; 0 before any.
    last: u64,
    /// Whether a gap came after it.
    gap: bool,
}

impl Epochs {
    /// Takes the next record; `false` if its epoch is impossible. `lost` says
    /// that a record right before it is lost, which may have been a gap.
    fn take(&mut self, record: &RealtimeRecord, lost: bool) -> bool {
        let epoch = match record {
            RealtimeRecord::Gap { .. } => {
                self.gap = true;
                return true;
            }
            RealtimeRecord::Segment(calibration) => calibration.to.epoch,
        };
        let possible = match self {
            Self { gap: true, .. } | Self { last: 0, .. } => epoch > self.last,
            _ if lost => epoch >= self.last,
            _ => epoch == self.last,
        };
        *self = Self {
            last: epoch,
            gap: false,
        };
        possible
    }
}

impl<'a> RealtimeEvidence<'a> {
    /// Checks a snapshot. It allocates nothing and reads each record once.
    ///
    /// The records must be a part of one history: numbers and times grow
    /// together, neighbours leave no hole, and what is lost has room for at
    /// least a nanosecond for each record. Evidence that contradicts itself is
    /// refused whole, so at most one segment can cover any time.
    ///
    /// A check cannot know what the driver did. These stay trusted: the offset,
    /// its uncertainty, the drift and the reference of a segment, that the
    /// driver wrote a gap wherever it proved nothing, and that a `covered_to`
    /// past the last record held is the one that came with the cursor.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`].
    pub fn new(snapshot: RealtimeSnapshot<'a>) -> Result<Self, EvidenceError> {
        if snapshot.version != REALTIME_EVIDENCE_VERSION {
            return Err(EvidenceError::Version {
                version: snapshot.version,
            });
        }
        let writes_nothing = matches!(
            snapshot.collection,
            Collection::Unsupported | Collection::NoDetector | Collection::Absent
        );
        if writes_nothing && snapshot.cursor != 0 {
            return Err(EvidenceError::Collection {
                cursor: snapshot.cursor,
                collection: snapshot.collection,
            });
        }
        let mut before: Option<Before> = None;
        let mut epochs = Epochs::default();
        for (index, held) in snapshot.records.iter().enumerate() {
            if !held.record.is_of(snapshot.instance) {
                return Err(EvidenceError::Record { index });
            }
            if held.sequence >= snapshot.cursor
                || before.is_some_and(|before| held.sequence < before.held.sequence)
            {
                return Err(EvidenceError::Order { index });
            }
            let (first, end) = held.record.span();
            if let Some(before) = before {
                // The same record delivered again.
                if before.held == *held {
                    continue;
                }
                if before.held.sequence == held.sequence || first <= before.end {
                    return Err(EvidenceError::Contradiction { index });
                }
            }
            let lost = lost_between(before.map(|before| before.held.sequence), held.sequence);
            let from = next_time(before.map(|before| before.end));
            // Only the first record of all may start later than it must.
            if (lost != 0 || before.is_some()) && !has_room(from, i128::from(first), lost) {
                return Err(EvidenceError::Spacing { index });
            }
            if !epochs.take(&held.record, lost != 0) {
                return Err(EvidenceError::Epoch { index });
            }
            before = Some(Before { held: *held, end });
        }
        let lost = lost_between(before.map(|before| before.held.sequence), snapshot.cursor);
        let from = next_time(before.map(|before| before.end));
        if next_time(Some(u64::MAX)) - from < lost {
            return Err(EvidenceError::Cursor {
                cursor: snapshot.cursor,
            });
        }
        if let Some(covered_to) = snapshot.covered_to
            && !has_room(from, next_time(Some(covered_to)), lost)
        {
            return Err(EvidenceError::CoveredTo { covered_to });
        }
        Ok(Self { snapshot })
    }

    /// Converts `interval` to Unix `CLOCK_REALTIME` through the one segment
    /// that covers all of it. `facts` are those of the interval's journal,
    /// from the trace page that delivered the record. It allocates nothing. Its
    /// time is linear in the records held: it reads each at most twice, for
    /// every interval that is asked for.
    ///
    /// # Errors
    ///
    /// Returns the first reason that holds, in the order that
    /// [`RealtimeUnavailable`] gives.
    pub fn resolve(
        &self,
        facts: &JournalFacts,
        interval: &SourceInterval,
    ) -> Result<RealtimeInterval, RealtimeUnavailable> {
        let SourceInterval { clock, low, high } = *interval;
        if low > high {
            return Err(RealtimeUnavailable::InvalidInterval);
        }
        self.bind(facts, clock)
            .map_err(RealtimeUnavailable::Unbound)?;
        if self.lost(low, high) {
            return Err(RealtimeUnavailable::ExportLost);
        }
        let covered_to = self
            .snapshot
            .covered_to
            .or_else(|| Some(self.snapshot.records.last()?.record.span().1));
        if covered_to.is_none_or(|covered_to| high > i128::from(covered_to)) {
            return Err(match self.snapshot.collection {
                Collection::Running => RealtimeUnavailable::Pending,
                Collection::Ended => RealtimeUnavailable::Missing(Missing::CollectionEnded),
                Collection::Closed => RealtimeUnavailable::Missing(Missing::CollectionClosed),
                Collection::Unsupported => RealtimeUnavailable::Missing(Missing::Unsupported),
                Collection::NoDetector => RealtimeUnavailable::Missing(Missing::NoDetector),
                Collection::Absent => RealtimeUnavailable::Missing(Missing::NoProducer),
            });
        }
        let (sequence, segment) = self.select(low, high)?;
        let calibration = Calibration {
            from: clock,
            ..segment
        };
        let bounds = calibration
            .convert(low, high)
            .and_then(|(low, high)| Some((i64::try_from(low).ok()?, i64::try_from(high).ok()?)));
        let Some((low, high)) = bounds else {
            return Err(RealtimeUnavailable::Overflow);
        };
        Ok(RealtimeInterval {
            low,
            high,
            calibration,
            sequence,
        })
    }

    /// Whether `clock` is the driver's own, by the driver's word.
    fn bind(&self, facts: &JournalFacts, clock: ClockKey) -> Result<(), Unbound> {
        let instance = self.snapshot.instance;
        if clock.observer.driver != instance || facts.observer.driver != instance {
            return Err(Unbound::Instance);
        }
        if clock.observer.journal != facts.observer.journal
            || clock.observer.journal == DRIVER_JOURNAL
        {
            return Err(Unbound::Journal);
        }
        let JournalTable::Live {
            provenance,
            namespace,
        } = facts.table
        else {
            return Err(Unbound::Unattested);
        };
        if provenance != ClockProvenance::HostMonotonic {
            return Err(Unbound::Provenance);
        }
        match namespace {
            WriterNamespace::Same => {}
            WriterNamespace::Different => return Err(Unbound::OtherNamespace),
            WriterNamespace::Unknown => return Err(Unbound::UnknownNamespace),
        }
        if clock.epoch != HostMonotonicClock::EPOCH {
            return Err(Unbound::Epoch);
        }
        Ok(())
    }

    /// Whether a number below the cursor that is not held can state a part of
    /// `[low, high]`.
    fn lost(&self, low: i128, high: i128) -> bool {
        let mut before: Option<u64> = None;
        // The first nanosecond that the records so far do not state.
        let mut from = i128::MIN;
        for held in self.snapshot.records {
            let (first, end) = held.record.span();
            if lost_between(before, held.sequence) != 0
                && touches(low, high, from, i128::from(first) - 1)
            {
                return true;
            }
            before = Some(held.sequence);
            from = next_time(Some(end));
        }
        let to = self.snapshot.covered_to.map_or(i128::MAX, i128::from);
        lost_between(before, self.snapshot.cursor) != 0 && touches(low, high, from, to)
    }

    /// The one segment that covers `[low, high]`. The records do not overlap,
    /// so there is no second one.
    fn select(&self, low: i128, high: i128) -> Result<(u64, Calibration), RealtimeUnavailable> {
        let mut partly = false;
        let mut gap = None;
        for held in self.snapshot.records {
            let (first, last) = held.record.span();
            if !touches(low, high, i128::from(first), i128::from(last)) {
                continue;
            }
            match held.record {
                RealtimeRecord::Segment(calibration) if calibration.covers(low, high) => {
                    return Ok((held.sequence, calibration));
                }
                RealtimeRecord::Segment(_) => partly = true,
                RealtimeRecord::Gap { reason, .. } => gap = gap.or(Some(reason)),
            }
        }
        Err(match gap {
            _ if partly => RealtimeUnavailable::NotValid,
            Some(reason) => RealtimeUnavailable::Missing(Missing::Gap(reason)),
            None => RealtimeUnavailable::Missing(Missing::NotCollected),
        })
    }
}

/// How many numbers lie between record `before` and `next`: 0 for neighbours
/// and for the same number. The first record has number 0.
fn lost_between(before: Option<u64>, next: u64) -> i128 {
    let expected = before.map_or(0, |before| i128::from(before) + 1);
    (i128::from(next) - expected).max(0)
}

/// Whether the time from `from` up to right before `to` fits `lost` records:
/// a nanosecond at least for each, and no hole without one.
fn has_room(from: i128, to: i128, lost: i128) -> bool {
    let free = to - from;
    if lost == 0 { free == 0 } else { free >= lost }
}

/// The first nanosecond after `end`, or 0 before any record.
fn next_time(end: Option<u64>) -> i128 {
    end.map_or(0, |end| i128::from(end) + 1)
}

#[cfg(test)]
mod tests;
