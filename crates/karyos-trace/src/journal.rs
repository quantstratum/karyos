// SPDX-License-Identifier: Apache-2.0

//! A typed trace journal over the record journal (SPEC.md §7.3; design in
//! `quantstratum-docs: karyos/design/trace-records.md`): one observation point writes
//! [`TraceRecord`]s, one collector takes them back decoded, with the
//! journal's sequence gaps and loss snapshots passed through unchanged.
//! Attributing losses to traces is not done here.

use karyos_protocol::journal::{
    Append, JournalConsumer, JournalWriter, Losses, Stamp, Taken, record_journal,
};

use crate::error::TraceError;
use crate::record::{
    Metadata, ObservedTime, Point, PublicationId, PublishSampling, RECORD_WORDS, TraceIds,
    TraceRecord, decode_record_with_sampling, encode_publish_record_with_sampling, encode_record,
};

/// The observer that owns a trace journal: the observing driver instance,
/// which need not be the publication's, and the journal within it. Clock
/// domains and epochs and packet context in its records, gaps and loss
/// snapshots are scoped by this identity. Caller obligations: the journal
/// number is never reused within the driver instance, a clock and epoch
/// pair is never repurposed for a restarted or different clock, and a packet
/// token is never reassigned to a different packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObserverId {
    /// The observing driver's random 128-bit `driver_id`, two words.
    pub driver: [u64; 2],
    /// The journal within that driver.
    pub journal: u64,
}

/// Creates a trace journal of `capacity` records (a power of two) and
/// `drop_ranges` drop-range entries, owned by `observer`, whose collection
/// stamps all use `collection_clock` (control path). The observer identity
/// is immutable and readable from both ends.
///
/// # Errors
///
/// Returns [`TraceError::Journal`] for an invalid configuration.
pub fn trace_journal(
    capacity: usize,
    drop_ranges: usize,
    observer: ObserverId,
    collection_clock: u64,
) -> Result<(TraceWriter, TraceCollector), TraceError> {
    let (writer, consumer) = record_journal(capacity, RECORD_WORDS, drop_ranges)?;
    Ok((
        TraceWriter {
            writer,
            observer,
            collection_clock,
            last_epoch: None,
            client: None,
        },
        TraceCollector { consumer, observer },
    ))
}

/// A trace writer over a journal created elsewhere: a journal the driver
/// created and drains into its trace mirror (`quantstratum-docs:
/// karyos/design/trace-journal-region.md`), whose writer the client took
/// from the driver, in process or from a journal region. Nothing changes on
/// the data path: `record` appends with the same protocol over other
/// memory.
///
/// # Errors
///
/// Returns [`TraceError::Journal`] with `PayloadLength` when the journal's
/// records are not [`RECORD_WORDS`] words.
pub fn trace_writer(
    writer: JournalWriter,
    observer: ObserverId,
    collection_clock: u64,
) -> Result<TraceWriter, TraceError> {
    if writer.payload_words() != RECORD_WORDS {
        return Err(TraceError::Journal(
            karyos_protocol::journal::JournalError::PayloadLength {
                length: writer.payload_words(),
                expected: RECORD_WORDS,
            },
        ));
    }
    Ok(TraceWriter {
        writer,
        observer,
        collection_clock,
        last_epoch: None,
        client: None,
    })
}

/// The journal's only writer: one observation point.
#[derive(Debug)]
pub struct TraceWriter {
    writer: JournalWriter,
    observer: ObserverId,
    collection_clock: u64,
    last_epoch: Option<u64>,
    client: Option<u64>,
}

impl TraceWriter {
    /// The observer that owns the journal.
    #[must_use]
    pub fn observer(&self) -> ObserverId {
        self.observer
    }

    /// The writer of a journal the driver created for `client`, so the
    /// client's [`ApplicationPoint`]s can record into it
    /// (`quantstratum-docs: karyos/design/trace-records.md`, "Point names").
    #[must_use]
    pub fn for_client(mut self, client: u64) -> Self {
        self.client = Some(client);
        self
    }

    /// The client whose journal this is, if given.
    #[must_use]
    pub fn client(&self) -> Option<u64> {
        self.client
    }

    /// Encodes and appends `record`. `collected` is this writer's own
    /// monotonic collection time, not the record's observation time: a late
    /// hardware stamp has an old observation time and a current collection
    /// stamp. The same stamp is encoded in the record (words 22 to 24) and
    /// passed to the journal, so the two cannot disagree; with one collection
    /// clock and epochs that never go back, sequence order is collection
    /// order.
    ///
    /// # Errors
    ///
    /// Returns the record's validation errors and
    /// [`TraceError::CollectionClock`] (another clock, or an epoch below the
    /// last accepted one) before the journal assigns a sequence, and
    /// [`TraceError::Journal`] for journal refusals (`StampRegression`,
    /// `Exhausted`, `Closed`).
    pub fn record(&mut self, record: &TraceRecord, collected: Stamp) -> Result<Append, TraceError> {
        if collected.clock != self.collection_clock
            || self.last_epoch.is_some_and(|epoch| collected.epoch < epoch)
        {
            return Err(TraceError::CollectionClock);
        }
        let words = encode_record(record, collected)?;
        let appended = self.writer.append(&words, collected)?;
        self.last_epoch = Some(collected.epoch);
        Ok(appended)
    }

    /// Encodes and appends a layout version 5 [`Point::Publish`] record with
    /// its publisher-declared [`PublishSampling`] evidence intact.
    ///
    /// Default writers continue to call [`TraceWriter::record`]. Invalid
    /// records, invalid declarations, or a collection stamp that violates the
    /// journal's collection clock or epoch are refused before the journal
    /// assigns a sequence.
    ///
    /// Unstable instrumentation: the preconditions of
    /// [`TraceAgent::new_with_sampling_evidence`](crate::TraceAgent::new_with_sampling_evidence)
    /// apply.
    ///
    /// # Errors
    ///
    /// Returns [`TraceError::CollectionClock`] for another clock or an epoch
    /// below the last accepted one, the validation errors of
    /// [`encode_publish_record_with_sampling`] before a sequence is assigned,
    /// and [`TraceError::Journal`] for journal refusals (`StampRegression`,
    /// `Exhausted`, `Closed`).
    pub fn record_publish_with_sampling(
        &mut self,
        record: &TraceRecord,
        sampling: PublishSampling,
        collected: Stamp,
    ) -> Result<Append, TraceError> {
        if collected.clock != self.collection_clock
            || self.last_epoch.is_some_and(|epoch| collected.epoch < epoch)
        {
            return Err(TraceError::CollectionClock);
        }
        let words = encode_publish_record_with_sampling(record, sampling, collected)?;
        let appended = self.writer.append(&words, collected)?;
        self.last_epoch = Some(collected.epoch);
        Ok(appended)
    }

    /// Closes the journal; the collector can still drain it.
    pub fn close(&mut self) {
        self.writer.close();
    }
}

/// What [`TraceCollector::take`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a record is taken by value on the collector's path; boxing it would allocate per record"
)]
pub enum Collected {
    /// A decoded record.
    Record {
        /// Its journal sequence.
        sequence: u64,
        /// Sequences `[from, to)` before it that were never stored, if any.
        gap: Option<(u64, u64)>,
        /// The observation.
        record: TraceRecord,
        /// The writer's collection stamp.
        collected: Stamp,
    },
    /// A stored record that failed to decode; it is skipped, never trusted.
    Corrupt {
        /// Its journal sequence.
        sequence: u64,
        /// Sequences before it that were never stored, if any.
        gap: Option<(u64, u64)>,
        /// Why it was rejected.
        error: TraceError,
    },
    /// No record is waiting; the journal is open.
    Empty,
    /// The journal is closed and drained.
    Closed,
}

/// What [`SamplingTraceCollector::take`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a record is taken by value on the collector's path; boxing it would allocate per record"
)]
pub enum CollectedWithSampling {
    /// A decoded record, its optional layout version 5 [`PublishSampling`]
    /// declaration, and the exact raw journal words as stored.
    Record {
        /// Its journal sequence.
        sequence: u64,
        /// Sequences `[from, to)` before it that were never stored, if any.
        gap: Option<(u64, u64)>,
        /// The observation.
        record: TraceRecord,
        /// The publisher-declared sampling evidence: `Some` for valid layout
        /// version 5 [`Point::Publish`] records and `None` for layout versions
        /// 1 to 4.
        sampling: Option<PublishSampling>,
        /// The writer's collection stamp.
        collected: Stamp,
        /// The exact `[u64; RECORD_WORDS]` payload read from the journal,
        /// intact for lossless copying without re-encoding.
        words: [u64; RECORD_WORDS],
    },
    /// A stored record that failed to decode; it is skipped, never trusted.
    Corrupt {
        /// Its journal sequence.
        sequence: u64,
        /// Sequences before it that were never stored, if any.
        gap: Option<(u64, u64)>,
        /// Why it was rejected.
        error: TraceError,
    },
    /// No record is waiting; the journal is open.
    Empty,
    /// The journal is closed and drained.
    Closed,
}

fn take_with_sampling(consumer: &mut JournalConsumer) -> CollectedWithSampling {
    match consumer.take() {
        Taken::Record(taken) => {
            let mut words = [0u64; RECORD_WORDS];
            for (word, value) in words.iter_mut().zip(taken.payload) {
                *word = *value;
            }
            match decode_record_with_sampling(&words) {
                Ok((record, sampling, collected)) => CollectedWithSampling::Record {
                    sequence: taken.sequence,
                    gap: taken.gap,
                    record,
                    sampling,
                    collected,
                    words,
                },
                Err(error) => CollectedWithSampling::Corrupt {
                    sequence: taken.sequence,
                    gap: taken.gap,
                    error,
                },
            }
        }
        Taken::Empty => CollectedWithSampling::Empty,
        Taken::Closed => CollectedWithSampling::Closed,
    }
}

/// The journal's only collector.
#[derive(Debug)]
pub struct TraceCollector {
    consumer: JournalConsumer,
    observer: ObserverId,
}

impl TraceCollector {
    /// The observer that owns the journal; it scopes the clocks and packet
    /// identities of every record taken here.
    #[must_use]
    pub fn observer(&self) -> ObserverId {
        self.observer
    }

    /// Consumes this collector and returns an opt-in sampling-aware collector
    /// over the same private single journal consumer.
    ///
    /// Only the returned [`SamplingTraceCollector`] can take records from the
    /// journal thereafter; the observer identity, unread cursor position,
    /// pending gap state, loss accounting and closed state are preserved
    /// unchanged.
    #[must_use]
    pub fn into_sampling_collector(self) -> SamplingTraceCollector {
        SamplingTraceCollector {
            consumer: self.consumer,
            observer: self.observer,
        }
    }

    /// Takes and decodes the oldest record. [`Collected`] does not carry the
    /// [`ObserverId`]: whoever exports it keeps [`TraceCollector::observer`]
    /// alongside, since the record's clocks and packet context are scoped by
    /// it.
    ///
    /// A valid layout version 5 [`Point::Publish`] record is validated in full
    /// and intentionally projected to an ordinary [`Point::Publish`]
    /// [`TraceRecord`], omitting its [`PublishSampling`] declaration. Convert
    /// the collector with [`TraceCollector::into_sampling_collector`] to retain
    /// layout version 5 declarations and the intact raw journal words.
    #[must_use]
    pub fn take(&mut self) -> Collected {
        match take_with_sampling(&mut self.consumer) {
            CollectedWithSampling::Record {
                sequence,
                gap,
                record,
                collected,
                ..
            } => Collected::Record {
                sequence,
                gap,
                record,
                collected,
            },
            CollectedWithSampling::Corrupt {
                sequence,
                gap,
                error,
            } => Collected::Corrupt {
                sequence,
                gap,
                error,
            },
            CollectedWithSampling::Empty => Collected::Empty,
            CollectedWithSampling::Closed => Collected::Closed,
        }
    }

    /// The journal's loss snapshot, unchanged: horizon, stored count, drop
    /// ranges, watermark and unstable entries. It reports storage loss only;
    /// which traces a loss affects is decided elsewhere. Like
    /// [`TraceCollector::take`], the snapshot omits the [`ObserverId`] that
    /// scopes its clocks: exporters keep it alongside.
    #[must_use]
    pub fn losses(&mut self) -> Losses<'_> {
        self.consumer.losses()
    }
}

/// An opt-in, sampling-aware collector over the journal's private single
/// consumer, created by consuming a [`TraceCollector`] with
/// [`TraceCollector::into_sampling_collector`].
///
/// Unlike [`TraceCollector::take`], [`SamplingTraceCollector::take`] preserves
/// layout version 5 [`PublishSampling`] declarations and the intact raw journal
/// words for lossless copying. This reader is unstable instrumentation with
/// no compatibility promise, separate from the supported [`JournalSource`](crate::JournalSource) and
/// [`TraceReport`](crate::TraceReport) API.
#[derive(Debug)]
pub struct SamplingTraceCollector {
    consumer: JournalConsumer,
    observer: ObserverId,
}

impl SamplingTraceCollector {
    /// The observer that owns the journal; it scopes the clocks and packet
    /// identities of every record taken here.
    #[must_use]
    pub fn observer(&self) -> ObserverId {
        self.observer
    }

    /// Takes and decodes the oldest record, preserving any layout version 5
    /// [`PublishSampling`] declaration and the exact raw journal words.
    ///
    /// Layout versions 1 to 4 yield `sampling: None`. Layout version 5 records
    /// must carry a valid [`Point::Publish`] declaration or are returned as
    /// [`CollectedWithSampling::Corrupt`] without downgrading. As with
    /// [`TraceCollector::take`], keep [`SamplingTraceCollector::observer`]
    /// alongside when exporting records.
    #[must_use]
    pub fn take(&mut self) -> CollectedWithSampling {
        take_with_sampling(&mut self.consumer)
    }

    /// The journal's loss snapshot, unchanged: horizon, stored count, drop
    /// ranges, watermark and unstable entries. It reports storage loss only;
    /// which traces a loss affects is decided elsewhere. Like
    /// [`SamplingTraceCollector::take`], the snapshot omits the [`ObserverId`]
    /// that scopes its clocks: exporters keep it alongside.
    #[must_use]
    pub fn losses(&mut self) -> Losses<'_> {
        self.consumer.losses()
    }
}

/// An application's named trace point (R-CORE-1, `quantstratum-docs:
/// karyos/design/trace-records.md`, "Point names"): the id the driver
/// assigned when `client` registered it. It records only into that
/// client's journals, the client the export names it under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApplicationPoint {
    id: u16,
    client: u64,
}

/// What an application observation is about: the frame and message it
/// joins, and when it was observed. Words 1 to 15 of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApplicationContext {
    /// The publication.
    pub publication: PublicationId,
    /// Lane, 0..=[`MAX_LANE`](crate::record::MAX_LANE).
    pub lane: u8,
    /// Frame position in its lane.
    pub position: u64,
    /// Trace identity of the message, zero where it carries none.
    pub ids: TraceIds,
    /// When it was observed.
    pub observed: ObservedTime,
}

impl ApplicationPoint {
    /// The point `id` that the driver assigned to `client`.
    ///
    /// # Errors
    ///
    /// [`TraceError::PointId`] for id 0.
    pub const fn new(id: u16, client: u64) -> Result<Self, TraceError> {
        if id == 0 {
            return Err(TraceError::PointId);
        }
        Ok(Self { id, client })
    }

    /// The point id.
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// The client that registered it.
    #[must_use]
    pub const fn client(&self) -> u64 {
        self.client
    }

    /// Records one observation of this point into `writer`'s journal, as
    /// [`TraceWriter::record`] does: one append, no allocation, no call
    /// into the driver.
    ///
    /// # Errors
    ///
    /// [`TraceError::ForeignPoint`] when `writer` is not a journal of this
    /// point's client, before a sequence is taken, and the errors of
    /// [`TraceWriter::record`].
    pub fn observe(
        &self,
        writer: &mut TraceWriter,
        context: &ApplicationContext,
        metadata: Metadata,
        collected: Stamp,
    ) -> Result<Append, TraceError> {
        if writer.client != Some(self.client) {
            return Err(TraceError::ForeignPoint);
        }
        let record = TraceRecord {
            point: Point::Application {
                id: self.id,
                metadata,
            },
            publication: context.publication,
            lane: context.lane,
            position: context.position,
            ids: context.ids,
            observed: context.observed,
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        };
        writer.record(&record, collected)
    }
}

#[cfg(test)]
mod tests {
    use karyos_protocol::journal::{DropRange, record_journal};

    use super::*;
    use crate::record::{ObservedTime, Point, PublicationId, TraceIds, Value, decode_record};

    const OBSERVER: ObserverId = ObserverId {
        driver: [3, 4],
        journal: 1,
    };

    fn record(position: u64, time: u64) -> TraceRecord {
        TraceRecord {
            point: Point::Publish,
            publication: PublicationId {
                driver: [1, 2],
                registration: 5,
                stream_id: 10,
                session_id: -3,
                incarnation: 1,
            },
            lane: 0,
            position,
            ids: TraceIds {
                trace_id: [7, 8],
                span_id: 1,
                parent_span_id: 0,
                message_id: position,
            },
            observed: ObservedTime {
                time,
                clock: 1,
                epoch: 0,
                uncertainty: 0,
            },
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        }
    }

    fn stamp(time: u64) -> Stamp {
        Stamp {
            time,
            clock: 1,
            epoch: 0,
        }
    }

    #[test]
    fn records_round_trip_with_the_observer() {
        let (mut writer, mut collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        assert_eq!(writer.observer(), OBSERVER);
        assert_eq!(collector.observer(), OBSERVER);
        let sent = record(64, 100);
        assert_eq!(
            writer.record(&sent, stamp(100)),
            Ok(Append::Stored { sequence: 0 })
        );
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 0,
                gap: None,
                record: sent,
                collected: stamp(100),
            }
        );
        assert_eq!(collector.take(), Collected::Empty);
        writer.close();
        assert_eq!(collector.take(), Collected::Closed);
    }

    /// A late hardware stamp: an old observation time with a current
    /// collection stamp is accepted; a collection-stamp regression is not.
    #[test]
    fn collection_time_is_separate_from_observation_time() {
        let (mut writer, _collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        writer.record(&record(0, 500), stamp(500)).unwrap();
        let mut late = record(32, 100);
        late.point = Point::HardwareTx;
        late.packet = Some(crate::record::PacketId {
            packet: 1,
            path: 0,
            attempt: 0,
        });
        assert!(writer.record(&late, stamp(600)).is_ok());
        assert_eq!(
            writer.record(&record(64, 700), stamp(599)),
            Err(TraceError::Journal(
                karyos_protocol::journal::JournalError::StampRegression
            ))
        );
    }

    /// Collection stamps follow one declared clock, and epochs never go
    /// back, so sequence order is collection order.
    #[test]
    fn the_collection_clock_is_enforced() {
        let (mut writer, mut collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        let other = Stamp {
            time: 0,
            clock: 2,
            epoch: 0,
        };
        assert_eq!(
            writer.record(&record(0, 0), other),
            Err(TraceError::CollectionClock)
        );
        let epoch = |epoch, time| Stamp {
            time,
            clock: 1,
            epoch,
        };
        writer.record(&record(0, 0), epoch(3, 50)).unwrap();
        assert_eq!(
            writer.record(&record(32, 0), epoch(2, 60)),
            Err(TraceError::CollectionClock)
        );
        // A later epoch may restart its time.
        writer.record(&record(64, 0), epoch(4, 0)).unwrap();
        assert_eq!(collector.losses().attempted, 2);
        assert!(matches!(
            collector.take(),
            Collected::Record { collected, .. } if collected == epoch(3, 50)
        ));
    }

    /// A trace writer over a journal created elsewhere (a driver's) appends
    /// as one from `trace_journal`; a journal of another record length is
    /// refused.
    #[test]
    fn a_trace_writer_runs_over_a_journal_created_elsewhere() {
        let (raw, consumer) = record_journal(4, RECORD_WORDS, 2).unwrap();
        let mut writer = trace_writer(raw, OBSERVER, 1).unwrap();
        let mut collector = TraceCollector {
            consumer,
            observer: OBSERVER,
        };
        writer.record(&record(0, 5), stamp(5)).unwrap();
        assert!(matches!(
            collector.take(),
            Collected::Record { sequence: 0, record: got, .. } if got == record(0, 5)
        ));
        let (short, _) = record_journal(4, RECORD_WORDS - 1, 2).unwrap();
        assert!(matches!(
            trace_writer(short, OBSERVER, 1),
            Err(TraceError::Journal(
                karyos_protocol::journal::JournalError::PayloadLength { .. }
            ))
        ));
    }

    #[test]
    fn an_invalid_record_is_refused_before_a_sequence_is_assigned() {
        let (mut writer, mut collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        let mut bad = record(0, 0);
        bad.lane = 9;
        assert_eq!(
            writer.record(&bad, stamp(0)),
            Err(TraceError::Lane { lane: 9 })
        );
        assert_eq!(collector.losses().attempted, 0);
    }

    fn context(position: u64) -> ApplicationContext {
        let sample = record(position, 40);
        ApplicationContext {
            publication: sample.publication,
            lane: sample.lane,
            position,
            ids: sample.ids,
            observed: sample.observed,
        }
    }

    /// An application point records into its client's journal as a
    /// version 4 record the collector decodes back.
    #[test]
    fn an_application_point_records_into_its_clients_journal() {
        let (writer, mut collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        let mut writer = writer.for_client(12);
        assert_eq!(writer.client(), Some(12));
        let point = ApplicationPoint::new(3, 12).unwrap();
        let metadata = Metadata::new(&[Value::U64(5), Value::Tag(*b"risk\0\0\0\0")]).unwrap();
        assert_eq!(
            point.observe(&mut writer, &context(64), metadata, stamp(41)),
            Ok(Append::Stored { sequence: 0 })
        );
        let Collected::Record { record: got, .. } = collector.take() else {
            panic!("expected a record");
        };
        assert_eq!(got.point, Point::Application { id: 3, metadata });
        assert_eq!((got.position, got.ids), (64, context(64).ids));
        assert_eq!(ApplicationPoint::new(0, 12), Err(TraceError::PointId));
    }

    /// R-CORE-1 (karyos#722): a dropped application record is a journal
    /// record like any other: its sequence is taken and counted in the
    /// journal's drop range and loss counters, never reused, and the
    /// collector reports the gap before the next record.
    #[test]
    fn a_dropped_application_record_is_counted_and_its_sequence_not_reused() {
        let (writer, mut collector) = trace_journal(2, 2, OBSERVER, 1).unwrap();
        let mut writer = writer.for_client(5);
        let point = ApplicationPoint::new(9, 5).unwrap();
        let metadata = Metadata::new(&[Value::U64(1)]).unwrap();
        let mut observe =
            |position, time| point.observe(&mut writer, &context(position), metadata, stamp(time));
        assert_eq!(observe(0, 1), Ok(Append::Stored { sequence: 0 }));
        assert_eq!(observe(32, 2), Ok(Append::Stored { sequence: 1 }));
        // The ring holds two: the third is dropped, with its sequence.
        assert_eq!(observe(64, 3), Ok(Append::Dropped { sequence: 2 }));
        let losses = collector.losses();
        assert_eq!((losses.attempted, losses.stored), (3, 2));
        assert_eq!(
            losses
                .ranges
                .iter()
                .map(|range| (range.first, range.last))
                .collect::<Vec<_>>(),
            vec![(2, 2)]
        );
        // Drained, the journal takes the next record under a new sequence.
        for expected in [0, 1] {
            assert!(matches!(
                collector.take(),
                Collected::Record { sequence, gap: None, .. } if sequence == expected
            ));
        }
        assert_eq!(observe(96, 4), Ok(Append::Stored { sequence: 3 }));
        let Collected::Record {
            sequence,
            gap,
            record,
            ..
        } = collector.take()
        else {
            panic!("expected a record");
        };
        assert_eq!((sequence, gap), (3, Some((2, 3))));
        assert!(record.point.is_application());
    }

    /// A point records only into a journal of its own client: another
    /// client's writer, or one whose client is not known, is refused before
    /// a sequence is taken.
    #[test]
    fn a_point_of_another_client_is_refused_before_a_sequence() {
        let point = ApplicationPoint::new(1, 7).unwrap();
        for client in [None, Some(8)] {
            let (writer, mut collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
            let mut writer = match client {
                Some(client) => writer.for_client(client),
                None => writer,
            };
            assert_eq!(
                point.observe(&mut writer, &context(0), Metadata::NONE, stamp(1)),
                Err(TraceError::ForeignPoint)
            );
            assert_eq!(collector.losses().attempted, 0);
            assert_eq!(collector.take(), Collected::Empty);
        }
    }

    /// Stored 0, dropped 1 and 2, malformed stored 3, valid 4: the corrupt
    /// record carries the gap `[1, 3)`, the next valid one has none, and
    /// the corruption leaves the storage accounting alone.
    #[test]
    fn a_corrupt_record_carries_the_gap_before_it() {
        let (mut raw, consumer) = record_journal(1, RECORD_WORDS, 2).unwrap();
        let mut collector = TraceCollector {
            consumer,
            observer: OBSERVER,
        };
        let valid = |position| encode_record(&record(position, 0), stamp(position)).unwrap();
        raw.append(&valid(0), stamp(0)).unwrap();
        raw.append(&valid(1), stamp(1)).unwrap();
        raw.append(&valid(2), stamp(2)).unwrap();
        assert!(matches!(
            collector.take(),
            Collected::Record {
                sequence: 0,
                gap: None,
                ..
            }
        ));
        let mut malformed = valid(3);
        malformed[0] = 0;
        raw.append(&malformed, stamp(3)).unwrap();
        assert_eq!(
            collector.take(),
            Collected::Corrupt {
                sequence: 3,
                gap: Some((1, 3)),
                error: TraceError::Version { version: 0 },
            }
        );
        raw.append(&valid(4), stamp(4)).unwrap();
        assert!(matches!(
            collector.take(),
            Collected::Record {
                sequence: 4,
                gap: None,
                ..
            }
        ));
        let losses = collector.losses();
        assert_eq!((losses.attempted, losses.stored), (5, 3));
        assert_eq!(
            losses.ranges,
            &[DropRange {
                first: 1,
                last: 2,
                first_time: 1,
                last_time: 2,
                clock: 1,
                epoch: 0,
            }]
        );
    }

    #[test]
    fn exact_publish_sampling_append_keeps_declaration_and_refuses_before_sequence() {
        use core::num::NonZeroU32;

        use crate::record::{SamplingClass, decode_record_with_sampling};
        use crate::sampling::Sampling;

        let (raw, mut consumer) = record_journal(4, RECORD_WORDS, 2).unwrap();
        let mut writer = trace_writer(raw, OBSERVER, 1).unwrap();

        let root_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(8).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let child_decl = PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();

        // Contradictory declaration (root=false with RootSelected) is refused
        // before a sequence is allocated.
        let invalid_root = record(0, 10);
        assert_eq!(
            writer.record_publish_with_sampling(&invalid_root, root_decl, stamp(10)),
            Err(TraceError::SamplingPolicy)
        );
        // Nonzero parent_span_id with RootSelected is refused before sequence.
        let mut bad_parent = record(0, 10);
        bad_parent.root = true;
        bad_parent.ids.parent_span_id = 99;
        assert_eq!(
            writer.record_publish_with_sampling(&bad_parent, root_decl, stamp(10)),
            Err(TraceError::SamplingPolicy)
        );
        // Non-Publish point is refused before sequence.
        let mut wrong_point = record(0, 10);
        wrong_point.point = Point::SenderPickup;
        assert_eq!(
            writer.record_publish_with_sampling(&wrong_point, child_decl, stamp(10)),
            Err(TraceError::Version { version: 5 })
        );
        // Wrong collection clock is refused before sequence.
        let mut valid_root = record(64, 20);
        valid_root.root = true;
        valid_root.ids.parent_span_id = 0;
        let bad_clock = Stamp {
            time: 20,
            clock: 2,
            epoch: 0,
        };
        assert_eq!(
            writer.record_publish_with_sampling(&valid_root, root_decl, bad_clock),
            Err(TraceError::CollectionClock)
        );
        assert_eq!(consumer.losses().attempted, 0);

        // Valid append takes sequence 0 and preserves exact v5 words.
        assert_eq!(
            writer.record_publish_with_sampling(&valid_root, root_decl, stamp(20)),
            Ok(Append::Stored { sequence: 0 })
        );
        let Taken::Record(taken) = consumer.take() else {
            panic!("expected stored v5 record");
        };
        let words: [u64; RECORD_WORDS] = taken.payload.try_into().unwrap();
        assert_eq!(words[0] & 0xFF, 5);
        assert_eq!(
            decode_record_with_sampling(&words),
            Ok((valid_root, Some(root_decl), stamp(20)))
        );
        assert_eq!(decode_record(&words), Ok((valid_root, stamp(20))));
    }

    #[test]
    fn a_malformed_version_5_record_in_the_journal_surfaces_as_corrupt() {
        use core::num::NonZeroU32;

        use crate::record::SamplingClass;
        use crate::sampling::Sampling;

        let (mut raw, consumer) = record_journal(4, RECORD_WORDS, 2).unwrap();
        let mut collector = TraceCollector {
            consumer,
            observer: OBSERVER,
        };
        let mut valid_root = record(64, 20);
        valid_root.root = true;
        valid_root.ids.parent_span_id = 0;
        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(4).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let mut malformed =
            encode_publish_record_with_sampling(&valid_root, decl, stamp(20)).unwrap();
        // Flip word 10 (parent_span_id) nonzero on a RootSelected record:
        // must be refused whole as Corrupt, never projected as undeclared Publish.
        malformed[10] = 77;
        raw.append(&malformed, stamp(20)).unwrap();
        assert_eq!(
            collector.take(),
            Collected::Corrupt {
                sequence: 0,
                gap: None,
                error: TraceError::SamplingPolicy,
            }
        );
    }

    #[test]
    fn mixed_v3_v4_v5_and_corrupt_v5_after_drop_recover_through_collector() {
        use core::num::NonZeroU32;

        use crate::record::{SamplingClass, SubscriberId};
        use crate::sampling::Sampling;

        let stamp_epoch = |time, epoch| Stamp {
            time,
            clock: 1,
            epoch,
        };

        let (writer, mut collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        let mut writer = writer.for_client(7);
        assert_eq!(collector.observer(), OBSERVER);

        let root_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(8).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let child_decl = PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();
        let app_point = ApplicationPoint::new(3, 7).unwrap();
        let app_meta = Metadata::new(&[Value::U64(42), Value::Tag(*b"fill\0\0\0\0")]).unwrap();

        // 1. Interleaved positive v3, v5, v4 and v3 SubscriberPoll fill all 4 slots.
        let v3_publish = record(0, 10);

        let mut v5_root = record(64, 20);
        v5_root.root = true;
        v5_root.ids.parent_span_id = 0;

        let app_ctx = context(128);
        let expected_v4 = TraceRecord {
            point: Point::Application {
                id: 3,
                metadata: app_meta,
            },
            publication: app_ctx.publication,
            lane: app_ctx.lane,
            position: app_ctx.position,
            ids: app_ctx.ids,
            observed: app_ctx.observed,
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        };

        let mut v3_poll = record(192, 40);
        v3_poll.point = Point::SubscriberPoll;
        v3_poll.subscriber = Some(SubscriberId {
            driver: [1, 2],
            registration: 9,
            incarnation: 2,
        });

        assert_eq!(
            writer.record(&v3_publish, stamp(10)),
            Ok(Append::Stored { sequence: 0 })
        );
        assert_eq!(
            writer.record_publish_with_sampling(&v5_root, root_decl, stamp(20)),
            Ok(Append::Stored { sequence: 1 })
        );
        assert_eq!(
            app_point.observe(&mut writer, &app_ctx, app_meta, stamp(30)),
            Ok(Append::Stored { sequence: 2 })
        );
        assert_eq!(
            writer.record(&v3_poll, stamp(40)),
            Ok(Append::Stored { sequence: 3 })
        );

        // 2. While full, sequences 4 (v5) and 5 (v4) drop under clock 1, epoch 0.
        let mut v5_dropped = record(256, 50);
        v5_dropped.ids.parent_span_id = 11;
        assert_eq!(
            writer.record_publish_with_sampling(&v5_dropped, child_decl, stamp(50)),
            Ok(Append::Dropped { sequence: 4 })
        );
        let dropped_app_ctx = context(320);
        assert_eq!(
            app_point.observe(&mut writer, &dropped_app_ctx, app_meta, stamp(60)),
            Ok(Append::Dropped { sequence: 5 })
        );

        // 3. Drain initial interleaved positive records through TraceCollector::take().
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 0,
                gap: None,
                record: v3_publish,
                collected: stamp(10),
            }
        );
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 1,
                gap: None,
                record: v5_root,
                collected: stamp(20),
            }
        );
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 2,
                gap: None,
                record: expected_v4,
                collected: stamp(30),
            }
        );
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 3,
                gap: None,
                record: v3_poll,
                collected: stamp(40),
            }
        );

        // 4. Inject a malformed v5 record after the drop gap: it must surface as
        // Collected::Corrupt carrying the exact [4, 6) gap and SamplingPolicy error.
        let mut malformed_v5 =
            encode_publish_record_with_sampling(&v5_root, root_decl, stamp(70)).unwrap();
        malformed_v5[10] = 77;
        assert_eq!(
            writer.writer.append(&malformed_v5, stamp(70)),
            Ok(Append::Stored { sequence: 6 })
        );
        assert_eq!(
            collector.take(),
            Collected::Corrupt {
                sequence: 6,
                gap: Some((4, 6)),
                error: TraceError::SamplingPolicy,
            }
        );

        // 5. Later positive v5, v4 and v3 records recover cleanly under an
        // advanced collection epoch with no spurious gap.
        let mut v5_recovery = record(384, 80);
        v5_recovery.root = false;
        v5_recovery.ids.parent_span_id = 0;

        let recovery_app_ctx = context(448);
        let expected_v4_recovery = TraceRecord {
            point: Point::Application {
                id: 3,
                metadata: app_meta,
            },
            publication: recovery_app_ctx.publication,
            lane: recovery_app_ctx.lane,
            position: recovery_app_ctx.position,
            ids: recovery_app_ctx.ids,
            observed: recovery_app_ctx.observed,
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        };

        let v3_recovery = record(512, 100);

        assert_eq!(
            writer.record_publish_with_sampling(&v5_recovery, child_decl, stamp_epoch(80, 1)),
            Ok(Append::Stored { sequence: 7 })
        );
        assert_eq!(
            app_point.observe(&mut writer, &recovery_app_ctx, app_meta, stamp_epoch(90, 1)),
            Ok(Append::Stored { sequence: 8 })
        );
        assert_eq!(
            writer.record(&v3_recovery, stamp_epoch(100, 1)),
            Ok(Append::Stored { sequence: 9 })
        );

        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 7,
                gap: None,
                record: v5_recovery,
                collected: stamp_epoch(80, 1),
            }
        );
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 8,
                gap: None,
                record: expected_v4_recovery,
                collected: stamp_epoch(90, 1),
            }
        );
        assert_eq!(
            collector.take(),
            Collected::Record {
                sequence: 9,
                gap: None,
                record: v3_recovery,
                collected: stamp_epoch(100, 1),
            }
        );
        assert_eq!(collector.take(), Collected::Empty);

        writer.close();
        assert_eq!(collector.take(), Collected::Closed);

        // 6. Verify exact loss counts, drop range, clock and epoch attribution.
        let losses = collector.losses();
        assert_eq!((losses.attempted, losses.stored), (10, 8));
        assert_eq!(
            losses.ranges,
            &[DropRange {
                first: 4,
                last: 5,
                first_time: 50,
                last_time: 60,
                clock: 1,
                epoch: 0,
            }]
        );
    }

    #[test]
    fn legacy_v1_to_v4_records_match_legacy_collector_with_no_declaration_and_exact_words() {
        use crate::record::{
            PacketId, RECORD_VERSION, RECORD_VERSION_1, RECORD_VERSION_2, RECORD_VERSION_4,
            SubscriberId,
        };

        let (mut raw_legacy, legacy_consumer) = record_journal(8, RECORD_WORDS, 2).unwrap();
        let mut legacy = TraceCollector {
            consumer: legacy_consumer,
            observer: OBSERVER,
        };
        let (mut raw_sampling, sampling_consumer) = record_journal(8, RECORD_WORDS, 2).unwrap();
        let mut sampling = TraceCollector {
            consumer: sampling_consumer,
            observer: OBSERVER,
        }
        .into_sampling_collector();

        assert_eq!(legacy.observer(), OBSERVER);
        assert_eq!(sampling.observer(), OBSERVER);

        let v1_rec = record(0, 10);
        let mut v1_words = encode_record(&v1_rec, stamp(10)).unwrap();
        v1_words[0] = (v1_words[0] & !0xFF) | u64::from(RECORD_VERSION_1);

        let mut v2_rec = record(32, 20);
        v2_rec.root = true;
        let mut v2_words = encode_record(&v2_rec, stamp(20)).unwrap();
        v2_words[0] = (v2_words[0] & !0xFF) | u64::from(RECORD_VERSION_2);

        let mut v3_poll = record(64, 30);
        v3_poll.point = Point::SubscriberPoll;
        v3_poll.subscriber = Some(SubscriberId {
            driver: [1, 2],
            registration: 9,
            incarnation: 2,
        });
        let v3_poll_words = encode_record(&v3_poll, stamp(30)).unwrap();
        assert_eq!(v3_poll_words[0] & 0xFF, u64::from(RECORD_VERSION));

        let mut v3_hw = record(96, 40);
        v3_hw.point = Point::HardwareTx;
        v3_hw.packet = Some(PacketId {
            packet: 7,
            path: 1,
            attempt: 0,
        });
        let v3_hw_words = encode_record(&v3_hw, stamp(40)).unwrap();

        let app_meta = Metadata::new(&[Value::U64(99), Value::Tag(*b"ordr\0\0\0\0")]).unwrap();
        let mut v4_app = record(128, 50);
        v4_app.point = Point::Application {
            id: 5,
            metadata: app_meta,
        };
        let v4_words = encode_record(&v4_app, stamp(50)).unwrap();
        assert_eq!(v4_words[0] & 0xFF, u64::from(RECORD_VERSION_4));

        let cases = [
            (0u64, v1_rec, stamp(10), v1_words),
            (1u64, v2_rec, stamp(20), v2_words),
            (2u64, v3_poll, stamp(30), v3_poll_words),
            (3u64, v3_hw, stamp(40), v3_hw_words),
            (4u64, v4_app, stamp(50), v4_words),
        ];

        for &(_, _, collected, words) in &cases {
            raw_legacy.append(&words, collected).unwrap();
            raw_sampling.append(&words, collected).unwrap();
        }

        for &(expected_seq, expected_rec, expected_stamp, expected_words) in &cases {
            assert_eq!(
                legacy.take(),
                Collected::Record {
                    sequence: expected_seq,
                    gap: None,
                    record: expected_rec,
                    collected: expected_stamp,
                }
            );
            assert_eq!(
                sampling.take(),
                CollectedWithSampling::Record {
                    sequence: expected_seq,
                    gap: None,
                    record: expected_rec,
                    sampling: None,
                    collected: expected_stamp,
                    words: expected_words,
                }
            );
        }

        assert_eq!(legacy.take(), Collected::Empty);
        assert_eq!(sampling.take(), CollectedWithSampling::Empty);
        raw_legacy.close();
        raw_sampling.close();
        assert_eq!(legacy.take(), Collected::Closed);
        assert_eq!(sampling.take(), CollectedWithSampling::Closed);
        assert_eq!(legacy.losses().attempted, sampling.losses().attempted);
        assert_eq!(legacy.losses().stored, sampling.losses().stored);
        assert_eq!(legacy.losses().ranges, sampling.losses().ranges);
    }

    #[test]
    fn mixed_v3_v4_v5_and_malformed_v5_differential_with_gaps_losses_and_recovery() {
        use core::num::NonZeroU32;

        use crate::record::{RECORD_VERSION_5, SamplingClass};
        use crate::sampling::Sampling;

        let stamp_epoch = |time, epoch| Stamp {
            time,
            clock: 1,
            epoch,
        };

        let (writer_a, mut legacy) = trace_journal(4, 4, OBSERVER, 1).unwrap();
        let mut writer_a = writer_a.for_client(7);
        let (writer_b, collector_b) = trace_journal(4, 4, OBSERVER, 1).unwrap();
        let mut writer_b = writer_b.for_client(7);
        let mut sampling = collector_b.into_sampling_collector();

        let root_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(8).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let child_all_decl =
            PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();
        let child_sampled_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(16).unwrap()),
            SamplingClass::ChildForced,
        )
        .unwrap();
        let app_point = ApplicationPoint::new(3, 7).unwrap();
        let app_meta = Metadata::new(&[Value::U64(42), Value::Tag(*b"fill\0\0\0\0")]).unwrap();

        // 1. Interleaved v3, v5 RootSelected, v4 Application, v5 ChildForced (with parent).
        let v3_publish = record(0, 10);
        let v3_words = encode_record(&v3_publish, stamp(10)).unwrap();

        let mut v5_root = record(64, 20);
        v5_root.root = true;
        v5_root.ids.parent_span_id = 0;
        let v5_root_words =
            encode_publish_record_with_sampling(&v5_root, root_decl, stamp(20)).unwrap();

        let app_ctx = context(128);
        let v4_app = TraceRecord {
            point: Point::Application {
                id: 3,
                metadata: app_meta,
            },
            publication: app_ctx.publication,
            lane: app_ctx.lane,
            position: app_ctx.position,
            ids: app_ctx.ids,
            observed: app_ctx.observed,
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        };
        let v4_words = encode_record(&v4_app, stamp(30)).unwrap();

        let mut v5_child = record(192, 40);
        v5_child.root = false;
        v5_child.ids.parent_span_id = 55;
        let v5_child_words =
            encode_publish_record_with_sampling(&v5_child, child_all_decl, stamp(40)).unwrap();

        for writer in [&mut writer_a, &mut writer_b] {
            assert_eq!(
                writer.record(&v3_publish, stamp(10)),
                Ok(Append::Stored { sequence: 0 })
            );
            assert_eq!(
                writer.record_publish_with_sampling(&v5_root, root_decl, stamp(20)),
                Ok(Append::Stored { sequence: 1 })
            );
            assert_eq!(
                app_point.observe(writer, &app_ctx, app_meta, stamp(30)),
                Ok(Append::Stored { sequence: 2 })
            );
            assert_eq!(
                writer.record_publish_with_sampling(&v5_child, child_all_decl, stamp(40)),
                Ok(Append::Stored { sequence: 3 })
            );
            // Ring is full: sequences 4 and 5 drop.
            assert_eq!(
                writer.record_publish_with_sampling(&v5_child, child_all_decl, stamp(50)),
                Ok(Append::Dropped { sequence: 4 })
            );
            assert_eq!(
                writer.record(&v3_publish, stamp(60)),
                Ok(Append::Dropped { sequence: 5 })
            );
        }

        // Drain sequences 0..=3 and check differential parity.
        let positive_cases = [
            (0u64, v3_publish, None, stamp(10), v3_words),
            (1u64, v5_root, Some(root_decl), stamp(20), v5_root_words),
            (2u64, v4_app, None, stamp(30), v4_words),
            (
                3u64,
                v5_child,
                Some(child_all_decl),
                stamp(40),
                v5_child_words,
            ),
        ];
        for (seq, rec, expected_sampling, collected, expected_words) in positive_cases {
            assert_eq!(
                legacy.take(),
                Collected::Record {
                    sequence: seq,
                    gap: None,
                    record: rec,
                    collected,
                }
            );
            assert_eq!(
                sampling.take(),
                CollectedWithSampling::Record {
                    sequence: seq,
                    gap: None,
                    record: rec,
                    sampling: expected_sampling,
                    collected,
                    words: expected_words,
                }
            );
        }

        // 2. Inject four malformed v5 variants; the first carries gap [4, 6).
        // None may silently downgrade to an undeclared Publish record.
        let mut bad_root_parent =
            encode_publish_record_with_sampling(&v5_root, root_decl, stamp(70)).unwrap();
        bad_root_parent[10] = 77;

        let mut bad_child_root =
            encode_publish_record_with_sampling(&v5_child, child_all_decl, stamp(71)).unwrap();
        bad_child_root[0] |= 1u64 << 56;

        let mut bad_point_v5 = encode_record(&v3_publish, stamp(72)).unwrap();
        bad_point_v5[0] = (bad_point_v5[0] & !0xFFFF) | (2u64 << 8) | u64::from(RECORD_VERSION_5);

        let mut bad_sampling_wire =
            encode_publish_record_with_sampling(&v5_root, root_decl, stamp(73)).unwrap();
        bad_sampling_wire[16] = 0;

        let corrupt_cases = [
            (
                6u64,
                Some((4, 6)),
                stamp(70),
                bad_root_parent,
                TraceError::SamplingPolicy,
            ),
            (
                7u64,
                None,
                stamp(71),
                bad_child_root,
                TraceError::SamplingPolicy,
            ),
            (
                8u64,
                None,
                stamp(72),
                bad_point_v5,
                TraceError::Version { version: 5 },
            ),
            (
                9u64,
                None,
                stamp(73),
                bad_sampling_wire,
                TraceError::SamplingPolicy,
            ),
        ];

        for &(seq, _, collected, words, _) in &corrupt_cases {
            assert_eq!(
                writer_a.writer.append(&words, collected),
                Ok(Append::Stored { sequence: seq })
            );
            assert_eq!(
                writer_b.writer.append(&words, collected),
                Ok(Append::Stored { sequence: seq })
            );
        }

        for &(seq, gap, _, _, expected_err) in &corrupt_cases {
            assert_eq!(
                legacy.take(),
                Collected::Corrupt {
                    sequence: seq,
                    gap,
                    error: expected_err,
                }
            );
            assert_eq!(
                sampling.take(),
                CollectedWithSampling::Corrupt {
                    sequence: seq,
                    gap,
                    error: expected_err,
                }
            );
        }

        // 3. Recovery after corrupt v5 under an advanced epoch: parentless
        // ChildForced join (v5) followed by v3.
        let mut v5_join = record(256, 80);
        v5_join.root = false;
        v5_join.ids.parent_span_id = 0;
        let v5_join_stamp = stamp_epoch(80, 1);
        let v5_join_words =
            encode_publish_record_with_sampling(&v5_join, child_sampled_decl, v5_join_stamp)
                .unwrap();

        let v3_tail = record(320, 90);
        let v3_tail_stamp = stamp_epoch(90, 1);
        let v3_tail_words = encode_record(&v3_tail, v3_tail_stamp).unwrap();

        for writer in [&mut writer_a, &mut writer_b] {
            assert_eq!(
                writer.record_publish_with_sampling(&v5_join, child_sampled_decl, v5_join_stamp),
                Ok(Append::Stored { sequence: 10 })
            );
            assert_eq!(
                writer.record(&v3_tail, v3_tail_stamp),
                Ok(Append::Stored { sequence: 11 })
            );
        }

        assert_eq!(
            legacy.take(),
            Collected::Record {
                sequence: 10,
                gap: None,
                record: v5_join,
                collected: v5_join_stamp,
            }
        );
        assert_eq!(
            sampling.take(),
            CollectedWithSampling::Record {
                sequence: 10,
                gap: None,
                record: v5_join,
                sampling: Some(child_sampled_decl),
                collected: v5_join_stamp,
                words: v5_join_words,
            }
        );

        assert_eq!(
            legacy.take(),
            Collected::Record {
                sequence: 11,
                gap: None,
                record: v3_tail,
                collected: v3_tail_stamp,
            }
        );
        assert_eq!(
            sampling.take(),
            CollectedWithSampling::Record {
                sequence: 11,
                gap: None,
                record: v3_tail,
                sampling: None,
                collected: v3_tail_stamp,
                words: v3_tail_words,
            }
        );

        assert_eq!(legacy.take(), Collected::Empty);
        assert_eq!(sampling.take(), CollectedWithSampling::Empty);

        writer_a.close();
        writer_b.close();

        assert_eq!(legacy.take(), Collected::Closed);
        assert_eq!(sampling.take(), CollectedWithSampling::Closed);

        let losses_a = legacy.losses();
        let losses_b = sampling.losses();
        assert_eq!(losses_a.attempted, 12);
        assert_eq!(losses_a.stored, 10);
        assert_eq!(losses_a.attempted, losses_b.attempted);
        assert_eq!(losses_a.stored, losses_b.stored);
        assert_eq!(losses_a.lost_before, losses_b.lost_before);
        assert_eq!(losses_a.ranges, losses_b.ranges);
        assert_eq!(
            losses_b.ranges,
            &[DropRange {
                first: 4,
                last: 5,
                first_time: 50,
                last_time: 60,
                clock: 1,
                epoch: 0,
            }]
        );
    }

    #[test]
    fn into_sampling_collector_preserves_cursor_pending_gap_observer_losses_and_closed_state() {
        use core::num::NonZeroU32;

        use crate::record::SamplingClass;
        use crate::sampling::Sampling;

        let (mut writer, mut legacy) = trace_journal(2, 2, OBSERVER, 1).unwrap();
        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(4).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();

        let rec0 = record(0, 10);
        let mut rec1 = record(32, 20);
        rec1.root = true;
        let rec1_words = encode_publish_record_with_sampling(&rec1, decl, stamp(20)).unwrap();

        assert_eq!(
            writer.record(&rec0, stamp(10)),
            Ok(Append::Stored { sequence: 0 })
        );
        assert_eq!(
            writer.record_publish_with_sampling(&rec1, decl, stamp(20)),
            Ok(Append::Stored { sequence: 1 })
        );
        // Ring holds 2: sequence 2 drops while both slots are occupied.
        assert_eq!(
            writer.record(&record(64, 30), stamp(30)),
            Ok(Append::Dropped { sequence: 2 })
        );

        // Consume sequence 0 via legacy TraceCollector, then store sequence 3
        // (after the [2, 3) drop gap).
        assert_eq!(
            legacy.take(),
            Collected::Record {
                sequence: 0,
                gap: None,
                record: rec0,
                collected: stamp(10),
            }
        );
        let mut rec3 = record(96, 40);
        rec3.root = true;
        let rec3_words = encode_publish_record_with_sampling(&rec3, decl, stamp(40)).unwrap();
        assert_eq!(
            writer.record_publish_with_sampling(&rec3, decl, stamp(40)),
            Ok(Append::Stored { sequence: 3 })
        );
        writer.close();

        // Consuming conversion mid-stream: only the sampling collector can
        // take the remaining unread records thereafter.
        let mut sampling = legacy.into_sampling_collector();
        assert_eq!(sampling.observer(), OBSERVER);

        assert_eq!(
            sampling.take(),
            CollectedWithSampling::Record {
                sequence: 1,
                gap: None,
                record: rec1,
                sampling: Some(decl),
                collected: stamp(20),
                words: rec1_words,
            }
        );
        assert_eq!(
            sampling.take(),
            CollectedWithSampling::Record {
                sequence: 3,
                gap: Some((2, 3)),
                record: rec3,
                sampling: Some(decl),
                collected: stamp(40),
                words: rec3_words,
            }
        );
        assert_eq!(sampling.take(), CollectedWithSampling::Closed);

        let losses = sampling.losses();
        assert_eq!((losses.attempted, losses.stored), (4, 3));
        assert_eq!(
            losses.ranges,
            &[DropRange {
                first: 2,
                last: 2,
                first_time: 30,
                last_time: 30,
                clock: 1,
                epoch: 0,
            }]
        );
    }

    #[test]
    fn sampling_collector_preserves_exact_words_for_lossless_copy_without_hidden_reencoding() {
        use core::num::NonZeroU32;

        use crate::record::{RECORD_VERSION_1, RECORD_VERSION_2, RECORD_VERSION_5, SamplingClass};
        use crate::sampling::Sampling;

        let (mut src_raw, src_consumer) = record_journal(8, RECORD_WORDS, 2).unwrap();
        let mut src = TraceCollector {
            consumer: src_consumer,
            observer: OBSERVER,
        }
        .into_sampling_collector();

        let (mut dst_raw, dst_consumer) = record_journal(8, RECORD_WORDS, 2).unwrap();
        let mut dst = TraceCollector {
            consumer: dst_consumer,
            observer: OBSERVER,
        }
        .into_sampling_collector();

        // Build v1, v2, v3, v4 and v5 records with distinct raw wire layouts.
        let v1_rec = record(0, 10);
        let mut v1_words = encode_record(&v1_rec, stamp(10)).unwrap();
        v1_words[0] = (v1_words[0] & !0xFF) | u64::from(RECORD_VERSION_1);

        let mut v2_rec = record(32, 20);
        v2_rec.root = true;
        let mut v2_words = encode_record(&v2_rec, stamp(20)).unwrap();
        v2_words[0] = (v2_words[0] & !0xFF) | u64::from(RECORD_VERSION_2);

        let v3_rec = record(64, 30);
        let v3_words = encode_record(&v3_rec, stamp(30)).unwrap();

        let mut v5_rec = record(96, 40);
        v5_rec.root = true;
        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(12).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let v5_words = encode_publish_record_with_sampling(&v5_rec, decl, stamp(40)).unwrap();
        assert_eq!(v5_words[0] & 0xFF, u64::from(RECORD_VERSION_5));
        // Re-encoding `v5_rec` with `encode_record` would silently downgrade it
        // to v3; copying `words` verbatim must preserve v5 unchanged.
        assert_ne!(encode_record(&v5_rec, stamp(40)).unwrap(), v5_words);

        let inputs = [
            (v1_words, stamp(10), None),
            (v2_words, stamp(20), None),
            (v3_words, stamp(30), None),
            (v5_words, stamp(40), Some(decl)),
        ];

        for &(words, collected, _) in &inputs {
            src_raw.append(&words, collected).unwrap();
        }

        // Losslessly copy each record's intact words into the destination journal.
        for &(expected_words, expected_stamp, expected_sampling) in &inputs {
            let CollectedWithSampling::Record {
                record: got_rec,
                sampling: got_sampling,
                collected: got_stamp,
                words: got_words,
                ..
            } = src.take()
            else {
                panic!("expected record from source collector");
            };
            assert_eq!(got_words, expected_words);
            assert_eq!(got_sampling, expected_sampling);
            assert_eq!(got_stamp, expected_stamp);

            dst_raw.append(&got_words, got_stamp).unwrap();

            let CollectedWithSampling::Record {
                record: copied_rec,
                sampling: copied_sampling,
                collected: copied_stamp,
                words: copied_words,
                ..
            } = dst.take()
            else {
                panic!("expected record from destination collector");
            };
            assert_eq!(copied_words, expected_words);
            assert_eq!(copied_rec, got_rec);
            assert_eq!(copied_sampling, expected_sampling);
            assert_eq!(copied_stamp, expected_stamp);
        }
    }

    #[test]
    fn sampling_collector_conversion_and_consumption_allocate_nothing() {
        use core::num::NonZeroU32;

        use karyos_sys::alloc_count::count;

        use crate::record::SamplingClass;
        use crate::sampling::Sampling;

        // Sanity check that CountingAllocator is active in this test binary.
        let (_, probe_ops) = count(|| Box::new(1u64));
        assert!(probe_ops > 0);

        let (writer, collector) = trace_journal(4, 2, OBSERVER, 1).unwrap();
        let mut writer = writer.for_client(3);
        let root_decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(4).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let app_point = ApplicationPoint::new(2, 3).unwrap();
        let app_meta = Metadata::new(&[Value::U64(7)]).unwrap();

        let mut v5_root = record(0, 10);
        v5_root.root = true;
        let v3_rec = record(64, 20);
        let app_ctx = context(128);

        let mut malformed_v5 =
            encode_publish_record_with_sampling(&v5_root, root_decl, stamp(50)).unwrap();
        malformed_v5[10] = 99;

        assert_eq!(
            writer.record_publish_with_sampling(&v5_root, root_decl, stamp(10)),
            Ok(Append::Stored { sequence: 0 })
        );
        assert_eq!(
            writer.record(&v3_rec, stamp(20)),
            Ok(Append::Stored { sequence: 1 })
        );
        assert_eq!(
            app_point.observe(&mut writer, &app_ctx, app_meta, stamp(30)),
            Ok(Append::Stored { sequence: 2 })
        );
        assert_eq!(
            writer.record_publish_with_sampling(&v5_root, root_decl, stamp(40)),
            Ok(Append::Stored { sequence: 3 })
        );
        // Drop sequence 4 while ring is full.
        assert_eq!(
            writer.record(&v3_rec, stamp(45)),
            Ok(Append::Dropped { sequence: 4 })
        );

        let (mut sampling, convert_ops) = count(|| collector.into_sampling_collector());
        assert_eq!(convert_ops, 0);

        let (first, ops_0) = count(|| sampling.take());
        assert_eq!(ops_0, 0);
        assert!(matches!(
            first,
            CollectedWithSampling::Record {
                sequence: 0,
                sampling: Some(d),
                ..
            } if d == root_decl
        ));

        // Append malformed v5 after drop gap [4, 5) into freed slot.
        assert_eq!(
            writer.writer.append(&malformed_v5, stamp(50)),
            Ok(Append::Stored { sequence: 5 })
        );

        let (rest, consume_ops) = count(|| {
            let r1 = sampling.take();
            let r2 = sampling.take();
            let r3 = sampling.take();
            let corrupt = sampling.take();
            let empty = sampling.take();
            let losses_attempted = sampling.losses().attempted;
            let losses_stored = sampling.losses().stored;
            writer.close();
            let closed = sampling.take();
            (
                r1,
                r2,
                r3,
                corrupt,
                empty,
                losses_attempted,
                losses_stored,
                closed,
            )
        });
        assert_eq!(consume_ops, 0);
        assert!(matches!(
            rest.0,
            CollectedWithSampling::Record {
                sequence: 1,
                sampling: None,
                ..
            }
        ));
        assert!(matches!(
            rest.1,
            CollectedWithSampling::Record {
                sequence: 2,
                sampling: None,
                ..
            }
        ));
        assert!(matches!(
            rest.2,
            CollectedWithSampling::Record {
                sequence: 3,
                sampling: Some(d),
                ..
            } if d == root_decl
        ));
        assert_eq!(
            rest.3,
            CollectedWithSampling::Corrupt {
                sequence: 5,
                gap: Some((4, 5)),
                error: TraceError::SamplingPolicy,
            }
        );
        assert_eq!(rest.4, CollectedWithSampling::Empty);
        assert_eq!((rest.5, rest.6), (6, 5));
        assert_eq!(rest.7, CollectedWithSampling::Closed);
    }
}
