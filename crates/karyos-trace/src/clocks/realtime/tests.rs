// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use super::*;
use crate::clocks::{Latency, Unavailable, latency};

const DRIVER: [u64; 2] = [0x0123, 0x4567];
const JOURNAL: ObserverId = ObserverId {
    driver: DRIVER,
    journal: 9,
};
const CLOCK: ClockKey = ClockKey {
    observer: JOURNAL,
    domain: 77,
    epoch: HostMonotonicClock::EPOCH,
};
const FACTS: JournalFacts = JournalFacts {
    observer: JOURNAL,
    table: JournalTable::Live {
        provenance: ClockProvenance::HostMonotonic,
        namespace: WriterNamespace::Same,
    },
};
/// A Unix time in ns, and so the offset of a clock that started then.
const UNIX: i64 = 1_796_109_712_381_686_591;

fn segment(sequence: u64, first: u64, last: u64, offset: i64, epoch: u64) -> NumberedRecord {
    NumberedRecord {
        sequence,
        record: RealtimeRecord::Segment(Calibration {
            from: driver_monotonic(DRIVER),
            to: driver_realtime(DRIVER, epoch),
            reference: first,
            offset,
            offset_uncertainty: 3,
            drift: 0,
            drift_uncertainty: 0,
            valid_from: first,
            valid_to: last,
        }),
    }
}

fn gap(sequence: u64, first: u64, last: u64) -> NumberedRecord {
    NumberedRecord {
        sequence,
        record: RealtimeRecord::Gap {
            first,
            last,
            reason: GapReason::ClockSet,
        },
    }
}

/// Two adjacent segments of one epoch, a clock set, and a segment after it.
fn history() -> [NumberedRecord; 4] {
    [
        segment(0, 100, 199, UNIX, 1),
        segment(1, 200, 299, UNIX, 1),
        gap(2, 300, 349),
        segment(3, 350, 449, UNIX + 5_000, 2),
    ]
}

fn snapshot(
    records: &[NumberedRecord],
    cursor: u64,
    covered_to: Option<u64>,
) -> RealtimeSnapshot<'_> {
    RealtimeSnapshot {
        version: REALTIME_EVIDENCE_VERSION,
        instance: DRIVER,
        cursor,
        covered_to,
        collection: Collection::Running,
        records,
    }
}

fn between(low: i128, high: i128) -> SourceInterval {
    SourceInterval {
        clock: CLOCK,
        low,
        high,
    }
}

type Answer = Result<RealtimeInterval, RealtimeUnavailable>;

fn ask(snapshot: RealtimeSnapshot<'_>, low: i128, high: i128) -> Answer {
    RealtimeEvidence::new(snapshot)
        .unwrap()
        .resolve(&FACTS, &between(low, high))
}

#[test]
fn an_interval_converts_through_the_one_segment_that_covers_it() {
    let records = history();
    let answer = ask(snapshot(&records, 4, Some(449)), 210, 220).unwrap();
    assert_eq!((answer.low, answer.high), (UNIX + 207, UNIX + 223));
    assert_eq!(answer.sequence, 1);
    // The calibration names the clock of the record, not the driver's.
    assert_eq!(answer.calibration.from, CLOCK);
    assert_eq!(answer.calibration.to, driver_realtime(DRIVER, 1));
    // After the clock set, the other offset and the next epoch.
    let after = ask(snapshot(&records, 4, Some(449)), 400, 400).unwrap();
    assert_eq!((after.low, after.high), (UNIX + 5_397, UNIX + 5_403));
    assert_eq!(after.calibration.to.epoch, 2);
}

/// The calibration in the answer is a direct one for `latency` too.
#[test]
fn the_calibration_of_the_answer_works_for_a_latency() {
    let records = history();
    let answer = ask(snapshot(&records, 4, Some(449)), 210, 210).unwrap();
    let published = Observation {
        clock: CLOCK,
        time: 210,
        uncertainty: 0,
    };
    let received = Observation {
        clock: driver_realtime(DRIVER, 1),
        time: u64::try_from(UNIX).unwrap() + 260,
        uncertainty: 0,
    };
    assert_eq!(
        latency(&published, &received, &[answer.calibration]),
        Latency::Available { min: 47, max: 53 }
    );
}

/// The record that `karyos-tools calibrate realtime` writes names no driver
/// and no journal, so it matches no trace record.
#[test]
fn a_calibration_that_names_no_driver_converts_no_trace_record() {
    let nobody = |domain| ClockKey {
        observer: ObserverId {
            driver: [0, 0],
            journal: 0,
        },
        domain,
        epoch: 1,
    };
    let mut record = segment(0, 0, 1_000, UNIX, 1);
    let RealtimeRecord::Segment(calibration) = &mut record.record else {
        unreachable!("a segment");
    };
    calibration.from = nobody(CLOCK.domain);
    calibration.to = nobody(8);
    let published = Observation {
        clock: CLOCK,
        time: 500,
        uncertainty: 0,
    };
    let received = Observation {
        clock: nobody(8),
        ..published
    };
    assert_eq!(
        latency(&published, &received, &[*calibration]),
        Latency::Unavailable(Unavailable::NoCalibration)
    );
    let records = [record];
    assert_eq!(
        RealtimeEvidence::new(snapshot(&records, 1, Some(1_000))),
        Err(EvidenceError::Record { index: 0 })
    );
}

#[test]
fn a_clock_that_is_not_the_drivers_is_unbound_with_its_reason() {
    let records = history();
    let evidence = RealtimeEvidence::new(snapshot(&records, 4, Some(449))).unwrap();
    let live = |provenance, namespace| JournalFacts {
        table: JournalTable::Live {
            provenance,
            namespace,
        },
        ..FACTS
    };
    let host = ClockProvenance::HostMonotonic;
    let other_driver = ObserverId {
        driver: [DRIVER[1], DRIVER[0]],
        ..JOURNAL
    };
    let other_journal = ObserverId {
        journal: 10,
        ..JOURNAL
    };
    let no_journal = ObserverId {
        journal: DRIVER_JOURNAL,
        ..JOURNAL
    };
    let of = |observer| {
        (
            JournalFacts { observer, ..FACTS },
            ClockKey { observer, ..CLOCK },
        )
    };
    let next_epoch = ClockKey { epoch: 2, ..CLOCK };
    for (facts, clock, reason) in [
        (of(other_driver).0, of(other_driver).1, Unbound::Instance),
        (of(other_driver).0, CLOCK, Unbound::Instance),
        (FACTS, of(other_driver).1, Unbound::Instance),
        (of(other_journal).0, CLOCK, Unbound::Journal),
        (of(no_journal).0, of(no_journal).1, Unbound::Journal),
        (
            JournalFacts {
                table: JournalTable::Unattested,
                ..FACTS
            },
            CLOCK,
            Unbound::Unattested,
        ),
        (
            live(ClockProvenance::StdMonotonic, WriterNamespace::Same),
            CLOCK,
            Unbound::Provenance,
        ),
        (
            live(ClockProvenance::Opaque, WriterNamespace::Same),
            CLOCK,
            Unbound::Provenance,
        ),
        (
            live(host, WriterNamespace::Different),
            CLOCK,
            Unbound::OtherNamespace,
        ),
        (
            live(host, WriterNamespace::Unknown),
            CLOCK,
            Unbound::UnknownNamespace,
        ),
        (FACTS, next_epoch, Unbound::Epoch),
    ] {
        let interval = SourceInterval {
            clock,
            ..between(210, 220)
        };
        assert_eq!(
            evidence.resolve(&facts, &interval),
            Err(RealtimeUnavailable::Unbound(reason)),
            "{facts:?} {clock:?}"
        );
    }
}

#[test]
fn both_ends_and_the_uncertainty_must_lie_in_one_segment() {
    let records = history();
    let evidence = snapshot(&records, 4, Some(449));
    assert!(ask(evidence, 200, 299).is_ok());
    // One nanosecond into the neighbour, which has the same offset and epoch:
    // two segments are never joined.
    for (low, high) in [(199, 200), (199, 299), (299, 300), (100, 299)] {
        assert_eq!(
            ask(evidence, low, high),
            Err(RealtimeUnavailable::NotValid),
            "[{low}, {high}]"
        );
    }
    // The uncertainty of an observation counts.
    let at = |time, uncertainty| {
        SourceInterval::from(&Observation {
            clock: CLOCK,
            time,
            uncertainty,
        })
    };
    let evidence = RealtimeEvidence::new(evidence).unwrap();
    assert!(evidence.resolve(&FACTS, &at(250, 49)).is_ok());
    assert_eq!(
        evidence.resolve(&FACTS, &at(250, 50)),
        Err(RealtimeUnavailable::NotValid)
    );
}

#[test]
fn a_reversed_interval_is_invalid_before_anything_else() {
    let records = history();
    let evidence = RealtimeEvidence::new(snapshot(&records, 4, Some(449))).unwrap();
    let unattested = JournalFacts {
        table: JournalTable::Unattested,
        ..FACTS
    };
    assert_eq!(
        evidence.resolve(&unattested, &between(220, 219)),
        Err(RealtimeUnavailable::InvalidInterval)
    );
}

#[test]
fn a_time_without_proof_is_missing_with_its_reason() {
    let records = history();
    let evidence = snapshot(&records, 4, Some(449));
    assert_eq!(
        ask(evidence, 300, 349),
        Err(RealtimeUnavailable::Missing(Missing::Gap(
            GapReason::ClockSet
        )))
    );
    assert_eq!(
        ask(evidence, -5, 99),
        Err(RealtimeUnavailable::Missing(Missing::NotCollected))
    );
    // Over two gaps, the reason of the first one.
    let mut second = gap(1, 20, 29);
    if let RealtimeRecord::Gap { reason, .. } = &mut second.record {
        *reason = GapReason::ReadFailed;
    }
    let gaps = [gap(0, 10, 19), second];
    assert_eq!(
        ask(snapshot(&gaps, 2, Some(29)), 15, 25),
        Err(RealtimeUnavailable::Missing(Missing::Gap(
            GapReason::ClockSet
        )))
    );
    // Some of it is covered, so a calibration exists and does not hold.
    assert_eq!(ask(evidence, 99, 100), Err(RealtimeUnavailable::NotValid));
}

#[test]
fn a_time_past_the_evidence_is_pending_until_the_collection_ends() {
    let records = history();
    for (collection, expected) in [
        (Collection::Running, RealtimeUnavailable::Pending),
        (
            Collection::Ended,
            RealtimeUnavailable::Missing(Missing::CollectionEnded),
        ),
        (
            Collection::Closed,
            RealtimeUnavailable::Missing(Missing::CollectionClosed),
        ),
    ] {
        let evidence = RealtimeSnapshot {
            collection,
            ..snapshot(&records, 4, Some(449))
        };
        assert_eq!(ask(evidence, 450, 451), Err(expected));
        assert_eq!(ask(evidence, 449, 450), Err(expected));
        // What the evidence reached stays as it was.
        assert!(ask(evidence, 449, 449).is_ok());
    }
}

#[test]
fn a_driver_without_records_says_why() {
    for (collection, expected) in [
        (Collection::Running, RealtimeUnavailable::Pending),
        (
            Collection::Ended,
            RealtimeUnavailable::Missing(Missing::CollectionEnded),
        ),
        (
            Collection::Closed,
            RealtimeUnavailable::Missing(Missing::CollectionClosed),
        ),
        (
            Collection::Unsupported,
            RealtimeUnavailable::Missing(Missing::Unsupported),
        ),
        (
            Collection::NoDetector,
            RealtimeUnavailable::Missing(Missing::NoDetector),
        ),
        (
            Collection::Absent,
            RealtimeUnavailable::Missing(Missing::NoProducer),
        ),
    ] {
        let evidence = RealtimeSnapshot {
            collection,
            ..snapshot(&[], 0, None)
        };
        assert_eq!(ask(evidence, 1, 2), Err(expected), "{collection:?}");
    }
}

/// Contradicting evidence is refused whole, wherever a query would fall.
#[test]
fn records_that_contradict_each_other_are_refused_whatever_the_query() {
    let first = segment(0, 100, 199, UNIX, 1);
    let mut other_reason = gap(0, 100, 199);
    if let RealtimeRecord::Gap { reason, .. } = &mut other_reason.record {
        *reason = GapReason::ReadFailed;
    }
    // One number with two contents: the same time, another one, a part of it.
    for (one, two) in [
        (first, segment(0, 100, 199, UNIX + 1, 1)),
        (first, segment(0, 200, 299, UNIX, 1)),
        (first, segment(0, 150, 260, UNIX, 1)),
        (first, gap(0, 100, 199)),
        (gap(0, 100, 199), other_reason),
    ] {
        for records in [[one, two], [two, one]] {
            assert_eq!(
                RealtimeEvidence::new(snapshot(&records, 1, None)),
                Err(EvidenceError::Contradiction { index: 1 }),
                "{records:?}"
            );
        }
    }
    // Two numbers for one time, also with equal offsets, or time going back.
    for (sequence, second) in [
        (1, (100, 199)),
        (1, (150, 260)),
        (1, (199, 260)),
        (1, (0, 99)),
        (3, (199, 260)),
    ] {
        for next in [
            segment(sequence, second.0, second.1, UNIX, 1),
            gap(sequence, second.0, second.1),
        ] {
            let records = [first, next];
            assert_eq!(
                RealtimeEvidence::new(snapshot(&records, 4, None)),
                Err(EvidenceError::Contradiction { index: 1 }),
                "{next:?}"
            );
        }
    }
}

#[test]
fn the_time_between_records_must_fit_the_numbers_between_them() {
    let first = segment(0, 100, 199, UNIX, 1);
    let new = |second: NumberedRecord| {
        RealtimeEvidence::new(snapshot(&[first, second], second.sequence + 1, None)).map(|_| ())
    };
    let refused = Err(EvidenceError::Spacing { index: 1 });
    // Neighbours leave no hole.
    assert_eq!(new(gap(1, 200, 299)), Ok(()));
    assert_eq!(new(gap(1, 201, 299)), refused);
    // Three lost records take three nanoseconds at least.
    assert_eq!(new(gap(4, 203, 299)), Ok(()));
    assert_eq!(new(gap(4, 202, 299)), refused);
    assert_eq!(new(gap(4, 200, 299)), refused);
    // Those lost before the first one held, too.
    let front = |sequence, first| {
        RealtimeEvidence::new(snapshot(&[gap(sequence, first, 50)], 100, None)).map(|_| ())
    };
    assert_eq!(front(0, 7), Ok(()));
    assert_eq!(front(3, 3), Ok(()));
    assert_eq!(front(3, 2), Err(EvidenceError::Spacing { index: 0 }));
    // The extremes do not overflow.
    let edge = [gap(u64::MAX - 1, u64::MAX, u64::MAX)];
    assert!(RealtimeEvidence::new(snapshot(&edge, u64::MAX, Some(u64::MAX))).is_ok());
}

#[test]
fn the_realtime_epoch_grows_over_a_gap_and_only_there() {
    let new =
        |records: &[NumberedRecord]| RealtimeEvidence::new(snapshot(records, 9, None)).map(|_| ());
    let refused = |index| Err(EvidenceError::Epoch { index });
    assert_eq!(new(&[segment(0, 1, 9, UNIX, 0)]), refused(0));
    let one = segment(0, 1, 9, UNIX, 4);
    // Neighbours without a gap are of one epoch.
    assert_eq!(new(&[one, segment(1, 10, 19, UNIX, 4)]), Ok(()));
    assert_eq!(new(&[one, segment(1, 10, 19, UNIX, 5)]), refused(1));
    assert_eq!(new(&[one, segment(1, 10, 19, UNIX, 3)]), refused(1));
    // Over one gap or two it is a later one.
    let (a, b) = (gap(1, 10, 19), gap(2, 20, 29));
    assert_eq!(new(&[one, a, segment(2, 20, 29, UNIX, 5)]), Ok(()));
    assert_eq!(new(&[one, a, segment(2, 20, 29, UNIX, 4)]), refused(2));
    // And that one stays for the neighbours after it.
    let next = segment(2, 20, 29, UNIX, 5);
    assert_eq!(new(&[one, a, next, segment(3, 30, 39, UNIX, 5)]), Ok(()));
    assert_eq!(
        new(&[one, a, next, segment(3, 30, 39, UNIX, 6)]),
        refused(3)
    );
    assert_eq!(new(&[one, a, b, segment(3, 30, 39, UNIX, 4)]), refused(3));
    assert_eq!(new(&[one, a, segment(5, 30, 39, UNIX, 4)]), refused(2));
    // Over a loss it is not known whether there was a gap. It never goes back.
    assert_eq!(new(&[one, segment(2, 20, 29, UNIX, 4)]), Ok(()));
    assert_eq!(new(&[one, segment(2, 20, 29, UNIX, 5)]), Ok(()));
    assert_eq!(new(&[one, segment(2, 20, 29, UNIX, 3)]), refused(1));
}

/// With a known coverage, a snapshot is accepted exactly when some whole
/// history without holes gives it: gaps only, at most two records held, cursors
/// 1 to 4, times 0 to 6. The epochs and an unknown coverage are not part of it.
#[test]
fn a_snapshot_is_accepted_exactly_when_a_whole_history_gives_it() {
    use std::collections::BTreeSet;
    const END: u64 = 6;
    type Held = Vec<(u64, u64, u64)>;
    /// Every history of `length` records, with every part of it held.
    fn of_length(history: &mut Held, length: usize, set: &mut BTreeSet<(u64, Held)>) {
        if history.len() == length {
            let last = history[length - 1].2;
            for held in 0u32..1 << length {
                let part = (0..length).filter(|bit| held & (1 << bit) != 0);
                set.insert((last, part.map(|bit| history[bit]).collect()));
            }
            return;
        }
        let starts = match history.last() {
            Some((_, _, last)) => last + 1..=last + 1,
            None => 0..=END,
        };
        for first in starts {
            for end in first..=END {
                history.push((history.len() as u64, first, end));
                of_length(history, length, set);
                history.pop();
            }
        }
    }
    let mut by_cursor = vec![BTreeSet::new(); 5];
    for (cursor, set) in by_cursor.iter_mut().enumerate().skip(1) {
        of_length(&mut Vec::new(), cursor, set);
    }
    let mut records = Vec::new();
    for sequence in 0..4 {
        for first in 0..=END {
            records.extend((first..=END).map(|last| (sequence, first, last)));
        }
    }
    let mut asked: Vec<Held> = vec![Vec::new()];
    asked.extend(records.iter().map(|one| vec![*one]));
    for one in &records {
        asked.extend(records.iter().map(|two| vec![*one, *two]));
    }
    let mut accepted = 0;
    for held in asked {
        let numbered: Vec<_> = held.iter().map(|(s, f, l)| gap(*s, *f, *l)).collect();
        let mut once = held;
        once.dedup();
        for (cursor, set) in by_cursor.iter().enumerate().skip(1) {
            for covered_to in 0..=END {
                let key = (covered_to, once.clone());
                let got =
                    RealtimeEvidence::new(snapshot(&numbered, cursor as u64, Some(covered_to)));
                assert_eq!(
                    got.is_ok(),
                    set.contains(&key),
                    "cursor {cursor} {key:?} {got:?}"
                );
                accepted += u32::from(got.is_ok());
            }
        }
    }
    assert!(accepted > 0);
}

#[test]
fn the_same_record_delivered_twice_counts_once() {
    let [first, second, ..] = history();
    let records = [first, second, second];
    assert!(ask(snapshot(&records, 2, Some(299)), 210, 220).is_ok());
}

#[test]
fn a_lost_run_is_the_time_between_its_neighbours() {
    let [first, _, _, last] = history();
    let records = [first, last];
    let evidence = snapshot(&records, 4, Some(449));
    let lost = Err(RealtimeUnavailable::ExportLost);
    assert!(ask(evidence, 100, 199).is_ok());
    assert_eq!(ask(evidence, 199, 200), lost);
    assert_eq!(ask(evidence, 250, 250), lost);
    assert_eq!(ask(evidence, 349, 350), lost);
    assert!(ask(evidence, 350, 449).is_ok());
}

#[test]
fn a_loss_without_a_neighbour_reaches_as_far_as_the_evidence() {
    let lost = Err(RealtimeUnavailable::ExportLost);
    // Nothing before it: no time before the first record held is safe.
    let [_, second, third, last] = history();
    let records = [second, third, last];
    let evidence = snapshot(&records, 4, Some(449));
    assert_eq!(ask(evidence, 0, 1), lost);
    assert_eq!(ask(evidence, 199, 199), lost);
    assert!(ask(evidence, 200, 299).is_ok());
    // Nothing after it: up to the coverage of the cursor, if it is known.
    let [first, ..] = history();
    let records = [first];
    let known = snapshot(&records, 4, Some(449));
    assert!(ask(known, 100, 199).is_ok());
    assert_eq!(ask(known, 200, 200), lost);
    assert_eq!(ask(known, 449, 450), lost);
    assert_eq!(ask(known, 450, 450), Err(RealtimeUnavailable::Pending));
    let unknown = snapshot(&records, 4, None);
    assert!(ask(unknown, 100, 199).is_ok());
    assert_eq!(ask(unknown, 450, 450), lost);
    // Nothing at all.
    assert_eq!(ask(snapshot(&[], 4, Some(449)), 1, 1), lost);
}

/// A page of [`DRIVER`] with `records`, from `from` up to `next` of `head`.
fn page(
    records: &[NumberedRecord],
    from: u64,
    next: u64,
    head: u64,
    covered_to: u64,
) -> EvidencePage<'_> {
    EvidencePage {
        version: REALTIME_EVIDENCE_VERSION,
        instance: DRIVER,
        from,
        next,
        head,
        covered_to: Some(covered_to),
        collection: Collection::Running,
        records,
    }
}

/// The driver disappears or is replaced between two pages: the consumer knows
/// that records followed, so their time is lost. It is not missing.
#[test]
fn a_rest_that_was_never_read_is_lost_and_not_missing() {
    let records = history();
    let missing = |why| Err(RealtimeUnavailable::Missing(why));
    let lost = Err(RealtimeUnavailable::ExportLost);
    let mut pages = RealtimePages::new(DRIVER);
    let pending = Err(RealtimeUnavailable::Pending);
    assert_eq!(ask(pages.snapshot(), 210, 220), pending);
    pages.add(&page(&records[..1], 0, 1, 4, 199)).unwrap();
    // The highest head counts, whatever the last page says.
    pages.add(&page(&records[1..2], 1, 2, 3, 299)).unwrap();
    // While the driver runs, the rest can still come.
    assert_eq!(pages.cursor(), 2);
    assert_eq!(ask(pages.snapshot(), 350, 350), pending);
    let mut whole = pages.clone();
    whole.add(&page(&records[2..], 2, 4, 4, 449)).unwrap();

    let gone: fn(&mut RealtimePages) = RealtimePages::driver_ended;
    // Another driver answers: its page is refused, and says that this one has
    // ended.
    let replaced: fn(&mut RealtimePages) = |pages| {
        let other = EvidencePage {
            instance: [1, 2],
            ..page(&[], 0, 0, 0, 0)
        };
        let before = pages.clone();
        assert_eq!(pages.add(&other), Err(PageError::Instance));
        assert_eq!(*pages, before);
        pages.driver_ended();
    };
    for (end, why) in [
        (gone, Missing::CollectionEnded),
        (replaced, Missing::CollectionEnded),
        (RealtimePages::close, Missing::CollectionClosed),
    ] {
        let mut unread = pages.clone();
        end(&mut unread);
        let snapshot = unread.snapshot();
        assert_eq!((snapshot.cursor, snapshot.covered_to), (4, None));
        assert!(ask(snapshot, 210, 220).is_ok());
        assert_eq!(ask(snapshot, 300, 300), lost);
        assert_eq!(ask(snapshot, 350, 350), lost);
        // How far the unread records reach is not known.
        assert_eq!(ask(snapshot, 9_000, 9_000), lost);
        // Read whole, the cursor and its coverage stay as they are.
        let mut whole = whole.clone();
        end(&mut whole);
        let snapshot = whole.snapshot();
        assert_eq!((snapshot.cursor, snapshot.covered_to), (4, Some(449)));
        assert!(ask(snapshot, 400, 400).is_ok());
        assert_eq!(ask(snapshot, 450, 450), missing(why));
    }
}

/// A page that does not go on from the ones before it changes nothing.
#[test]
fn a_page_that_does_not_go_on_is_refused() {
    let records = history();
    let mut pages = RealtimePages::new(DRIVER);
    pages.add(&page(&records[..2], 0, 2, 4, 299)).unwrap();
    let good = page(&records[2..], 2, 4, 4, 449);
    for (bad, why) in [
        (
            EvidencePage { version: 2, ..good },
            PageError::Version { version: 2 },
        ),
        (
            EvidencePage { from: 3, ..good },
            PageError::From { from: 3, cursor: 2 },
        ),
        // A record past the page, one before it, and numbers that go back.
        (EvidencePage { next: 3, ..good }, PageError::Order),
        (page(&records[1..], 2, 4, 4, 449), PageError::Order),
        (page(&[], 2, 1, 4, 199), PageError::Order),
        (EvidencePage { head: 3, ..good }, PageError::Order),
        (
            page(&[records[3], records[2]], 2, 4, 4, 449),
            PageError::Order,
        ),
    ] {
        let before = pages.clone();
        assert_eq!(pages.add(&bad), Err(why));
        assert_eq!(pages, before);
    }
    // The end with records that follow, by this page's head or an earlier one.
    for head in [4, 3] {
        let page = EvidencePage {
            collection: Collection::Ended,
            ..page(&records[2..3], 2, 3, head, 349)
        };
        let before = pages.clone();
        let refused = Err(PageError::Unfinished { next: 3, head: 4 });
        assert_eq!(pages.add(&page), refused);
        assert_eq!(pages, before);
    }
    // A cursor has one coverage. A page that no longer knows it takes nothing
    // away from it.
    let known = pages.clone();
    let refused = Err(PageError::CoveredTo {
        covered_to: 298,
        known: 299,
    });
    assert_eq!(pages.add(&page(&[], 2, 2, 4, 298)), refused);
    assert_eq!(pages, known);
    pages.add(&page(&[], 2, 2, 4, 299)).unwrap();
    let unknown = EvidencePage {
        covered_to: None,
        ..page(&[], 2, 2, 4, 0)
    };
    pages.add(&unknown).unwrap();
    assert_eq!(pages, known);
    // One that was not known can become known.
    let mut later = RealtimePages::new(DRIVER);
    let lost = EvidencePage {
        covered_to: None,
        ..page(&[], 0, 2, 4, 0)
    };
    later.add(&lost).unwrap();
    later.add(&page(&[], 2, 2, 4, 299)).unwrap();
    assert_eq!(later.snapshot().covered_to, Some(299));
    // The page that reaches the end says so, and no page follows it.
    let last = EvidencePage {
        collection: Collection::Ended,
        ..good
    };
    pages.add(&last).unwrap();
    pages.close();
    assert_eq!(pages.snapshot().collection, Collection::Ended);
    assert_eq!(
        pages.add(&page(&[], 4, 4, 4, 449)),
        Err(PageError::Over {
            collection: Collection::Ended
        })
    );
}

/// What a page said of its cursor holds for the pages after it, also when the
/// records before that cursor are lost: later ones start after it, with a
/// nanosecond at least for each number lost in between.
#[test]
fn a_page_does_not_go_back_behind_a_known_coverage() {
    let records = history();
    let mut pages = RealtimePages::new(DRIVER);
    // Number 1 is lost, and ends at 299.
    pages.add(&page(&records[..1], 0, 2, 5, 299)).unwrap();
    let lost = Err(RealtimeUnavailable::ExportLost);
    assert_eq!(ask(pages.snapshot(), 275, 275), lost);
    let refuses = |pages: &RealtimePages, bad: &EvidencePage<'_>, why: PageError| {
        let mut after = pages.clone();
        assert_eq!(after.add(bad), Err(why), "{bad:?}");
        assert_eq!(after, *pages);
    };
    let start = |sequence, first| PageError::Start {
        sequence,
        first,
        known: 299,
    };
    // The next number starts right after it.
    for first in [250, 299, 301] {
        let bad = [segment(2, first, 349, UNIX, 1)];
        refuses(&pages, &page(&bad, 2, 3, 5, 349), start(2, first));
    }
    // Number 2 is lost too, and takes a nanosecond.
    let early = [segment(3, 300, 449, UNIX, 1)];
    refuses(&pages, &page(&early, 2, 4, 5, 449), start(3, 300));
    let covered = |covered_to| PageError::CoveredTo {
        covered_to,
        known: 299,
    };
    for covered_to in [250, 299, 300] {
        let bad = page(&[], 2, 4, 5, covered_to);
        refuses(&pages, &bad, covered(covered_to));
    }
    // A page that knows no coverage does not make the last one forgotten.
    let mut unknown = pages.clone();
    let none = EvidencePage {
        covered_to: None,
        ..page(&[], 2, 3, 5, 0)
    };
    unknown.add(&none).unwrap();
    assert_eq!(unknown.snapshot().covered_to, None);
    refuses(&unknown, &page(&early, 3, 4, 5, 449), start(3, 300));
    refuses(&unknown, &page(&[], 3, 3, 5, 299), covered(299));

    let next = [segment(3, 301, 449, UNIX, 1)];
    for (mut pages, from) in [(pages.clone(), 2), (unknown, 3)] {
        pages.add(&page(&next, from, 4, 5, 449)).unwrap();
        assert_eq!(ask(pages.snapshot(), 275, 275), lost);
        assert!(ask(pages.snapshot(), 301, 449).is_ok());
    }
    pages.add(&page(&[], 2, 4, 5, 301)).unwrap();
    assert_eq!(pages.snapshot().covered_to, Some(301));
}

#[test]
fn a_result_that_does_not_fit_is_an_overflow() {
    let records = [segment(0, 0, u64::MAX, i64::MAX - 10, 1)];
    let evidence = snapshot(&records, 1, Some(u64::MAX));
    assert_eq!(
        ask(evidence, 7, 7).unwrap().high,
        i64::MAX,
        "the last value that fits"
    );
    assert_eq!(ask(evidence, 8, 8), Err(RealtimeUnavailable::Overflow));
    let records = [segment(0, 0, u64::MAX, i64::MIN, 1)];
    let evidence = snapshot(&records, 1, Some(u64::MAX));
    assert_eq!(ask(evidence, 2, 2), Err(RealtimeUnavailable::Overflow));
    assert_eq!(ask(evidence, 3, 3).unwrap().low, i64::MIN);
}

#[test]
fn a_snapshot_that_is_no_evidence_is_refused() {
    let records = history();
    let good = snapshot(&records, 4, Some(449));
    assert_eq!(
        RealtimeEvidence::new(RealtimeSnapshot { version: 2, ..good }),
        Err(EvidenceError::Version { version: 2 })
    );
    // The records of one instance are not those of another.
    assert_eq!(
        RealtimeEvidence::new(RealtimeSnapshot {
            instance: [1, 2],
            ..good
        }),
        Err(EvidenceError::Record { index: 0 })
    );
    let backwards = [records[1], records[0]];
    assert_eq!(
        RealtimeEvidence::new(snapshot(&backwards, 4, None)),
        Err(EvidenceError::Order { index: 1 })
    );
    assert_eq!(
        RealtimeEvidence::new(snapshot(&records, 3, None)),
        Err(EvidenceError::Order { index: 3 })
    );
    let reversed = [gap(0, 10, 9)];
    assert_eq!(
        RealtimeEvidence::new(snapshot(&reversed, 1, None)),
        Err(EvidenceError::Record { index: 0 })
    );
    // One wrong thing in a segment is enough: the clock it converts from, the
    // one it converts to, its domain, or a validity that ends before it
    // starts.
    let breaks: [fn(&mut Calibration); 4] = [
        |segment| segment.from.epoch = 2,
        |segment| segment.to.observer.driver = [1, 2],
        |segment| segment.to.domain = DRIVER_MONOTONIC_DOMAIN,
        |segment| segment.valid_to = segment.valid_from - 1,
    ];
    for (which, break_it) in breaks.iter().enumerate() {
        let mut broken = records;
        if let RealtimeRecord::Segment(calibration) = &mut broken[1].record {
            break_it(calibration);
        }
        assert_eq!(
            RealtimeEvidence::new(snapshot(&broken, 4, None)),
            Err(EvidenceError::Record { index: 1 }),
            "{which}"
        );
    }
}

/// A consumer that replays an old cursor with the coverage of today is
/// refused, so it cannot take a pending time for a missing one.
#[test]
fn the_coverage_must_be_that_of_the_cursor() {
    let records = history();
    let refused = |covered_to| Err(EvidenceError::CoveredTo { covered_to });
    let new = |records, cursor, covered_to| {
        RealtimeEvidence::new(snapshot(records, cursor, Some(covered_to))).map(|_| ())
    };
    assert_eq!(new(&records[..2], 2, 299), Ok(()));
    assert_eq!(new(&records[..2], 2, 449), refused(449));
    assert_eq!(new(&records[..2], 2, 298), refused(298));
    // With the last records lost, it is past the last one held.
    assert_eq!(new(&records[..2], 4, 449), Ok(()));
    assert_eq!(new(&records[..2], 4, 299), refused(299));
    // Two lost records take two nanoseconds at least.
    assert_eq!(new(&records[..2], 4, 300), refused(300));
    assert_eq!(new(&records[..2], 4, 301), Ok(()));
    assert_eq!(new(&[], 4, 2), refused(2));
    assert_eq!(new(&[], 4, 3), Ok(()));
    // No record, no coverage.
    assert_eq!(new(&[], 0, 5), refused(5));
}

/// Also without a known coverage, every record lost at the end takes a
/// nanosecond, and no time is after the last one of `u64`.
#[test]
fn records_lost_at_the_end_need_time_that_is_left() {
    let new = |last, cursor| {
        let records = [gap(0, 5, last)];
        RealtimeEvidence::new(snapshot(&records, cursor, None)).map(|_| ())
    };
    let refused = |cursor| Err(EvidenceError::Cursor { cursor });
    assert_eq!(new(u64::MAX, 1), Ok(()));
    assert_eq!(new(u64::MAX, 2), refused(2));
    assert_eq!(new(u64::MAX - 1, 2), Ok(()));
    assert_eq!(new(u64::MAX - 1, 3), refused(3));
    assert_eq!(new(5, u64::MAX), refused(u64::MAX));
    // With nothing held, there is a nanosecond for every number.
    assert!(RealtimeEvidence::new(snapshot(&[], u64::MAX, None)).is_ok());
}

/// A driver that writes no records has no cursor above 0, also when they are
/// said to be lost.
#[test]
fn a_collection_that_writes_nothing_has_no_records() {
    let records = [segment(0, 100, 199, UNIX, 1)];
    let writes = [Collection::Running, Collection::Ended, Collection::Closed];
    let writes_nothing = [
        Collection::Unsupported,
        Collection::NoDetector,
        Collection::Absent,
    ];
    for (held, covered_to) in [(&records[..], Some(199)), (&[], Some(199)), (&[], None)] {
        let new = |collection| {
            RealtimeEvidence::new(RealtimeSnapshot {
                collection,
                ..snapshot(held, 1, covered_to)
            })
            .map(|_| ())
        };
        for collection in writes {
            assert_eq!(new(collection), Ok(()), "{collection:?}");
        }
        for collection in writes_nothing {
            assert_eq!(
                new(collection),
                Err(EvidenceError::Collection {
                    cursor: 1,
                    collection
                })
            );
        }
    }
}

/// What the driver encodes is what a consumer reads, and nothing else is.
#[test]
fn a_drivers_records_are_read_and_unknown_ones_are_left_out() {
    use karyos_protocol::realtime::DriverRecord;

    let written = DriverRecord::Segment {
        driver: DRIVER,
        epoch: 3,
        first: 100,
        last: 199,
        offset: UNIX,
        offset_uncertainty: 3,
    };
    let segment_words = written.encode().unwrap();
    let RealtimeRecord::Segment(calibration) = RealtimeRecord::decode(&segment_words).unwrap()
    else {
        panic!("{segment_words:?}");
    };
    assert_eq!(
        RealtimeRecord::Segment(calibration),
        segment(0, 100, 199, UNIX, 3).record
    );
    assert_eq!(calibration.encode().unwrap(), segment_words[1..]);
    let mut gap_words = [0; REALTIME_RECORD_WORDS];
    for reason in [
        GapReason::ClockSet,
        GapReason::Discontinuity,
        GapReason::ReadFailed,
        GapReason::DetectorFailed,
    ] {
        let (first, last) = (5, u64::MAX);
        gap_words = DriverRecord::Gap {
            first,
            last,
            reason,
        }
        .encode()
        .unwrap();
        assert_eq!(
            RealtimeRecord::decode(&gap_words),
            Some(RealtimeRecord::Gap {
                first,
                last,
                reason
            })
        );
    }
    // Another kind, reason or version, a word that must be zero, times that
    // go back.
    for (from, index, value) in [
        (gap_words, 0, 0),
        (gap_words, 0, 3),
        (gap_words, 3, 0),
        (gap_words, 3, 5),
        (gap_words, 4, 1),
        (gap_words, 18, 1),
        (gap_words, 2, 4),
        (segment_words, 1, 2),
        (segment_words, 18, 99),
    ] {
        let mut changed = from;
        changed[index] = value;
        assert_eq!(RealtimeRecord::decode(&changed), None, "{index} {value}");
    }
}

/// Every interval over the history and its edges.
fn intervals() -> Vec<(i128, i128)> {
    let edges = [
        -1, 0, 99, 100, 101, 198, 199, 200, 201, 299, 300, 301, 349, 350, 351, 449, 450, 451,
    ];
    edges
        .iter()
        .flat_map(|low| edges.iter().map(move |high| (*low, *high)))
        .collect()
}

/// A loss never changes an answer into another one: it is the answer of the
/// whole evidence, or the loss is stated.
#[test]
fn any_loss_leaves_the_answer_or_states_the_loss() {
    let whole = history();
    let full = snapshot(&whole, 4, Some(449));
    let mut stated = 0;
    for held in 0u32..16 {
        let records: Vec<_> = (0..4)
            .filter(|bit| held & (1 << bit) != 0)
            .map(|bit| whole[bit])
            .collect();
        for covered_to in [Some(449), None] {
            for (low, high) in intervals() {
                let truth = ask(full, low, high);
                let got = ask(snapshot(&records, 4, covered_to), low, high);
                if got == Err(RealtimeUnavailable::ExportLost) {
                    stated += 1;
                } else {
                    assert_eq!(got, truth, "held {held:04b} [{low}, {high}]");
                }
            }
        }
    }
    assert!(stated > 0);
}

/// The answer at a cursor is the same on every replay, and a later cursor
/// changes only a pending one, when no record is lost.
#[test]
fn later_records_change_no_answer_but_a_pending_one() {
    let whole = history();
    for cursor in 0..=4usize {
        let covered_to = whole[..cursor].last().map(|held| held.record.span().1);
        let frozen: Vec<_> = whole[..cursor].to_vec();
        let then = snapshot(&frozen, cursor as u64, covered_to);
        for (low, high) in intervals() {
            let first = ask(then, low, high);
            let now = ask(snapshot(&whole, 4, Some(449)), low, high);
            assert_eq!(ask(then, low, high), first);
            if first != Err(RealtimeUnavailable::Pending) {
                assert_eq!(first, now, "cursor {cursor} [{low}, {high}]");
            }
        }
    }
}

#[test]
fn a_resolution_allocates_nothing() {
    let records = history();
    let (answer, count) = karyos_sys::alloc_count::count(|| {
        RealtimeEvidence::new(snapshot(&records, 4, Some(449)))
            .map(|evidence| evidence.resolve(&FACTS, &between(210, 220)))
    });
    assert!(answer.unwrap().is_ok());
    assert_eq!(count, 0);
}
