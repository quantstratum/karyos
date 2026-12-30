// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_sys::trace_mirror::{EVIDENCE_WORDS, TraceMirror, trace_mirror};
use karyos_trace::clocks::realtime::{
    DRIVER_JOURNAL, DRIVER_MONOTONIC_DOMAIN, DRIVER_REALTIME_DOMAIN, GapReason,
};

use super::*;

const EPOCH: u128 = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;
const HALVES: [u64; 2] = [0x0123_4567_89ab_cdef, 0x0011_2233_4455_6677];
const RUNNING: CalibrationCollection = CalibrationCollection::Running;

/// Record `seq` states nanoseconds `100 * seq + 1` to `100 * (seq + 1)`.
fn end(seq: u64) -> u64 {
    100 * (seq + 1)
}

/// The words of segment `seq`, as ADR-0153 gives them.
fn segment(seq: u64) -> [u64; EVIDENCE_WORDS] {
    let [high, low] = HALVES;
    let first = 100 * seq + 1;
    [
        1,
        1,
        high,
        low,
        DRIVER_JOURNAL,
        DRIVER_MONOTONIC_DOMAIN,
        1,
        high,
        low,
        DRIVER_JOURNAL,
        DRIVER_REALTIME_DOMAIN,
        1,
        first,
        1_000,
        3,
        0,
        0,
        first,
        end(seq),
    ]
}

fn gap(seq: u64, reason: GapReason) -> [u64; EVIDENCE_WORDS] {
    let mut words = [0; EVIDENCE_WORDS];
    words[..4].copy_from_slice(&[2, 100 * seq + 1, end(seq), reason.code()]);
    words
}

/// A mirror whose evidence ring has `capacity` records, with segments
/// `0..count`.
fn mirror(capacity: usize, count: u64) -> TraceMirror {
    let mut mirror = trace_mirror(1, 1, 1, capacity).unwrap();
    mirror.set_evidence_state(EvidenceState::Running);
    for seq in 0..count {
        let _ = mirror.append_evidence(&segment(seq)).unwrap();
    }
    mirror
}

fn read(mirror: &TraceMirror, from: u64, count: usize) -> CalibrationPage {
    calibrations(
        &mirror.reader(),
        EPOCH,
        from,
        count,
        Some(EPOCH),
        usize::MAX,
    )
    .unwrap()
}

fn seqs(page: &CalibrationPage) -> Vec<u64> {
    page.records
        .iter()
        .map(|record| match record {
            CalibrationEntry::Segment { seq, .. } | CalibrationEntry::Gap { seq, .. } => *seq,
        })
        .collect()
}

fn loss(first: u64, last: u64, reason: LossReason) -> ExportLoss {
    ExportLoss {
        first,
        last,
        reason,
    }
}

/// Pages resume where the last one ended, each with the coverage of its own
/// `next`, and the words are the driver's.
#[test]
fn pages_resume_and_say_what_their_cursor_covers() {
    let mut mirror = mirror(16, 4);
    let _ = mirror
        .append_evidence(&gap(4, GapReason::ClockSet))
        .unwrap();
    mirror.set_evidence_host(77);
    let page = read(&mirror, 0, 2);
    assert_eq!((page.epoch, page.version, page.from), (EPOCH, 1, 0));
    assert_eq!(seqs(&page), [0, 1]);
    assert_eq!((page.next, page.head), (2, 5));
    assert_eq!(page.covered_to, Some(end(1)));
    assert_eq!((page.collection, page.host_epoch), (RUNNING, Some(77)));
    assert_eq!(
        page.records[1],
        CalibrationEntry::Segment {
            seq: 1,
            words: segment(1)[1..].try_into().unwrap()
        }
    );
    let page = read(&mirror, 2, 16);
    assert_eq!(seqs(&page), [2, 3, 4]);
    assert_eq!((page.next, page.covered_to), (5, Some(end(4))));
    assert_eq!(
        page.records[2],
        CalibrationEntry::Gap {
            seq: 4,
            first: 401,
            last: 500,
            reason: GapReason::ClockSet
        }
    );
    // Nothing new: the coverage is that of the record before the cursor.
    let page = read(&mirror, 5, 16);
    assert!(page.records.is_empty() && page.lost.is_empty());
    assert_eq!((page.next, page.covered_to), (5, Some(end(4))));
}

#[test]
fn a_cursor_behind_retention_is_told_what_it_lost() {
    let mirror = mirror(4, 10);
    let page = read(&mirror, 1, 2);
    assert_eq!(page.lost, [loss(1, 5, LossReason::Overwritten)]);
    assert_eq!(seqs(&page), [6, 7]);
    assert_eq!((page.from, page.next, page.head), (1, 8, 10));
    assert_eq!(page.covered_to, Some(end(7)));
}

#[test]
fn another_instance_and_a_cursor_ahead_are_refused() {
    let mirror = mirror(4, 2);
    let ask = |from, asked| calibrations(&mirror.reader(), EPOCH, from, 4, asked, usize::MAX);
    assert_eq!(
        ask(1, Some(EPOCH + 1)),
        Err(ExportRefusal::EpochChanged { epoch: EPOCH })
    );
    assert_eq!(ask(3, None), Err(ExportRefusal::Ahead { next: 2 }));
    assert_eq!(ask(0, None).unwrap().records.len(), 2);
    assert!(ask(2, None).unwrap().records.is_empty());
}

/// A record of a kind or a reason that this build does not know is lost, and
/// the page goes on. As the last one it leaves the coverage unknown.
#[test]
fn a_record_that_cannot_be_read_is_lost() {
    let mut mirror = mirror(16, 1);
    let mut kind = segment(1);
    kind[0] = 9;
    let mut reason = gap(2, GapReason::ClockSet);
    reason[3] = 9;
    for words in [kind, reason, segment(3), kind] {
        let _ = mirror.append_evidence(&words).unwrap();
    }
    let page = read(&mirror, 0, 16);
    assert_eq!(seqs(&page), [0, 3]);
    assert_eq!(
        page.lost,
        [
            loss(1, 2, LossReason::Malformed),
            loss(4, 4, LossReason::Malformed)
        ]
    );
    assert_eq!((page.next, page.covered_to), (5, None));
    assert_eq!(read(&mirror, 5, 16).covered_to, None);
    // Lost to the ring and then not readable: two ranges, in order.
    for seq in 5..20 {
        let words = if seq == 5 { kind } else { segment(seq) };
        let _ = mirror.append_evidence(&words).unwrap();
    }
    let page = read(&mirror, 0, 3);
    assert_eq!(seqs(&page), [6]);
    assert_eq!(
        page.lost,
        [
            loss(0, 3, LossReason::Overwritten),
            loss(4, 5, LossReason::Malformed)
        ]
    );
}

/// `ended` is said by the page that reaches the last record, and by no page
/// before it.
#[test]
fn the_end_is_said_only_where_no_record_follows() {
    let mut mirror = mirror(16, 5);
    mirror.set_evidence_state(EvidenceState::Ended);
    assert_eq!(read(&mirror, 0, 4).collection, RUNNING);
    let ended = CalibrationCollection::Ended;
    assert_eq!(read(&mirror, 4, 4).collection, ended);
    assert_eq!(read(&mirror, 5, 4).collection, ended);
    assert_eq!(read(&mirror, 0, 5).collection, ended);
}

#[test]
fn a_driver_without_evidence_says_why() {
    let mut mirror = trace_mirror(1, 1, 1, 4).unwrap();
    // Not stated yet: nothing says that no record comes.
    assert_eq!(read(&mirror, 0, 4).collection, RUNNING);
    for (state, collection) in [
        (
            EvidenceState::Unsupported,
            CalibrationCollection::Unsupported,
        ),
        (EvidenceState::NoDetector, CalibrationCollection::NoDetector),
    ] {
        mirror.set_evidence_state(state);
        let page = read(&mirror, 0, 4);
        assert_eq!(page.collection, collection);
        assert_eq!((page.next, page.head, page.covered_to), (0, 0, None));
        assert_eq!(page.host_epoch, None);
    }
}

/// The longest records and losses stay within the bounds that the page counts
/// for them, and the page stops at its own.
#[test]
fn a_page_stays_within_its_bytes() {
    use crate::api::MAX_CALIBRATION_REPLY;
    use crate::json::{CALIBRATIONS_REPLY_OVERHEAD, trace_calibrations};

    let widest = CalibrationPage {
        epoch: u128::MAX,
        version: u64::MAX,
        from: u64::MAX,
        lost: vec![
            loss(u64::MAX, u64::MAX, LossReason::Overwritten);
            crate::trace_export::MAX_LOST_RANGES
        ],
        records: Vec::new(),
        next: u64::MAX,
        head: u64::MAX,
        covered_to: Some(u64::MAX),
        collection: CalibrationCollection::Unsupported,
        host_epoch: Some(u64::MAX),
    };
    let empty = trace_calibrations(&widest).len();
    assert!(empty <= CALIBRATIONS_REPLY_OVERHEAD, "{empty}");
    for entry in [
        CalibrationEntry::Segment {
            seq: u64::MAX,
            words: [u64::MAX; 18],
        },
        CalibrationEntry::Gap {
            seq: u64::MAX,
            first: u64::MAX,
            last: u64::MAX,
            reason: GapReason::DetectorFailed,
        },
    ] {
        let one = trace_calibrations(&CalibrationPage {
            records: vec![entry],
            ..widest.clone()
        });
        assert!(one.len() < empty + MAX_CALIBRATION_REPLY, "{}", one.len());
    }
    let mirror = mirror(16, 10);
    let within = |records: usize| {
        calibrations(
            &mirror.reader(),
            EPOCH,
            0,
            16,
            None,
            CALIBRATIONS_REPLY_OVERHEAD + records * MAX_CALIBRATION_REPLY,
        )
        .unwrap()
    };
    let page = within(3);
    assert_eq!(seqs(&page), [0, 1, 2]);
    assert_eq!((page.next, page.covered_to), (3, Some(end(2))));
    // At least one record, so that a reader moves on.
    assert_eq!(seqs(&within(0)), [0]);
    // Whatever is asked for, one read copies no more than its maximum.
    let mirror = self::mirror(5000, 5000);
    let page = read(&mirror, 0, usize::MAX);
    assert_eq!(page.records.len(), crate::api::CALIBRATIONS_MAX);
}

/// The scans of one read share its count: records that cannot be read, each
/// followed by an overwrite, give a retry no new allowance.
#[test]
fn the_retries_of_a_read_share_its_count() {
    let mut mirror = mirror(4, 0);
    let unknown = [9; EVIDENCE_WORDS];
    let lap = move |mirror: &mut TraceMirror| {
        for _ in 0..4 {
            let _ = mirror.append_evidence(&unknown).unwrap();
        }
    };
    lap(&mut mirror);
    let reader = mirror.reader();
    // The ring is lapped under every record: each scan delivers one.
    DURING_SCAN.with(|hook| *hook.borrow_mut() = Some(Box::new(move || lap(&mut mirror))));
    let page = calibrations(&reader, EPOCH, 0, 3, None, usize::MAX);
    DURING_SCAN.with(|hook| *hook.borrow_mut() = None);
    let page = page.unwrap();
    assert!(page.records.is_empty());
    assert_eq!(
        page.lost,
        [
            loss(0, 0, LossReason::Malformed),
            loss(1, 3, LossReason::Overwritten),
            loss(4, 4, LossReason::Malformed),
            loss(5, 7, LossReason::Overwritten),
            loss(8, 8, LossReason::Malformed),
        ]
    );
    assert_eq!((page.next, page.head, page.covered_to), (9, 16, None));
}

/// Against a driver that writes and then ends: each record once or lost, the
/// coverage that of the cursor, and the end only after the last record.
#[test]
fn a_concurrent_driver_is_read_whole() {
    const WRITTEN: u64 = 100_000;
    let mut mirror = mirror(64, 0);
    let reader = mirror.reader();
    let writer = std::thread::spawn(move || {
        for seq in 0..WRITTEN {
            let _ = mirror.append_evidence(&segment(seq)).unwrap();
        }
        mirror.set_evidence_state(EvidenceState::Ended);
    });
    let mut cursor = 0;
    let (mut delivered, mut lost) = (0, 0);
    loop {
        let page = calibrations(&reader, EPOCH, cursor, 16, None, usize::MAX).unwrap();
        let mut expect = cursor;
        for loss in &page.lost {
            assert_eq!(loss.reason, LossReason::Overwritten);
            assert_eq!(loss.first, expect);
            lost += loss.last - loss.first + 1;
            expect = loss.last + 1;
        }
        for (record, seq) in page.records.iter().zip(seqs(&page)) {
            assert_eq!(seq, expect);
            let words = segment(seq)[1..].try_into().unwrap();
            assert_eq!(*record, CalibrationEntry::Segment { seq, words });
            delivered += 1;
            expect += 1;
        }
        assert_eq!(page.next, expect);
        assert!(page.head >= page.next);
        if let Some(covered_to) = page.covered_to {
            assert_eq!(covered_to, end(page.next - 1));
        }
        cursor = page.next;
        if page.collection == CalibrationCollection::Ended {
            break;
        }
    }
    writer.join().unwrap();
    assert_eq!((cursor, delivered + lost), (WRITTEN, WRITTEN));
    assert!(delivered > 0);
}
