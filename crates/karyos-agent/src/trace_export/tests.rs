// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use karyos_sys::frame::Lane;
use karyos_sys::trace_mirror::{
    JournalEntry, JournalKind, JournalState, MAX_RECYCLE_PAIRS, NotedPublisher, RecycledJournal,
    TraceMirror, trace_mirror,
};

use super::*;
use crate::api::LossReason;

/// [`export`] with no byte bound.
fn read_page(
    mirror: &karyos_sys::trace_mirror::TraceMirrorReader,
    epoch: u128,
    from: u64,
    count: usize,
    asked: Option<u128>,
) -> Result<ExportPage, ExportRefusal> {
    export(mirror, None, epoch, from, count, asked, usize::MAX)
}

const EPOCH: u128 = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;

/// A mirror of 4 table entries, 4 log entries and `capacity` records, with
/// journal 10 in the table.
fn mirror(capacity: usize) -> TraceMirror {
    let mut mirror = trace_mirror(4, 4, capacity, 4).unwrap();
    let entry = JournalEntry::open(10, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(0, Some(&entry)));
    mirror
}

/// Appends records `range` of journal 10, each payload its journal
/// sequence and that sequence's complement.
fn append(mirror: &mut TraceMirror, range: std::ops::Range<u64>) {
    for sequence in range {
        let _ = mirror.append(10, sequence, &[sequence, !sequence]).unwrap();
    }
}

fn seqs(page: &ExportPage) -> Vec<u64> {
    page.records.iter().map(|record| record.seq).collect()
}

/// Pages of three resume where the last ended: every record once, in
/// order, whatever reader (a restarted one included) holds the cursor.
#[test]
fn pages_resume_with_no_duplicate_and_no_gap() {
    let mut mirror = mirror(16);
    append(&mut mirror, 0..10);
    let reader = mirror.reader();
    let mut cursor = 0;
    let mut seen = Vec::new();
    loop {
        // A fresh reader each page: the agent keeps nothing per cursor.
        let page = read_page(&mirror.reader(), EPOCH, cursor, 3, Some(EPOCH)).unwrap();
        assert!(page.lost.is_empty(), "{:?}", page.lost);
        assert!(page.records.len() <= 3);
        seen.extend(seqs(&page));
        assert_eq!(page.head, 10);
        if page.next == cursor {
            break;
        }
        cursor = page.next;
    }
    assert_eq!(seen, (0..10).collect::<Vec<_>>());
    // The records are whole, with their journal sequence.
    let page = read_page(&reader, EPOCH, 4, 1, None).unwrap();
    let record = &page.records[0];
    assert_eq!(
        (record.journal, record.sequence, record.payload.as_slice()),
        (10, 4, &[4, !4][..])
    );
    assert_eq!(page.next, 5);
}

/// A cursor behind the ring's retention gets the oldest records, with the
/// lost range stated first.
#[test]
fn a_cursor_behind_retention_reports_the_lost_range() {
    let mut mirror = mirror(4);
    append(&mut mirror, 0..10);
    let page = read_page(&mirror.reader(), EPOCH, 1, 16, Some(EPOCH)).unwrap();
    assert_eq!(
        page.lost,
        vec![ExportLoss {
            first: 1,
            last: 5,
            reason: LossReason::Overwritten
        }]
    );
    assert_eq!(seqs(&page), vec![6, 7, 8, 9]);
    assert_eq!((page.from, page.next, page.head), (1, 10, 10));
    // Up to date: nothing lost, nothing new.
    let page = read_page(&mirror.reader(), EPOCH, 10, 16, Some(EPOCH)).unwrap();
    assert!(page.lost.is_empty() && page.records.is_empty());
    assert_eq!(page.next, 10);
}

/// A cursor of another driver instance is refused, with this one; no
/// epoch (a first read) or this one is served.
#[test]
fn another_instance_is_refused_with_this_one() {
    let mut mirror = mirror(4);
    append(&mut mirror, 0..2);
    let reader = mirror.reader();
    assert_eq!(
        read_page(&reader, EPOCH, 1, 4, Some(EPOCH + 1)),
        Err(ExportRefusal::EpochChanged { epoch: EPOCH })
    );
    assert_eq!(read_page(&reader, EPOCH, 0, 4, None).unwrap().epoch, EPOCH);
    assert_eq!(
        read_page(&reader, EPOCH, 0, 4, Some(EPOCH))
            .unwrap()
            .records
            .len(),
        2
    );
}

/// Each journal a page names is there once: from the table, from the
/// recycle log, or unknown.
#[test]
fn a_page_names_its_journals() {
    let mut mirror = mirror(16);
    let recycled = RecycledJournal {
        journal: 11,
        stream: 3,
        lane: Lane::ZERO,
        incarnation: 1,
        state: JournalState::Closed,
        boundary: Some(64),
        pairs: [NotedPublisher {
            journal: 0,
            attempted: 0,
        }; MAX_RECYCLE_PAIRS],
        pair_count: 0,
        sequence: 2,
    };
    assert!(mirror.write_log(0, Some(&recycled)));
    for journal in [10, 11, 12, 10] {
        let _ = mirror.append(journal, 0, &[0, 0]).unwrap();
    }
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    assert_eq!(page.journals.len(), 3, "{:?}", page.journals);
    assert!(matches!(&page.journals[0], ExportJournal::Live(entry) if entry.journal == 10));
    assert_eq!(
        page.journals[1],
        ExportJournal::Recycled(Box::new(recycled))
    );
    assert_eq!(page.journals[2], ExportJournal::Unknown { journal: 12 });
    // Journal 12 is gone for good (every entry read): its record is
    // delivered, counted as one without calibration.
    assert_eq!(page.unknown_records, 1);
}

/// Against a writer that keeps appending: every record delivered is
/// whole and in order, none twice, and what is not delivered is stated
/// lost, so the two add up to everything written.
#[test]
fn a_concurrent_writer_never_tears_a_record() {
    const WRITTEN: u64 = 200_000;
    let mut mirror = mirror(64);
    let reader = mirror.reader();
    let writer = std::thread::spawn(move || append(&mut mirror, 0..WRITTEN));
    let mut cursor = 0;
    let (mut delivered, mut lost) = (0u64, 0u64);
    loop {
        let page = read_page(&reader, EPOCH, cursor, 16, Some(EPOCH)).unwrap();
        let mut expect = cursor;
        for loss in &page.lost {
            assert!(loss.first >= expect && loss.last >= loss.first, "{loss:?}");
            lost += loss.last - loss.first + 1;
            expect = loss.last + 1;
        }
        for record in &page.records {
            assert!(record.seq >= expect, "{record:?} before {expect}");
            assert_eq!(record.seq, record.sequence, "{record:?}");
            assert_eq!(record.payload, [record.sequence, !record.sequence]);
            expect = record.seq + 1;
        }
        delivered += u64::try_from(page.records.len()).unwrap();
        cursor = page.next;
        if cursor == WRITTEN {
            break;
        }
    }
    writer.join().unwrap();
    assert_eq!(delivered + lost, WRITTEN);
    assert!(delivered > 0);
}

mod mirror {
    //! Against an embedded driver's trace mirror: records that decode with
    //! the journals' calibration, and a new instance.

    use karyos_driver::{DriverConfig, EmbeddedDriver};
    use karyos_trace::{ClockProvenance, RECORD_WORDS, decode_record};

    use super::*;
    use crate::trace_window::tests::mirror::{traced, write};

    fn epoch(driver: &EmbeddedDriver) -> u128 {
        let [high, low] = driver.driver_id();
        u128::from(high) << 64 | u128::from(low)
    }

    #[test]
    fn records_decode_with_their_journals_calibration() {
        let mut first = traced(DriverConfig::default());
        let publication = first.publication;
        for position in [0, 64] {
            write(
                &mut first.publisher,
                publication,
                karyos_trace::Point::Publish,
                position,
            );
        }
        for _ in 0..8 {
            let _ = first.driver.do_work().unwrap();
        }
        let instance = epoch(&first.driver);
        let page = read_page(&first.driver.trace_mirror(), instance, 0, 16, None).unwrap();
        assert_eq!(page.records.len(), 2, "{page:?}");
        for record in &page.records {
            let words = <&[u64; RECORD_WORDS]>::try_from(record.payload.as_slice()).unwrap();
            let (decoded, _) = decode_record(words).unwrap();
            assert_eq!(decoded.publication, publication);
            let journal = page
                .journals
                .iter()
                .find_map(|journal| match journal {
                    ExportJournal::Live(entry) if entry.journal == record.journal => Some(entry),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                ClockProvenance::from_word(journal.provenance),
                ClockProvenance::HostMonotonic
            );
        }
        // Another driver is another instance: the cursor is refused.
        let other = traced(DriverConfig::default());
        assert_eq!(
            read_page(
                &other.driver.trace_mirror(),
                epoch(&other.driver),
                page.next,
                16,
                Some(instance)
            ),
            Err(ExportRefusal::EpochChanged {
                epoch: epoch(&other.driver)
            })
        );
    }
}

/// Review B2 of #826: a cursor beyond the ring's next sequence is refused
/// with the ring's head, never served as caught up; the head is the
/// ring's, not the cursor.
#[test]
fn a_cursor_ahead_of_the_ring_is_refused() {
    let mut mirror = mirror(16);
    append(&mut mirror, 0..10);
    assert_eq!(
        read_page(&mirror.reader(), EPOCH, 5000, 16, None),
        Err(ExportRefusal::Ahead { next: 10 })
    );
    let page = read_page(&mirror.reader(), EPOCH, 10, 16, None).unwrap();
    assert_eq!((page.next, page.head), (10, 10));
}

/// Review B3 of #826: a journal whose table entry is busy on every attempt
/// cannot be named, so the page ends before its first record, which the
/// next read delivers once the entry reads.
#[test]
fn a_busy_journal_entry_ends_the_page_before_its_records() {
    let mut mirror = mirror(16);
    let other = JournalEntry::open(11, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(1, Some(&other)));
    for (seq, journal) in [(0, 10), (1, 11), (2, 10)] {
        let _ = mirror.append(journal, seq, &[seq, !seq]).unwrap();
    }
    assert!(mirror.hold_entry(1, true));
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    assert_eq!(seqs(&page), [0]);
    assert_eq!(page.next, 1);
    assert!(
        page.journals
            .iter()
            .all(|journal| !matches!(journal, ExportJournal::Unknown { .. }))
    );
    assert!(mirror.hold_entry(1, false));
    let page = read_page(&mirror.reader(), EPOCH, 1, 16, None).unwrap();
    assert_eq!(seqs(&page), [1, 2]);
    assert_eq!(page.journals.len(), 2);
}

/// Review B4 of #826 (QS-COORDINATOR, ACS 33476): a record whose length
/// word passes the payload bound is malformed. It is never delivered, cut
/// or whole: it is lost, with its exact sequence and reason `malformed`,
/// and the page goes on past it.
#[test]
fn a_malformed_record_is_lost_and_the_page_goes_on() {
    use karyos_sys::trace_mirror::MAX_MIRROR_PAYLOAD;

    let mut mirror = mirror(16);
    let long = u64::try_from(MAX_MIRROR_PAYLOAD).unwrap() + 1;
    let _ = mirror.append_with_length(10, 0, &[0, 0], long).unwrap();
    append(&mut mirror, 1..3);
    let _ = mirror.append_with_length(10, 3, &[3, 3], long).unwrap();
    append(&mut mirror, 4..5);
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    let malformed = |seq| ExportLoss {
        first: seq,
        last: seq,
        reason: LossReason::Malformed,
    };
    assert_eq!(page.lost, vec![malformed(0), malformed(3)]);
    assert_eq!(seqs(&page), [1, 2, 4]);
    assert_eq!(page.next, 5);
}

/// Review of #826: the read is bounded by bytes, so a page of a small
/// bound holds few records, `next` naming the first left out, and the
/// count is clamped to `EXPORT_MAX` whatever the caller asks.
#[test]
fn the_read_is_bounded_by_bytes_and_count() {
    let mut mirror = mirror(64);
    append(&mut mirror, 0..40);
    let reader = mirror.reader();
    let page = export(&reader, None, EPOCH, 0, usize::MAX, None, 1).unwrap();
    assert_eq!(seqs(&page), [0]);
    assert_eq!(page.next, 1);
    let bound = crate::json::EXPORT_REPLY_OVERHEAD
        + crate::api::MAX_JOURNAL_REPLY
        + 5 * crate::json::export_record_len(&page.records[0]);
    let page = export(&reader, None, EPOCH, 0, usize::MAX, None, bound).unwrap();
    assert_eq!(page.records.len(), 5);
    assert_eq!(page.next, 5);
    let page = export(&reader, None, EPOCH, 0, usize::MAX, None, usize::MAX).unwrap();
    assert_eq!(page.records.len(), 40);
}

/// Re-review F1 of #826: a page that ends before a busy journal's record
/// states nothing past its end: a malformed record after the cut is lost
/// on the next page, not on this one.
#[test]
fn nothing_is_lost_past_where_the_page_ends() {
    use karyos_sys::trace_mirror::MAX_MIRROR_PAYLOAD;

    let mut mirror = mirror(16);
    let other = JournalEntry::open(11, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(1, Some(&other)));
    let long = u64::try_from(MAX_MIRROR_PAYLOAD).unwrap() + 1;
    let _ = mirror.append(10, 0, &[0, !0]).unwrap();
    let _ = mirror.append(11, 1, &[1, !1]).unwrap();
    let _ = mirror.append_with_length(10, 2, &[2, 2], long).unwrap();
    let _ = mirror.append(10, 3, &[3, !3]).unwrap();
    assert!(mirror.hold_entry(1, true));
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    assert_eq!((seqs(&page), page.next), (vec![0], 1));
    assert!(page.lost.is_empty(), "{:?}", page.lost);
    assert!(mirror.hold_entry(1, false));
    let page = read_page(&mirror.reader(), EPOCH, 1, 16, None).unwrap();
    assert_eq!(seqs(&page), [1, 3]);
    assert_eq!(
        page.lost,
        vec![ExportLoss {
            first: 2,
            last: 2,
            reason: LossReason::Malformed
        }]
    );
}

/// Re-review of #826 (QS-REVIEWER's design point, ACS 33673): an entry
/// busy on every attempt while the page's first record is its journal's
/// never stalls the cursor and loses nothing: its records go out without
/// calibration, the journal `unreadable`, counted in `unreadable_records`.
#[test]
fn a_stuck_entry_is_delivered_uncalibrated_not_lost() {
    let mut mirror = mirror(16);
    let other = JournalEntry::open(11, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(1, Some(&other)));
    let _ = mirror.append(11, 0, &[0, !0]).unwrap();
    let _ = mirror.append(10, 1, &[1, !1]).unwrap();
    let _ = mirror.append(11, 2, &[2, !2]).unwrap();
    assert!(mirror.hold_entry(1, true));
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    // Journal 11's records (0 and 2) go out uncalibrated, in one page.
    assert_eq!(seqs(&page), [0, 1, 2]);
    assert_eq!(page.next, 3);
    assert!(page.lost.is_empty());
    assert!(
        page.journals
            .contains(&ExportJournal::Unreadable { journal: 11 })
    );
    assert_eq!(page.unreadable_records, 2);
}

/// QS-COORDINATOR, ACS 33663 (F1): across pages cut by bytes and by a busy
/// journal, every sequence the ring held is delivered or lost exactly
/// once, and every lost range of a page is below its `next`.
#[test]
fn every_sequence_is_delivered_or_lost_exactly_once() {
    use karyos_sys::trace_mirror::MAX_MIRROR_PAYLOAD;

    let mut mirror = mirror(64);
    let other = JournalEntry::open(11, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(1, Some(&other)));
    let long = u64::try_from(MAX_MIRROR_PAYLOAD).unwrap() + 1;
    for seq in 0..40u64 {
        let journal = if seq % 7 == 3 { 11 } else { 10 };
        let _ = if seq % 5 == 2 {
            mirror.append_with_length(journal, seq, &[seq, seq], long)
        } else {
            mirror.append(journal, seq, &[seq, !seq])
        }
        .unwrap();
    }
    let reader = mirror.reader();
    let bound = crate::json::EXPORT_REPLY_OVERHEAD + crate::api::MAX_JOURNAL_REPLY + 300;
    let mut seen = vec![0u32; 40];
    let mut cursor = 0;
    let mut pages = 0;
    while cursor < 40 {
        // The busy entry holds for the first pages only.
        assert!(mirror_hold(&mut mirror, pages < 3));
        let page = export(&reader, None, EPOCH, cursor, usize::MAX, None, bound).unwrap();
        for loss in &page.lost {
            assert!(loss.last < page.next, "{loss:?} past {}", page.next);
            for seq in loss.first..=loss.last {
                seen[usize::try_from(seq).unwrap()] += 1;
            }
        }
        for record in &page.records {
            assert!(record.seq < page.next);
            seen[usize::try_from(record.seq).unwrap()] += 1;
        }
        assert!(page.next > cursor || page.records.is_empty() && page.lost.is_empty());
        cursor = page.next;
        pages += 1;
        assert!(pages < 200, "no progress at {cursor}");
    }
    assert!(seen.iter().all(|count| *count == 1), "{seen:?}");
}

/// Holds or releases table entry 1 of `mirror`.
fn mirror_hold(mirror: &mut TraceMirror, held: bool) -> bool {
    mirror.hold_entry(1, held)
}

/// Re-review U2 of #826: against a writer that keeps appending to a small
/// ring, pages of the most records a request may ask for (several batches
/// each, which the writer may lap mid-page; that a mid-page lap ends the
/// page is `a_page_lapped_after_its_first_records_ends_there`'s, made
/// deterministic there) deliver or lose every sequence
/// exactly once, every loss below its page's `next`, and every record
/// whole.
#[test]
fn full_count_pages_against_a_writer_cover_every_sequence_once() {
    const WRITTEN: u64 = 300_000;
    // Written past the ring's capacity before the first read, so the
    // first page has a loss to state whatever the threads' timing.
    const AHEAD: u64 = 1_000;
    let mut mirror = mirror(64);
    append(&mut mirror, 0..AHEAD);
    let reader = mirror.reader();
    let writer = std::thread::spawn(move || append(&mut mirror, AHEAD..WRITTEN));
    let mut seen = vec![0u8; usize::try_from(WRITTEN).unwrap()];
    let mut lost = 0u64;
    let mut cursor = 0;
    while cursor < WRITTEN {
        let page = export(
            &reader,
            None,
            EPOCH,
            cursor,
            crate::api::EXPORT_MAX,
            Some(EPOCH),
            usize::MAX,
        )
        .unwrap();
        for loss in &page.lost {
            assert!(loss.last < page.next, "{loss:?} past {}", page.next);
            lost += loss.last - loss.first + 1;
            for seq in loss.first..=loss.last {
                seen[usize::try_from(seq).unwrap()] += 1;
            }
        }
        for record in &page.records {
            assert!(record.seq < page.next);
            assert_eq!(record.payload, [record.sequence, !record.sequence]);
            seen[usize::try_from(record.seq).unwrap()] += 1;
        }
        cursor = page.next;
    }
    writer.join().unwrap();
    assert!(seen.iter().all(|count| *count == 1));
    // The records written ahead of the reader were lost, stated so.
    assert!(lost >= AHEAD - 64);
}

/// Re-review U2 of #826: a full page, the most records of the largest
/// payload, encodes within `MAX_EXPORT_REPLY` plus one record and one
/// journal, and leaves the rest for the next page.
#[test]
fn a_full_page_stays_within_the_reply_bound() {
    use crate::api::{EXPORT_MAX, MAX_EXPORT_REPLY, MAX_JOURNAL_REPLY, MAX_RECORD_REPLY};
    use karyos_sys::trace_mirror::MAX_MIRROR_PAYLOAD;

    let mut mirror = mirror(EXPORT_MAX);
    for seq in 0..u64::try_from(EXPORT_MAX).unwrap() {
        let _ = mirror
            .append(10, u64::MAX - seq, &[u64::MAX; MAX_MIRROR_PAYLOAD])
            .unwrap();
    }
    let page = export(
        &mirror.reader(),
        None,
        EPOCH,
        0,
        EXPORT_MAX,
        None,
        MAX_EXPORT_REPLY,
    )
    .unwrap();
    let reply = crate::json::trace_export(&page);
    assert!(
        reply.len() <= MAX_EXPORT_REPLY + MAX_RECORD_REPLY + MAX_JOURNAL_REPLY,
        "{}",
        reply.len()
    );
    assert!(page.records.len() > 1);
    assert_eq!(page.next, u64::try_from(page.records.len()).unwrap());
    assert!(page.next < u64::try_from(EXPORT_MAX).unwrap());
}

/// QS-COORDINATOR, ACS 33839 (U1): an entry busy for less than the wait
/// budget is waited out, and its journal's records come out calibrated,
/// never unreadable.
#[test]
fn a_transient_busy_entry_is_waited_for() {
    let mut mirror = mirror(16);
    let other = JournalEntry::open(11, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(1, Some(&other)));
    let _ = mirror.append(11, 0, &[0, !0]).unwrap();
    assert!(mirror.hold_entry(1, true));
    let reader = mirror.reader();
    // Released well within the budget the read waits.
    let writer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(mirror.hold_entry(1, false));
        mirror
    });
    let page = export_within(
        &reader,
        None,
        (EPOCH, None),
        0,
        16,
        usize::MAX,
        Waits {
            busy_budget: std::time::Duration::from_secs(5),
            max_lost_ranges: MAX_LOST_RANGES,
        },
    )
    .unwrap();
    let _mirror = writer.join().unwrap();
    assert_eq!(seqs(&page), [0]);
    assert!(matches!(&page.journals[..], [ExportJournal::Live(entry)] if entry.journal == 11));
    assert_eq!(page.unreadable_records, 0);
}

/// ACS 33839 (U2): one page of more records than one batch reads them all,
/// in order, across its batches.
#[test]
fn a_page_spans_several_batches() {
    let mut mirror = mirror(256);
    append(&mut mirror, 0..200);
    let page = read_page(&mirror.reader(), EPOCH, 0, 200, None).unwrap();
    assert_eq!(seqs(&page), (0..200).collect::<Vec<_>>());
    assert_eq!(page.next, 200);
}

/// ACS 33839 (U2): a page fills up exactly at its byte bound: the records
/// that fit are in it, and one byte less leaves the last of them out.
#[test]
fn a_page_fills_exactly_at_its_bound() {
    let mut mirror = mirror(16);
    append(&mut mirror, 0..10);
    let reader = mirror.reader();
    // The records all encode alike but for their sequence digits.
    let lens: Vec<usize> = (0..5u64)
        .map(|seq| crate::json::export_record_len_of(seq, 10, seq, &[seq, !seq]))
        .collect();
    let bound = crate::json::EXPORT_REPLY_OVERHEAD
        + crate::api::MAX_JOURNAL_REPLY
        + lens.iter().sum::<usize>();
    let page = export(&reader, None, EPOCH, 0, 16, None, bound).unwrap();
    assert_eq!(seqs(&page), [0, 1, 2, 3, 4]);
    assert_eq!(page.next, 5);
    let page = export(&reader, None, EPOCH, 0, 16, None, bound - 1).unwrap();
    assert_eq!(seqs(&page), [0, 1, 2, 3]);
    assert_eq!(page.next, 4);
}

/// ACS 33839 (U2): a page lapped by the ring after its first records (here
/// between its first and second batches) ends where it was, stating no
/// loss after its records; the next page states the lost range first.
#[test]
fn a_page_lapped_after_its_first_records_ends_there() {
    let mirror = std::rc::Rc::new(std::cell::RefCell::new(mirror(64)));
    append(&mut mirror.borrow_mut(), 0..64);
    let reader = mirror.borrow().reader();
    let writer = std::rc::Rc::clone(&mirror);
    BETWEEN_BATCHES.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || append(&mut writer.borrow_mut(), 64..164)));
    });
    let page = read_page(&reader, EPOCH, 0, 200, None);
    BETWEEN_BATCHES.with(|hook| *hook.borrow_mut() = None);
    let page = page.unwrap();
    assert_eq!(seqs(&page), (0..64).collect::<Vec<_>>());
    assert!(page.lost.is_empty(), "{:?}", page.lost);
    assert_eq!(page.next, 64);
    let page = read_page(&reader, EPOCH, 64, 200, None).unwrap();
    assert_eq!(
        page.lost,
        vec![ExportLoss {
            first: 64,
            last: 99,
            reason: LossReason::Overwritten
        }]
    );
    assert_eq!(seqs(&page), (100..164).collect::<Vec<_>>());
}

/// Re-review W1 of #826: a journal recycled while its busy table entry is
/// waited for is found in the recycle log, read after the table, never
/// left unknown: the driver writes the log entry before it reuses the
/// table's.
#[test]
fn a_journal_recycled_during_the_wait_is_found_in_the_log() {
    let mirror = std::rc::Rc::new(std::cell::RefCell::new(mirror(16)));
    {
        let mut mirror = mirror.borrow_mut();
        let other = JournalEntry::open(11, 1, JournalKind::Subscriber, 2, 16);
        assert!(mirror.write_entry(1, Some(&other)));
        let _ = mirror.append(11, 0, &[0, !0]).unwrap();
        // A record of the journal that takes the entry over.
        let _ = mirror.append(12, 1, &[1, !1]).unwrap();
        assert!(mirror.hold_entry(1, true));
    }
    let reader = mirror.borrow().reader();
    let recycler = std::rc::Rc::clone(&mirror);
    let recycled = RecycledJournal {
        journal: 11,
        stream: 3,
        lane: Lane::ZERO,
        incarnation: 1,
        state: JournalState::Closed,
        boundary: Some(64),
        pairs: [NotedPublisher {
            journal: 0,
            attempted: 0,
        }; MAX_RECYCLE_PAIRS],
        pair_count: 0,
        sequence: 2,
    };
    DURING_TABLE_WAIT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let mut mirror = recycler.borrow_mut();
            // The driver's order: the log entry first, then the table
            // entry reused for another journal.
            assert!(mirror.write_log(0, Some(&recycled)));
            let next = JournalEntry::open(12, 1, JournalKind::Publisher, 2, 16);
            assert!(mirror.write_entry(1, Some(&next)));
        }));
    });
    let page = export_within(
        &reader,
        None,
        (EPOCH, None),
        0,
        16,
        usize::MAX,
        Waits {
            busy_budget: std::time::Duration::from_secs(5),
            max_lost_ranges: MAX_LOST_RANGES,
        },
    );
    DURING_TABLE_WAIT.with(|hook| *hook.borrow_mut() = None);
    let page = page.unwrap();
    assert_eq!(seqs(&page), [0, 1]);
    // The recycled journal from the log, the new one calibrated against
    // its table entry.
    assert!(
        matches!(
            &page.journals[..],
            [ExportJournal::Recycled(old), ExportJournal::Live(new)]
                if old.journal == 11 && new.journal == 12
        ),
        "{:?}",
        page.journals
    );
    assert_eq!((page.unknown_records, page.unreadable_records), (0, 0));
}

/// Re-review of #826: a page states at most `max_lost_ranges` overwritten
/// ranges, its reply's overhead; it ends at the last it can state.
#[test]
fn a_page_ends_at_the_overwritten_ranges_it_can_state() {
    let mut mirror = mirror(128);
    append(&mut mirror, 0..300);
    let reader = mirror.reader();
    let waits = |max_lost_ranges| Waits {
        busy_budget: BUSY_BUDGET,
        max_lost_ranges,
    };
    // One range allowed: the page ends after the batch that stated it.
    let page = export_within(&reader, None, (EPOCH, None), 0, 200, usize::MAX, waits(1)).unwrap();
    assert_eq!(page.lost.len(), 1);
    assert_eq!(page.next, 172 + 64);
    // The default allows it to go on to its count.
    let page = export_within(
        &reader,
        None,
        (EPOCH, None),
        0,
        200,
        usize::MAX,
        waits(MAX_LOST_RANGES),
    )
    .unwrap();
    assert_eq!(page.next, 300);
}

/// QS-COORDINATOR, ACS 33989 (W2), and point 1 of the #826 review: with
/// journal A busy past the wait and first in the page, and journal B
/// readable, A's records go out unreadable, all of them in the page, so a
/// stuck entry never splits pages into runs; B's records are calibrated.
#[test]
fn only_the_busy_first_journals_records_are_unreadable() {
    let mut mirror = mirror(16);
    let a = JournalEntry::open(11, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.write_entry(1, Some(&a)));
    // Journal 10 (B) is entry 0, readable.
    for (seq, journal) in [(0, 11), (1, 11), (2, 10), (3, 10), (4, 11), (5, 10)] {
        let _ = mirror.append(journal, seq, &[seq, !seq]).unwrap();
    }
    assert!(mirror.hold_entry(1, true));
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    assert_eq!(seqs(&page), [0, 1, 2, 3, 4, 5]);
    assert_eq!(page.next, 6);
    assert_eq!(page.unreadable_records, 3);
    assert!(matches!(
        &page.journals[..],
        [ExportJournal::Live(b), ExportJournal::Unreadable { journal: 11 }] if b.journal == 10
    ));
}

/// Point 7 of the #826 review: lapped again between batches while the page
/// has no record yet (every record malformed), a page states one
/// overwritten range per lap up to its cap, and ends at the last.
#[test]
fn a_page_stops_at_its_cap_across_several_laps() {
    use karyos_sys::trace_mirror::MAX_MIRROR_PAYLOAD;

    fn malformed(mirror: &mut TraceMirror, range: std::ops::Range<u64>) {
        let long = u64::try_from(MAX_MIRROR_PAYLOAD).unwrap() + 1;
        for seq in range {
            let _ = mirror.append_with_length(10, seq, &[seq], long).unwrap();
        }
    }
    for cap in [2usize, 3] {
        let mirror = std::rc::Rc::new(std::cell::RefCell::new(mirror(64)));
        malformed(&mut mirror.borrow_mut(), 0..100);
        let reader = mirror.borrow().reader();
        let writer = std::rc::Rc::clone(&mirror);
        let mut written = 100;
        BETWEEN_BATCHES.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                malformed(&mut writer.borrow_mut(), written..written + 100);
                written += 100;
            }));
        });
        let page = export_within(
            &reader,
            None,
            (EPOCH, None),
            0,
            1_000,
            usize::MAX,
            Waits {
                busy_budget: BUSY_BUDGET,
                max_lost_ranges: cap,
            },
        );
        BETWEEN_BATCHES.with(|hook| *hook.borrow_mut() = None);
        let page = page.unwrap();
        let overwritten = page
            .lost
            .iter()
            .filter(|loss| loss.reason == LossReason::Overwritten)
            .count();
        assert_eq!(overwritten, cap, "{:?}", page.lost);
        assert!(page.records.is_empty());
        assert!(page.lost.iter().all(|loss| loss.last < page.next));
    }
}

/// Points 2 and 4 of the #826 review: with a table entry stuck for the
/// whole of the table's wait, a recycle log entry busy for less than the
/// log's own wait is still waited out, and the journal it holds is found
/// there, calibrated. The log entry is released from inside the log's wait
/// (a hook), so the test needs no sleep: under one budget shared with the
/// table, that wait would never run. Each part retries its busy entries
/// at least once, so the hook runs whatever the clock says.
#[test]
fn the_log_waits_with_its_own_budget_after_a_stuck_table() {
    let mirror = std::rc::Rc::new(std::cell::RefCell::new(mirror(16)));
    let stuck = JournalEntry::open(12, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.borrow_mut().write_entry(1, Some(&stuck)));
    let gone = RecycledJournal {
        journal: 11,
        stream: 3,
        lane: Lane::ZERO,
        incarnation: 1,
        state: JournalState::Closed,
        boundary: Some(64),
        pairs: [NotedPublisher {
            journal: 0,
            attempted: 0,
        }; MAX_RECYCLE_PAIRS],
        pair_count: 0,
        sequence: 2,
    };
    assert!(mirror.borrow_mut().write_log(0, Some(&gone)));
    let _ = mirror.borrow_mut().append(11, 0, &[0, !0]).unwrap();
    assert!(mirror.borrow_mut().hold_entry(1, true));
    assert!(mirror.borrow_mut().hold_log(0, true));
    let reader = mirror.borrow().reader();
    let writer = std::rc::Rc::clone(&mirror);
    DURING_LOG_WAIT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            assert!(writer.borrow_mut().hold_log(0, false));
        }));
    });
    let page = export_within(
        &reader,
        None,
        (EPOCH, None),
        0,
        16,
        usize::MAX,
        Waits {
            busy_budget: std::time::Duration::ZERO,
            max_lost_ranges: MAX_LOST_RANGES,
        },
    );
    DURING_LOG_WAIT.with(|hook| *hook.borrow_mut() = None);
    let page = page.unwrap();
    assert_eq!(seqs(&page), [0]);
    assert_eq!(page.journals, [ExportJournal::Recycled(Box::new(gone))]);
    assert_eq!(page.unreadable_records, 0);
}

/// The #845 review: the log's wait has a budget of its own, not only the
/// one retry every part gets. With the table's entry stuck for the whole of
/// its 200 ms, a log entry released at the log's second retry is still
/// found; under one budget shared with the table, the log would get its one
/// retry and no second.
#[test]
fn the_log_has_a_budget_of_its_own_past_the_first_retry() {
    let mirror = std::rc::Rc::new(std::cell::RefCell::new(mirror(16)));
    let stuck = JournalEntry::open(12, 1, JournalKind::Publisher, 2, 16);
    assert!(mirror.borrow_mut().write_entry(1, Some(&stuck)));
    let gone = RecycledJournal {
        journal: 11,
        stream: 3,
        lane: Lane::ZERO,
        incarnation: 1,
        state: JournalState::Closed,
        boundary: Some(64),
        pairs: [NotedPublisher {
            journal: 0,
            attempted: 0,
        }; MAX_RECYCLE_PAIRS],
        pair_count: 0,
        sequence: 2,
    };
    assert!(mirror.borrow_mut().write_log(0, Some(&gone)));
    let _ = mirror.borrow_mut().append(11, 0, &[0, !0]).unwrap();
    assert!(mirror.borrow_mut().hold_entry(1, true));
    assert!(mirror.borrow_mut().hold_log(0, true));
    let reader = mirror.borrow().reader();
    let writer = std::rc::Rc::clone(&mirror);
    let mut retries = 0;
    DURING_LOG_WAIT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            // Released at the log's second retry: past the one every part
            // gets, so only a budget of the log's own reaches it.
            retries += 1;
            if retries == 2 {
                assert!(writer.borrow_mut().hold_log(0, false));
            }
        }));
    });
    let page = export_within(
        &reader,
        None,
        (EPOCH, None),
        0,
        16,
        usize::MAX,
        Waits {
            busy_budget: std::time::Duration::from_millis(200),
            max_lost_ranges: MAX_LOST_RANGES,
        },
    );
    DURING_LOG_WAIT.with(|hook| *hook.borrow_mut() = None);
    let page = page.unwrap();
    assert_eq!(seqs(&page), [0]);
    assert_eq!(page.journals, [ExportJournal::Recycled(Box::new(gone))]);
    assert_eq!(page.unreadable_records, 0);
}

/// An application point's payload (layout version 4, code 9): word 0 and
/// word 16 as the karyos-trace encoder writes them, the rest zero.
fn application_payload(id: u16) -> [u64; 25] {
    let mut payload = [0u64; 25];
    payload[0] = 4 | (9 << 8);
    payload[16] = u64::from(id);
    payload
}

/// A client counters region holding trace point cells: label, client, id.
fn point_cells(
    cells: &[(&str, u64, u16)],
) -> (karyos_sys::counters::CountersManager, CountersReader) {
    let (mut manager, reader, _) = karyos_sys::counters::client_counters(8).unwrap();
    for (label, client, id) in cells {
        let keys = karyos_sys::counters::CounterKeys {
            stream: 0,
            lane: 0,
            kind: karyos_sys::counters::KIND_CLIENT,
            participant: *client,
        };
        // The capability is dropped at once; its cell stays allocated,
        // pending release, as a reader sees it.
        let counter = manager
            .allocate_valued_where(TYPE_TRACE_POINT, label, keys, u64::from(*id), |_| true)
            .unwrap();
        std::mem::forget(counter);
    }
    (manager, reader)
}

/// R-CORE-1: a page names the application points its records reference,
/// once each, from the single cell of the records' client holding the id;
/// a released or unknown id, an id claimed by two cells, and a cell of
/// another client stay unnamed, never misattributed. Driver records name
/// no point.
#[test]
fn a_page_names_the_application_points_its_records_reference() {
    let mut mirror = mirror(16);
    // Journal 10 is client 1's.
    for (sequence, id) in [(0, 1u16), (1, 1), (2, 2), (3, 3), (4, 4)] {
        let _ = mirror
            .append(10, sequence, &application_payload(id))
            .unwrap();
    }
    let _ = mirror.append(10, 5, &[5, !5]).unwrap();
    let (_manager, cells) = point_cells(&[
        ("order \"received\" \\ é", 1, 1),
        // Id 2 claimed twice.
        ("first", 1, 2),
        ("second", 1, 2),
        // Id 3 is another client's.
        ("theirs", 7, 3),
    ]);
    let page = export(
        &mirror.reader(),
        Some(&cells),
        EPOCH,
        0,
        16,
        None,
        usize::MAX,
    )
    .unwrap();
    assert_eq!(page.records.len(), 6);
    let named = |id: u16, label: Option<&str>, client: Option<u64>| ExportPoint {
        id,
        label: label.map(str::to_owned),
        client,
    };
    assert_eq!(
        page.points,
        vec![
            named(1, Some("order \"received\" \\ é"), Some(1)),
            named(2, None, None),
            named(3, None, None),
            // Id 4 has no cell: released, or never seen.
            named(4, None, None),
        ]
    );
    // The label is escaped in the reply.
    let reply = crate::json::trace_export(&page);
    assert!(
        reply.contains(r#""points":[{"id":1,"label":"order \"received\" \\ é","client":1},{"id":2,"label":null,"client":null}"#),
        "{reply}"
    );
    // Without the region, every point goes out unnamed.
    let page = export(&mirror.reader(), None, EPOCH, 0, 16, None, usize::MAX).unwrap();
    assert!(page.points.iter().all(|point| point.label.is_none()));
    // A page of driver records names none.
    let page = export(
        &mirror.reader(),
        Some(&cells),
        EPOCH,
        5,
        16,
        None,
        usize::MAX,
    )
    .unwrap();
    assert!(page.points.is_empty());
}

/// karyos#1460 (ADR-0138, decision 10): the export copies a record's words
/// and reads them only for an application point of layout version 4. Words
/// of any other layout, which hold a point's code and an id where version 4
/// has them, go out unchanged, name no point and advance `next`. So do a
/// version 5 `Publish` and one whose declaration no decoder accepts.
#[test]
fn a_page_copies_words_of_any_layout_and_reads_only_an_application_point() {
    use karyos_trace::{PublishSampling, Sampling, SamplingClass, TraceError, TraceIds};

    let mut mirror = mirror(16);
    let point = application_payload(3);
    // A version 5 `Publish`, and the same one with a declaration that no decoder
    // accepts: a reserved bit of word 16.
    let ids = TraceIds {
        trace_id: [0x51, 0x62],
        span_id: 0x73,
        parent_span_id: 0,
        message_id: 6,
    };
    let declared = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
    let (record, stamp) = sampling_evidence::sample_publish_record(41, 2, 1, 4096, ids, true);
    let publish =
        karyos_trace::encode_publish_record_with_sampling(&record, declared, stamp).unwrap();
    let mut malformed = publish;
    malformed[16] |= 1 << 16;
    assert_eq!(publish[0] & 0xFF, 5);
    assert!(karyos_trace::decode_record_with_sampling(&publish).is_ok());
    assert_eq!(
        karyos_trace::decode_record_with_sampling(&malformed),
        Err(TraceError::SamplingPolicy)
    );
    let layouts = [5u64, 6, 0xFF, 0];
    let written: Vec<[u64; 25]> = layouts
        .iter()
        .map(|layout| {
            let mut words: [u64; 25] =
                std::array::from_fn(|index| !(index as u64).wrapping_mul(0x0123_4567_89ab_cdef));
            words[0] = layout | (point[0] & !0xFF);
            words[16] = point[16];
            words
        })
        .chain([publish, malformed, point])
        .collect();
    for (sequence, words) in (0u64..).zip(&written) {
        let _ = mirror.append(10, sequence, words).unwrap();
    }
    let mut from = 0;
    for (sequence, words) in (0u64..).zip(&written) {
        let page = read_page(&mirror.reader(), EPOCH, from, 1, None).unwrap();
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].sequence, sequence);
        assert_eq!(page.records[0].payload, words);
        assert!(page.lost.is_empty(), "{:?}", page.lost);
        let named: Vec<u16> = page.points.iter().map(|point| point.id).collect();
        let expected: &[u16] = if words == &point { &[3] } else { &[] };
        assert_eq!(named, expected, "record {sequence}");
        assert_eq!(page.next, from + 1);
        from = page.next;
    }
}

/// R-CORE-1: a point counts in the byte bound the first time a record
/// references it, at `MAX_POINT_REPLY`, so a reply stays within the bound
/// plus one record, one journal and one point.
#[test]
fn a_point_counts_once_in_the_byte_bound() {
    let mut mirror = mirror(16);
    for sequence in 0..4 {
        let id = u16::try_from(sequence + 1).unwrap();
        let _ = mirror
            .append(10, sequence, &application_payload(id))
            .unwrap();
    }
    let record = crate::json::export_record_len_of(0, 10, 0, &application_payload(1));
    // Room for the overhead, the journal, two records and one point.
    let bound = crate::json::EXPORT_REPLY_OVERHEAD
        + crate::api::MAX_JOURNAL_REPLY
        + 2 * record
        + crate::api::MAX_POINT_REPLY;
    let page = export(&mirror.reader(), None, EPOCH, 0, 16, None, bound).unwrap();
    // The second record brings a second point, which no longer fits.
    assert_eq!(seqs(&page), vec![0]);
    assert_eq!(page.next, 1);
    // A label of 64 bytes, each escaped to two, fits the point's share.
    let longest = "\"".repeat(64);
    let (_manager, cells) = point_cells(&[(longest.as_str(), 1, 1)]);
    let page = export(
        &mirror.reader(),
        Some(&cells),
        EPOCH,
        0,
        1,
        None,
        usize::MAX,
    )
    .unwrap();
    let reply = crate::json::trace_export(&page);
    let empty = crate::json::trace_export(&ExportPage {
        points: Vec::new(),
        ..page.clone()
    });
    assert!(
        reply.len() - empty.len() <= crate::api::MAX_POINT_REPLY,
        "{reply}"
    );
}

/// Review of #867: a record in a recycled or unknown journal has no client
/// to check, so the id it references goes unnamed even when one cell holds
/// it, also when another record of the id is in a live journal of the
/// cell's client: a client that wrote another client's id into its own
/// journal is never named after it once that journal is recycled.
#[test]
fn a_point_referenced_from_a_journal_with_no_client_is_unnamed() {
    let mut mirror = mirror(16);
    let recycled = RecycledJournal {
        journal: 11,
        stream: 3,
        lane: Lane::ZERO,
        incarnation: 1,
        state: JournalState::Closed,
        boundary: Some(64),
        pairs: [NotedPublisher {
            journal: 0,
            attempted: 0,
        }; MAX_RECYCLE_PAIRS],
        pair_count: 0,
        sequence: 2,
    };
    assert!(mirror.write_log(0, Some(&recycled)));
    // Id 5 only from the recycled journal 11; id 6 from live journal 10
    // (client 1) and from unknown journal 12; id 7 from journal 10 alone.
    for (journal, sequence, id) in [(11, 0, 5u16), (10, 0, 6), (12, 0, 6), (10, 1, 7)] {
        let _ = mirror
            .append(journal, sequence, &application_payload(id))
            .unwrap();
    }
    let (_manager, cells) = point_cells(&[("five", 1, 5), ("six", 1, 6), ("seven", 1, 7)]);
    let page = export(
        &mirror.reader(),
        Some(&cells),
        EPOCH,
        0,
        16,
        None,
        usize::MAX,
    )
    .unwrap();
    let names: Vec<(u16, Option<&str>)> = page
        .points
        .iter()
        .map(|point| (point.id, point.label.as_deref()))
        .collect();
    assert_eq!(names, vec![(5, None), (6, None), (7, Some("seven"))]);
}

/// karyos#1452: a page whose records come from a closed subscriber
/// journal names that journal live with its final delivery boundary, so
/// a reader that reads forward only learns the boundary from the page
/// that carries the journal's last records, never from a later one.
#[test]
fn a_closed_subscriber_journal_is_named_with_its_final_delivery_boundary() {
    let mut mirror = mirror(16);
    let mut closed = JournalEntry::open(20, 3, JournalKind::Subscriber, 2, 16);
    closed.join = Some(100);
    closed.boundary = Some(4096);
    closed.state = JournalState::Closed;
    assert!(mirror.write_entry(1, Some(&closed)));
    for sequence in 0..3 {
        let _ = mirror.append(20, sequence, &[sequence, !sequence]).unwrap();
    }
    let page = read_page(&mirror.reader(), EPOCH, 0, 16, None).unwrap();
    assert_eq!(page.records.len(), 3);
    assert_eq!(page.journals.len(), 1, "{:?}", page.journals);
    assert!(
        matches!(&page.journals[0], ExportJournal::Live(entry)
            if entry.journal == 20 && entry.boundary == Some(4096)),
        "{:?}",
        page.journals
    );
    let text = crate::json::trace_export(&page);
    assert!(
        text.contains(r#""state":"closed","kind":"subscriber","#),
        "{text}"
    );
    assert!(text.contains(r#""join":100,"boundary":4096,"#), "{text}");
}

mod sampling_evidence {
    //! Regression tests for karyos#1460 (stages R7, R10 and R11): raw trace
    //! export of layout version 5 publisher sampling declarations through
    //! the mirror, export page and JSON reply path, decoded with the
    //! lossless `karyos-trace` reader and checked against live publisher
    //! journal page bindings (kept distinct from full attestation of wire
    //! `stream_id` and `session_id`).

    use core::num::NonZeroU32;
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::io;

    use karyos_driver::{DriverConfig, EmbeddedDriver};
    use karyos_protocol::frame::TraceExtension;
    use karyos_protocol::trace_hook::{Committed, PublicationIdentity, PublishContext, TraceHook};
    use karyos_sys::record_journal::DropRange;
    use karyos_sys::trace_mirror::MAX_MIRROR_PAYLOAD;
    use karyos_trace::{
        BufferedIds, ClockProvenance, HostMonotonicClock, Metadata, ObservedTime, Point,
        PublicationId, PublishSampling, RECORD_VERSION, RECORD_VERSION_4, RECORD_VERSION_5,
        RECORD_WORDS, RandomSource, Sampling, SamplingClass, Stamp, TraceAgent, TraceError,
        TraceIds, TraceRecord, Value, decode_record_with_sampling,
        encode_publish_record_with_sampling, encode_record,
    };

    use super::*;
    use crate::api::{MAX_JOURNAL_REPLY, MAX_POINT_REPLY, MAX_RECORD_REPLY};
    use crate::trace_window::tests::mirror::traced;

    struct StepRandom(u64);

    impl RandomSource for StepRandom {
        fn fill(&mut self, words: &mut [u64]) -> io::Result<()> {
            for word in words {
                self.0 += 1;
                *word = self.0;
            }
            Ok(())
        }
    }

    fn driver_epoch(driver: &EmbeddedDriver) -> u128 {
        let [high, low] = driver.driver_id();
        u128::from(high) << 64 | u128::from(low)
    }

    fn epoch_driver_id(epoch: u128) -> [u64; 2] {
        [
            u64::try_from(epoch >> 64).unwrap(),
            u64::try_from(epoch & u128::from(u64::MAX)).unwrap(),
        ]
    }

    /// Optional test-fixture expectation for verifying that a test constructed
    /// the intended export page epoch and live publisher journal coordinates.
    ///
    /// Kept strictly separate from [`page_bound_publish_sampling`]: page-only
    /// evidence cannot consult an expected handle or external identity.
    #[derive(Clone, Copy)]
    struct ExpectedPageFixture {
        epoch: u128,
        /// Expected live publisher journal `registration`: the positive
        /// observed publication handle checked by the driver at journal
        /// creation. No payload word can corroborate this handle.
        observed_registration: u64,
        /// Expected live publisher journal `stream`: the stream's aggregate
        /// registration, which equals raw record word 3
        /// (`decoded.publication.registration`), not either signed wire id
        /// in word 4.
        aggregate_registration: u64,
        incarnation: u64,
        lane: u8,
    }

    /// Test-only fixture assertion verifying that `page` was constructed with
    /// `expected.epoch` and a unique live `Publisher` entry for `journal_id`
    /// carrying the expected fixture coordinates.
    fn assert_expected_page_fixture(
        page: &ExportPage,
        journal_id: u64,
        expected: ExpectedPageFixture,
    ) {
        assert_eq!(page.epoch, expected.epoch);
        let mut matches = page
            .journals
            .iter()
            .filter(|journal| export_journal_id(journal) == journal_id);
        let Some(ExportJournal::Live(live)) = matches.next() else {
            panic!(
                "expected live journal {journal_id} in fixture page: {:?}",
                page.journals
            );
        };
        assert!(
            matches.next().is_none(),
            "expected unique journal {journal_id} in fixture page: {:?}",
            page.journals
        );
        assert_eq!(live.kind, JournalKind::Publisher);
        assert_eq!(live.registration, expected.observed_registration);
        assert_eq!(live.stream, expected.aggregate_registration);
        assert_eq!(live.incarnation, expected.incarnation);
        assert_eq!(live.lane.get(), expected.lane);
    }

    /// Test-only hypothetical lookup key for an independent external
    /// driver-side mapping from full `(driver, aggregate_registration,
    /// incarnation)` to the exact signed wire `(stream_id, session_id)`.
    ///
    /// A model of a mapping held apart from the page, kept for its ambiguity
    /// cases. The mapping of the export itself is the `wire` member of the
    /// live entry (ADR-0144; [`attested_publish_sampling`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct HypotheticalExternalWireKey {
        driver: [u64; 2],
        aggregate_registration: u64,
        incarnation: u64,
    }

    /// Test-only hypothetical signed wire id pair `(stream_id, session_id)`
    /// for [`HypotheticalExternalWireKey`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct HypotheticalExternalWireIds {
        stream_id: i32,
        session_id: i32,
    }

    /// Extracts the `"epoch":"..."` string value from a `trace-export` JSON
    /// reply without decoding or normalizing it.
    fn parse_export_epoch_hex(json: &str) -> &str {
        let prefix = r#""epoch":""#;
        let start = json.find(prefix).expect("export JSON missing epoch field") + prefix.len();
        let rest = &json[start..];
        let end = rest.find('"').expect("unterminated epoch string");
        &rest[..end]
    }

    /// Parses every record's `"payload":[...]` array from a `trace-export`
    /// JSON reply as exact decimal `u64` words alongside each word's raw
    /// decimal text, refusing non-decimal syntax or `u64` overflow.
    fn parse_export_payloads(json: &str) -> Vec<(Vec<String>, [u64; RECORD_WORDS])> {
        let records_start = json
            .find(r#""records":["#)
            .expect("export JSON missing records array");
        let after_records = &json[records_start + r#""records":["#.len()..];
        let records_end = after_records
            .find(r#"],"next":"#)
            .expect("export JSON missing end of records array");
        let records_slice = &after_records[..records_end];

        let mut parsed = Vec::new();
        let mut rest = records_slice;
        while let Some(pos) = rest.find(r#""payload":["#) {
            let after_key = &rest[pos + r#""payload":["#.len()..];
            let close = after_key.find(']').expect("unterminated payload array");
            let items: Vec<&str> = after_key[..close].split(',').collect();
            assert_eq!(
                items.len(),
                RECORD_WORDS,
                "expected {RECORD_WORDS} payload words in export JSON"
            );
            let mut raw = Vec::with_capacity(RECORD_WORDS);
            let mut words = [0u64; RECORD_WORDS];
            for (slot, token) in words.iter_mut().zip(items) {
                assert!(
                    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()),
                    "payload word must be an exact unsigned decimal integer: {token:?}"
                );
                *slot = token
                    .parse::<u64>()
                    .expect("payload word must parse losslessly as u64");
                raw.push(token.to_owned());
            }
            parsed.push((raw, words));
            rest = &after_key[close + 1..];
        }
        parsed
    }

    fn canonical_record_json(record: &ExportRecord) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            r#"{{"seq":{},"journal":{},"sequence":{},"payload":["#,
            record.seq, record.journal, record.sequence
        );
        for (index, word) in record.payload.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(out, "{word}");
        }
        out.push_str("]}");
        out
    }

    fn decode_payload(
        record: &ExportRecord,
    ) -> Result<(TraceRecord, Option<PublishSampling>, Stamp), TraceError> {
        let words = <&[u64; RECORD_WORDS]>::try_from(record.payload.as_slice()).unwrap();
        decode_record_with_sampling(words)
    }

    fn export_journal_id(journal: &ExportJournal) -> u64 {
        match journal {
            ExportJournal::Live(entry) => entry.journal,
            ExportJournal::Recycled(entry) => entry.journal,
            ExportJournal::Unknown { journal } | ExportJournal::Unreadable { journal } => *journal,
        }
    }

    /// Test-only page-only binding predicate: uses only `page` and `record`,
    /// with no expected handle or external expected identity.
    ///
    /// Returns the decoded layout version 5 sampling declaration only when:
    ///
    /// - `record` appears verbatim in `page.records` and decodes as a layout
    ///   version 5 `Point::Publish` record with a valid `PublishSampling`.
    /// - `page.epoch` matches the decoded record's full driver words
    ///   `[high, low]` (`decoded.publication.driver`, raw words 1 and 2).
    /// - `page.journals` contains exactly one entry for `record.journal`
    ///   across all variants (live, recycled, unknown and unreadable), and
    ///   that sole entry is a live `Publisher` journal.
    /// - That live journal carries any positive observed publication handle
    ///   (`live.registration != 0`); no payload word can corroborate that
    ///   handle.
    /// - `live.stream` equals the decoded record's aggregate registration
    ///   (raw word 3, `decoded.publication.registration`), and `live.lane`
    ///   and `live.incarnation` match the decoded record.
    ///
    /// Ambiguity in `page.journals` (multiple live entries, repeated
    /// identical entries, or any non-live variant alongside a live entry for
    /// the same journal) fails closed independent of row order, even when
    /// individual entries would be valid on their own.
    ///
    /// This predicate checks **page-only binding**, not full attestation:
    /// `decoded.publication.stream_id` and `decoded.publication.session_id`
    /// (the signed wire ids packed in word 4) are publisher claims
    /// uncorroborated by a standalone export page and are never trusted as
    /// verified here.
    ///
    /// Loss metadata (`page.lost`, `JournalState::WriterLost`, journal drop
    /// ranges and `lost_before`/`unstable`) is kept distinct from page
    /// binding: page binding checks live publisher journal identity
    /// alignment, not completeness.
    fn page_bound_publish_sampling(
        page: &ExportPage,
        record: &ExportRecord,
    ) -> Option<PublishSampling> {
        if !page.records.iter().any(|candidate| candidate == record) {
            return None;
        }
        let words = <&[u64; RECORD_WORDS]>::try_from(record.payload.as_slice()).ok()?;
        let (decoded, sampling, _stamp) = decode_record_with_sampling(words).ok()?;
        let sampling = sampling?;
        if decoded.point != Point::Publish {
            return None;
        }
        if decoded.publication.driver != epoch_driver_id(page.epoch) {
            return None;
        }
        let mut journal_matches = page
            .journals
            .iter()
            .filter(|journal| export_journal_id(journal) == record.journal);
        let Some(ExportJournal::Live(live)) = journal_matches.next() else {
            return None;
        };
        if journal_matches.next().is_some() {
            return None;
        }
        let matches_journal = live.kind == JournalKind::Publisher && live.registration != 0;
        let matches_record = decoded.publication.registration == live.stream
            && decoded.publication.incarnation == live.incarnation
            && decoded.lane == live.lane.get();
        (matches_journal && matches_record).then_some(sampling)
    }

    /// The full attestation of ADR-0138 (decision 5) over one page: the page
    /// binding of [`page_bound_publish_sampling`], and both signed ids of
    /// word 4 equal to the wire ids that the same live entry states
    /// (ADR-0144). An entry that states none corroborates nothing.
    fn attested_publish_sampling(
        page: &ExportPage,
        record: &ExportRecord,
    ) -> Option<PublishSampling> {
        let sampling = page_bound_publish_sampling(page, record)?;
        let (decoded, _, _) = decode_payload(record).ok()?;
        // The page binding found exactly one entry, live.
        let wire = page.journals.iter().find_map(|journal| match journal {
            ExportJournal::Live(live) if live.journal == record.journal => live.wire,
            _ => None,
        })?;
        (decoded.publication.stream_id == wire.stream_id
            && decoded.publication.session_id == wire.session_id)
            .then_some(sampling)
    }

    /// ADR-0144 through a real driver: the entry of an opted-in publisher's
    /// journal states the stream's own wire ids, the exported JSON carries
    /// them, and with them a declaration is attested. Records of the same
    /// journal that claim another stream, another session or the two
    /// exchanged stay page bound and are not attested. The mapping stands
    /// once the journal ended, while the table holds it.
    #[test]
    fn the_driver_states_the_wire_ids_that_attest_a_declaration() {
        let mut fixture = traced(DriverConfig::default());
        let publication = fixture.publication;
        let declared = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
        let (stream_id, session_id) = (5, -7);
        for (index, claimed) in [
            (stream_id, session_id),
            (stream_id + 1, session_id),
            (stream_id, session_id + 1),
            (session_id, stream_id),
        ]
        .into_iter()
        .enumerate()
        {
            let position = 64 * index as u64;
            let ids = TraceIds {
                trace_id: [1, 2],
                span_id: 3 + position,
                parent_span_id: 0,
                message_id: 1 + index as u64,
            };
            let (mut record, _) = sample_publish_record_for_driver_and_wire_ids(
                publication.driver,
                publication.registration,
                claimed.0,
                claimed.1,
                publication.incarnation,
                0,
                position,
                ids,
                true,
            );
            record.observed.clock = 1;
            let stamp = Stamp {
                time: record.observed.time,
                clock: 1,
                epoch: 1,
            };
            let _ = fixture
                .publisher
                .record_publish_with_sampling(&record, declared, stamp)
                .unwrap();
        }
        let _ = fixture.driver.do_work().unwrap();
        let epoch = driver_epoch(&fixture.driver);
        let check = |driver: &EmbeddedDriver, state: JournalState| {
            let page = read_page(&driver.trace_mirror(), epoch, 0, 16, None).unwrap();
            assert_eq!(page.records.len(), 4);
            assert!(
                matches!(&page.journals[..], [ExportJournal::Live(live)] if live.state == state),
                "{:?}",
                page.journals
            );
            let json = crate::json::trace_export(&page);
            assert!(
                json.contains(r#""wire":{"stream_id":5,"session_id":-7}"#),
                "{json}"
            );
            for record in &page.records {
                assert_eq!(page_bound_publish_sampling(&page, record), Some(declared));
            }
            let attested: Vec<_> = page
                .records
                .iter()
                .map(|record| attested_publish_sampling(&page, record))
                .collect();
            assert_eq!(attested, [Some(declared), None, None, None]);
        };
        check(&fixture.driver, JournalState::Open);
        fixture.publisher.close();
        let _ = fixture.driver.do_work().unwrap();
        check(&fixture.driver, JournalState::Closed);
    }

    /// The mapping counts only on the page and in the entry that bind the
    /// record: an entry that states none, one whose aggregate registration
    /// or incarnation is another's although its ids match, a second entry,
    /// and a journal recycled, unknown or unreadable attest nothing.
    #[test]
    fn wire_ids_attest_only_with_the_page_binding_of_their_entry() {
        let declared = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
        let ids = TraceIds {
            trace_id: [1, 2],
            span_id: 3,
            parent_span_id: 0,
            message_id: 1,
        };
        // Wire ids 1001 and 7, aggregate registration 41, incarnation 2.
        let (record, stamp) = sample_publish_record(41, 2, 1, 0, ids, true);
        let words = encode_publish_record_with_sampling(&record, declared, stamp).unwrap();
        let wire = karyos_sys::trace_mirror::WireIds {
            stream_id: 1001,
            session_id: 7,
        };
        let mut bound = publisher_entry(10, 1, 9, 41, 2, 1);
        bound.wire = Some(wire);
        let mut mirror = trace_mirror(2, 1, 4, 4).unwrap();
        let _ = mirror.append(10, 0, &words).unwrap();
        let mut attested = |entry: Option<JournalEntry>| {
            assert!(mirror.write_entry(0, entry.as_ref()));
            let page = read_page(&mirror.reader(), EPOCH, 0, 4, None).unwrap();
            let found = attested_publish_sampling(&page, &page.records[0]);
            (page, found)
        };
        let (page, found) = attested(Some(bound));
        assert_eq!(found, Some(declared));
        for other in [
            JournalEntry {
                wire: None,
                ..bound
            },
            JournalEntry {
                stream: 42,
                ..bound
            },
            JournalEntry {
                incarnation: 3,
                ..bound
            },
            JournalEntry {
                registration: 0,
                ..bound
            },
            JournalEntry {
                lane: Lane::ZERO,
                ..bound
            },
            // The table entry reused by another journal of the same ids.
            JournalEntry {
                journal: 11,
                ..bound
            },
        ] {
            assert_eq!(attested(Some(other)).1, None, "{other:?}");
        }
        assert_eq!(attested(None).1, None, "unknown");
        let journal = &page.journals[0];
        for journals in [
            vec![journal.clone(), journal.clone()],
            vec![ExportJournal::Unreadable { journal: 10 }],
            vec![journal.clone(), ExportJournal::Unknown { journal: 10 }],
        ] {
            let page = ExportPage {
                journals,
                ..page.clone()
            };
            assert_eq!(attested_publish_sampling(&page, &page.records[0]), None);
        }
    }

    /// ADR-0138, Validation: the negative cases of the page binding with the
    /// values the ADR names, each with one thing changed from a page that
    /// binds and attests. `epoch` is `0123456789abcdef0011223344556677`, the
    /// handle 7, the aggregate registration 41, the wire ids -5 and 9, the
    /// incarnation 2 and the lane 1: no two are equal, so a comparison of
    /// the wrong field or half fails.
    #[test]
    fn each_changed_fact_of_the_adrs_vector_ends_the_binding() {
        use karyos_sys::trace_mirror::WireIds;

        let declared = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
        let ids = TraceIds {
            trace_id: [0x51, 0x62],
            span_id: 0x73,
            parent_span_id: 0,
            message_id: 6,
        };
        let high = 0x0123_4567_89ab_cdef;
        let low = 0x0011_2233_4455_6677;
        let words = |driver, registration, (stream_id, session_id), incarnation, lane| {
            let (record, stamp) = sample_publish_record_for_driver_and_wire_ids(
                driver,
                registration,
                stream_id,
                session_id,
                incarnation,
                lane,
                4096,
                ids,
                true,
            );
            encode_publish_record_with_sampling(&record, declared, stamp).unwrap()
        };
        let wire = (-5, 9);
        let vector = words([high, low], 41, wire, 2, 1);
        assert_eq!((vector[1], vector[2], vector[3]), (high, low, 41));
        let mut entry = publisher_entry(10, 1, 7, 41, 2, 1);
        entry.wire = Some(WireIds {
            stream_id: wire.0,
            session_id: wire.1,
        });
        // The binding and the attestation of `payload` beside `entry`.
        let read = |entry: Option<JournalEntry>, payload: &[u64; RECORD_WORDS]| {
            let mut mirror = trace_mirror(2, 1, 4, 4).unwrap();
            assert!(mirror.write_entry(0, entry.as_ref()));
            let _ = mirror.append(10, 0, payload).unwrap();
            let page = read_page(&mirror.reader(), EPOCH, 0, 4, None).unwrap();
            assert_eq!(
                parse_export_epoch_hex(&crate::json::trace_export(&page)),
                "0123456789abcdef0011223344556677"
            );
            assert_eq!(page.records[0].payload, payload);
            let record = &page.records[0];
            (
                page_bound_publish_sampling(&page, record),
                attested_publish_sampling(&page, record),
            )
        };
        assert_eq!(read(Some(entry), &vector), (Some(declared), Some(declared)));

        // The record: another driver, by its halves exchanged and by one bit
        // of either word, the handle or a wire id in word 3, and another lane
        // or incarnation.
        let mut refused = vec![
            words([low, high], 41, wire, 2, 1),
            words([high, low], 7, wire, 2, 1),
            words([high, low], 9, wire, 2, 1),
            words([high, low], u64::from((-5i32).cast_unsigned()), wire, 2, 1),
            words([high, low], 41, wire, 3, 1),
            words([high, low], 41, wire, 2, 2),
        ];
        for bit in 0..u64::BITS {
            refused.push(words([high ^ (1 << bit), low], 41, wire, 2, 1));
            refused.push(words([high, low ^ (1 << bit)], 41, wire, 2, 1));
        }
        for payload in &refused {
            assert_eq!(read(Some(entry), payload), (None, None), "{payload:x?}");
        }

        // The entry: any other positive handle changes nothing; zero, the
        // handle and a wire id as `stream`, another lane or
        // incarnation, another kind, and no entry bind nothing.
        for registration in [1, 8, 41, u64::MAX] {
            let other = JournalEntry {
                registration,
                ..entry
            };
            assert_eq!(read(Some(other), &vector), (Some(declared), Some(declared)));
        }
        let of = |registration, stream, incarnation, lane| JournalEntry {
            registration,
            stream,
            incarnation,
            lane: Lane::try_new(lane).unwrap(),
            ..entry
        };
        for other in [
            of(0, 41, 2, 1),
            of(41, 7, 2, 1),
            of(7, 7, 2, 1),
            of(7, u64::from((-5i32).cast_unsigned()), 2, 1),
            of(7, 9, 2, 1),
            of(7, 41, 3, 1),
            of(7, 41, 2, 2),
        ] {
            assert_eq!(read(Some(other), &vector), (None, None), "{other:?}");
            let unmapped = JournalEntry {
                wire: None,
                ..other
            };
            assert_eq!(read(Some(unmapped), &vector), (None, None), "{unmapped:?}");
        }
        // Only a publisher entry may state wire ids.
        let subscriber = JournalEntry {
            kind: JournalKind::Subscriber,
            wire: None,
            ..entry
        };
        assert_eq!(read(Some(subscriber), &vector), (None, None));
        assert_eq!(read(None, &vector), (None, None));

        // Word 4 changes no result of the binding, and both of its ids must
        // equal the entry's for the attestation.
        for claimed in [(-5, 10), (-6, 9), (5, 9), (-5, -9), (9, -5)] {
            let payload = words([high, low], 41, claimed, 2, 1);
            assert_eq!(read(Some(entry), &payload), (Some(declared), None));
        }
        let unmapped = JournalEntry {
            wire: None,
            ..entry
        };
        assert_eq!(read(Some(unmapped), &vector), (Some(declared), None));
    }

    /// Test-only hypothetical full-attestation predicate combining
    /// page-only evidence ([`page_bound_publish_sampling`]) with an
    /// independent external driver-side mapping indexed by full
    /// `(driver, aggregate_registration, incarnation)` to the exact signed
    /// `(stream_id, session_id)` pair.
    ///
    /// Hypothetical only: the export states the mapping in the page's own
    /// entry instead ([`attested_publish_sampling`]).
    /// Requires exactly one external row matching the full key and fails
    /// closed on missing, duplicate or conflicting rows independent of row
    /// order, as well as any failed page binding or mismatched wire id.
    fn hypothetical_full_attestation(
        page: &ExportPage,
        record: &ExportRecord,
        external_mapping: &[(HypotheticalExternalWireKey, HypotheticalExternalWireIds)],
    ) -> Option<PublishSampling> {
        let sampling = page_bound_publish_sampling(page, record)?;
        let words = <&[u64; RECORD_WORDS]>::try_from(record.payload.as_slice()).ok()?;
        let (decoded, _, _) = decode_record_with_sampling(words).ok()?;
        let key = HypotheticalExternalWireKey {
            driver: decoded.publication.driver,
            aggregate_registration: decoded.publication.registration,
            incarnation: decoded.publication.incarnation,
        };
        let mut key_matches = external_mapping
            .iter()
            .filter_map(|(entry_key, wire_ids)| (*entry_key == key).then_some(*wire_ids));
        let mapped = key_matches.next()?;
        if key_matches.next().is_some() {
            return None;
        }
        (decoded.publication.stream_id == mapped.stream_id
            && decoded.publication.session_id == mapped.session_id)
            .then_some(sampling)
    }

    /// Test-only consumer-side record identity key:
    /// `(source_epoch, journal, sequence)`.
    ///
    /// Excludes the mirror ring cursor (`record.seq`): re-reading the same
    /// journal record at another mirror cursor is not a new record, and
    /// changing `record.seq` alone never confers trust.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct RecordIdentityKey {
        source_epoch: u128,
        journal: u64,
        sequence: u64,
    }

    /// Test-only exact 25-word record evidence tied to a single export
    /// page's `epoch`, `record.journal` and `record.sequence`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct RecordEvidence {
        key: RecordIdentityKey,
        payload: [u64; RECORD_WORDS],
    }

    impl RecordEvidence {
        /// Builds evidence strictly from `page.records[record_index]` on
        /// `page`, so a record from another page cannot be paired with
        /// `page.epoch`.
        fn from_page_record(page: &ExportPage, record_index: usize) -> Option<Self> {
            let record = page.records.get(record_index)?;
            let payload = <[u64; RECORD_WORDS]>::try_from(record.payload.as_slice()).ok()?;
            Some(Self {
                key: RecordIdentityKey {
                    source_epoch: page.epoch,
                    journal: record.journal,
                    sequence: record.sequence,
                },
                payload,
            })
        }
    }

    /// Test-only consumer-side duplicate and conflict classification for
    /// two exported records.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DuplicateEvidenceStatus {
        /// Different `(source_epoch, journal, sequence)` keys: distinct
        /// records that must never share attestation.
        DistinctRecord,
        /// Same `(source_epoch, journal, sequence)` key and all 25 raw
        /// `u64` payload words identical (independent of mirror `seq`).
        IdenticalDuplicate,
        /// Same `(source_epoch, journal, sequence)` key with at least one
        /// differing raw `u64` payload word: conflict regardless of
        /// comparison direction.
        ConflictingPayload { first_differing_word: usize },
    }

    fn compare_record_evidence(
        left: &RecordEvidence,
        right: &RecordEvidence,
    ) -> DuplicateEvidenceStatus {
        if left.key != right.key {
            return DuplicateEvidenceStatus::DistinctRecord;
        }
        if let Some(first_differing_word) = left
            .payload
            .iter()
            .zip(right.payload.iter())
            .position(|(lhs, rhs)| lhs != rhs)
        {
            return DuplicateEvidenceStatus::ConflictingPayload {
                first_differing_word,
            };
        }
        DuplicateEvidenceStatus::IdenticalDuplicate
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LedgerEntry {
        payload: [u64; RECORD_WORDS],
        /// Page-only binding derived strictly from
        /// [`page_bound_publish_sampling`] on a validated export page for this
        /// `(source_epoch, journal, sequence)` key and exact 25-word payload.
        page_bound_sampling: Option<PublishSampling>,
        /// First differing payload word once a conflicting 25-word payload has
        /// been observed for this key. Irrevocable once set.
        conflict_word: Option<usize>,
    }

    /// Test-only consumer-side duplicate-evidence ledger keyed by
    /// [`RecordIdentityKey`] under ADR-0138.
    ///
    /// A single `(source_epoch, journal, sequence)` key delivered twice with
    /// identical 25 words counts as one record, and page-only binding
    /// established by either delivery holds for it regardless of arrival order
    /// (`None` then `Some` matches `Some` then `None`). Any differing payload
    /// word for the same key poisons that key as conflicted irrevocably
    /// regardless of arrival order or subsequent repeats. Keyless 25-word
    /// copies cannot be observed or queried and never lend or borrow page
    /// binding, and words alone never promote an unbound record. Not a
    /// shipping API.
    #[derive(Default)]
    struct RecordEvidenceLedger {
        entries: HashMap<RecordIdentityKey, LedgerEntry>,
    }

    impl RecordEvidenceLedger {
        /// Observes `page.records[record_index]` using genuine page-only
        /// binding ([`page_bound_publish_sampling`]). Returns `None` if
        /// `record_index` is out of bounds or the payload is not 25 words.
        fn observe_page_record(
            &mut self,
            page: &ExportPage,
            record_index: usize,
        ) -> Option<DuplicateEvidenceStatus> {
            let evidence = RecordEvidence::from_page_record(page, record_index)?;
            let record = page.records.get(record_index)?;
            let page_bound = page_bound_publish_sampling(page, record);
            Some(self.observe_validated(evidence, page_bound))
        }

        fn observe_validated(
            &mut self,
            evidence: RecordEvidence,
            page_bound: Option<PublishSampling>,
        ) -> DuplicateEvidenceStatus {
            match self.entries.get_mut(&evidence.key) {
                None => {
                    let _ = self.entries.insert(
                        evidence.key,
                        LedgerEntry {
                            payload: evidence.payload,
                            page_bound_sampling: page_bound,
                            conflict_word: None,
                        },
                    );
                    DuplicateEvidenceStatus::DistinctRecord
                }
                Some(entry) => {
                    if let Some(first_differing_word) = entry.conflict_word {
                        return DuplicateEvidenceStatus::ConflictingPayload {
                            first_differing_word,
                        };
                    }
                    if let Some(first_differing_word) = entry
                        .payload
                        .iter()
                        .zip(evidence.payload.iter())
                        .position(|(lhs, rhs)| lhs != rhs)
                    {
                        entry.conflict_word = Some(first_differing_word);
                        entry.page_bound_sampling = None;
                        DuplicateEvidenceStatus::ConflictingPayload {
                            first_differing_word,
                        }
                    } else {
                        // Identical 25 words for the same key: one record,
                        // and page binding established by either delivery
                        // holds. `page_bound` is derived deterministically
                        // from the identical 25 words via
                        // `page_bound_publish_sampling`, so two `Some` values
                        // cannot disagree; never conflate metadata with a
                        // payload word difference.
                        match (entry.page_bound_sampling, page_bound) {
                            (None, Some(sampling)) => {
                                entry.page_bound_sampling = Some(sampling);
                            }
                            (Some(existing), Some(incoming)) => {
                                assert_eq!(
                                    existing, incoming,
                                    "derived page_bound_publish_sampling must agree on identical 25-word payloads"
                                );
                            }
                            (Some(_), None) | (None, None) => {}
                        }
                        DuplicateEvidenceStatus::IdenticalDuplicate
                    }
                }
            }
        }

        fn page_bound_sampling(&self, candidate: &RecordEvidence) -> Option<PublishSampling> {
            let entry = self.entries.get(&candidate.key)?;
            (entry.conflict_word.is_none() && entry.payload == candidate.payload)
                .then_some(entry.page_bound_sampling)
                .flatten()
        }

        fn is_conflicted(&self, key: RecordIdentityKey) -> bool {
            self.entries
                .get(&key)
                .is_some_and(|entry| entry.conflict_word.is_some())
        }

        fn record_count(&self) -> usize {
            self.entries.len()
        }
    }

    fn publisher_entry(
        journal: u64,
        client: u64,
        registration: u64,
        stream: u64,
        incarnation: u64,
        lane: u8,
    ) -> JournalEntry {
        let mut entry = JournalEntry::open(journal, client, JournalKind::Publisher, 25, 16);
        entry.registration = registration;
        entry.stream = stream;
        entry.incarnation = incarnation;
        entry.lane = Lane::try_new(lane).unwrap();
        entry
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "test record builder for explicit driver, aggregate and wire id fields"
    )]
    fn sample_publish_record_for_driver_and_wire_ids(
        driver: [u64; 2],
        aggregate_registration: u64,
        stream_id: i32,
        session_id: i32,
        incarnation: u64,
        lane: u8,
        position: u64,
        ids: TraceIds,
        root: bool,
    ) -> (TraceRecord, Stamp) {
        let observed = ObservedTime {
            time: 1_000 + position,
            clock: 1,
            epoch: 1,
            uncertainty: 5,
        };
        let record = TraceRecord {
            point: Point::Publish,
            publication: PublicationId {
                driver,
                registration: aggregate_registration,
                stream_id,
                session_id,
                incarnation,
            },
            lane,
            position,
            ids,
            observed,
            subscriber: None,
            packet: None,
            network: None,
            root,
        };
        let stamp = Stamp {
            time: observed.time,
            clock: observed.clock,
            epoch: observed.epoch,
        };
        (record, stamp)
    }

    fn sample_publish_record_for_driver(
        driver: [u64; 2],
        aggregate_registration: u64,
        incarnation: u64,
        lane: u8,
        position: u64,
        ids: TraceIds,
        root: bool,
    ) -> (TraceRecord, Stamp) {
        sample_publish_record_for_driver_and_wire_ids(
            driver,
            aggregate_registration,
            1001,
            7,
            incarnation,
            lane,
            position,
            ids,
            root,
        )
    }

    pub(super) fn sample_publish_record(
        stream: u64,
        incarnation: u64,
        lane: u8,
        position: u64,
        ids: TraceIds,
        root: bool,
    ) -> (TraceRecord, Stamp) {
        sample_publish_record_for_driver(
            epoch_driver_id(EPOCH),
            stream,
            incarnation,
            lane,
            position,
            ids,
            root,
        )
    }

    /// End-to-end through the real `EmbeddedDriver`, opted-in `TraceAgent`,
    /// trace mirror, `export` and JSON reply: recovers all 25 words and the
    /// exact publisher sampling declaration across policy changes (including
    /// child/parent context independent of root cadence and `Sampled(1)`
    /// kept distinct from `All`), bound to the live publisher journal in the
    /// page.
    #[test]
    fn consumer_recovers_all_25_words_and_sampling_declarations_across_policy_change() {
        let mut fixture = traced(DriverConfig::default());
        let publication = fixture.publication;
        let pub_id = PublicationIdentity {
            driver: publication.driver,
            registration: publication.registration,
            stream_id: publication.stream_id,
            session_id: publication.session_id,
            incarnation: publication.incarnation,
        };
        let context = PublishContext {
            publication: pub_id,
            lane: karyos_trace::Lane::ZERO,
        };
        let ids = BufferedIds::new(64, StepRandom(10)).unwrap();
        let sampled_3 = Sampling::Sampled(NonZeroU32::new(3).unwrap());
        let sampled_1 = Sampling::Sampled(NonZeroU32::new(1).unwrap());
        let mut agent = TraceAgent::new_with_sampling_evidence(
            sampled_3,
            ids,
            HostMonotonicClock::new(1),
            fixture.publisher,
        );

        let parent_ext = TraceExtension::from(TraceIds {
            trace_id: [0x1111, 0x2222],
            span_id: 0x3333,
            parent_span_id: 0x4444,
            message_id: 99,
        });
        let parentless_ext = TraceExtension::from(TraceIds {
            trace_id: [0x5555, 0x6666],
            span_id: 0,
            parent_span_id: 0,
            message_id: 100,
        });

        let mut expected: Vec<(u64, bool, u64, PublishSampling)> = Vec::new();

        // Policy Sampled(3): first root selected.
        let ext = agent.on_publish(None, &context).unwrap();
        agent.on_committed(
            &ext,
            &Committed {
                publication: pub_id,
                lane: karyos_trace::Lane::ZERO,
                position: 0,
            },
        );
        expected.push((
            0,
            true,
            0,
            PublishSampling::new(sampled_3, SamplingClass::RootSelected).unwrap(),
        ));

        // Second root under Sampled(3) is untraced by root cadence.
        assert!(agent.on_publish(None, &context).is_none());

        // Child with parent context is forced traced independent of root cadence.
        let ext = agent.on_publish(Some(&parent_ext), &context).unwrap();
        agent.on_committed(
            &ext,
            &Committed {
                publication: pub_id,
                lane: karyos_trace::Lane::ZERO,
                position: 64,
            },
        );
        expected.push((
            64,
            false,
            parent_ext.span_id,
            PublishSampling::new(sampled_3, SamplingClass::ChildForced).unwrap(),
        ));

        // Parentless join child (zero span_id on incoming context) is also forced traced.
        let ext = agent.on_publish(Some(&parentless_ext), &context).unwrap();
        agent.on_committed(
            &ext,
            &Committed {
                publication: pub_id,
                lane: karyos_trace::Lane::ZERO,
                position: 128,
            },
        );
        expected.push((
            128,
            false,
            0,
            PublishSampling::new(sampled_3, SamplingClass::ChildForced).unwrap(),
        ));

        // Policy change to Sampled(1): must preserve Sampled(1), never normalize to All.
        agent.sampler_mut().set_policy(sampled_1);
        let ext = agent.on_publish(None, &context).unwrap();
        agent.on_committed(
            &ext,
            &Committed {
                publication: pub_id,
                lane: karyos_trace::Lane::ZERO,
                position: 192,
            },
        );
        expected.push((
            192,
            true,
            0,
            PublishSampling::new(sampled_1, SamplingClass::RootSelected).unwrap(),
        ));

        // Policy change to All: both root and child declare All.
        agent.sampler_mut().set_policy(Sampling::All);
        let ext = agent.on_publish(None, &context).unwrap();
        agent.on_committed(
            &ext,
            &Committed {
                publication: pub_id,
                lane: karyos_trace::Lane::ZERO,
                position: 256,
            },
        );
        expected.push((
            256,
            true,
            0,
            PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap(),
        ));

        let ext = agent.on_publish(Some(&parent_ext), &context).unwrap();
        agent.on_committed(
            &ext,
            &Committed {
                publication: pub_id,
                lane: karyos_trace::Lane::ZERO,
                position: 320,
            },
        );
        expected.push((
            320,
            false,
            parent_ext.span_id,
            PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap(),
        ));

        for _ in 0..8 {
            let _ = fixture.driver.do_work().unwrap();
        }

        let instance = driver_epoch(&fixture.driver);
        let page = export(
            &fixture.driver.trace_mirror(),
            None,
            instance,
            0,
            16,
            None,
            usize::MAX,
        )
        .unwrap();
        let json = crate::json::trace_export(&page);

        assert!(page.lost.is_empty(), "{:?}", page.lost);
        assert!(page.points.is_empty(), "{:?}", page.points);
        assert_eq!(page.records.len(), expected.len(), "{page:?}");
        assert_eq!(page.journals.len(), 1, "{:?}", page.journals);

        let ExportJournal::Live(live_journal) = &page.journals[0] else {
            panic!("expected live publisher journal: {:?}", page.journals);
        };
        assert_eq!(live_journal.kind, JournalKind::Publisher);
        assert_ne!(live_journal.registration, 0);
        assert_eq!(live_journal.stream, publication.registration);
        assert_eq!(live_journal.incarnation, publication.incarnation);
        assert_eq!(live_journal.lane, Lane::ZERO);
        assert_eq!(
            ClockProvenance::from_word(live_journal.provenance),
            ClockProvenance::HostMonotonic
        );

        for (record, (position, root, parent_span_id, want_sampling)) in
            page.records.iter().zip(expected)
        {
            assert_eq!(record.payload.len(), RECORD_WORDS);
            assert_eq!(record.payload[0] as u8, RECORD_VERSION_5);
            assert!(
                json.contains(&canonical_record_json(record)),
                "export JSON missing canonical 25-word record for seq {}",
                record.seq
            );

            let (decoded, sampling, _stamp) = decode_payload(record).unwrap();
            assert_eq!(decoded.point, Point::Publish);
            assert_eq!(decoded.publication, publication);
            assert_eq!(decoded.lane, 0);
            assert_eq!(decoded.position, position);
            assert_eq!(decoded.root, root);
            assert_eq!(decoded.ids.parent_span_id, parent_span_id);
            assert_eq!(sampling, Some(want_sampling));

            assert_eq!(
                page_bound_publish_sampling(&page, record),
                Some(want_sampling)
            );
        }
    }

    /// Interleaving layout 3, layout 4 named application point, layout 5
    /// (including word 16 overlapping live trace point cell ids), a
    /// malformed layout 5 declaration and a later valid layout 5 record:
    /// independent cursors make progress without interference, v5 is never
    /// mistaken for v4, the malformed declaration fails decoding cleanly,
    /// and the later valid v5 record still recovers and binds to its live
    /// publisher journal.
    #[test]
    fn interleaved_v3_v4_v5_and_malformed_declaration_preserve_independent_cursors_and_no_v5_v4_confusion()
     {
        const REGISTRATION: u64 = 42;
        const STREAM: u64 = 7;
        const INCARNATION: u64 = 9;
        const LANE: u8 = 2;

        let mut mirror = trace_mirror(4, 4, 16, 4).unwrap();
        let entry = publisher_entry(10, 1, REGISTRATION, STREAM, INCARNATION, LANE);
        assert!(mirror.write_entry(0, Some(&entry)));

        let sampled_4 = Sampling::Sampled(NonZeroU32::new(4).unwrap());
        let decl_all_root =
            PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
        let decl_sampled_root =
            PublishSampling::new(sampled_4, SamplingClass::RootSelected).unwrap();
        let decl_sampled_child =
            PublishSampling::new(sampled_4, SamplingClass::ChildForced).unwrap();

        // seq 0: layout version 3 Publish.
        let (v3_rec, v3_stamp) = sample_publish_record(
            STREAM,
            INCARNATION,
            LANE,
            0,
            TraceIds {
                trace_id: [1, 2],
                span_id: 3,
                parent_span_id: 0,
                message_id: 1,
            },
            true,
        );
        let v3_words = encode_record(&v3_rec, v3_stamp).unwrap();
        assert_eq!(v3_words[0] as u8, RECORD_VERSION);

        // seq 1: layout version 5 Publish (All + RootSelected).
        // Word 16 low 16 bits are 0x0102 (258), intentionally matching a live point cell.
        let (v5_all_rec, v5_all_stamp) = sample_publish_record(
            STREAM,
            INCARNATION,
            LANE,
            64,
            TraceIds {
                trace_id: [10, 20],
                span_id: 30,
                parent_span_id: 0,
                message_id: 2,
            },
            true,
        );
        let v5_all_words =
            encode_publish_record_with_sampling(&v5_all_rec, decl_all_root, v5_all_stamp).unwrap();
        assert_eq!(v5_all_words[0] as u8, RECORD_VERSION_5);
        let overlap_all_id = v5_all_words[16] as u16;
        assert_ne!(overlap_all_id, 0);

        // seq 3: layout version 5 Publish (Sampled(4) + RootSelected).
        // Word 16 low 16 bits are 0x0101 (257), intentionally equal to seq 2's v4 point id.
        let (v5_sampled_rec, v5_sampled_stamp) = sample_publish_record(
            STREAM,
            INCARNATION,
            LANE,
            192,
            TraceIds {
                trace_id: [11, 21],
                span_id: 31,
                parent_span_id: 0,
                message_id: 3,
            },
            true,
        );
        let v5_sampled_words = encode_publish_record_with_sampling(
            &v5_sampled_rec,
            decl_sampled_root,
            v5_sampled_stamp,
        )
        .unwrap();
        let overlap_sampled_id = v5_sampled_words[16] as u16;
        assert_ne!(overlap_sampled_id, 0);
        assert_ne!(overlap_sampled_id, overlap_all_id);

        // seq 2: layout version 4 named application point sharing overlap_sampled_id.
        let metadata = Metadata::new(&[Value::U64(777)]).unwrap();
        let v4_rec = TraceRecord {
            point: Point::Application {
                id: overlap_sampled_id,
                metadata,
            },
            publication: v3_rec.publication,
            lane: LANE,
            position: 128,
            ids: TraceIds {
                trace_id: [12, 22],
                span_id: 32,
                parent_span_id: 0,
                message_id: 4,
            },
            observed: v3_rec.observed,
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        };
        let v4_words = encode_record(&v4_rec, v3_stamp).unwrap();
        assert_eq!(v4_words[0] as u8, RECORD_VERSION_4);

        // seq 4: malformed layout version 5 declaration (reserved bit set in word 16).
        let mut malformed_v5_words = v5_sampled_words;
        malformed_v5_words[16] |= 1 << 16;

        // seq 5: later valid layout version 5 Publish (Sampled(4) + ChildForced).
        let (v5_later_rec, v5_later_stamp) = sample_publish_record(
            STREAM,
            INCARNATION,
            LANE,
            320,
            TraceIds {
                trace_id: [13, 23],
                span_id: 33,
                parent_span_id: 0xBEEF,
                message_id: 5,
            },
            false,
        );
        let v5_later_words =
            encode_publish_record_with_sampling(&v5_later_rec, decl_sampled_child, v5_later_stamp)
                .unwrap();

        let all_words = [
            v3_words,
            v5_all_words,
            v4_words,
            v5_sampled_words,
            malformed_v5_words,
            v5_later_words,
        ];
        for (seq, words) in all_words.iter().enumerate() {
            let _ = mirror
                .append(10, u64::try_from(seq).unwrap(), words)
                .unwrap();
        }

        let (_manager, cells) = point_cells(&[
            ("order_accepted", 1, overlap_sampled_id),
            ("overlap_all_root", 1, overlap_all_id),
        ]);
        let reader = mirror.reader();

        // Pages containing only a v5 record whose word 16 overlaps a live point cell
        // must never report any application point.
        for v5_seq in [1u64, 3] {
            let only_v5 = export(
                &reader,
                Some(&cells),
                EPOCH,
                v5_seq,
                1,
                Some(EPOCH),
                usize::MAX,
            )
            .unwrap();
            assert!(
                only_v5.points.is_empty(),
                "seq {v5_seq}: {:?}",
                only_v5.points
            );
        }

        // Two independent cursors (different page sizes) advance without interfering.
        let mut cursor_a = 0u64;
        let mut cursor_b = 0u64;
        let mut seen_a = Vec::new();
        let mut seen_b = Vec::new();
        while cursor_a < 6 || cursor_b < 6 {
            if cursor_a < 6 {
                let page_a = export(
                    &mirror.reader(),
                    Some(&cells),
                    EPOCH,
                    cursor_a,
                    2,
                    Some(EPOCH),
                    usize::MAX,
                )
                .unwrap();
                let json_a = crate::json::trace_export(&page_a);
                for record in &page_a.records {
                    assert!(json_a.contains(&canonical_record_json(record)));
                }
                seen_a.extend(seqs(&page_a));
                cursor_a = page_a.next;
            }
            if cursor_b < 6 {
                let page_b = export(
                    &mirror.reader(),
                    Some(&cells),
                    EPOCH,
                    cursor_b,
                    1,
                    Some(EPOCH),
                    usize::MAX,
                )
                .unwrap();
                let json_b = crate::json::trace_export(&page_b);
                for record in &page_b.records {
                    assert!(json_b.contains(&canonical_record_json(record)));
                }
                seen_b.extend(seqs(&page_b));
                cursor_b = page_b.next;
            }
        }
        assert_eq!(seen_a, vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(seen_b, vec![0, 1, 2, 3, 4, 5]);

        // Full interleaved page: only the v4 record names a point, malformed v5 fails
        // lossless decoding with SamplingPolicy, and the later valid v5 record recovers.
        let page = export(&reader, Some(&cells), EPOCH, 0, 16, Some(EPOCH), usize::MAX).unwrap();
        let json = crate::json::trace_export(&page);
        assert_eq!(seqs(&page), vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(
            page.points,
            vec![ExportPoint {
                id: overlap_sampled_id,
                label: Some("order_accepted".to_owned()),
                client: Some(1),
            }]
        );
        for record in &page.records {
            assert_eq!(record.payload.len(), RECORD_WORDS);
            assert!(json.contains(&canonical_record_json(record)));
        }

        assert_expected_page_fixture(
            &page,
            10,
            ExpectedPageFixture {
                epoch: EPOCH,
                observed_registration: REGISTRATION,
                aggregate_registration: STREAM,
                incarnation: INCARNATION,
                lane: LANE,
            },
        );

        // seq 0: v3 Publish -> no sampling declaration, not page-bound as v5.
        let (rec0, samp0, _) = decode_payload(&page.records[0]).unwrap();
        assert_eq!(rec0.point, Point::Publish);
        assert_eq!(samp0, None);
        assert_eq!(page.records[0].sampling(), Ok(None));
        assert_eq!(page_bound_publish_sampling(&page, &page.records[0]), None);

        // seq 1: v5 Publish (All + RootSelected) -> page-bound.
        let (rec1, samp1, _) = decode_payload(&page.records[1]).unwrap();
        assert_eq!(rec1.point, Point::Publish);
        assert_eq!(samp1, Some(decl_all_root));
        assert_eq!(page.records[1].sampling(), Ok(Some(decl_all_root)));
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[1]),
            Some(decl_all_root)
        );

        // seq 2: v4 Application -> no sampling declaration.
        let (rec2, samp2, _) = decode_payload(&page.records[2]).unwrap();
        assert_eq!(rec2.point, v4_rec.point);
        assert_eq!(samp2, None);
        assert_eq!(page.records[2].sampling(), Ok(None));
        assert_eq!(page_bound_publish_sampling(&page, &page.records[2]), None);

        // seq 3: v5 Publish (Sampled(4) + RootSelected) -> page-bound, not confused with v4.
        let (rec3, samp3, _) = decode_payload(&page.records[3]).unwrap();
        assert_eq!(rec3.point, Point::Publish);
        assert_eq!(samp3, Some(decl_sampled_root));
        assert_eq!(page.records[3].sampling(), Ok(Some(decl_sampled_root)));
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[3]),
            Some(decl_sampled_root)
        );

        // seq 4: malformed v5 declaration -> rejected by lossless reader, not page-bound.
        assert_eq!(
            decode_payload(&page.records[4]),
            Err(TraceError::SamplingPolicy)
        );
        assert_eq!(
            page.records[4].sampling(),
            Err(crate::api::SamplingError::Trace(TraceError::SamplingPolicy))
        );
        assert_eq!(page_bound_publish_sampling(&page, &page.records[4]), None);

        // seq 5: later valid v5 Publish (Sampled(4) + ChildForced) -> recovers and binds.
        let (rec5, samp5, _) = decode_payload(&page.records[5]).unwrap();
        assert_eq!(rec5.point, Point::Publish);
        assert!(!rec5.root);
        assert_eq!(rec5.ids.parent_span_id, 0xBEEF);
        assert_eq!(samp5, Some(decl_sampled_child));
        assert_eq!(page.records[5].sampling(), Ok(Some(decl_sampled_child)));
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[5]),
            Some(decl_sampled_child)
        );

        // Wrong payload length returns PayloadLength, not TraceError::Version.
        let short = crate::api::ExportRecord {
            payload: vec![0; karyos_trace::OBSERVATION_WORDS],
            ..page.records[0].clone()
        };
        assert_eq!(
            short.sampling(),
            Err(crate::api::SamplingError::PayloadLength {
                expected: karyos_trace::RECORD_WORDS,
                actual: karyos_trace::OBSERVATION_WORDS,
            })
        );
    }

    /// Exact byte limits on layout version 5 payloads: v5 records overlapping
    /// a trace point cell id do not charge `MAX_POINT_REPLY`, while a v4
    /// application point does, and one byte below the exact bound leaves the
    /// final record for the next page.
    #[test]
    fn v5_export_enforces_exact_byte_limits_without_charging_point_overhead() {
        let mut mirror = trace_mirror(4, 4, 16, 4).unwrap();
        let entry = publisher_entry(10, 1, 42, 7, 9, 0);
        assert!(mirror.write_entry(0, Some(&entry)));

        let sampled_4 = Sampling::Sampled(NonZeroU32::new(4).unwrap());
        let decl0 = PublishSampling::new(sampled_4, SamplingClass::RootSelected).unwrap();
        let decl1 = PublishSampling::new(Sampling::All, SamplingClass::ChildForced).unwrap();

        let (rec0, stamp0) = sample_publish_record(
            7,
            9,
            0,
            0,
            TraceIds {
                trace_id: [1, 2],
                span_id: 3,
                parent_span_id: 0,
                message_id: 1,
            },
            true,
        );
        let words0 = encode_publish_record_with_sampling(&rec0, decl0, stamp0).unwrap();
        let overlap_id = words0[16] as u16;

        let (rec1, stamp1) = sample_publish_record(
            7,
            9,
            0,
            64,
            TraceIds {
                trace_id: [4, 5],
                span_id: 6,
                parent_span_id: 3,
                message_id: 2,
            },
            false,
        );
        let words1 = encode_publish_record_with_sampling(&rec1, decl1, stamp1).unwrap();

        let rec2 = TraceRecord {
            point: Point::Application {
                id: overlap_id,
                metadata: Metadata::NONE,
            },
            publication: rec0.publication,
            lane: 0,
            position: 128,
            ids: TraceIds {
                trace_id: [7, 8],
                span_id: 9,
                parent_span_id: 0,
                message_id: 3,
            },
            observed: rec0.observed,
            subscriber: None,
            packet: None,
            network: None,
            root: false,
        };
        let words2 = encode_record(&rec2, stamp0).unwrap();

        let _ = mirror.append(10, 0, &words0).unwrap();
        let _ = mirror.append(10, 1, &words1).unwrap();
        let _ = mirror.append(10, 2, &words2).unwrap();

        let (_manager, cells) = point_cells(&[("overlap", 1, overlap_id)]);
        let reader = mirror.reader();

        let len0 = crate::json::export_record_len_of(0, 10, 0, &words0);
        let len1 = crate::json::export_record_len_of(1, 10, 1, &words1);
        let len2 = crate::json::export_record_len_of(2, 10, 2, &words2);

        // Two v5 records fit without any MAX_POINT_REPLY charge.
        let bound_two_v5 = crate::json::EXPORT_REPLY_OVERHEAD + MAX_JOURNAL_REPLY + len0 + len1;
        let page = export(
            &reader,
            Some(&cells),
            EPOCH,
            0,
            16,
            Some(EPOCH),
            bound_two_v5,
        )
        .unwrap();
        assert_eq!(seqs(&page), vec![0, 1]);
        assert_eq!(page.next, 2);
        assert!(page.points.is_empty(), "{:?}", page.points);
        let json = crate::json::trace_export(&page);
        assert!(
            json.len() <= bound_two_v5 + MAX_RECORD_REPLY + MAX_JOURNAL_REPLY,
            "{}",
            json.len()
        );

        // One byte less leaves seq 1 out.
        let page = export(
            &reader,
            Some(&cells),
            EPOCH,
            0,
            16,
            Some(EPOCH),
            bound_two_v5 - 1,
        )
        .unwrap();
        assert_eq!(seqs(&page), vec![0]);
        assert_eq!(page.next, 1);

        // Adding seq 2 (v4 application point) requires MAX_POINT_REPLY.
        let bound_with_v4 = bound_two_v5 + len2 + MAX_POINT_REPLY;
        let page = export(
            &reader,
            Some(&cells),
            EPOCH,
            0,
            16,
            Some(EPOCH),
            bound_with_v4,
        )
        .unwrap();
        assert_eq!(seqs(&page), vec![0, 1, 2]);
        assert_eq!(page.next, 3);
        assert_eq!(page.points.len(), 1);
        assert_eq!(page.points[0].id, overlap_id);
        assert_eq!(page.points[0].label.as_deref(), Some("overlap"));

        let page = export(
            &reader,
            Some(&cells),
            EPOCH,
            0,
            16,
            Some(EPOCH),
            bound_with_v4 - 1,
        )
        .unwrap();
        assert_eq!(seqs(&page), vec![0, 1]);
        assert_eq!(page.next, 2);
        assert!(page.points.is_empty());
    }

    /// Epoch mismatch, cursor-ahead refusal, malformed mirror records and
    /// overwritten ring loss with layout version 5 payloads: refusals encode
    /// typed JSON, malformed mirror records are lost while later v5 records
    /// deliver, and loss metadata stays distinct from page binding (surviving
    /// v5 records still bind to their live `Publisher` journal while the
    /// page explicitly reports its lost ranges).
    #[test]
    fn v5_export_preserves_loss_and_refusal_semantics() {
        const OBSERVED_REGISTRATION: u64 = 42;
        const AGGREGATE_REGISTRATION: u64 = 7;
        const INCARNATION: u64 = 9;
        const LANE: u8 = 1;
        let expected_fixture = ExpectedPageFixture {
            epoch: EPOCH,
            observed_registration: OBSERVED_REGISTRATION,
            aggregate_registration: AGGREGATE_REGISTRATION,
            incarnation: INCARNATION,
            lane: LANE,
        };

        let mut mirror = trace_mirror(4, 4, 4, 4).unwrap();
        let entry = publisher_entry(
            10,
            1,
            OBSERVED_REGISTRATION,
            AGGREGATE_REGISTRATION,
            INCARNATION,
            LANE,
        );
        assert!(mirror.write_entry(0, Some(&entry)));

        let decl = PublishSampling::new(Sampling::All, SamplingClass::RootSelected).unwrap();
        let make_v5 = |seq: u64| {
            let (rec, stamp) = sample_publish_record(
                AGGREGATE_REGISTRATION,
                INCARNATION,
                LANE,
                seq * 64,
                TraceIds {
                    trace_id: [100 + seq, 200 + seq],
                    span_id: 300 + seq,
                    parent_span_id: 0,
                    message_id: seq + 1,
                },
                true,
            );
            encode_publish_record_with_sampling(&rec, decl, stamp).unwrap()
        };

        let words0 = make_v5(0);
        let words2 = make_v5(2);
        let long = u64::try_from(MAX_MIRROR_PAYLOAD).unwrap() + 1;
        let _ = mirror.append(10, 0, &words0).unwrap();
        let _ = mirror.append_with_length(10, 1, &words0, long).unwrap();
        let _ = mirror.append(10, 2, &words2).unwrap();

        let reader = mirror.reader();

        // Epoch changed refusal.
        let refusal = export(&reader, None, EPOCH, 0, 16, Some(EPOCH + 1), usize::MAX).unwrap_err();
        assert_eq!(refusal, ExportRefusal::EpochChanged { epoch: EPOCH });
        let refusal_json = crate::json::export_refusal(&refusal);
        assert!(
            refusal_json.contains(r#""error":"epoch changed""#),
            "{refusal_json}"
        );
        assert!(
            refusal_json.contains(&format!("{EPOCH:032x}")),
            "{refusal_json}"
        );

        // Cursor ahead refusal.
        let ahead = export(&reader, None, EPOCH, 10, 16, Some(EPOCH), usize::MAX).unwrap_err();
        assert_eq!(ahead, ExportRefusal::Ahead { next: 3 });
        let ahead_json = crate::json::export_refusal(&ahead);
        assert!(
            ahead_json.contains(r#""error":"cursor ahead""#),
            "{ahead_json}"
        );

        // Malformed mirror record at seq 1 is reported lost; seq 0 and seq 2 still decode.
        let page = export(&reader, None, EPOCH, 0, 16, Some(EPOCH), usize::MAX).unwrap();
        let json = crate::json::trace_export(&page);
        assert_eq!(
            page.lost,
            vec![ExportLoss {
                first: 1,
                last: 1,
                reason: LossReason::Malformed,
            }]
        );
        assert_eq!(seqs(&page), vec![0, 2]);
        assert!(json.contains(r#""reason":"malformed""#), "{json}");
        assert_expected_page_fixture(&page, 10, expected_fixture);
        for record in &page.records {
            assert!(json.contains(&canonical_record_json(record)));
            let (_, sampling, _) = decode_payload(record).unwrap();
            assert_eq!(sampling, Some(decl));
            // Loss metadata is distinct from page binding: surviving records
            // still bind to their live Publisher journal even though the
            // page reports a malformed record lost.
            assert_eq!(page_bound_publish_sampling(&page, record), Some(decl));
        }

        // Overwrite past ring capacity (4): append seqs 3..7 so seqs 0..3 are overwritten.
        for seq in 3..7u64 {
            let words = make_v5(seq);
            let _ = mirror.append(10, seq, &words).unwrap();
        }
        let overwritten = export(&reader, None, EPOCH, 0, 16, Some(EPOCH), usize::MAX).unwrap();
        assert_eq!(
            overwritten.lost,
            vec![ExportLoss {
                first: 0,
                last: 2,
                reason: LossReason::Overwritten,
            }]
        );
        assert_eq!(seqs(&overwritten), vec![3, 4, 5, 6]);
        assert_expected_page_fixture(&overwritten, 10, expected_fixture);
        for record in &overwritten.records {
            let (_, sampling, _) = decode_payload(record).unwrap();
            assert_eq!(sampling, Some(decl));
            assert_eq!(
                page_bound_publish_sampling(&overwritten, record),
                Some(decl)
            );
        }

        // A subsequent lossless page from overwritten.next also binds cleanly.
        let words7 = make_v5(7);
        let _ = mirror.append(10, 7, &words7).unwrap();
        let clean = export(
            &reader,
            None,
            EPOCH,
            overwritten.next,
            16,
            Some(EPOCH),
            usize::MAX,
        )
        .unwrap();
        assert!(clean.lost.is_empty());
        assert_eq!(seqs(&clean), vec![7]);
        assert_expected_page_fixture(&clean, 10, expected_fixture);
        assert_eq!(
            page_bound_publish_sampling(&clean, &clean.records[0]),
            Some(decl)
        );
    }

    /// Mismatched live journal fields (kind, zero observed handle,
    /// aggregate registration, incarnation, lane), recycled journals,
    /// unknown journals and unreadable journals fail page binding even when
    /// the 25-word layout version 5 payload remains intact and decodes
    /// cleanly.
    #[test]
    fn mismatched_recycled_unknown_and_unreadable_journals_do_not_bind_v5_payloads() {
        const REGISTRATION: u64 = 42;
        const STREAM: u64 = 7;
        const INCARNATION: u64 = 9;
        const LANE: u8 = 2;

        let mut mirror = trace_mirror(16, 4, 32, 4).unwrap();

        // Journal 10: valid live Publisher matching all dimensions (control).
        assert!(mirror.write_entry(
            0,
            Some(&publisher_entry(
                10,
                1,
                REGISTRATION,
                STREAM,
                INCARNATION,
                LANE
            ))
        ));

        // Journal 11: live Subscriber (wrong kind).
        let mut wrong_kind = JournalEntry::open(11, 1, JournalKind::Subscriber, 25, 16);
        wrong_kind.registration = REGISTRATION;
        wrong_kind.stream = STREAM;
        wrong_kind.incarnation = INCARNATION;
        wrong_kind.lane = Lane::try_new(LANE).unwrap();
        assert!(mirror.write_entry(1, Some(&wrong_kind)));

        // Journal 12: live Publisher, zero observed publication handle.
        assert!(mirror.write_entry(
            2,
            Some(&publisher_entry(12, 1, 0, STREAM, INCARNATION, LANE))
        ));

        // Journal 13: live Publisher, wrong stream.
        assert!(mirror.write_entry(
            3,
            Some(&publisher_entry(
                13,
                1,
                REGISTRATION,
                STREAM + 1,
                INCARNATION,
                LANE
            ))
        ));

        // Journal 14: live Publisher, wrong incarnation.
        assert!(mirror.write_entry(
            4,
            Some(&publisher_entry(
                14,
                1,
                REGISTRATION,
                STREAM,
                INCARNATION + 1,
                LANE
            ))
        ));

        // Journal 15: live Publisher, wrong lane.
        assert!(mirror.write_entry(
            5,
            Some(&publisher_entry(
                15,
                1,
                REGISTRATION,
                STREAM,
                INCARNATION,
                1
            ))
        ));

        // Journal 16: recycled journal in the recycle log.
        let recycled = RecycledJournal {
            journal: 16,
            stream: STREAM,
            lane: Lane::try_new(LANE).unwrap(),
            incarnation: INCARNATION,
            state: JournalState::Closed,
            boundary: Some(64),
            pairs: [NotedPublisher {
                journal: 0,
                attempted: 0,
            }; MAX_RECYCLE_PAIRS],
            pair_count: 0,
            sequence: 2,
        };
        assert!(mirror.write_log(0, Some(&recycled)));

        // Journal 17: unknown (neither in table nor in recycle log).
        // Journal 18: live Publisher whose table entry will be held busy (unreadable).
        assert!(mirror.write_entry(
            6,
            Some(&publisher_entry(
                18,
                1,
                REGISTRATION,
                STREAM,
                INCARNATION,
                LANE
            ))
        ));

        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(8).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let (rec, stamp) = sample_publish_record(
            STREAM,
            INCARNATION,
            LANE,
            0,
            TraceIds {
                trace_id: [0xA1, 0xB2],
                span_id: 0xC3,
                parent_span_id: 0,
                message_id: 1,
            },
            true,
        );
        let words = encode_publish_record_with_sampling(&rec, decl, stamp).unwrap();

        for (seq, journal) in [10u64, 11, 12, 13, 14, 15, 16, 17].into_iter().enumerate() {
            let _ = mirror
                .append(journal, u64::try_from(seq).unwrap(), &words)
                .unwrap();
        }
        // seq 8 belongs to journal 18, exported on its own page while entry 6 is held busy.
        let _ = mirror.append(18, 8, &words).unwrap();

        let page = export(&mirror.reader(), None, EPOCH, 0, 8, Some(EPOCH), usize::MAX).unwrap();
        let json = crate::json::trace_export(&page);
        assert!(page.lost.is_empty());
        assert_eq!(page.records.len(), 8);
        assert_eq!(page.unknown_records, 1);

        assert_expected_page_fixture(
            &page,
            10,
            ExpectedPageFixture {
                epoch: EPOCH,
                observed_registration: REGISTRATION,
                aggregate_registration: STREAM,
                incarnation: INCARNATION,
                lane: LANE,
            },
        );
        for record in &page.records {
            assert!(json.contains(&canonical_record_json(record)));
            // Every payload itself still decodes cleanly to the exact v5 declaration.
            let (decoded, sampling, _) = decode_payload(record).unwrap();
            assert_eq!(decoded.point, Point::Publish);
            assert_eq!(sampling, Some(decl));

            let bound = page_bound_publish_sampling(&page, record);
            if record.journal == 10 {
                assert_eq!(bound, Some(decl));
            } else {
                assert_eq!(
                    bound, None,
                    "journal {} must not bind v5 payload",
                    record.journal
                );
            }
        }

        // Unreadable journal (entry 6 held busy as the page's first record):
        // payload still decodes cleanly, but fails page binding.
        assert!(mirror.hold_entry(6, true));
        let unreadable_page =
            export(&mirror.reader(), None, EPOCH, 8, 1, Some(EPOCH), usize::MAX).unwrap();
        let unreadable_json = crate::json::trace_export(&unreadable_page);
        assert!(unreadable_page.lost.is_empty());
        assert_eq!(unreadable_page.unreadable_records, 1);
        assert_eq!(
            unreadable_page.journals,
            vec![ExportJournal::Unreadable { journal: 18 }]
        );
        let record = &unreadable_page.records[0];
        assert!(unreadable_json.contains(&canonical_record_json(record)));
        let (_, sampling, _) = decode_payload(record).unwrap();
        assert_eq!(sampling, Some(decl));
        assert_eq!(page_bound_publish_sampling(&unreadable_page, record), None);
    }

    /// Real export roundtrip of layout version 5 word 16 at and above sample
    /// `N = 2^21` (including `u32::MAX`), where word 16 exceeds `2^53`: the
    /// JSON reply writes exact decimal integers that parse losslessly as
    /// `u64` and decode to the exact sampling declaration, whereas
    /// representative binary64 coercion loses the low policy/class bits,
    /// fails exact comparison and is refused by `decode_record_with_sampling`.
    #[test]
    fn v5_word16_roundtrips_exact_decimal_above_2_to_53_and_rejects_binary64_coercion() {
        let mut fixture = traced(DriverConfig::default());
        let publication = fixture.publication;
        let pub_id = PublicationIdentity {
            driver: publication.driver,
            registration: publication.registration,
            stream_id: publication.stream_id,
            session_id: publication.session_id,
            incarnation: publication.incarnation,
        };
        let context = PublishContext {
            publication: pub_id,
            lane: karyos_trace::Lane::ZERO,
        };
        let ids = BufferedIds::new(64, StepRandom(100)).unwrap();
        let parent_ext = TraceExtension::from(TraceIds {
            trace_id: [0x2121, 0x3131],
            span_id: 0x4141,
            parent_span_id: 0x5151,
            message_id: 7,
        });

        let cases = [
            (
                NonZeroU32::new(1 << 21).unwrap(),
                SamplingClass::RootSelected,
                None,
                0u64,
            ),
            (
                NonZeroU32::new((1 << 21) + 1).unwrap(),
                SamplingClass::ChildForced,
                Some(parent_ext),
                64u64,
            ),
            (
                NonZeroU32::new(u32::MAX).unwrap(),
                SamplingClass::RootSelected,
                None,
                128u64,
            ),
            (
                NonZeroU32::new(u32::MAX).unwrap(),
                SamplingClass::ChildForced,
                Some(parent_ext),
                192u64,
            ),
        ];

        let mut agent = TraceAgent::new_with_sampling_evidence(
            Sampling::Sampled(cases[0].0),
            ids,
            HostMonotonicClock::new(1),
            fixture.publisher,
        );

        let mut expected = Vec::new();
        for (n, class, incoming, position) in cases {
            let policy = Sampling::Sampled(n);
            agent.sampler_mut().set_policy(policy);
            let ext = agent.on_publish(incoming.as_ref(), &context).unwrap();
            agent.on_committed(
                &ext,
                &Committed {
                    publication: pub_id,
                    lane: karyos_trace::Lane::ZERO,
                    position,
                },
            );
            expected.push((n, PublishSampling::new(policy, class).unwrap()));
        }

        for _ in 0..8 {
            let _ = fixture.driver.do_work().unwrap();
        }

        let instance = driver_epoch(&fixture.driver);
        let page = export(
            &fixture.driver.trace_mirror(),
            None,
            instance,
            0,
            16,
            None,
            usize::MAX,
        )
        .unwrap();
        assert!(page.lost.is_empty(), "{:?}", page.lost);
        assert_eq!(page.records.len(), expected.len());
        let ExportJournal::Live(live_journal) = &page.journals[0] else {
            panic!("expected live publisher journal: {:?}", page.journals);
        };
        assert_expected_page_fixture(
            &page,
            live_journal.journal,
            ExpectedPageFixture {
                epoch: instance,
                observed_registration: live_journal.registration,
                aggregate_registration: publication.registration,
                incarnation: publication.incarnation,
                lane: 0,
            },
        );

        let json = crate::json::trace_export(&page);
        let parsed_payloads = parse_export_payloads(&json);
        assert_eq!(parsed_payloads.len(), expected.len());

        for ((record, (raw_words, parsed_words)), (n, want_sampling)) in
            page.records.iter().zip(parsed_payloads).zip(expected)
        {
            assert_eq!(parsed_words.as_slice(), record.payload.as_slice());
            let word16 = parsed_words[16];
            assert!(
                word16 > (1u64 << 53),
                "word 16 for N={} must exceed 2^53: {word16}",
                n.get()
            );
            assert_eq!(raw_words[16], word16.to_string());
            assert_eq!(raw_words[16].parse::<u64>().unwrap(), word16);

            let (decoded, sampling, _) = decode_record_with_sampling(&parsed_words).unwrap();
            assert_eq!(decoded.point, Point::Publish);
            assert_eq!(sampling, Some(want_sampling));
            assert_eq!(
                page_bound_publish_sampling(&page, record),
                Some(want_sampling)
            );

            // Representative IEEE 754 binary64 coercion cannot preserve the
            // low policy/class bits above 2^53: exact comparison flags
            // corruption and decode_record_with_sampling refuses it.
            let coerced_f64: f64 = raw_words[16].parse().unwrap();
            #[allow(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "intentional IEEE 754 binary64 coercion negative test"
            )]
            let coerced_word16 = coerced_f64 as u64;
            assert_ne!(
                coerced_word16,
                word16,
                "binary64 coercion must not preserve exact word 16 for N={}",
                n.get()
            );
            assert_ne!(
                coerced_word16 & 0xFFFF,
                word16 & 0xFFFF,
                "binary64 coercion must corrupt low policy/class bits for N={}",
                n.get()
            );
            let mut corrupted = parsed_words;
            corrupted[16] = coerced_word16;
            assert_eq!(
                decode_record_with_sampling(&corrupted),
                Err(TraceError::SamplingPolicy),
                "binary64-corrupted word 16 must be refused for N={}",
                n.get()
            );
        }
    }

    /// Focused negatives for driver/page identity and record-versus-journal
    /// identity: even on a valid live `Publisher` journal, a record whose
    /// `publication.driver` disagrees with `page.epoch`, a page whose
    /// `epoch` disagrees with the record's driver words, a record whose
    /// aggregate registration (raw word 3, `publication.registration`),
    /// incarnation or lane disagrees with its live journal, or a live
    /// journal with a zero observed publication handle (`registration == 0`)
    /// all fail page binding while the v5 payload still decodes cleanly.
    #[test]
    fn mismatched_driver_page_and_record_vs_journal_identity_do_not_bind_v5_payloads() {
        const OBSERVED_REGISTRATION: u64 = 42;
        const AGGREGATE_REGISTRATION: u64 = 7;
        const INCARNATION: u64 = 9;
        const LANE: u8 = 2;

        let expected_fixture = ExpectedPageFixture {
            epoch: EPOCH,
            observed_registration: OBSERVED_REGISTRATION,
            aggregate_registration: AGGREGATE_REGISTRATION,
            incarnation: INCARNATION,
            lane: LANE,
        };
        let mut mirror = trace_mirror(8, 4, 16, 4).unwrap();
        // Journal 10: valid live Publisher matching expected_fixture.
        assert!(mirror.write_entry(
            0,
            Some(&publisher_entry(
                10,
                1,
                OBSERVED_REGISTRATION,
                AGGREGATE_REGISTRATION,
                INCARNATION,
                LANE
            ))
        ));
        // Journal 11: live Publisher with zero observed publication handle
        // while aggregate registration, incarnation, lane and driver match.
        assert!(mirror.write_entry(
            1,
            Some(&publisher_entry(
                11,
                1,
                0,
                AGGREGATE_REGISTRATION,
                INCARNATION,
                LANE
            ))
        ));

        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(5).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let ids = |seq: u64| TraceIds {
            trace_id: [0x100 + seq, 0x200 + seq],
            span_id: 0x300 + seq,
            parent_span_id: 0,
            message_id: seq + 1,
        };
        let [epoch_high, epoch_low] = epoch_driver_id(EPOCH);

        let encode = |driver, aggregate_registration, incarnation, lane, seq| {
            let (rec, stamp) = sample_publish_record_for_driver(
                driver,
                aggregate_registration,
                incarnation,
                lane,
                seq * 64,
                ids(seq),
                true,
            );
            encode_publish_record_with_sampling(&rec, decl, stamp).unwrap()
        };

        // seq 0: control on journal 10 (all page-bound identities match).
        let _ = mirror
            .append(
                10,
                0,
                &encode(
                    [epoch_high, epoch_low],
                    AGGREGATE_REGISTRATION,
                    INCARNATION,
                    LANE,
                    0,
                ),
            )
            .unwrap();
        // seq 1: record publication.driver differs from page.epoch.
        let _ = mirror
            .append(
                10,
                1,
                &encode(
                    [epoch_high, epoch_low ^ 1],
                    AGGREGATE_REGISTRATION,
                    INCARNATION,
                    LANE,
                    1,
                ),
            )
            .unwrap();
        // seq 2: record aggregate registration (word 3) differs from live journal stream.
        let _ = mirror
            .append(
                10,
                2,
                &encode(
                    [epoch_high, epoch_low],
                    AGGREGATE_REGISTRATION + 1,
                    INCARNATION,
                    LANE,
                    2,
                ),
            )
            .unwrap();
        // seq 3: record incarnation differs from live journal.
        let _ = mirror
            .append(
                10,
                3,
                &encode(
                    [epoch_high, epoch_low],
                    AGGREGATE_REGISTRATION,
                    INCARNATION + 1,
                    LANE,
                    3,
                ),
            )
            .unwrap();
        // seq 4: record lane differs from live journal.
        let _ = mirror
            .append(
                10,
                4,
                &encode(
                    [epoch_high, epoch_low],
                    AGGREGATE_REGISTRATION,
                    INCARNATION,
                    LANE ^ 1,
                    4,
                ),
            )
            .unwrap();
        // seq 5: record matches journal 11's aggregate registration,
        // incarnation, lane and page.epoch, but journal 11 has a zero
        // observed publication handle.
        let _ = mirror
            .append(
                11,
                5,
                &encode(
                    [epoch_high, epoch_low],
                    AGGREGATE_REGISTRATION,
                    INCARNATION,
                    LANE,
                    5,
                ),
            )
            .unwrap();

        let page = export(
            &mirror.reader(),
            None,
            EPOCH,
            0,
            16,
            Some(EPOCH),
            usize::MAX,
        )
        .unwrap();
        assert_eq!(seqs(&page), vec![0, 1, 2, 3, 4, 5]);
        assert_expected_page_fixture(&page, 10, expected_fixture);

        // Control record binds when page.epoch matches driver words, and
        // fails when page.epoch disagrees with the record's driver words.
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[0]),
            Some(decl)
        );
        let mut wrong_epoch_page = page.clone();
        wrong_epoch_page.epoch = EPOCH + 1;
        assert_eq!(
            page_bound_publish_sampling(&wrong_epoch_page, &wrong_epoch_page.records[0]),
            None
        );

        // Every mismatched record still decodes cleanly to Some(decl), yet
        // must fail page binding.
        for record in &page.records[1..] {
            let (decoded, sampling, _) = decode_payload(record).unwrap();
            assert_eq!(decoded.point, Point::Publish);
            assert_eq!(sampling, Some(decl));
            assert_eq!(
                page_bound_publish_sampling(&page, record),
                None,
                "seq {} must not bind",
                record.seq
            );
        }
    }

    /// Loss metadata stays distinct from page binding: a live `Publisher`
    /// journal in `JournalState::WriterLost` with drop ranges, `lost_before`,
    /// `unstable` and `attempted > stored` still binds matching v5 records
    /// while preserving all journal loss fields in the export page and JSON.
    /// By contrast, a recycled `WriterLost` journal or a live `Subscriber`
    /// `WriterLost` journal fails page binding.
    #[test]
    fn v5_page_binding_coexists_with_writer_lost_and_journal_drop_loss() {
        const OBSERVED_REGISTRATION: u64 = 42;
        const AGGREGATE_REGISTRATION: u64 = 7;
        const INCARNATION: u64 = 9;
        const LANE: u8 = 1;

        let expected_fixture = ExpectedPageFixture {
            epoch: EPOCH,
            observed_registration: OBSERVED_REGISTRATION,
            aggregate_registration: AGGREGATE_REGISTRATION,
            incarnation: INCARNATION,
            lane: LANE,
        };
        let mut mirror = trace_mirror(8, 4, 16, 4).unwrap();

        let drop_range = DropRange {
            first: 5,
            last: 9,
            first_time: 1_000,
            last_time: 1_500,
            clock: 1,
            epoch: 1,
        };
        let mut writer_lost_pub = publisher_entry(
            10,
            1,
            OBSERVED_REGISTRATION,
            AGGREGATE_REGISTRATION,
            INCARNATION,
            LANE,
        );
        writer_lost_pub.state = JournalState::WriterLost;
        writer_lost_pub.attempted = 20;
        writer_lost_pub.stored = 14;
        writer_lost_pub.mirrored = 14;
        writer_lost_pub.lost_before = Some(4);
        writer_lost_pub.unstable = 1;
        writer_lost_pub.ranges[0] = drop_range;
        writer_lost_pub.range_count = 1;
        assert!(mirror.write_entry(0, Some(&writer_lost_pub)));

        // Live Subscriber in WriterLost with matching coordinates: wrong kind.
        let mut writer_lost_sub = JournalEntry::open(11, 1, JournalKind::Subscriber, 25, 16);
        writer_lost_sub.state = JournalState::WriterLost;
        writer_lost_sub.registration = OBSERVED_REGISTRATION;
        writer_lost_sub.stream = AGGREGATE_REGISTRATION;
        writer_lost_sub.incarnation = INCARNATION;
        writer_lost_sub.lane = Lane::try_new(LANE).unwrap();
        assert!(mirror.write_entry(1, Some(&writer_lost_sub)));

        // Recycled WriterLost journal: no longer live in the table.
        let recycled_lost = RecycledJournal {
            journal: 12,
            stream: AGGREGATE_REGISTRATION,
            lane: Lane::try_new(LANE).unwrap(),
            incarnation: INCARNATION,
            state: JournalState::WriterLost,
            boundary: None,
            pairs: [NotedPublisher {
                journal: 0,
                attempted: 0,
            }; MAX_RECYCLE_PAIRS],
            pair_count: 0,
            sequence: 3,
        };
        assert!(mirror.write_log(0, Some(&recycled_lost)));

        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(16).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let (rec, stamp) = sample_publish_record(
            AGGREGATE_REGISTRATION,
            INCARNATION,
            LANE,
            0,
            TraceIds {
                trace_id: [0x99, 0x88],
                span_id: 0x77,
                parent_span_id: 0,
                message_id: 1,
            },
            true,
        );
        let words = encode_publish_record_with_sampling(&rec, decl, stamp).unwrap();

        for (seq, journal) in [(0u64, 10u64), (1, 11), (2, 12)] {
            let _ = mirror.append(journal, seq, &words).unwrap();
        }

        let page = export(
            &mirror.reader(),
            None,
            EPOCH,
            0,
            16,
            Some(EPOCH),
            usize::MAX,
        )
        .unwrap();
        let json = crate::json::trace_export(&page);
        assert!(page.lost.is_empty());
        assert_eq!(seqs(&page), vec![0, 1, 2]);

        // Journal 10 retains all WriterLost and drop/loss metadata in both
        // the typed export page and JSON, while its v5 record still binds.
        let live_pub = page
            .journals
            .iter()
            .find_map(|journal| match journal {
                ExportJournal::Live(entry) if entry.journal == 10 => Some(entry),
                _ => None,
            })
            .unwrap();
        assert_eq!(live_pub.state, JournalState::WriterLost);
        assert_eq!(live_pub.kind, JournalKind::Publisher);
        assert_eq!(
            (
                live_pub.attempted,
                live_pub.stored,
                live_pub.mirrored,
                live_pub.lost_before,
                live_pub.unstable,
            ),
            (20, 14, 14, Some(4), 1)
        );
        assert_eq!(live_pub.ranges(), &[drop_range]);
        assert!(
            json.contains(r#""table":"live","client":1,"state":"writer_lost","kind":"publisher""#),
            "{json}"
        );
        assert!(
            json.contains(
                r#""attempted":20,"stored":14,"mirrored":14,"lost_before":4,"unstable":1,"drops":[{"first":5,"last":9,"first_time":1000,"last_time":1500,"clock":1,"epoch":1}]"#
            ),
            "{json}"
        );
        assert_expected_page_fixture(&page, 10, expected_fixture);
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[0]),
            Some(decl)
        );

        // Live Subscriber WriterLost and Recycled WriterLost decode cleanly
        // but fail page binding.
        for record in &page.records[1..] {
            let (_, sampling, _) = decode_payload(record).unwrap();
            assert_eq!(sampling, Some(decl));
            assert_eq!(
                page_bound_publish_sampling(&page, record),
                None,
                "journal {} must not bind",
                record.journal
            );
        }
    }

    /// Asymmetric golden vector through actual `export` JSON and raw 25-word
    /// payload for karyos#1460 R10:
    ///
    /// - 32 lowercase hex `epoch` `"0123456789abcdef0011223344556677"` with
    ///   leading zero retained, raw word 1 = `0x0123456789abcdef` and raw
    ///   word 2 = `0x0011223344556677`; swapped halves are refused.
    /// - Distinct positive observed publication handle (`live.registration`,
    ///   checked by the driver at journal creation; no payload word can
    ///   corroborate this handle), aggregate registration (`live.stream` and
    ///   raw record word 3), and signed wire ids `stream_id` and `session_id`
    ///   (packed in raw record word 4).
    /// - Two distinct nonzero observed publication handles on two separately
    ///   valid pages with the same journal, aggregate registration and
    ///   identical 25-word payload both bind under page-only evidence, while
    ///   a zero handle fails.
    /// - Mutating `stream_id` alone or `session_id` alone leaves page
    ///   binding intact because neither wire id is corroborated by a
    ///   standalone export page: a standalone page never suffices for full
    ///   attestation.
    /// - An independent, hypothetical-only external mapping keyed by full
    ///   `(driver, aggregate_registration, incarnation)` to the exact signed
    ///   `(stream_id, session_id)` pair (not available today) corroborates
    ///   the golden vector and rejects missing or mismatched wire ids and
    ///   mapping keys.
    #[test]
    fn v5_asymmetric_golden_vector_page_binding_and_hypothetical_wire_id_attestation() {
        const GOLDEN_EPOCH: u128 = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;
        const GOLDEN_EPOCH_HEX: &str = "0123456789abcdef0011223344556677";
        const WORD1_HIGH: u64 = 0x0123_4567_89ab_cdef;
        const WORD2_LOW: u64 = 0x0011_2233_4455_6677;
        const OBSERVED_REGISTRATION: u64 = 4_101;
        const ALT_OBSERVED_REGISTRATION: u64 = 4_102;
        const AGGREGATE_REGISTRATION: u64 = 7_202;
        const STREAM_ID: i32 = -1_003;
        const SESSION_ID: i32 = -2_004;
        const INCARNATION: u64 = 13;
        const LANE: u8 = 2;

        // Distinct observed registration handles, aggregate registration,
        // stream_id and session_id.
        assert_ne!(OBSERVED_REGISTRATION, 0);
        assert_ne!(ALT_OBSERVED_REGISTRATION, 0);
        assert_ne!(OBSERVED_REGISTRATION, ALT_OBSERVED_REGISTRATION);
        assert_ne!(OBSERVED_REGISTRATION, AGGREGATE_REGISTRATION);
        assert_ne!(ALT_OBSERVED_REGISTRATION, AGGREGATE_REGISTRATION);
        assert_ne!(STREAM_ID, SESSION_ID);
        assert_ne!(
            u64::from(u32::from_le_bytes(STREAM_ID.to_le_bytes())),
            AGGREGATE_REGISTRATION
        );
        assert_ne!(
            u64::from(u32::from_le_bytes(SESSION_ID.to_le_bytes())),
            AGGREGATE_REGISTRATION
        );

        let expected_fixture = ExpectedPageFixture {
            epoch: GOLDEN_EPOCH,
            observed_registration: OBSERVED_REGISTRATION,
            aggregate_registration: AGGREGATE_REGISTRATION,
            incarnation: INCARNATION,
            lane: LANE,
        };

        let mut mirror = trace_mirror(8, 4, 16, 4).unwrap();
        let entry = publisher_entry(
            10,
            1,
            OBSERVED_REGISTRATION,
            AGGREGATE_REGISTRATION,
            INCARNATION,
            LANE,
        );
        assert!(mirror.write_entry(0, Some(&entry)));

        let decl = PublishSampling::new(
            Sampling::Sampled(NonZeroU32::new(7).unwrap()),
            SamplingClass::RootSelected,
        )
        .unwrap();
        let ids = |seq: u64| TraceIds {
            trace_id: [0x5100 + seq, 0x6200 + seq],
            span_id: 0x7300 + seq,
            parent_span_id: 0,
            message_id: seq + 1,
        };
        let encode = |driver, aggregate_registration, stream_id, session_id, seq| {
            let (rec, stamp) = sample_publish_record_for_driver_and_wire_ids(
                driver,
                aggregate_registration,
                stream_id,
                session_id,
                INCARNATION,
                LANE,
                seq * 64,
                ids(seq),
                true,
            );
            encode_publish_record_with_sampling(&rec, decl, stamp).unwrap()
        };

        // seq 0: asymmetric golden vector.
        let golden_words = encode(
            [WORD1_HIGH, WORD2_LOW],
            AGGREGATE_REGISTRATION,
            STREAM_ID,
            SESSION_ID,
            0,
        );
        // seq 1: swapped driver halves (must be refused by page binding).
        let swapped_words = encode(
            [WORD2_LOW, WORD1_HIGH],
            AGGREGATE_REGISTRATION,
            STREAM_ID,
            SESSION_ID,
            1,
        );
        // seq 2: word 3 carries the observed handle instead of the aggregate
        // registration (must be refused by page binding).
        let handle_in_word3_words = encode(
            [WORD1_HIGH, WORD2_LOW],
            OBSERVED_REGISTRATION,
            STREAM_ID,
            SESSION_ID,
            2,
        );
        // seq 3: stream_id mutated alone; driver, aggregate, incarnation,
        // lane and session_id stay golden.
        let changed_stream_id_words = encode(
            [WORD1_HIGH, WORD2_LOW],
            AGGREGATE_REGISTRATION,
            STREAM_ID + 1,
            SESSION_ID,
            3,
        );
        // seq 4: session_id mutated alone; driver, aggregate, incarnation,
        // lane and stream_id stay golden.
        let changed_session_id_words = encode(
            [WORD1_HIGH, WORD2_LOW],
            AGGREGATE_REGISTRATION,
            STREAM_ID,
            SESSION_ID + 1,
            4,
        );

        for (seq, words) in [
            golden_words,
            swapped_words,
            handle_in_word3_words,
            changed_stream_id_words,
            changed_session_id_words,
        ]
        .iter()
        .enumerate()
        {
            let _ = mirror
                .append(10, u64::try_from(seq).unwrap(), words)
                .unwrap();
        }

        let page = export(
            &mirror.reader(),
            None,
            GOLDEN_EPOCH,
            0,
            16,
            Some(GOLDEN_EPOCH),
            usize::MAX,
        )
        .unwrap();
        assert!(page.lost.is_empty(), "{:?}", page.lost);
        assert_eq!(seqs(&page), vec![0, 1, 2, 3, 4]);

        let json = crate::json::trace_export(&page);

        // Actual export JSON retains the leading zero in the 32 lowercase
        // hex epoch string and encodes the distinct observed registration
        // and aggregate registration on the live publisher journal.
        let epoch_hex = parse_export_epoch_hex(&json);
        assert_eq!(epoch_hex, GOLDEN_EPOCH_HEX);
        assert_eq!(epoch_hex.len(), 32);
        assert!(epoch_hex.starts_with('0'));
        assert_eq!(u128::from_str_radix(epoch_hex, 16).unwrap(), GOLDEN_EPOCH);
        assert!(
            json.contains(&format!(
                r#""registration":{OBSERVED_REGISTRATION},"stream":{AGGREGATE_REGISTRATION},"lane":{LANE},"incarnation":{INCARNATION}"#
            )),
            "{json}"
        );

        // Parse the raw 25-word payloads back from the actual export JSON.
        let parsed_payloads = parse_export_payloads(&json);
        assert_eq!(parsed_payloads.len(), 5);
        for (record, (_, parsed_words)) in page.records.iter().zip(&parsed_payloads) {
            assert_eq!(parsed_words.as_slice(), record.payload.as_slice());
            assert!(json.contains(&canonical_record_json(record)));
        }

        // Golden vector word layout: word 1 = high 64 bits, word 2 = low 64
        // bits, word 3 = aggregate registration, word 4 = signed
        // (stream_id, session_id), word 5 = incarnation.
        let expected_word4 = u64::from(u32::from_le_bytes(STREAM_ID.to_le_bytes()))
            | (u64::from(u32::from_le_bytes(SESSION_ID.to_le_bytes())) << 32);
        let (_, golden_parsed) = &parsed_payloads[0];
        assert_eq!(golden_parsed[1], WORD1_HIGH);
        assert_eq!(golden_parsed[2], WORD2_LOW);
        assert_eq!(golden_parsed[3], AGGREGATE_REGISTRATION);
        assert_ne!(golden_parsed[3], OBSERVED_REGISTRATION);
        assert_eq!(golden_parsed[4], expected_word4);
        assert_eq!(golden_parsed[5], INCARNATION);

        let (golden_decoded, golden_sampling, _) =
            decode_record_with_sampling(golden_parsed).unwrap();
        assert_eq!(golden_decoded.point, Point::Publish);
        assert_eq!(golden_decoded.publication.driver, [WORD1_HIGH, WORD2_LOW]);
        assert_eq!(
            golden_decoded.publication.registration,
            AGGREGATE_REGISTRATION
        );
        assert_eq!(golden_decoded.publication.stream_id, STREAM_ID);
        assert_eq!(golden_decoded.publication.session_id, SESSION_ID);
        assert_eq!(golden_decoded.publication.incarnation, INCARNATION);
        assert_eq!(golden_sampling, Some(decl));

        // Optional fixture assertion verifying expected page construction
        // (kept strictly separate from page-only binding).
        assert_expected_page_fixture(&page, 10, expected_fixture);

        // Positive page-only binding on the golden vector.
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[0]),
            Some(decl)
        );

        // Positive control for uncorroborated handle: two distinct nonzero
        // observed publication handles on two separately valid pages with
        // the same journal, aggregate registration and identical 25-word
        // payload both bind under page-only evidence; a zero handle fails.
        let export_single_handle_page = |observed_handle: u64| {
            let mut single_mirror = trace_mirror(4, 4, 4, 4).unwrap();
            let single_entry = publisher_entry(
                10,
                1,
                observed_handle,
                AGGREGATE_REGISTRATION,
                INCARNATION,
                LANE,
            );
            assert!(single_mirror.write_entry(0, Some(&single_entry)));
            let _ = single_mirror.append(10, 0, &golden_words).unwrap();
            export(
                &single_mirror.reader(),
                None,
                GOLDEN_EPOCH,
                0,
                4,
                Some(GOLDEN_EPOCH),
                usize::MAX,
            )
            .unwrap()
        };

        let alt_handle_page = export_single_handle_page(ALT_OBSERVED_REGISTRATION);
        assert_eq!(alt_handle_page.records[0], page.records[0]);
        assert_expected_page_fixture(
            &alt_handle_page,
            10,
            ExpectedPageFixture {
                observed_registration: ALT_OBSERVED_REGISTRATION,
                ..expected_fixture
            },
        );
        assert_eq!(
            page_bound_publish_sampling(&alt_handle_page, &alt_handle_page.records[0]),
            Some(decl)
        );

        let zero_handle_page = export_single_handle_page(0);
        assert_eq!(zero_handle_page.records[0], page.records[0]);
        assert_eq!(
            decode_payload(&zero_handle_page.records[0]).unwrap().1,
            Some(decl)
        );
        assert_eq!(
            page_bound_publish_sampling(&zero_handle_page, &zero_handle_page.records[0]),
            None
        );

        // Swapped driver halves (seq 1) decode cleanly but are refused by
        // page binding.
        let (_, swapped_parsed) = &parsed_payloads[1];
        assert_eq!(swapped_parsed[1], WORD2_LOW);
        assert_eq!(swapped_parsed[2], WORD1_HIGH);
        assert_eq!(
            decode_record_with_sampling(swapped_parsed).unwrap().1,
            Some(decl)
        );
        assert_eq!(page_bound_publish_sampling(&page, &page.records[1]), None);

        // Observed handle placed in raw word 3 instead of aggregate
        // registration (seq 2) is refused by page binding.
        assert_eq!(parsed_payloads[2].1[3], OBSERVED_REGISTRATION);
        assert_eq!(page_bound_publish_sampling(&page, &page.records[2]), None);

        // Changing stream_id alone (seq 3) or session_id alone (seq 4)
        // leaves page binding intact: neither signed wire id in word 4 is
        // corroborated by a standalone export page, so a standalone page
        // never suffices for full attestation.
        assert_ne!(parsed_payloads[3].1[4], expected_word4);
        assert_ne!(parsed_payloads[4].1[4], expected_word4);
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[3]),
            Some(decl)
        );
        assert_eq!(
            page_bound_publish_sampling(&page, &page.records[4]),
            Some(decl)
        );

        // Independent positive fixture mapping (hypothetical only, not
        // available today): indexed by full (driver, aggregate_registration,
        // incarnation) to the exact signed (stream_id, session_id) pair.
        let golden_key = HypotheticalExternalWireKey {
            driver: [WORD1_HIGH, WORD2_LOW],
            aggregate_registration: AGGREGATE_REGISTRATION,
            incarnation: INCARNATION,
        };
        let golden_wire_ids = HypotheticalExternalWireIds {
            stream_id: STREAM_ID,
            session_id: SESSION_ID,
        };
        let mapping = [(golden_key, golden_wire_ids)];

        // Exact match succeeds on both separately valid positive-handle
        // pages, while the zero-handle page remains rejected.
        assert_eq!(
            hypothetical_full_attestation(&page, &page.records[0], &mapping),
            Some(decl)
        );
        assert_eq!(
            hypothetical_full_attestation(&alt_handle_page, &alt_handle_page.records[0], &mapping),
            Some(decl)
        );
        assert_eq!(
            hypothetical_full_attestation(
                &zero_handle_page,
                &zero_handle_page.records[0],
                &mapping,
            ),
            None
        );

        // Mutated stream_id alone or session_id alone is rejected even
        // though page binding passed.
        assert_eq!(
            hypothetical_full_attestation(&page, &page.records[3], &mapping),
            None
        );
        assert_eq!(
            hypothetical_full_attestation(&page, &page.records[4], &mapping),
            None
        );

        // Missing mapping is rejected.
        assert_eq!(
            hypothetical_full_attestation(&page, &page.records[0], &[]),
            None
        );

        // Mismatched mapping keys (swapped driver, flipped driver bit,
        // mismatched aggregate registration, mismatched incarnation) are
        // all rejected.
        let wrong_keys = [
            HypotheticalExternalWireKey {
                driver: [WORD2_LOW, WORD1_HIGH],
                ..golden_key
            },
            HypotheticalExternalWireKey {
                driver: [WORD1_HIGH, WORD2_LOW ^ 1],
                ..golden_key
            },
            HypotheticalExternalWireKey {
                aggregate_registration: AGGREGATE_REGISTRATION + 1,
                ..golden_key
            },
            HypotheticalExternalWireKey {
                incarnation: INCARNATION + 1,
                ..golden_key
            },
        ];
        for wrong_key in wrong_keys {
            assert_eq!(
                hypothetical_full_attestation(
                    &page,
                    &page.records[0],
                    &[(wrong_key, golden_wire_ids)],
                ),
                None,
                "wrong mapping key {wrong_key:?} must be rejected"
            );
        }

        // Swapped halves in the record itself remain rejected even if a
        // mapping entry existed under the swapped driver key.
        let swapped_mapping = [(
            HypotheticalExternalWireKey {
                driver: [WORD2_LOW, WORD1_HIGH],
                ..golden_key
            },
            golden_wire_ids,
        )];
        assert_eq!(
            hypothetical_full_attestation(&page, &page.records[1], &swapped_mapping),
            None
        );

        // Clear the live publisher journal slot in the mirror and re-export to
        // obtain a genuine unbound page carrying the exact same records and
        // identity keys without a live publisher journal (`ExportJournal::Unknown`).
        assert!(mirror.write_entry(0, None));
        let unbound_page = export(
            &mirror.reader(),
            None,
            GOLDEN_EPOCH,
            0,
            16,
            Some(GOLDEN_EPOCH),
            usize::MAX,
        )
        .unwrap();
        assert_eq!(unbound_page.records, page.records);
        assert_eq!(
            unbound_page.journals,
            vec![ExportJournal::Unknown { journal: 10 }]
        );

        // R11 controls on the actual golden export page and payloads:
        // order-independent fail-closed ambiguity and consumer-side record
        // identity / duplicate evidence checks without duplicating fixture
        // setup.
        assert_order_independent_ambiguity_fails_closed(
            &page,
            expected_fixture,
            golden_key,
            golden_wire_ids,
            decl,
        );
        assert_record_identity_and_duplicate_evidence_controls(
            &page,
            &alt_handle_page,
            &unbound_page,
            &zero_handle_page,
            &mapping,
            decl,
        );
    }

    /// Verifies that both [`page_bound_publish_sampling`] and
    /// [`hypothetical_full_attestation`] fail closed on missing, duplicate
    /// or conflicting rows independent of row order (including duplicated
    /// entries in one page that are each individually valid), while still
    /// allowing unrelated extra rows.
    fn assert_order_independent_ambiguity_fails_closed(
        page: &ExportPage,
        fixture: ExpectedPageFixture,
        golden_key: HypotheticalExternalWireKey,
        golden_wire_ids: HypotheticalExternalWireIds,
        decl: PublishSampling,
    ) {
        let good_live = page.journals[0].clone();
        let journal_id = page.records[0].journal;
        assert_eq!(export_journal_id(&good_live), journal_id);

        // Individually valid live Publisher entry with a distinct nonzero
        // observed publication handle for the same journal.
        let alt_valid_live = ExportJournal::Live(Box::new(publisher_entry(
            journal_id,
            1,
            fixture.observed_registration + 1,
            fixture.aggregate_registration,
            fixture.incarnation,
            fixture.lane,
        )));
        let zero_handle_live = ExportJournal::Live(Box::new(publisher_entry(
            journal_id,
            1,
            0,
            fixture.aggregate_registration,
            fixture.incarnation,
            fixture.lane,
        )));
        let wrong_aggregate_live = ExportJournal::Live(Box::new(publisher_entry(
            journal_id,
            1,
            fixture.observed_registration,
            fixture.aggregate_registration + 1,
            fixture.incarnation,
            fixture.lane,
        )));
        let unrelated_live = ExportJournal::Live(Box::new(publisher_entry(
            journal_id + 90,
            1,
            fixture.observed_registration + 90,
            fixture.aggregate_registration + 90,
            fixture.incarnation,
            fixture.lane,
        )));
        let unrelated_unknown = ExportJournal::Unknown {
            journal: journal_id + 91,
        };
        let recycled_conflict = ExportJournal::Recycled(Box::new(RecycledJournal {
            journal: journal_id,
            stream: fixture.aggregate_registration,
            lane: Lane::try_new(fixture.lane).unwrap(),
            incarnation: fixture.incarnation,
            state: JournalState::Closed,
            boundary: Some(64),
            pairs: [NotedPublisher {
                journal: 0,
                attempted: 0,
            }; MAX_RECYCLE_PAIRS],
            pair_count: 0,
            sequence: 2,
        }));
        let unknown_conflict = ExportJournal::Unknown {
            journal: journal_id,
        };
        let unreadable_conflict = ExportJournal::Unreadable {
            journal: journal_id,
        };

        let valid_mapping = [(golden_key, golden_wire_ids)];
        let page_with_journals = |journals: Vec<ExportJournal>| {
            let mut cloned = page.clone();
            cloned.journals = journals;
            cloned
        };

        // Missing journal table entry (empty or unrelated-only) fails closed.
        for missing_journals in [vec![], vec![unrelated_live.clone()]] {
            let candidate = page_with_journals(missing_journals);
            assert_eq!(
                page_bound_publish_sampling(&candidate, &candidate.records[0]),
                None
            );
            assert_eq!(
                hypothetical_full_attestation(&candidate, &candidate.records[0], &valid_mapping),
                None
            );
        }

        // Unrelated extra journal rows (live or non-live, either order) are allowed.
        for allowed_journals in [
            vec![good_live.clone(), unrelated_live.clone()],
            vec![unrelated_live.clone(), good_live.clone()],
            vec![good_live.clone(), unrelated_unknown.clone()],
            vec![unrelated_unknown, good_live.clone()],
        ] {
            let candidate = page_with_journals(allowed_journals);
            assert_eq!(
                page_bound_publish_sampling(&candidate, &candidate.records[0]),
                Some(decl)
            );
            assert_eq!(
                hypothetical_full_attestation(&candidate, &candidate.records[0], &valid_mapping),
                Some(decl)
            );
        }

        // Individually valid single entry with the alternate positive handle
        // binds on its own, but duplicated entries in one page always fail
        // closed (whether both are individually valid, identical repeats, or
        // valid paired with an invalid entry in either order).
        let solo_alt = page_with_journals(vec![alt_valid_live.clone()]);
        assert_eq!(
            page_bound_publish_sampling(&solo_alt, &solo_alt.records[0]),
            Some(decl)
        );
        for ambiguous_live in [
            vec![good_live.clone(), alt_valid_live.clone()],
            vec![alt_valid_live, good_live.clone()],
            vec![good_live.clone(), good_live.clone()],
            vec![good_live.clone(), zero_handle_live.clone()],
            vec![zero_handle_live, good_live.clone()],
            vec![good_live.clone(), wrong_aggregate_live.clone()],
            vec![wrong_aggregate_live, good_live.clone()],
        ] {
            let candidate = page_with_journals(ambiguous_live);
            assert_eq!(
                page_bound_publish_sampling(&candidate, &candidate.records[0]),
                None
            );
            assert_eq!(
                hypothetical_full_attestation(&candidate, &candidate.records[0], &valid_mapping),
                None
            );
        }

        // Any non-live variant (Recycled, Unknown, Unreadable) for the same
        // journal conflicts with a live entry in either order.
        for non_live in [recycled_conflict, unknown_conflict, unreadable_conflict] {
            for conflict_journals in [
                vec![good_live.clone(), non_live.clone()],
                vec![non_live, good_live.clone()],
            ] {
                let candidate = page_with_journals(conflict_journals);
                assert_eq!(
                    page_bound_publish_sampling(&candidate, &candidate.records[0]),
                    None
                );
                assert_eq!(
                    hypothetical_full_attestation(
                        &candidate,
                        &candidate.records[0],
                        &valid_mapping
                    ),
                    None
                );
            }
        }

        // External mapping ambiguity controls for hypothetical_full_attestation.
        let bad_stream_ids = HypotheticalExternalWireIds {
            stream_id: golden_wire_ids.stream_id + 1,
            ..golden_wire_ids
        };
        let bad_session_ids = HypotheticalExternalWireIds {
            session_id: golden_wire_ids.session_id + 1,
            ..golden_wire_ids
        };
        let unrelated_row = (
            HypotheticalExternalWireKey {
                incarnation: golden_key.incarnation + 1,
                ..golden_key
            },
            HypotheticalExternalWireIds {
                stream_id: 9_001,
                session_id: 9_002,
            },
        );

        // Missing or unrelated-only external mapping fails closed.
        assert_eq!(
            hypothetical_full_attestation(page, &page.records[0], &[]),
            None
        );
        assert_eq!(
            hypothetical_full_attestation(page, &page.records[0], &[unrelated_row]),
            None
        );

        // Unrelated extra external row is allowed in either order.
        for allowed_mapping in [
            [(golden_key, golden_wire_ids), unrelated_row],
            [unrelated_row, (golden_key, golden_wire_ids)],
        ] {
            assert_eq!(
                hypothetical_full_attestation(page, &page.records[0], &allowed_mapping),
                Some(decl)
            );
        }

        // Good and bad external rows for the same full key (both orders,
        // stream_id or session_id) and repeated identical rows fail closed.
        for ambiguous_mapping in [
            [(golden_key, golden_wire_ids), (golden_key, bad_stream_ids)],
            [(golden_key, bad_stream_ids), (golden_key, golden_wire_ids)],
            [(golden_key, golden_wire_ids), (golden_key, bad_session_ids)],
            [(golden_key, bad_session_ids), (golden_key, golden_wire_ids)],
            [(golden_key, golden_wire_ids), (golden_key, golden_wire_ids)],
        ] {
            assert_eq!(
                hypothetical_full_attestation(page, &page.records[0], &ambiguous_mapping),
                None
            );
        }
    }

    /// Verifies test-only consumer-side record identity and duplicate
    /// evidence controls on the actual golden export page and 25-word
    /// payloads under ADR-0138:
    ///
    /// - Record identity is `(source_epoch, record.journal, record.sequence)`,
    ///   excluding mirror ring cursor `record.seq`.
    /// - Two observations with the same key and identical 25 raw `u64`
    ///   payload words count as one record, and page-only binding from either
    ///   delivery holds (`None` then `Some` matches `Some` then `None`).
    /// - Words alone never promote an unbound record, and keyless 25-word
    ///   copies or distinct keys neither lend nor borrow page binding.
    /// - Changing `record.seq` alone neither creates a new record nor
    ///   confers trust on an unattested record.
    /// - Any differing payload word under the same key (every word
    ///   `0..RECORD_WORDS`, including header word 0, driver words 1 and 2,
    ///   word 4 `stream_id` and `session_id`, sampling word 16, reserved
    ///   words 17..=21 and stamp words 22..=24) poisons the key as
    ///   conflicted irrevocably regardless of arrival order or subsequent
    ///   repeats.
    fn assert_record_identity_and_duplicate_evidence_controls(
        page: &ExportPage,
        alt_bound_page: &ExportPage,
        unbound_page: &ExportPage,
        zero_handle_page: &ExportPage,
        mapping: &[(HypotheticalExternalWireKey, HypotheticalExternalWireIds)],
        decl: PublishSampling,
    ) {
        let golden = RecordEvidence::from_page_record(page, 0).unwrap();
        assert_eq!(
            page_bound_publish_sampling(page, &page.records[0]),
            Some(decl)
        );
        assert_eq!(
            page_bound_publish_sampling(alt_bound_page, &alt_bound_page.records[0]),
            Some(decl)
        );
        assert_eq!(
            page_bound_publish_sampling(unbound_page, &unbound_page.records[0]),
            None
        );
        assert_eq!(
            page_bound_publish_sampling(zero_handle_page, &zero_handle_page.records[0]),
            None
        );
        assert_eq!(
            RecordEvidence::from_page_record(alt_bound_page, 0).unwrap(),
            golden
        );
        assert_eq!(
            RecordEvidence::from_page_record(unbound_page, 0).unwrap(),
            golden
        );
        assert_eq!(
            RecordEvidence::from_page_record(zero_handle_page, 0).unwrap(),
            golden
        );

        let mut recursored_page = page.clone();
        recursored_page.records[0].seq = page.records[0].seq + 77;
        let recursored_golden = RecordEvidence::from_page_record(&recursored_page, 0).unwrap();
        assert_eq!(
            page_bound_publish_sampling(&recursored_page, &recursored_page.records[0]),
            Some(decl)
        );
        assert_eq!(
            compare_record_evidence(&golden, &recursored_golden),
            DuplicateEvidenceStatus::IdenticalDuplicate
        );
        assert_eq!(
            compare_record_evidence(&recursored_golden, &golden),
            DuplicateEvidenceStatus::IdenticalDuplicate
        );

        let mut recursored_unbound_page = unbound_page.clone();
        recursored_unbound_page.records[0].seq = unbound_page.records[0].seq + 55;
        assert_eq!(
            page_bound_publish_sampling(
                &recursored_unbound_page,
                &recursored_unbound_page.records[0],
            ),
            None
        );

        // Order 1 (None -> Some): red control on unbound deliveries (words
        // alone never promote), then green once a genuine page-bound delivery
        // arrives for the same key and identical 25 words, preserved across
        // subsequent unbound and bound repeats.
        let mut unbound_then_bound = RecordEvidenceLedger::default();
        assert_eq!(unbound_then_bound.record_count(), 0);
        assert_eq!(unbound_then_bound.page_bound_sampling(&golden), None);
        assert_eq!(
            unbound_then_bound.observe_page_record(unbound_page, 0),
            Some(DuplicateEvidenceStatus::DistinctRecord)
        );
        assert_eq!(unbound_then_bound.record_count(), 1);
        assert_eq!(unbound_then_bound.page_bound_sampling(&golden), None);
        assert_eq!(
            unbound_then_bound.observe_page_record(zero_handle_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(unbound_then_bound.record_count(), 1);
        assert_eq!(unbound_then_bound.page_bound_sampling(&golden), None);
        assert_eq!(
            unbound_then_bound.observe_page_record(&recursored_unbound_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(unbound_then_bound.record_count(), 1);
        assert_eq!(unbound_then_bound.page_bound_sampling(&golden), None);
        // Page-bound delivery arrives second: binds the single record.
        assert_eq!(
            unbound_then_bound.observe_page_record(page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(unbound_then_bound.record_count(), 1);
        assert_eq!(unbound_then_bound.page_bound_sampling(&golden), Some(decl));
        assert_eq!(
            unbound_then_bound.page_bound_sampling(&recursored_golden),
            Some(decl)
        );
        // Subsequent repeats (unbound and bound, different mirror cursors)
        // keep record count 1 and preserve page binding.
        assert_eq!(
            unbound_then_bound.observe_page_record(unbound_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(
            unbound_then_bound.observe_page_record(alt_bound_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(
            unbound_then_bound.observe_page_record(&recursored_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(unbound_then_bound.record_count(), 1);
        assert!(!unbound_then_bound.is_conflicted(golden.key));
        assert_eq!(unbound_then_bound.page_bound_sampling(&golden), Some(decl));

        // Order 2 (Some -> None): red control before observation, green on
        // genuine page-bound delivery, and preserved across unbound and bound
        // repeats so the final state matches Order 1.
        let mut bound_then_unbound = RecordEvidenceLedger::default();
        assert_eq!(bound_then_unbound.record_count(), 0);
        assert_eq!(bound_then_unbound.page_bound_sampling(&golden), None);
        assert_eq!(
            bound_then_unbound.observe_page_record(page, 0),
            Some(DuplicateEvidenceStatus::DistinctRecord)
        );
        assert_eq!(bound_then_unbound.record_count(), 1);
        assert_eq!(bound_then_unbound.page_bound_sampling(&golden), Some(decl));
        assert_eq!(
            bound_then_unbound.observe_page_record(unbound_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(bound_then_unbound.record_count(), 1);
        assert_eq!(bound_then_unbound.page_bound_sampling(&golden), Some(decl));
        assert_eq!(
            bound_then_unbound.observe_page_record(zero_handle_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(
            bound_then_unbound.observe_page_record(alt_bound_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(
            bound_then_unbound.observe_page_record(&recursored_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(bound_then_unbound.record_count(), 1);
        assert!(!bound_then_unbound.is_conflicted(golden.key));
        assert_eq!(
            bound_then_unbound.page_bound_sampling(&golden),
            unbound_then_bound.page_bound_sampling(&golden)
        );

        // Conflicting payload word (word 6, position, which still passes
        // page-only binding on its own) poisons BOTH orderings irrevocably,
        // and subsequent repeats of valid bound or unbound deliveries never
        // clear the conflict or restore binding.
        let mut word6_conflict_page = page.clone();
        word6_conflict_page.records[0].payload[6] ^= 1;
        assert_eq!(
            page_bound_publish_sampling(&word6_conflict_page, &word6_conflict_page.records[0]),
            Some(decl)
        );
        let word6_conflict_ev = RecordEvidence::from_page_record(&word6_conflict_page, 0).unwrap();
        for ledger in [&mut unbound_then_bound, &mut bound_then_unbound] {
            assert_eq!(
                ledger.observe_page_record(&word6_conflict_page, 0),
                Some(DuplicateEvidenceStatus::ConflictingPayload {
                    first_differing_word: 6,
                })
            );
            assert_eq!(ledger.record_count(), 1);
            assert!(ledger.is_conflicted(golden.key));
            assert_eq!(ledger.page_bound_sampling(&golden), None);
            assert_eq!(ledger.page_bound_sampling(&word6_conflict_ev), None);
            // Subsequent bound and unbound repeats stay conflicted irrevocably.
            for repeat_page in [page, alt_bound_page, unbound_page, zero_handle_page] {
                assert_eq!(
                    ledger.observe_page_record(repeat_page, 0),
                    Some(DuplicateEvidenceStatus::ConflictingPayload {
                        first_differing_word: 6,
                    })
                );
                assert_eq!(ledger.record_count(), 1);
                assert!(ledger.is_conflicted(golden.key));
                assert_eq!(ledger.page_bound_sampling(&golden), None);
            }
        }

        // Conflict arriving before any page-bound delivery (`None -> conflict
        // -> Some`) also stays conflicted irrevocably.
        let mut unbound_conflict_then_bound = RecordEvidenceLedger::default();
        assert_eq!(
            unbound_conflict_then_bound.observe_page_record(unbound_page, 0),
            Some(DuplicateEvidenceStatus::DistinctRecord)
        );
        assert_eq!(
            unbound_conflict_then_bound.observe_page_record(&word6_conflict_page, 0),
            Some(DuplicateEvidenceStatus::ConflictingPayload {
                first_differing_word: 6,
            })
        );
        assert_eq!(
            unbound_conflict_then_bound.observe_page_record(page, 0),
            Some(DuplicateEvidenceStatus::ConflictingPayload {
                first_differing_word: 6,
            })
        );
        assert!(unbound_conflict_then_bound.is_conflicted(golden.key));
        assert_eq!(
            unbound_conflict_then_bound.page_bound_sampling(&golden),
            None
        );

        let mut ledger = RecordEvidenceLedger::default();
        assert_eq!(
            ledger.observe_page_record(page, 0),
            Some(DuplicateEvidenceStatus::DistinctRecord)
        );
        assert_eq!(
            ledger.observe_page_record(&recursored_page, 0),
            Some(DuplicateEvidenceStatus::IdenticalDuplicate)
        );
        assert_eq!(ledger.record_count(), 1);
        assert_eq!(ledger.page_bound_sampling(&recursored_golden), Some(decl));

        // Mirror cursor changes alone cannot confer trust on any unattested
        // record already exported on the golden page (even if given the
        // attested golden record's mirror cursor).
        for index in 1..page.records.len() {
            for new_seq in [page.records[0].seq, page.records[index].seq + 100] {
                let mut shifted_page = page.clone();
                shifted_page.records[index].seq = new_seq;
                assert_eq!(
                    hypothetical_full_attestation(
                        &shifted_page,
                        &shifted_page.records[index],
                        mapping,
                    ),
                    None
                );
                let shifted_ev = RecordEvidence::from_page_record(&shifted_page, index).unwrap();
                assert_eq!(
                    compare_record_evidence(&golden, &shifted_ev),
                    DuplicateEvidenceStatus::DistinctRecord
                );
                assert_eq!(ledger.page_bound_sampling(&shifted_ev), None);

                if page_bound_publish_sampling(page, &page.records[index]).is_none() {
                    let mut unattested_ledger = RecordEvidenceLedger::default();
                    assert_eq!(
                        unattested_ledger.observe_page_record(page, index),
                        Some(DuplicateEvidenceStatus::DistinctRecord)
                    );
                    assert_eq!(
                        unattested_ledger.observe_page_record(&shifted_page, index),
                        Some(DuplicateEvidenceStatus::IdenticalDuplicate)
                    );
                    assert_eq!(unattested_ledger.record_count(), 1);
                    assert_eq!(unattested_ledger.page_bound_sampling(&shifted_ev), None);
                }
            }
        }

        // Changing source_epoch, record.journal or record.sequence with all
        // 25 payload words unchanged produces a distinct record that cannot
        // lend or borrow page binding (preserving the distinction from a
        // keyless 25-word copy, which carries no RecordIdentityKey at all).
        let keyless_copy: [u64; RECORD_WORDS] = golden.payload;
        assert_eq!(
            decode_record_with_sampling(&keyless_copy).unwrap().1,
            Some(decl)
        );

        let mut other_epoch_page = page.clone();
        other_epoch_page.epoch = page.epoch ^ 1;
        let other_epoch_ev = RecordEvidence::from_page_record(&other_epoch_page, 0).unwrap();
        assert_eq!(
            page_bound_publish_sampling(&other_epoch_page, &other_epoch_page.records[0]),
            None
        );
        assert_eq!(
            hypothetical_full_attestation(&other_epoch_page, &other_epoch_page.records[0], mapping,),
            None
        );
        // Also verify page_bound_publish_sampling refuses a record from
        // another page when paired with a page that does not contain it.
        assert_eq!(
            page_bound_publish_sampling(page, &recursored_page.records[0]),
            None
        );

        let mut other_journal_page = page.clone();
        other_journal_page.records[0].journal = page.records[0].journal + 1;
        let other_journal_ev = RecordEvidence::from_page_record(&other_journal_page, 0).unwrap();

        let mut other_sequence_page = page.clone();
        other_sequence_page.records[0].sequence = page.records[0].sequence + 1;
        let other_sequence_ev = RecordEvidence::from_page_record(&other_sequence_page, 0).unwrap();
        // `other_sequence_page` is itself page-bound for sequence + 1, yet
        // observing it alongside an unbound copy of `golden` (sequence 0)
        // must never lend page binding across keys even though all 25 words
        // match `keyless_copy`.
        assert_eq!(
            page_bound_publish_sampling(&other_sequence_page, &other_sequence_page.records[0]),
            Some(decl)
        );
        let mut cross_key_lend = RecordEvidenceLedger::default();
        assert_eq!(
            cross_key_lend.observe_page_record(unbound_page, 0),
            Some(DuplicateEvidenceStatus::DistinctRecord)
        );
        assert_eq!(
            cross_key_lend.observe_page_record(&other_sequence_page, 0),
            Some(DuplicateEvidenceStatus::DistinctRecord)
        );
        assert_eq!(cross_key_lend.record_count(), 2);
        assert_eq!(
            cross_key_lend.page_bound_sampling(&other_sequence_ev),
            Some(decl)
        );
        assert_eq!(cross_key_lend.page_bound_sampling(&golden), None);

        for distinct in [other_epoch_ev, other_journal_ev, other_sequence_ev] {
            assert_eq!(distinct.payload, keyless_copy);
            assert_eq!(
                compare_record_evidence(&golden, &distinct),
                DuplicateEvidenceStatus::DistinctRecord
            );
            assert_eq!(
                compare_record_evidence(&distinct, &golden),
                DuplicateEvidenceStatus::DistinctRecord
            );
            assert_eq!(ledger.page_bound_sampling(&distinct), None);
        }

        // Same key with any differing payload word is a conflict in both
        // directions across all 25 words (word 0 header, words 1..=2 driver,
        // word 3 aggregate registration, word 4 wire stream_id and
        // session_id, word 5 incarnation, words 6..=15 position/ids/time,
        // word 16 sampling declaration, words 17..=21 reserved, words
        // 22..=24 collection stamp) and stays conflicted irrevocably.
        let assert_bidirectional_conflict =
            |mutated_page: &ExportPage, record_index: usize, expected_word: usize| {
                let mutated = RecordEvidence::from_page_record(mutated_page, record_index).unwrap();
                let want = DuplicateEvidenceStatus::ConflictingPayload {
                    first_differing_word: expected_word,
                };
                assert_eq!(compare_record_evidence(&golden, &mutated), want);
                assert_eq!(compare_record_evidence(&mutated, &golden), want);

                let mut forward = RecordEvidenceLedger::default();
                assert_eq!(
                    forward.observe_page_record(page, 0),
                    Some(DuplicateEvidenceStatus::DistinctRecord)
                );
                assert_eq!(
                    forward.observe_page_record(mutated_page, record_index),
                    Some(want)
                );
                assert!(forward.is_conflicted(golden.key));
                assert_eq!(forward.page_bound_sampling(&golden), None);
                assert_eq!(forward.page_bound_sampling(&mutated), None);
                assert_eq!(forward.observe_page_record(page, 0), Some(want));
                assert_eq!(forward.page_bound_sampling(&golden), None);

                let mut reverse = RecordEvidenceLedger::default();
                assert_eq!(
                    reverse.observe_page_record(mutated_page, record_index),
                    Some(DuplicateEvidenceStatus::DistinctRecord)
                );
                assert_eq!(reverse.observe_page_record(page, 0), Some(want));
                assert!(reverse.is_conflicted(golden.key));
                assert_eq!(reverse.page_bound_sampling(&golden), None);
                assert_eq!(reverse.page_bound_sampling(&mutated), None);
                assert_eq!(reverse.observe_page_record(page, 0), Some(want));
                assert_eq!(reverse.page_bound_sampling(&golden), None);
            };

        for word_index in 0..RECORD_WORDS {
            let mut mutated_page = page.clone();
            mutated_page.records[0].payload[word_index] ^= 1;
            assert_bidirectional_conflict(&mutated_page, 0, word_index);
        }

        // Explicit session_id bit substitution in the upper 32 bits of word 4.
        let mut session_mutated_page = page.clone();
        session_mutated_page.records[0].payload[4] ^= 1u64 << 32;
        assert_bidirectional_conflict(&session_mutated_page, 0, 4);

        // Actual exported negative records from the golden page (swapped
        // driver halves, observed handle in word 3, mutated stream_id,
        // mutated session_id) placed under the golden key also conflict in
        // both directions at their first differing word.
        for (record_index, first_differing_word) in [(1usize, 1usize), (2, 3), (3, 4), (4, 4)] {
            let mut collided_page = page.clone();
            collided_page.records[record_index].sequence = page.records[0].sequence;
            assert_bidirectional_conflict(&collided_page, record_index, first_differing_word);
        }
    }

    /// One delivery of a record to the test-only message rule: its key when
    /// the source states the driver instance, its 25 words, and whether this
    /// delivery attests it. Attestation is modelled here, since no source
    /// attests a record today.
    #[derive(Debug, Clone, Copy)]
    struct Delivery {
        key: Option<RecordIdentityKey>,
        words: [u64; RECORD_WORDS],
        attested: bool,
    }

    /// The results of ADR-0138, decision 6, that need a held `Publish`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MessagePolicy {
        Declared(PublishSampling),
        Conflicting,
        JournalUnattested,
        Undeclared,
    }

    /// Test-only consumer rule of ADR-0138, decisions 5 and 6, over the
    /// deliveries of one message. Deliveries with equal keys and equal words
    /// are one record and share an attestation; a delivery without a key is
    /// a record of its own.
    fn message_policy(deliveries: &[Delivery]) -> MessagePolicy {
        let mut records: Vec<Delivery> = Vec::new();
        for delivery in deliveries {
            let same_key = records
                .iter_mut()
                .find(|record| delivery.key.is_some() && record.key == delivery.key);
            match same_key {
                Some(record) if record.words != delivery.words => {
                    return MessagePolicy::Conflicting;
                }
                Some(record) => record.attested |= delivery.attested,
                None => records.push(*delivery),
            }
        }
        let declarations: Vec<_> = records
            .iter()
            .map(|record| decode_record_with_sampling(&record.words).unwrap().1)
            .collect();
        let first = declarations[0];
        if declarations.iter().any(|declared| *declared != first) {
            return MessagePolicy::Conflicting;
        }
        match first {
            None => MessagePolicy::Undeclared,
            Some(_) if records.iter().any(|record| !record.attested) => {
                MessagePolicy::JournalUnattested
            }
            Some(sampling) => MessagePolicy::Declared(sampling),
        }
    }

    /// ADR-0138, Validation, "Mixed provenance" and the reason order: the
    /// record key decides, equal words alone merge nothing, a repeated
    /// commit's version 3 record voids the declaration, and the order of
    /// arrival changes no result.
    #[test]
    fn mixed_provenance_follows_the_record_key_in_both_arrival_orders() {
        let ids = TraceIds {
            trace_id: [0x51, 0x62],
            span_id: 0x73,
            parent_span_id: 0,
            message_id: 1,
        };
        let (publish, stamp) = sample_publish_record(41, 13, 2, 64, ids, true);
        let declare = |policy| PublishSampling::new(policy, SamplingClass::RootSelected).unwrap();
        let all = declare(Sampling::All);
        let one = declare(Sampling::Sampled(NonZeroU32::MIN));
        let encode =
            |sampling| encode_publish_record_with_sampling(&publish, sampling, stamp).unwrap();
        let key = |sequence| {
            Some(RecordIdentityKey {
                source_epoch: EPOCH,
                journal: 10,
                sequence,
            })
        };
        let attested = Delivery {
            key: key(0),
            words: encode(all),
            attested: true,
        };
        let copy = Delivery {
            attested: false,
            ..attested
        };
        let keyless = Delivery { key: None, ..copy };
        let mut changed = copy;
        changed.words[6] ^= 64;
        let legacy = Delivery {
            words: encode_record(&publish, stamp).unwrap(),
            ..attested
        };
        let cases = [
            // The same key and words from another source: the same record.
            (attested, copy, MessagePolicy::Declared(all)),
            // A keyless copy is a second record without attestation.
            (attested, keyless, MessagePolicy::JournalUnattested),
            // Two keyless copies never merge into an attested record.
            (keyless, keyless, MessagePolicy::JournalUnattested),
            // A keyless copy with another declaration.
            (
                attested,
                Delivery {
                    words: encode(one),
                    ..keyless
                },
                MessagePolicy::Conflicting,
            ),
            // The same key with one word changed: a record conflict.
            (attested, changed, MessagePolicy::Conflicting),
            // A repeated commit: version 5, then version 3.
            (
                attested,
                Delivery {
                    key: key(1),
                    ..legacy
                },
                MessagePolicy::Conflicting,
            ),
            // Two version 3 records under different keys.
            (
                legacy,
                Delivery {
                    key: key(1),
                    ..legacy
                },
                MessagePolicy::Undeclared,
            ),
        ];
        for (first, second, expected) in cases {
            assert_eq!(message_policy(&[first, second]), expected);
            assert_eq!(message_policy(&[second, first]), expected);
        }
        assert_eq!(message_policy(&[attested]), MessagePolicy::Declared(all));
        assert_eq!(message_policy(&[copy]), MessagePolicy::JournalUnattested);
    }
}
