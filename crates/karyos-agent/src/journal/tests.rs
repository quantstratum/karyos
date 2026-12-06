// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests, as ADR-0007 allows"
)]

use std::path::PathBuf;

use super::*;

/// A fresh journal directory for test `name`.
fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("karyos-journal-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn request(kind: Kind, time: u64, guard: u64) -> JournalRecord {
    let mut record = JournalRecord::new(kind, time);
    record.guard = guard;
    record.operation = time;
    record.operator = 1000;
    record.parameters = 0xD16E57;
    record.reason = b"drill".to_vec();
    record
}

/// A record reads back field for field, its reason cut to the bound; a
/// payload of another layout is not a record.
#[test]
fn a_record_round_trips() {
    let mut record = request(Kind::ReopenOutcome, 7, 3);
    record.expected = 5;
    record.code = 9;
    record.word = 6;
    assert_eq!(
        JournalRecord::decode(&record.encode()),
        Some(record.clone())
    );
    record.reason = vec![b'r'; MAX_REASON + 10];
    let decoded = JournalRecord::decode(&record.encode()).unwrap();
    assert_eq!(decoded.reason.len(), MAX_REASON);
    let mut other = record.encode();
    other[0] = 2;
    assert_eq!(JournalRecord::decode(&other), None);
    assert_eq!(JournalRecord::decode(&[]), None);
}

/// A relayed request's record keeps the relay apart from the operator
/// (karyos#708); a record no relay carried is byte for byte the layout
/// before relays, and anything but one relay word after the reason is
/// not a record.
#[test]
fn a_relay_is_recorded_apart_from_the_operator() {
    let local = request(Kind::CloseRequest, 7, 3);
    assert_eq!(local.encode().len(), WORDS * 8 + b"drill".len());
    let mut relayed = local.clone();
    relayed.relay = 7;
    relayed.operator = 50_001;
    let bytes = relayed.encode();
    assert_eq!(bytes.len(), WORDS * 8 + b"drill".len() + 8);
    let decoded = JournalRecord::decode(&bytes).unwrap();
    assert_eq!((decoded.operator, decoded.relay), (50_001, 7));
    assert_eq!(decoded, relayed);
    let mut torn = bytes.clone();
    torn.pop();
    assert_eq!(JournalRecord::decode(&torn), None);
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(JournalRecord::decode(&longer), None);
}

/// A journal resumes its recording across restarts: records of a run with
/// every request answered leave no unknown interval.
#[test]
fn a_journal_resumes_its_recording() {
    let dir = dir("resume");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    assert_eq!(journal.gap(), None);
    let first = journal
        .append(&request(Kind::CloseRequest, 11, 3), 11)
        .unwrap();
    // After the run's `agent started` record.
    assert!(first > 0);
    let second = journal
        .append_durable(&request(Kind::CloseOutcome, 12, 3), 12)
        .unwrap();
    assert!(second > first);
    journal.stop(13).unwrap();
    drop(journal);
    let journal = Journal::open(&dir, 20).unwrap();
    assert_eq!(journal.recording(), recording);
    assert_eq!(journal.gap(), None);
    assert_eq!(journal.failed_appends(), 0);
    assert!(!journal.unavailable());
}

/// R-CORE-19 (karyos#726): a relayed acknowledgement records the
/// authenticated requester and the relay as separate fields of the same
/// `GapAcknowledged` record, naming the interval, and survives a restart.
#[test]
fn a_relayed_acknowledgement_records_the_requester_and_the_relay_apart() {
    let dir = dir("relayed-ack");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let _ = journal
        .append_durable(&request(Kind::CloseRequest, 15, 3), 15)
        .unwrap();
    drop(journal);
    let mut journal = Journal::open(&dir, 100).unwrap();
    let gap = journal.gap().unwrap();
    journal
        .acknowledge_gap_relayed(gap.position, 50_001, 7, 110)
        .unwrap();
    journal.stop(111).unwrap();
    drop(journal);
    let journal = Journal::open(&dir, 200).unwrap();
    assert_eq!(journal.gap(), None);
    let acks: Vec<_> = journal
        .scanned
        .iter()
        .filter(|record| record.kind == Kind::GapAcknowledged)
        .map(|record| (record.expected, record.operator, record.relay))
        .collect();
    assert_eq!(acks, [(gap.position, 50_001, 7)]);
}

/// A request with no outcome after it means an operation may have taken
/// effect unrecorded: the next start records an unknown interval from the
/// request's time, which stays open across restarts until an
/// administrator acknowledges that very interval.
#[test]
fn an_unanswered_request_opens_an_unknown_interval_until_acknowledged() {
    let dir = dir("gap");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let _ = journal
        .append_durable(&request(Kind::ReopenRequest, 15, 3), 15)
        .unwrap();
    drop(journal);
    let mut journal = Journal::open(&dir, 100).unwrap();
    let gap = journal.gap().unwrap();
    assert_eq!((gap.from, gap.to), (15, 100));
    assert_eq!(gap.reason, GapReason::RequestWithoutOutcome);
    journal.stop(101).unwrap();
    drop(journal);
    // Still open after another start, and not recorded twice.
    let mut journal = Journal::open(&dir, 200).unwrap();
    assert_eq!(journal.gap(), Some(gap));
    assert!(matches!(
        journal.acknowledge_gap(gap.position + 1, 0, 210),
        Err(JournalError::NoGap)
    ));
    journal.acknowledge_gap(gap.position, 0, 210).unwrap();
    assert_eq!(journal.gap(), None);
    assert!(matches!(
        journal.acknowledge_gap(gap.position, 0, 211),
        Err(JournalError::NoGap)
    ));
    journal.stop(212).unwrap();
    drop(journal);
    let journal = Journal::open(&dir, 300).unwrap();
    assert_eq!(journal.gap(), None);
}

/// Records written across a term end, with the padding block a log puts
/// there, are all read back at the next start.
#[test]
fn a_journal_reads_back_across_terms() {
    let dir = dir("terms");
    let mut journal = Journal::open(&dir, 1).unwrap();
    // About 64 KiB of records: more than one term.
    for time in 2..400 {
        let mut record = request(Kind::CloseRequest, time, 3);
        record.reason = vec![b'x'; MAX_REASON];
        let _ = journal.append(&record, time).unwrap();
        let _ = journal
            .append(&request(Kind::CloseOutcome, time, 3), time)
            .unwrap();
    }
    let _ = journal
        .append_durable(&request(Kind::ReopenRequest, 500, 3), 500)
        .unwrap();
    drop(journal);
    let journal = Journal::open(&dir, 600).unwrap();
    let gap = journal.gap().unwrap();
    assert_eq!((gap.from, gap.to), (500, 600));
    assert!(gap.position > u64::from(TERM_LENGTH));
}

/// A journal recording stopped by another hand is not resumed: a new one
/// starts, and since what happened in between is not known, it opens with
/// an unknown interval from the last record's time.
#[test]
fn a_stopped_journal_is_followed_by_a_new_one_with_an_unknown_interval() {
    let dir = dir("stopped");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let first = journal.recording();
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 11, 3), 11)
        .unwrap();
    drop(journal);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(
            first,
            0,
            12,
            karyos_archive::catalog::StopReason::Stopped,
            false,
        )
        .unwrap();
    drop(catalog);
    let journal = Journal::open(&dir, 50).unwrap();
    assert_ne!(journal.recording(), first);
    let gap = journal.gap().unwrap();
    assert_eq!((gap.position, gap.from, gap.to), (0, 0, 50));
}

/// Once an append failed, the journal refuses every append, counts each,
/// and keeps the time of the first; the next start recovers it.
#[test]
fn a_failed_journal_refuses_appends_until_it_reopens() {
    let dir = dir("failed");
    let mut journal = Journal::open(&dir, 10).unwrap();
    journal.break_recorder();
    for now in [20, 30] {
        assert!(matches!(
            journal.append(&request(Kind::CloseRequest, now, 3), now),
            Err(JournalError::Unavailable)
        ));
    }
    assert!(journal.unavailable());
    assert_eq!(
        (journal.failed_appends(), journal.failed_at()),
        (2, Some(20))
    );
    drop(journal);
    let journal = Journal::open(&dir, 40).unwrap();
    assert!(!journal.unavailable());
    assert_eq!(journal.failed_at(), None);
    // The failed run could not record its stop: an unclean stop.
    assert_eq!(
        journal.gap().map(|gap| gap.reason),
        Some(GapReason::UncleanStop)
    );
}

/// Kind 7 (DESIGN, karyos#490 follow-up): a run that ends with
/// `agent stopped` leaves no unknown interval; one that ends otherwise,
/// even with every request answered, leaves an unclean stop, with the last
/// record's time as its start. An empty journal is no gap.
#[test]
fn a_run_without_a_clean_stop_leaves_an_unclean_stop() {
    let dir = dir("unclean");
    let mut journal = Journal::open(&dir, 10).unwrap();
    assert_eq!(journal.gap(), None, "an empty journal");
    let _ = journal
        .append(&request(Kind::CloseRequest, 11, 3), 11)
        .unwrap();
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 12, 3), 12)
        .unwrap();
    // A crash: no stop.
    drop(journal);
    let mut journal = Journal::open(&dir, 50).unwrap();
    let gap = journal.gap().unwrap();
    assert_eq!(
        (gap.reason, gap.from, gap.to),
        (GapReason::UncleanStop, 12, 50)
    );
    journal.acknowledge_gap(gap.position, 0, 51).unwrap();
    journal.stop(52).unwrap();
    drop(journal);
    let journal = Journal::open(&dir, 60).unwrap();
    assert_eq!(journal.gap(), None, "a clean stop");
}

/// A journal that failed cannot record its stop: the next start records
/// the unclean stop, so a close made while it was down, which has no
/// record, falls in an unknown interval.
#[test]
fn a_failed_journal_cannot_stop_cleanly() {
    let dir = dir("unstoppable");
    let mut journal = Journal::open(&dir, 10).unwrap();
    journal.break_recorder();
    // A close while the journal is down: its request is not written.
    assert!(
        journal
            .append(&request(Kind::CloseRequest, 20, 3), 20)
            .is_err()
    );
    assert!(journal.stop(30).is_err());
    drop(journal);
    let journal = Journal::open(&dir, 40).unwrap();
    assert_eq!(
        journal.gap().map(|gap| gap.reason),
        Some(GapReason::UncleanStop)
    );
}

/// Reason codes round-trip, an unknown one reading as an unclean stop.
#[test]
fn gap_reasons_round_trip() {
    for reason in [
        GapReason::RequestWithoutOutcome,
        GapReason::TornTail,
        GapReason::UncleanStop,
        GapReason::JournalReplaced,
        GapReason::JournalUnavailableAtStart,
    ] {
        assert_eq!(GapReason::from_code(reason.code()), reason);
    }
    assert_eq!(GapReason::from_code(99), GapReason::UncleanStop);
}

/// The retention kinds (M12) take new codes: every existing code still
/// decodes to its kind, so an older journal reads unchanged.
#[test]
fn the_retention_kinds_keep_the_existing_codes() {
    let existing = [
        Kind::CloseRequest,
        Kind::CloseOutcome,
        Kind::ReopenRequest,
        Kind::ReopenOutcome,
        Kind::UnknownInterval,
        Kind::GapAcknowledged,
        Kind::AgentStopped,
        Kind::AgentStarted,
    ];
    for (code, kind) in (1u64..).zip(existing) {
        assert_eq!(kind.code(), code);
        assert_eq!(Kind::from_code(code), Some(kind));
    }
    for code in 9..=16 {
        let kind = Kind::from_code(code).unwrap();
        assert_eq!(kind.code(), code);
        let record = request(kind, 5, 7);
        assert_eq!(JournalRecord::decode(&record.encode()), Some(record));
    }
    // 17 and 18 are the rate change's (karyos#740), 19 a submit's
    // (karyos#738); 20 to 22 a Cluster admin command's (karyos#772); 23
    // to 26 the two-person flow's (karyos#739); 27 is no kind yet.
    assert_eq!(Kind::from_code(19), Some(Kind::Submitted));
    assert_eq!(Kind::Submitted.code(), 19);
    for (code, kind) in (20u64..).zip([
        Kind::ClusterRequest,
        Kind::ClusterOutcome,
        Kind::ClusterRefused,
    ]) {
        assert_eq!(kind.code(), code);
        assert_eq!(Kind::from_code(code), Some(kind));
    }
    for (code, kind) in (23u64..).zip([
        Kind::ApprovalRequested,
        Kind::ApprovalGranted,
        Kind::ApprovalWithdrawn,
        Kind::ApprovalExpired,
    ]) {
        assert_eq!(kind.code(), code);
        assert_eq!(Kind::from_code(code), Some(kind));
    }
    // R-CORE-42 (karyos#773): a product service's four kinds.
    for (code, kind) in (27u64..).zip([
        Kind::ProductRequest,
        Kind::ProductOutcome,
        Kind::ProductRequestImported,
        Kind::ProductOutcomeImported,
    ]) {
        assert_eq!(kind.code(), code);
        assert_eq!(Kind::from_code(code), Some(kind));
    }
    // karyos#703: a replicated guard decision imported or refused.
    for (code, kind) in (31u64..).zip([Kind::GuardDecisionImported, Kind::GuardDecisionRefused]) {
        assert_eq!(kind.code(), code);
        assert_eq!(Kind::from_code(code), Some(kind));
    }
    // karyos#719: a driver's acknowledgement of an imported close.
    assert_eq!(Kind::GuardCloseAcknowledged.code(), 33);
    assert_eq!(Kind::from_code(33), Some(Kind::GuardCloseAcknowledged));
    let mut record = JournalRecord::new(Kind::GuardCloseAcknowledged, 5);
    record.target = b"orders".to_vec();
    record.command = b"incomplete".to_vec();
    record.reason = b"pending=2".to_vec();
    assert_eq!(JournalRecord::decode(&record.encode()), Some(record));
    assert_eq!(Kind::from_code(34), None);
}

/// karyos#739: an approval record round-trips with its target, command,
/// boot, parameter bytes and instance; the records written before the
/// approval kinds (a plain request, a relayed one, a submit and a Cluster
/// record) decode as they did and encode back to the same bytes.
#[test]
fn approval_records_round_trip_and_older_records_decode_unchanged() {
    let mut record = JournalRecord::new(Kind::ApprovalRequested, 9);
    record.operation = 41;
    record.operator = 50_002;
    record.relay = 7;
    record.reason = b"reopen after the drill".to_vec();
    record.parameters = 2;
    record.word = 600_000_000_000;
    record.target = b"orders".to_vec();
    record.command = b"kill".to_vec();
    record.boot = b"boot-a".to_vec();
    record.bytes = vec![0xab, 0xcd];
    record.instance = u128::MAX - 3;
    assert_eq!(JournalRecord::decode(&record.encode()), Some(record));
    for kind in [
        Kind::ApprovalGranted,
        Kind::ApprovalWithdrawn,
        Kind::ApprovalExpired,
    ] {
        let mut record = JournalRecord::new(kind, 10);
        record.operation = 41;
        record.code = 3;
        assert_eq!(JournalRecord::decode(&record.encode()), Some(record));
    }
    // A plain request's bytes from before: unchanged.
    let words: [u64; 11] = [1, 1, 7, 3, 0, 7, 1000, 0xD16E57, 0, 0, 5];
    let mut payload: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    payload.extend_from_slice(b"drill");
    let record = JournalRecord::decode(&payload).unwrap();
    assert_eq!((record.bytes.len(), record.instance), (0, 0));
    assert_eq!(record.encode(), payload);
    // A relayed one, a submit and a Cluster record: unchanged too.
    let mut relayed = request(Kind::ReopenRequest, 8, 3);
    relayed.relay = 7;
    let mut submitted = JournalRecord::new(Kind::Submitted, 11);
    submitted.target = b"/run/a".to_vec();
    submitted.boot = b"boot-a".to_vec();
    let mut cluster = JournalRecord::new(Kind::ClusterOutcome, 12);
    cluster.target = b"orders".to_vec();
    cluster.command = b"kill".to_vec();
    cluster.evidence = b"sha256:ab".to_vec();
    for record in [relayed, submitted, cluster] {
        let bytes = record.encode();
        let decoded = JournalRecord::decode(&bytes).unwrap();
        assert_eq!(decoded, record);
        assert_eq!(decoded.encode(), bytes);
    }
}

/// karyos#985: each durable append seals the recording to its durable end,
/// across a restart, and the sealed bytes verify against their seals.
#[test]
fn durable_appends_are_sealed_and_verify() {
    use karyos_archive::integrity::journal::read_records;
    use karyos_archive::integrity::{SealKind, verify_chain, verify_range};
    use karyos_archive::segment::{SegmentStore, SyncPolicy};

    let dir = dir("sealed");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    let _ = journal
        .append_durable(&request(Kind::CloseRequest, 11, 3), 11)
        .unwrap();
    journal.stop(12).unwrap();
    assert_eq!(journal.failed_seals(), 0);
    drop(journal);
    let mut journal = Journal::open(&dir, 20).unwrap();
    let _ = journal
        .append_durable(&request(Kind::ReopenRequest, 21, 3), 21)
        .unwrap();
    assert_eq!(journal.failed_seals(), 0);
    drop(journal);

    let (records, fault) = read_records(&mut StdDisk, &dir).unwrap();
    assert_eq!(fault, None);
    verify_chain(&records).unwrap();
    let ranges: Vec<_> = records
        .iter()
        .filter(|record| record.kind == SealKind::OpenSegment && record.subject == recording)
        .collect();
    assert!(ranges.len() >= 4, "{ranges:?}");
    assert_eq!(ranges[0].start, 0);
    let mut store = SegmentStore::recover(
        StdDisk,
        &dir,
        recording,
        karyos_archive::segment::Geometry::with_default_length(TERM_LENGTH).unwrap(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    assert_eq!(ranges.last().unwrap().end, store.written());
    for range in ranges {
        let mut bytes = vec![0u8; usize::try_from(range.end - range.start).unwrap()];
        store.read(range.start, &mut bytes).unwrap();
        verify_range(range, &bytes).unwrap();
    }
}

/// R-CORE-21 (karyos#740): a rate change's records, kinds 17 and 18, read
/// back with the stream word, the version replaced and the version after;
/// the request is one an outcome must answer.
#[test]
fn rate_change_records_round_trip() {
    let mut record = request(Kind::RateRequest, 7, 3);
    record.guard = (1_u64 << 32) | 2;
    record.expected = 4;
    assert_eq!(
        JournalRecord::decode(&record.encode()),
        Some(record.clone())
    );
    assert_eq!(record.encode()[8], 17);
    assert!(Kind::RateRequest.is_request());
    let mut outcome = request(Kind::RateOutcome, 8, 3);
    outcome.expected = 4;
    outcome.word = 5;
    assert_eq!(outcome.encode()[8], 18);
    assert!(!Kind::RateOutcome.is_request());
    assert_eq!(JournalRecord::decode(&outcome.encode()), Some(outcome));
}

/// karyos#1071: an unsealed journal larger than one chunk is sealed in
/// chunks, each read on its own, and the chunks verify.
#[test]
fn a_large_unsealed_journal_is_sealed_in_bounded_chunks() {
    use karyos_archive::integrity::journal::{IntegrityJournal, read_records};
    use karyos_archive::integrity::{SealKind, verify_chain};

    let dir = dir("chunked");
    let mut journal = Journal::open(&dir, 10).unwrap();
    // Appends that are not durable leave the journal unsealed past its
    // first records.
    for time in 11..200 {
        let _ = journal
            .append(&request(Kind::CloseRequest, time, 3), time)
            .unwrap();
    }
    drop(journal);
    // A journal from before sealing: its integrity journal is gone.
    std::fs::remove_file(IntegrityJournal::<StdDisk>::path(&dir)).unwrap();
    let chunk = 512;
    let mut journal = Journal::open_chunked(&dir, 300, chunk).unwrap();
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 301, 3), 301)
        .unwrap();
    assert_eq!(journal.failed_seals(), 0);
    // The buffer never held more than a chunk.
    assert!(
        journal.seal_capacity() <= 512 * 2,
        "{}",
        journal.seal_capacity()
    );
    drop(journal);
    let (records, fault) = read_records(&mut StdDisk, &dir).unwrap();
    assert_eq!(fault, None);
    verify_chain(&records).unwrap();
    let ranges: Vec<_> = records
        .iter()
        .filter(|record| record.kind == SealKind::OpenSegment)
        .collect();
    assert!(ranges.len() > 4, "{}", ranges.len());
    assert!(ranges.iter().all(|range| range.end - range.start <= chunk));
}

/// karyos#702: sealing left the record layout as it was: a record's bytes
/// as written before it decode to the same record and encode back.
#[test]
fn a_record_written_before_sealing_still_decodes() {
    let words: [u64; 11] = [1, 1, 7, 3, 0, 7, 1000, 0xD16E57, 0, 0, 5];
    let mut payload: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    payload.extend_from_slice(b"drill");
    let record = JournalRecord::decode(&payload).unwrap();
    assert_eq!(record, request(Kind::CloseRequest, 7, 3));
    assert_eq!(record.encode(), payload);
}

/// karyos#702: `unsealed` is computed: false while the seals cover all
/// the journal wrote, true for a tail past them until the next durable
/// append, for a journal whose integrity journal could not be opened, and
/// for an unavailable one.
#[test]
fn unsealed_is_computed_from_the_seals() {
    use karyos_archive::integrity::journal::IntegrityJournal;

    let dir = dir("unsealed");
    let mut journal = Journal::open(&dir, 10).unwrap();
    assert!(!journal.unsealed());
    let _ = journal
        .append(&request(Kind::CloseOutcome, 11, 3), 11)
        .unwrap();
    assert!(journal.unsealed());
    let _ = journal
        .append_durable(&request(Kind::CloseRequest, 12, 3), 12)
        .unwrap();
    assert!(!journal.unsealed());
    journal.break_recorder();
    assert!(journal.unsealed());
    drop(journal);

    // An integrity journal that cannot be opened: its path is a directory.
    let path = IntegrityJournal::<StdDisk>::path(&dir);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let journal = Journal::open(&dir, 20).unwrap();
    assert_eq!(journal.failed_seals(), 1);
    assert!(journal.unsealed());
}

/// karyos#702: a damaged range of the journal is named by the verifier,
/// reading the directory as `karyos-catalog verify` does, and the
/// journal's own verification reports it rather than a clean trail.
#[test]
fn a_damaged_range_is_named_by_the_verifier_and_reported() {
    use karyos_archive::integrity::SealKind;
    use karyos_archive::integrity::journal::read_records;
    use karyos_archive::integrity::verify::{Evidence, Outcome, RangeBytes, Reason, verify};

    let dir = dir("damaged");
    let mut journal = Journal::open(&dir, 10).unwrap();
    for time in 11..15 {
        let _ = journal
            .append_durable(&request(Kind::CloseRequest, time, 3), time)
            .unwrap();
    }
    journal.verify(20);
    let intact = journal.integrity().unwrap().clone();
    assert_eq!(intact.at, 20);
    assert!(!intact.truncated);
    assert_eq!(intact.ranges.len(), 1, "{intact:?}");
    assert_eq!(intact.ranges[0].start, 0);
    assert_eq!(intact.ranges[0].outcome, "inconsistent");
    assert_eq!(
        intact.ranges[0].reasons,
        ["untrusted_evidence", "missing_evidence"]
    );

    // Media damage inside the first record's payload, which the first seal
    // covers.
    journal.damage(u64::from(karyos_sys::frame::HEADER_LENGTH) + 16);
    let recording = journal.recording();
    let (data, _) = journal.recorder.as_ref().unwrap().store().segment_paths(0);
    let (records, fault) = read_records(&mut StdDisk, &dir).unwrap();
    assert_eq!(fault, None);
    let first = records
        .iter()
        .find(|record| record.kind == SealKind::OpenSegment && record.subject == recording)
        .copied()
        .unwrap();
    // The segment's bytes as on disk: the store's own recovery would cut
    // the damaged frame, and the verifier must see it.
    let bytes = std::fs::read(&data).unwrap();
    let written = u64::try_from(bytes.len()).unwrap();
    let externality = karyos_archive::integrity::anchor::Externality::default();
    let evidence = Evidence {
        records: &records,
        journal_fault: fault,
        journal_id: 0,
        trust: None,
        registry: &[],
        heads: &[],
        anchors: &[],
        anchor_faults: 0,
        stores: &NoAnchors,
        externality: &externality,
        written: &[(recording, written)],
    };
    let verification = verify(&evidence, |_, start, end| {
        let range = usize::try_from(start).unwrap()..usize::try_from(end).unwrap();
        RangeBytes::Bytes(bytes[range].to_vec())
    });
    let named = verification
        .ranges
        .iter()
        .find(|range| range.reasons.contains(&Reason::Corruption))
        .unwrap();
    assert_eq!(named.outcome, Outcome::Inconsistent);
    assert_eq!((named.start, named.end), (first.start, first.end));
    assert_eq!(named.first_inconsistent, Some(first.counter));
    assert!(
        verification
            .ranges
            .iter()
            .all(|range| range.outcome != Outcome::Verified)
    );

    // The journal reports the damaged range, then the intact rest.
    journal.verify(30);
    let damaged = journal.integrity().unwrap();
    assert_eq!(damaged.at, 30);
    assert_eq!(damaged.ranges.len(), 2, "{damaged:?}");
    assert_eq!(
        (damaged.ranges[0].start, damaged.ranges[0].end),
        (first.start, first.end)
    );
    assert_eq!(damaged.ranges[0].outcome, "inconsistent");
    assert_eq!(damaged.ranges[0].reasons, ["corruption"]);
    assert_eq!(damaged.ranges[1].start, first.end);
    assert_eq!(
        damaged.ranges[1].reasons,
        ["untrusted_evidence", "missing_evidence"]
    );
    assert_ne!(journal.integrity().unwrap().ranges, intact.ranges);
}

/// karyos#702: a journal is verified again only once its last
/// verification is a period old.
#[test]
fn a_verification_stands_for_its_period() {
    let dir = dir("period");
    let mut journal = Journal::open(&dir, 10).unwrap();
    assert_eq!(journal.integrity().unwrap().at, 10);
    journal.verify_if_due(10 + VERIFY_PERIOD_NS - 1);
    assert_eq!(journal.integrity().unwrap().at, 10);
    journal.verify_if_due(10 + VERIFY_PERIOD_NS);
    assert_eq!(journal.integrity().unwrap().at, 10 + VERIFY_PERIOD_NS);
    // An unavailable journal keeps no verification.
    journal.break_recorder();
    journal.verify(20 + VERIFY_PERIOD_NS);
    assert_eq!(journal.integrity(), None);
}

/// The catalog records of the journal directory `dir`, in log order, each
/// with its kind, its recording and how many catalog records of the
/// integrity journal chain it by that recording and the digest of its
/// bytes (karyos#1367); the chain itself verifies.
fn catalog_chain(dir: &std::path::Path) -> Vec<(u16, u64, usize)> {
    use karyos_archive::integrity::journal::read_records;
    use karyos_archive::integrity::{SealKind, digest, verify_chain};
    let mut catalog = Catalog::open(StdDisk, dir).unwrap().catalog;
    let mut logged = Vec::new();
    catalog
        .logged(|recording, _, bytes| {
            let kind = u16::from_le_bytes([bytes[0], bytes[1]]);
            logged.push((kind, recording, digest(bytes)));
            Ok::<_, CatalogError>(())
        })
        .unwrap();
    let (seals, damage) = read_records(&mut StdDisk, dir).unwrap();
    assert_eq!(damage, None);
    assert!(verify_chain(seals.iter()).is_ok());
    logged
        .iter()
        .map(|(kind, recording, content)| {
            let times = seals
                .iter()
                .filter(|seal| {
                    seal.kind == SealKind::Catalog
                        && seal.subject == *recording
                        && seal.content == *content
                })
                .count();
            (*kind, *recording, times)
        })
        .collect()
}

/// The catalog's record kinds (ADR-0093, decision 0).
const STARTED: u16 = 1;
const STOPPED: u16 = 2;

/// A repair that chained `chained` records and found no conflict.
fn chained_only(chained: u64) -> CatalogRepair {
    CatalogRepair {
        chained,
        conflicting: 0,
        contradicted: Vec::new(),
    }
}

/// karyos#1367: the journal chains the catalog record it writes. After an
/// open, a durable append and a drop, the directory's one catalog record,
/// the journal's `Started`, has exactly one chain record with its
/// recording and the digest of its bytes; a later open resumes the
/// recording and chains nothing more.
#[test]
fn an_open_chains_the_catalog_record_of_the_journal_it_starts() {
    let dir = dir("catalog-chained");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    // Its own record is no leftover of an earlier start.
    assert_eq!(journal.catalog_repair(), &chained_only(0));
    assert_eq!(journal.failed_seals(), 0);
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 12, 3), 12)
        .unwrap();
    assert!(!journal.unsealed());
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);

    for now in [20, 30] {
        let journal = Journal::open(&dir, now).unwrap();
        assert_eq!(journal.recording(), recording);
        assert_eq!(journal.catalog_repair(), &chained_only(0));
        drop(journal);
        assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1367: a directory written before the journal chained its
/// catalog records (its `Started` in the catalog, its ranges sealed, no
/// catalog record in the chain) is chained once at the next open, and
/// not again.
#[test]
fn a_directory_written_before_the_chaining_is_chained_once_at_the_next_open() {
    use retention::fault::{CatalogChain, set_catalog_chain};
    let dir = dir("catalog-before");
    set_catalog_chain(CatalogChain::Skipped);
    let mut journal = Journal::open(&dir, 10).unwrap();
    set_catalog_chain(CatalogChain::Runs);
    let recording = journal.recording();
    assert_eq!(journal.catalog_repair(), &chained_only(0));
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 12, 3), 12)
        .unwrap();
    assert!(!journal.unsealed());
    journal.stop(13).unwrap();
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 0)]);

    let journal = Journal::open(&dir, 20).unwrap();
    assert_eq!(journal.recording(), recording);
    assert_eq!(journal.catalog_repair(), &chained_only(1));
    assert_eq!(journal.failed_seals(), 0);
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);

    let journal = Journal::open(&dir, 30).unwrap();
    assert_eq!(journal.catalog_repair(), &chained_only(0));
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1367: a stopped journal is replaced by a new one, and both
/// `Started` records are chained, each once, with the stop between them,
/// which nothing chained when it was appended.
#[test]
fn a_replaced_journal_has_both_of_its_starts_chained() {
    let dir = dir("catalog-replaced");
    let journal = Journal::open(&dir, 10).unwrap();
    let first = journal.recording();
    drop(journal);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(
            first,
            0,
            12,
            karyos_archive::catalog::StopReason::Stopped,
            false,
        )
        .unwrap();
    drop(catalog);
    assert_eq!(
        catalog_chain(&dir),
        [(STARTED, first, 1), (STOPPED, first, 0)]
    );

    let journal = Journal::open(&dir, 50).unwrap();
    let second = journal.recording();
    assert_ne!(second, first);
    // The stop was a leftover; the new start is this open's own record.
    assert_eq!(journal.catalog_repair(), &chained_only(1));
    drop(journal);
    let chained = [
        (STARTED, first, 1),
        (STOPPED, first, 1),
        (STARTED, second, 1),
    ];
    assert_eq!(catalog_chain(&dir), chained);

    let journal = Journal::open(&dir, 60).unwrap();
    assert_eq!(journal.recording(), second);
    assert_eq!(journal.catalog_repair(), &chained_only(0));
    drop(journal);
    assert_eq!(catalog_chain(&dir), chained);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1367: a death between the catalog append and the chain record
/// is repaired by the next open. The directory is what an open leaves
/// when it dies there: the `Started` in the catalog, the recording's
/// store created, and no integrity journal yet.
#[test]
fn a_death_between_the_catalog_record_and_its_chain_record_is_repaired() {
    let dir = dir("catalog-death");
    let geometry = Geometry::new(TERM_LENGTH, u64::from(TERM_LENGTH)).unwrap();
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let recording = catalog.start(new_recording(geometry, 10)).unwrap();
    let store = SegmentStore::create(
        StdDisk,
        &dir,
        recording,
        geometry,
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    drop((catalog, store));
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 0)]);

    let mut journal = Journal::open(&dir, 20).unwrap();
    assert_eq!(journal.recording(), recording);
    assert_eq!(journal.catalog_repair(), &chained_only(1));
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 22, 3), 22)
        .unwrap();
    assert!(!journal.unsealed());
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);

    let journal = Journal::open(&dir, 30).unwrap();
    assert_eq!(journal.catalog_repair(), &chained_only(0));
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1367: chaining the catalog's records is not a condition of the
/// start. When it fails the journal opens and appends, unsealed and
/// counted as after a failed seal, with nothing reported chained; the
/// next open chains what was left.
#[test]
fn a_catalog_that_cannot_be_chained_leaves_the_journal_open_and_unsealed() {
    use retention::fault::{CatalogChain, set_catalog_chain};
    let dir = dir("catalog-fails");
    set_catalog_chain(CatalogChain::Fails);
    let mut journal = Journal::open(&dir, 10).unwrap();
    set_catalog_chain(CatalogChain::Runs);
    let recording = journal.recording();
    assert_eq!(journal.catalog_repair(), &chained_only(0));
    assert_eq!(journal.failed_seals(), 1);
    assert!(journal.unsealed());
    assert!(!journal.unavailable());
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 12, 3), 12)
        .unwrap();
    assert!(journal.unsealed());
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 0)]);
    // Nothing is sealed before the catalog's records are chained.
    let (seals, _) = karyos_archive::integrity::journal::read_records(&mut StdDisk, &dir).unwrap();
    assert!(seals.is_empty(), "{seals:?}");

    let mut journal = Journal::open(&dir, 20).unwrap();
    assert_eq!(journal.catalog_repair(), &chained_only(1));
    assert_eq!(journal.failed_seals(), 0);
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 22, 3), 22)
        .unwrap();
    assert!(!journal.unsealed());
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1367: a recording the integrity journal contradicts is
/// reported, not chained. The journal's `Started` is chained; it is then
/// replaced in the catalog by one that differs in its `required` flag
/// only, which has other bytes. Every open names the recording and leaves the
/// record unchained, the integrity journal keeps the record it had, and
/// the journal still opens, appends and seals.
#[test]
fn a_catalog_record_the_integrity_journal_contradicts_is_reported_not_chained() {
    use karyos_archive::catalog::CATALOG;
    let dir = dir("catalog-conflict");
    let journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    drop(journal);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)]);

    // The same journal's catalog, but for the flag.
    let other = self::dir("catalog-conflict-other");
    let geometry = Catalog::open(StdDisk, &dir).unwrap().catalog.recordings()[0].geometry;
    let mut catalog = Catalog::open(StdDisk, &other).unwrap().catalog;
    let mut changed = new_recording(geometry, 10);
    changed.required = false;
    assert_eq!(catalog.start(changed).unwrap(), recording);
    drop(catalog);
    let mine = std::fs::read(dir.join(CATALOG)).unwrap();
    let theirs = std::fs::read(other.join(CATALOG)).unwrap();
    assert_eq!(mine.len(), theirs.len());
    assert_ne!(mine, theirs);
    std::fs::write(dir.join(CATALOG), &theirs).unwrap();
    let _ = std::fs::remove_dir_all(&other);
    assert_eq!(catalog_chain(&dir), [(STARTED, recording, 0)]);

    let found = CatalogRepair {
        chained: 0,
        conflicting: 1,
        contradicted: vec![recording],
    };
    for now in [20, 30] {
        let mut journal = Journal::open(&dir, now).unwrap();
        assert_eq!(journal.recording(), recording);
        assert_eq!(journal.catalog_repair(), &found);
        assert_eq!(journal.failed_seals(), 0);
        let _ = journal
            .append_durable(&request(Kind::CloseOutcome, now + 1, 3), now + 1)
            .unwrap();
        assert!(!journal.unsealed());
        drop(journal);
        assert_eq!(catalog_chain(&dir), [(STARTED, recording, 0)]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1367: what the agent logs of an open's catalog repair: nothing
/// for an open that chained nothing and found no conflict; one warning
/// with the records chained; one error with the recordings the integrity
/// journal contradicts, the first 32 of them, their count and their
/// records left unchained, also when none was left unchained.
#[test]
fn the_catalog_report_says_what_was_chained_and_what_is_contradicted() {
    assert!(catalog_report(&chained_only(0)).is_empty());

    let lines = catalog_report(&chained_only(3));
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("warning: "), "{}", lines[0]);
    assert!(
        lines[0].contains("chained 3 catalog records"),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains("an earlier start"), "{}", lines[0]);
    // Its three causes: a death, a failure, an older version.
    assert!(
        lines[0].ends_with(
            ": it stopped before chaining them, its integrity work failed, or a version that \
             did not chain them wrote them"
        ),
        "{}",
        lines[0]
    );

    let lines = catalog_report(&CatalogRepair {
        chained: 0,
        conflicting: 0,
        contradicted: vec![2],
    });
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("error: "), "{}", lines[0]);
    assert!(
        lines[0].contains("about 1 recordings, [2]:"),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains("; 0 of their catalog records"),
        "{}",
        lines[0]
    );

    let many: Vec<u64> = (1..=40).collect();
    let lines = catalog_report(&CatalogRepair {
        chained: 5,
        conflicting: 7,
        contradicted: many.clone(),
    });
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("warning: "), "{}", lines[0]);
    assert!(
        lines[0].contains("chained 5 catalog records"),
        "{}",
        lines[0]
    );
    assert!(lines[1].starts_with("error: "), "{}", lines[1]);
    assert!(
        lines[1].contains(&format!("about 40 recordings, {:?}:", &many[..32])),
        "{}",
        lines[1]
    );
    assert!(
        lines[1].contains("; 7 of their catalog records"),
        "{}",
        lines[1]
    );

    // A rollover's repair: its own warning, the same error.
    assert!(rollover_report(&chained_only(0)).is_empty());
    let late = rollover_report(&CatalogRepair {
        chained: 5,
        conflicting: 7,
        contradicted: many,
    });
    assert_eq!(late.len(), 2);
    assert!(
        late[0].starts_with(
            "warning: the operations journal chained 5 catalog records late, at a rollover: "
        ),
        "{}",
        late[0]
    );
    assert_eq!(late[1], lines[1]);
}

/// What a death can leave of a recording's first segment, between the
/// catalog's `Started` and the end of [`SegmentStore::create`]
/// (karyos#1373): that creates the data file, then the index file, writes
/// the index's header, syncs both files and then the directory, so each
/// file's entry may or may not have survived, and the index may be empty,
/// hold a part of its header, or all of it.
#[derive(Clone, Copy, Debug)]
enum Unfinished {
    Nothing,
    Data,
    IndexEmpty,
    IndexTorn,
    IndexWhole,
    BothEmpty,
    BothTorn,
    /// Both files and the whole header: the creation completed, and the
    /// death came after it.
    Created,
}

const UNFINISHED: [Unfinished; 8] = [
    Unfinished::Nothing,
    Unfinished::Data,
    Unfinished::IndexEmpty,
    Unfinished::IndexTorn,
    Unfinished::IndexWhole,
    Unfinished::BothEmpty,
    Unfinished::BothTorn,
    Unfinished::Created,
];

/// The names of the first segment's data and index files.
fn first_segment(dir: &std::path::Path, recording: u64) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{recording:016x}-{:016x}.seg", 0)),
        dir.join(format!("{recording:016x}-{:016x}.idx", 0)),
    )
}

/// Leaves in `dir` what `state` names of `recording`'s first segment.
/// The header is the one a store of the same recording writes, taken
/// from one created in `scratch`.
fn leave(
    dir: &std::path::Path,
    scratch: &std::path::Path,
    recording: u64,
    geometry: Geometry,
    state: Unfinished,
) {
    let _ = std::fs::remove_dir_all(scratch);
    std::fs::create_dir_all(scratch).unwrap();
    let store = SegmentStore::create(
        StdDisk,
        scratch,
        recording,
        geometry,
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    drop(store);
    let header = std::fs::read(first_segment(scratch, recording).1).unwrap();
    let _ = std::fs::remove_dir_all(scratch);
    assert!(header.len() > 8);
    let (data, index) = first_segment(dir, recording);
    let (data_left, index_left): (bool, Option<&[u8]>) = match state {
        Unfinished::Nothing => (false, None),
        Unfinished::Data => (true, None),
        Unfinished::IndexEmpty => (false, Some(&[])),
        Unfinished::IndexTorn => (false, Some(&header[..header.len() / 2])),
        Unfinished::IndexWhole => (false, Some(&header)),
        Unfinished::BothEmpty => (true, Some(&[])),
        Unfinished::BothTorn => (true, Some(&header[..header.len() / 2])),
        Unfinished::Created => (true, Some(&header)),
    };
    if data_left {
        std::fs::write(data, []).unwrap();
    }
    if let Some(bytes) = index_left {
        std::fs::write(index, bytes).unwrap();
    }
}

/// karyos#1373: a start that dies after the journal recording's
/// `Started` is in the catalog and before its first segment exists
/// leaves a journal the next start opens. For each state such a death
/// can leave, the open resumes that recording, with no unknown interval
/// (nothing was written in it, and no journal precedes it), appends
/// durably, seals, and chains the `Started` the dead start left; the
/// catalog still holds one recording, and the start after it resumes it.
#[test]
fn a_death_before_the_first_segment_leaves_a_journal_the_next_start_opens() {
    for state in UNFINISHED {
        let dir = dir(&format!("unfinished-{state:?}"));
        let scratch = self::dir(&format!("unfinished-{state:?}-scratch"));
        let geometry = Geometry::with_default_length(TERM_LENGTH).unwrap();
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let recording = catalog.start(new_recording(geometry, 10)).unwrap();
        drop(catalog);
        leave(&dir, &scratch, recording, geometry, state);

        let mut journal =
            Journal::open(&dir, 20).unwrap_or_else(|error| panic!("{state:?}: {error}"));
        assert_eq!(journal.recording(), recording, "{state:?}");
        assert_eq!(journal.gap(), None, "{state:?}");
        assert_eq!(journal.catalog_repair(), &chained_only(1), "{state:?}");
        let _ = journal
            .append_durable(&request(Kind::CloseOutcome, 22, 3), 22)
            .unwrap();
        assert!(!journal.unsealed(), "{state:?}");
        assert!(!journal.unavailable(), "{state:?}");
        drop(journal);
        assert_eq!(catalog_chain(&dir), [(STARTED, recording, 1)], "{state:?}");
        let (data, index) = first_segment(&dir, recording);
        assert!(data.exists() && index.exists(), "{state:?}");

        let journal = Journal::open(&dir, 30).unwrap();
        assert_eq!(journal.recording(), recording, "{state:?}");
        // What the first open wrote is read back: its last record is not
        // a clean stop.
        assert_eq!(
            journal.gap().map(|gap| gap.reason),
            Some(GapReason::UncleanStop),
            "{state:?}"
        );
        drop(journal);
        let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        assert_eq!(catalog.recordings().len(), 1, "{state:?}");
        drop(catalog);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// karyos#1373: the same death at a start after a stopped journal. The
/// journal that replaces the stopped one is opened by the next start,
/// which records the `journal_replaced` interval the dead start would
/// have: also when the death came after the first segment was created
/// and before that record was durable. No third journal is started, and
/// the start after it does not record the replacement again.
#[test]
fn a_death_before_the_first_segment_of_a_replacing_journal_keeps_its_unknown_interval() {
    for state in UNFINISHED {
        let dir = dir(&format!("unfinished-replacing-{state:?}"));
        let scratch = self::dir(&format!("unfinished-replacing-{state:?}-scratch"));
        let mut journal = Journal::open(&dir, 10).unwrap();
        let first = journal.recording();
        let _ = journal
            .append_durable(&request(Kind::CloseOutcome, 11, 3), 11)
            .unwrap();
        drop(journal);
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        catalog
            .stop(
                first,
                0,
                12,
                karyos_archive::catalog::StopReason::Stopped,
                false,
            )
            .unwrap();
        let geometry = catalog.recordings()[0].geometry;
        // The start that dies: the new journal's `Started`, and no more.
        let second = catalog.start(new_recording(geometry, 40)).unwrap();
        drop(catalog);
        assert_ne!(second, first);
        leave(&dir, &scratch, second, geometry, state);

        let journal = Journal::open(&dir, 50).unwrap_or_else(|error| panic!("{state:?}: {error}"));
        assert_eq!(journal.recording(), second, "{state:?}");
        let gap = journal.gap().unwrap();
        assert_eq!(
            (gap.reason, gap.position, gap.from, gap.to),
            (GapReason::JournalReplaced, 0, 0, 50),
            "{state:?}"
        );
        drop(journal);

        let journal = Journal::open(&dir, 60).unwrap();
        assert_eq!(journal.recording(), second, "{state:?}");
        assert_eq!(
            journal.gap().map(|gap| gap.reason),
            Some(GapReason::UncleanStop),
            "{state:?}"
        );
        drop(journal);
        let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        assert_eq!(catalog.recordings().len(), 2, "{state:?}");
        drop(catalog);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// karyos#1373: an open recording with no segment is completed only when
/// nothing shows it had one. One that was sealed and whose segment
/// files are gone lost them: the open fails with [`JournalError::Lost`],
/// at every start, and creates nothing. So does one whose integrity
/// journal holds no seal of it, only the chain record of its catalog
/// entry: an open chains the catalog once the first segment exists, never
/// before. One with a floor record, which a purge or an offload writes,
/// is refused by the store's recovery, and nothing is created either.
#[test]
fn a_recording_that_held_records_and_has_no_segment_is_not_created_again() {
    // Sealed, then its files removed.
    let dir = dir("lost-sealed");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 11, 3), 11)
        .unwrap();
    assert!(!journal.unsealed());
    drop(journal);
    let (data, index) = first_segment(&dir, recording);
    std::fs::remove_file(&data).unwrap();
    std::fs::remove_file(&index).unwrap();
    for now in [20, 30] {
        let refused = Journal::open(&dir, now);
        assert!(
            matches!(refused, Err(JournalError::Lost { recording: lost }) if lost == recording),
            "{refused:?}"
        );
        assert!(!data.exists() && !index.exists());
    }
    let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    assert_eq!(catalog.recordings().len(), 1);
    assert!(catalog.recordings()[0].stop.is_none());
    drop(catalog);
    let _ = std::fs::remove_dir_all(&dir);

    // Chained and never sealed: the integrity journal cut back to the
    // chain record of the recording's `Started`, which the open wrote
    // after the segment's creation.
    let dir = self::dir("lost-chained");
    let journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    assert!(!journal.unsealed());
    drop(journal);
    let (records, fault) = read_records(&mut StdDisk, &dir).unwrap();
    assert_eq!(fault, None);
    let chained = records
        .iter()
        .take_while(|record| record.kind == SealKind::Catalog)
        .count();
    assert_eq!(chained, 1, "{records:?}");
    assert_eq!(records[0].subject, recording);
    assert!(records.len() > chained, "{records:?}");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(karyos_archive::integrity::journal::JOURNAL_FILE))
        .unwrap();
    file.set_len(u64::try_from(karyos_archive::integrity::SEAL_RECORD_LENGTH).unwrap())
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    let (data, index) = first_segment(&dir, recording);
    std::fs::remove_file(&data).unwrap();
    std::fs::remove_file(&index).unwrap();
    for now in [20, 30] {
        let refused = Journal::open(&dir, now);
        assert!(
            matches!(refused, Err(JournalError::Lost { recording: lost }) if lost == recording),
            "{refused:?}"
        );
        assert!(!data.exists() && !index.exists());
    }
    let _ = std::fs::remove_dir_all(&dir);

    // Never sealed, but with a floor record: segments below it existed.
    let dir = self::dir("lost-floor");
    let geometry = Geometry::with_default_length(TERM_LENGTH).unwrap();
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let recording = catalog.start(new_recording(geometry, 10)).unwrap();
    drop(catalog);
    let term = u64::from(TERM_LENGTH);
    assert!(
        karyos_archive::segment::raise_floor(&mut StdDisk, &dir, recording, term, term).unwrap()
    );
    let refused = Journal::open(&dir, 20);
    assert!(
        matches!(
            refused,
            Err(JournalError::Segment(SegmentError::FloorMissing { .. }))
        ),
        "{refused:?}"
    );
    assert!(
        karyos_archive::segment::floor_of(&mut StdDisk, &dir, recording)
            .unwrap()
            .is_some()
    );
    let (data, index) = first_segment(&dir, recording);
    assert!(!data.exists() && !index.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1373: what brings a refused journal back. Its segment files put
/// back: the start resumes the recording with its records. The recording
/// stopped in the catalog by another hand: the next start follows it with
/// a new one and the `journal_replaced` interval, in the same directory;
/// when the refusal came from an integrity journal that stops at a record
/// that does not decode, that journal still cannot be opened, and the new
/// recording runs unsealed.
#[test]
fn a_refused_journal_opens_again_once_its_directory_is_repaired() {
    use std::io::Write as _;

    use karyos_archive::catalog::StopReason;
    use karyos_archive::integrity::SEAL_RECORD_LENGTH;
    use karyos_archive::integrity::journal::JOURNAL_FILE;

    let lost = |name: &str| {
        let dir = dir(name);
        let mut journal = Journal::open(&dir, 10).unwrap();
        let recording = journal.recording();
        let _ = journal
            .append_durable(&request(Kind::CloseOutcome, 11, 3), 11)
            .unwrap();
        assert!(!journal.unsealed());
        drop(journal);
        (dir, recording)
    };
    let stop = |dir: &PathBuf, recording: u64| {
        let mut catalog = Catalog::open(StdDisk, dir).unwrap().catalog;
        catalog
            .stop(recording, 0, 25, StopReason::Stopped, false)
            .unwrap();
    };

    // The files put back.
    let (dir, recording) = lost("repaired-files");
    let (data, index) = first_segment(&dir, recording);
    let (kept_data, kept_index) = (dir.join("kept.data"), dir.join("kept.index"));
    std::fs::rename(&data, &kept_data).unwrap();
    std::fs::rename(&index, &kept_index).unwrap();
    assert!(matches!(
        Journal::open(&dir, 20),
        Err(JournalError::Lost { .. })
    ));
    std::fs::rename(&kept_data, &data).unwrap();
    std::fs::rename(&kept_index, &index).unwrap();
    let mut journal = Journal::open(&dir, 30).unwrap();
    assert_eq!(journal.recording(), recording);
    assert_eq!(
        journal.gap().map(|gap| gap.reason),
        Some(GapReason::UncleanStop)
    );
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 31, 3), 31)
        .unwrap();
    assert!(!journal.unsealed());
    drop(journal);
    let _ = std::fs::remove_dir_all(&dir);

    // The lost recording stopped by another hand.
    let (dir, recording) = lost("repaired-stopped");
    let (data, index) = first_segment(&dir, recording);
    std::fs::remove_file(&data).unwrap();
    std::fs::remove_file(&index).unwrap();
    assert!(matches!(
        Journal::open(&dir, 20),
        Err(JournalError::Lost { .. })
    ));
    stop(&dir, recording);
    let mut journal = Journal::open(&dir, 30).unwrap();
    assert_ne!(journal.recording(), recording);
    assert_eq!(
        journal.gap().map(|gap| gap.reason),
        Some(GapReason::JournalReplaced)
    );
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 31, 3), 31)
        .unwrap();
    assert!(!journal.unsealed());
    assert!(!data.exists() && !index.exists());
    drop(journal);
    let _ = std::fs::remove_dir_all(&dir);

    // The undecided recording stopped by another hand: the integrity
    // journal still stops at its damaged record.
    let dir = self::dir("repaired-undecided");
    let geometry = Geometry::with_default_length(TERM_LENGTH).unwrap();
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let recording = catalog.start(new_recording(geometry, 10)).unwrap();
    drop(catalog);
    let mut file = std::fs::File::create(dir.join(JOURNAL_FILE)).unwrap();
    file.write_all(&[0xA5; 2 * SEAL_RECORD_LENGTH]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(matches!(
        Journal::open(&dir, 20),
        Err(JournalError::Undecided { .. })
    ));
    stop(&dir, recording);
    let mut journal = Journal::open(&dir, 30).unwrap();
    assert_ne!(journal.recording(), recording);
    assert_eq!(
        journal.gap().map(|gap| gap.reason),
        Some(GapReason::JournalReplaced)
    );
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 31, 3), 31)
        .unwrap();
    assert!(journal.unsealed());
    drop(journal);
    let _ = std::fs::remove_dir_all(&dir);
}

/// karyos#1373: an integrity journal that stops at a record that does not
/// decode, with whole records after it, cannot say that a recording with
/// no segment never had one: a record of it may follow that record. Nor
/// can one whose whole records do not chain: a record of it may have been
/// taken out. The open then creates nothing and says so, at every start;
/// a record of the recording read before the damage still names it lost.
/// The integrity journal's torn tail is not such damage, whether a
/// partial record at its end or a last whole record that fails its
/// checksum: that journal's own open cuts it, and the unfinished
/// recording is completed.
#[test]
fn an_unfinished_recording_is_not_created_when_the_integrity_journal_cannot_say() {
    use std::io::Write as _;

    use karyos_archive::integrity::journal::JOURNAL_FILE;
    use karyos_archive::integrity::{Inconsistency, SEAL_RECORD_LENGTH};

    let geometry = Geometry::with_default_length(TERM_LENGTH).unwrap();
    let damage = |dir: &PathBuf, length: usize| {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(JOURNAL_FILE))
            .unwrap();
        file.write_all(&vec![0xA5; length]).unwrap();
        file.sync_all().unwrap();
    };

    // The `Started` alone, and an integrity journal whose first record
    // does not decode, with a whole record after it.
    let dir = dir("undecided");
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let recording = catalog.start(new_recording(geometry, 10)).unwrap();
    drop(catalog);
    damage(&dir, 2 * SEAL_RECORD_LENGTH);
    let (data, index) = first_segment(&dir, recording);
    for now in [20, 30] {
        let refused = Journal::open(&dir, now);
        assert!(
            matches!(
                refused,
                Err(JournalError::Undecided {
                    recording: undecided,
                    fault: Inconsistency::Malformed { index: 0, .. },
                }) if undecided == recording
            ),
            "{refused:?}"
        );
        assert!(!data.exists() && !index.exists());
    }
    let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    assert_eq!(catalog.recordings().len(), 1);
    assert!(catalog.recordings()[0].stop.is_none());
    drop(catalog);
    let _ = std::fs::remove_dir_all(&dir);

    // A seal of the recording read before the damage: lost, as without
    // the damage.
    let dir = self::dir("undecided-sealed");
    let journal = Journal::open(&dir, 10).unwrap();
    let recording = journal.recording();
    assert!(!journal.unsealed());
    drop(journal);
    damage(&dir, 2 * SEAL_RECORD_LENGTH);
    let (data, index) = first_segment(&dir, recording);
    std::fs::remove_file(&data).unwrap();
    std::fs::remove_file(&index).unwrap();
    let refused = Journal::open(&dir, 20);
    assert!(
        matches!(refused, Err(JournalError::Lost { recording: lost }) if lost == recording),
        "{refused:?}"
    );
    assert!(!data.exists() && !index.exists());
    let _ = std::fs::remove_dir_all(&dir);

    // Whole records that do not chain: a journal that ran and was
    // stopped by another hand, a second one whose start died before its
    // first segment, and the integrity journal with its second record
    // taken out. It holds no record of the second recording, and cannot
    // say that it never did.
    let dir = self::dir("undecided-unchained");
    let mut journal = Journal::open(&dir, 10).unwrap();
    let first = journal.recording();
    let _ = journal
        .append_durable(&request(Kind::CloseOutcome, 11, 3), 11)
        .unwrap();
    assert!(!journal.unsealed());
    drop(journal);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(
            first,
            0,
            12,
            karyos_archive::catalog::StopReason::Stopped,
            false,
        )
        .unwrap();
    let recording = catalog.start(new_recording(geometry, 13)).unwrap();
    drop(catalog);
    let path = dir.join(JOURNAL_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() >= 3 * SEAL_RECORD_LENGTH, "{}", bytes.len());
    let _ = bytes.drain(SEAL_RECORD_LENGTH..2 * SEAL_RECORD_LENGTH);
    std::fs::write(&path, &bytes).unwrap();
    let (records, fault) = read_records(&mut StdDisk, &dir).unwrap();
    assert_eq!(fault, None);
    assert!(records.iter().all(|record| record.subject != recording));
    let (data, index) = first_segment(&dir, recording);
    for now in [20, 30] {
        let refused = Journal::open(&dir, now);
        assert!(
            matches!(
                refused,
                Err(JournalError::Undecided {
                    recording: undecided,
                    fault: Inconsistency::CounterGap { .. } | Inconsistency::BrokenLink { .. },
                }) if undecided == recording
            ),
            "{refused:?}"
        );
        assert!(!data.exists() && !index.exists());
    }
    let _ = std::fs::remove_dir_all(&dir);

    // The torn tail never became a record: a partial record at the end,
    // a last whole record that fails its checksum, and both.
    for (name, length) in [
        ("undecided-partial", SEAL_RECORD_LENGTH / 2),
        ("undecided-torn", SEAL_RECORD_LENGTH),
        (
            "undecided-torn-partial",
            SEAL_RECORD_LENGTH + SEAL_RECORD_LENGTH / 2,
        ),
    ] {
        let dir = self::dir(name);
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let recording = catalog.start(new_recording(geometry, 10)).unwrap();
        drop(catalog);
        damage(&dir, length);
        let mut journal = Journal::open(&dir, 20).unwrap();
        assert_eq!(journal.recording(), recording, "{name}");
        let _ = journal
            .append_durable(&request(Kind::CloseOutcome, 21, 3), 21)
            .unwrap();
        assert!(!journal.unsealed(), "{name}");
        drop(journal);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
