// SPDX-License-Identifier: Apache-2.0

//! Tests of tiering by whole segments (ADR-0104; karyos#1113): the upload
//! and its read back with no custody change, the per-segment commit, the
//! refusal of a purge over offloaded segments and the reconciliation of an
//! offload a crash cut short.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests, as ADR-0007 allows"
)]

use std::collections::HashMap;
use std::io;
use std::num::NonZeroU32;
use std::path::Path;

use super::copies::{CopyState, Enforcement};
use super::retention::{PurgeError, PurgeRefusal};
use super::retention_tests::{Archive, RECORDING, fresh, open, policy};
use super::test_support::{ARCHIVE, DIR};
use super::tiering::{
    LocalSegment, NoRelease, ObjectKey, ObjectStore, Tiering, TieringError, Uploaded, index_digest,
    offloaded, reconcile_floors,
};
use super::{Digest, SealKind, SealRecord};
use crate::disk::Disk as _;
use crate::fault::FaultDisk;

const BUCKET: Digest = [40; 32];

/// Object storage in memory, counting its calls.
#[derive(Default)]
struct Bucket {
    objects: HashMap<ObjectKey, Vec<u8>>,
    calls: u64,
    corrupt_on_read: bool,
}

impl ObjectStore for Bucket {
    fn put(&mut self, key: &ObjectKey, bytes: &[u8], _: u64) -> io::Result<Enforcement> {
        self.calls += 1;
        self.objects.insert(*key, bytes.to_vec());
        Ok(Enforcement::ObjectLock)
    }

    fn get(&mut self, key: &ObjectKey) -> io::Result<Vec<u8>> {
        self.calls += 1;
        let mut bytes = self
            .objects
            .get(key)
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if self.corrupt_on_read {
            bytes[0] ^= 1;
        }
        Ok(bytes)
    }
}

const fn tiering() -> Tiering {
    Tiering {
        local: ARCHIVE,
        remote: BUCKET,
    }
}

fn copies(min: u32) -> NonZeroU32 {
    NonZeroU32::new(min).unwrap()
}

fn read_all(disk: &FaultDisk, path: &Path) -> Vec<u8> {
    let mut disk = disk.clone();
    let file = disk.open_read(path).unwrap();
    let mut bytes = vec![0u8; usize::try_from(disk.len(&file).unwrap()).unwrap()];
    disk.read_at(&file, 0, &mut bytes).unwrap();
    bytes
}

fn names(disk: &FaultDisk) -> Vec<String> {
    let mut disk = disk.clone();
    let mut names = disk.list(Path::new(DIR)).unwrap();
    names.sort();
    names
}

fn segment_names(disk: &FaultDisk, base: u64) -> usize {
    let prefix = format!("{RECORDING:016x}-{base:016x}.");
    names(disk)
        .iter()
        .filter(|name| name.starts_with(&prefix))
        .count()
}

/// Uploads the lowest local segment; nothing is recorded.
fn upload(archive: &mut Archive, bucket: &mut Bucket, min: u32) -> Result<Uploaded, TieringError> {
    let (start, end) = archive.store.lowest_finished_segment().unwrap();
    let base = archive.store.geometry().base_of(start);
    let seals: Vec<SealRecord> = archive
        .journal
        .records()
        .unwrap()
        .into_iter()
        .filter(|record| {
            record.kind.is_range()
                && record.subject == RECORDING
                && record.start < end
                && record.end > start
        })
        .collect();
    let (data, index) = archive.store.segment_paths(base);
    let (data, index) = (
        read_all(&archive.disk, &data),
        read_all(&archive.disk, &index),
    );
    let segment = LocalSegment {
        recording: RECORDING,
        base,
        start,
        end,
        seals: &seals,
        data: &data,
        index: &index,
    };
    tiering().upload_segment(&segment, copies(min), 0, &archive.copies, bucket)
}

fn commit(
    archive: &mut Archive,
    uploaded: &Uploaded,
    min: u32,
) -> Result<SealRecord, TieringError> {
    tiering().commit_segment(
        uploaded,
        copies(min),
        0,
        &mut archive.copies,
        &mut archive.journal,
        &mut archive.store,
        &mut NoRelease,
    )
}

fn offload(archive: &mut Archive, bucket: &mut Bucket, min: u32) -> SealRecord {
    let uploaded = upload(archive, bucket, min).unwrap();
    commit(archive, &uploaded, min).unwrap()
}

#[test]
fn an_offload_raises_the_start_past_the_whole_segment_and_removes_its_files() {
    let mut archive = fresh();
    let index = read_all(&archive.disk, &archive.store.segment_paths(0).1);
    let mut bucket = Bucket::default();
    let record = offload(&mut archive, &mut bucket, 3);
    assert_eq!(record.kind, SealKind::Offload);
    assert_eq!(
        (record.subject, record.start, record.end),
        (RECORDING, 0, 128)
    );
    assert_eq!(record.content, index_digest(&index));
    assert_eq!(archive.store.start(), 128);
    assert_eq!(archive.store.offload_floor(), Some(0));
    assert_eq!(archive.store.lowest_retained(), 0);
    assert_eq!(
        segment_names(&archive.disk, 0),
        0,
        "{:?}",
        names(&archive.disk)
    );
    // One object for the range seal, one for the index, verbatim.
    assert_eq!(bucket.objects.len(), 2);
    assert_eq!(
        bucket.objects.get(&ObjectKey::index(ARCHIVE, RECORDING, 0)),
        Some(&index)
    );
    // The remote copy counts; the local one never did here.
    let current = archive.copies.current().unwrap();
    assert!(current.iter().any(|copy| copy.location == BUCKET
        && copy.state == CopyState::Verified
        && (copy.start, copy.end) == (0, 128)));

    // A restart reads the offload floor back from the floor record.
    let disk = archive.disk.clone();
    drop(archive);
    let mut archive = open(disk);
    assert_eq!(archive.store.start(), 128);
    assert_eq!(archive.store.offload_floor(), Some(0));

    // The next segment is the next one offloaded; the one being written
    // never is.
    let _ = offload(&mut archive, &mut bucket, 3);
    assert_eq!(archive.store.start(), 256);
    assert_eq!(archive.store.offload_floor(), Some(0));
    assert_eq!(archive.store.lowest_finished_segment(), None);
    let held = offloaded(&archive.journal.records().unwrap());
    assert_eq!(held.get(&RECORDING).map(Vec::len), Some(2));
}

#[test]
fn a_failure_between_upload_and_commit_leaves_the_archive_unchanged() {
    let mut archive = fresh();
    let counter = archive.journal.next_counter();
    let before = names(&archive.disk);
    let mut bucket = Bucket {
        corrupt_on_read: true,
        ..Bucket::default()
    };
    assert!(matches!(
        upload(&mut archive, &mut bucket, 3),
        Err(TieringError::RemoteMismatch(_))
    ));
    // An upload that verified, never committed: also nothing changes.
    let uploaded = upload(&mut archive, &mut Bucket::default(), 3).unwrap();
    assert_eq!(archive.journal.next_counter(), counter);
    assert_eq!(names(&archive.disk), before);
    assert_eq!(archive.store.start(), 0);
    drop(uploaded);
    let disk = archive.disk.clone();
    drop(archive);
    let mut journal = super::journal::IntegrityJournal::open(disk.clone(), Path::new(DIR))
        .unwrap()
        .journal;
    let records = journal.records().unwrap();
    drop(journal);
    assert!(
        reconcile_floors(&mut disk.clone(), Path::new(DIR), &records)
            .unwrap()
            .is_empty()
    );
    archive = open(disk);
    assert_eq!(archive.store.start(), 0);
    assert_eq!(archive.store.offload_floor(), None);
}

#[test]
fn a_segment_below_min_copies_is_not_offloaded_and_nothing_is_removed() {
    let mut archive = fresh();
    let counter = archive.journal.next_counter();
    let mut bucket = Bucket::default();
    // Two copies elsewhere plus the bucket's: three, not four.
    assert!(matches!(
        upload(&mut archive, &mut bucket, 4),
        Err(TieringError::BelowMinCopies {
            verified: 3,
            required: 4
        })
    ));
    assert_eq!(bucket.calls, 0);
    // An upload under a laxer policy then committed under a stricter one
    // is refused by the commit's recheck.
    let uploaded = upload(&mut archive, &mut bucket, 3).unwrap();
    assert!(matches!(
        commit(&mut archive, &uploaded, 4),
        Err(TieringError::BelowMinCopies { .. })
    ));
    assert_eq!(archive.journal.next_counter(), counter);
    assert_eq!(archive.store.start(), 0);
    assert_eq!(segment_names(&archive.disk, 0), 2);
}

#[test]
fn a_purge_of_a_recording_with_offloaded_segments_is_refused_at_any_cutoff() {
    let mut archive = fresh();
    let _ = offload(&mut archive, &mut Bucket::default(), 3);
    let counter = archive.journal.next_counter();
    let policy = policy(1, 1);
    for before in [64, 128, 256] {
        let mut request = super::retention_tests::request();
        request.before = before;
        let context = super::retention::PurgeContext {
            policy: Some(&policy),
            copies: &archive.copies,
            local: ARCHIVE,
            now_ns: 5_000,
        };
        let refused = archive
            .retention
            .purge(&request, &context, &mut archive.store, &mut archive.journal)
            .unwrap_err();
        assert!(
            matches!(
                refused,
                PurgeError::Refused {
                    refusal: PurgeRefusal::Offloaded {
                        lowest: 0,
                        start: 128
                    },
                    ..
                }
            ),
            "{refused:?}"
        );
    }
    assert_eq!(archive.store.start(), 128);
    assert_eq!(archive.journal.next_counter(), counter);
    assert!(archive.retention.outstanding().is_empty());
}

#[test]
fn a_crash_after_the_offload_record_is_finished_on_the_next_open() {
    let mut archive = fresh();
    let uploaded = upload(&mut archive, &mut Bucket::default(), 3).unwrap();
    // The crash: the offload record is chained, the start not raised.
    let _ = archive
        .journal
        .record_offload(RECORDING, 0, 128, uploaded.index_digest())
        .unwrap();
    let disk = archive.disk.clone();
    drop(archive);
    assert_eq!(segment_names(&disk, 0), 2);
    // Before any scan, the start is raised.
    let mut journal = super::journal::IntegrityJournal::open(disk.clone(), Path::new(DIR))
        .unwrap()
        .journal;
    assert!(journal.tiered());
    let records = journal.records().unwrap();
    drop(journal);
    assert_eq!(
        reconcile_floors(&mut disk.clone(), Path::new(DIR), &records).unwrap(),
        vec![RECORDING]
    );
    let mut archive = open(disk);
    assert_eq!(archive.store.start(), 128);
    assert_eq!(archive.store.offload_floor(), Some(0));
    tiering()
        .reconcile(
            &mut archive.copies,
            &mut archive.journal,
            &mut archive.store,
            &mut NoRelease,
        )
        .unwrap();
    assert_eq!(segment_names(&archive.disk, 0), 0);
    // Reconciling again changes nothing.
    let counter = archive.journal.next_counter();
    tiering()
        .reconcile(
            &mut archive.copies,
            &mut archive.journal,
            &mut archive.store,
            &mut NoRelease,
        )
        .unwrap();
    assert_eq!(archive.journal.next_counter(), counter);
}

#[test]
fn a_commit_run_again_after_it_completed_only_finishes() {
    let mut archive = fresh();
    let mut bucket = Bucket::default();
    let uploaded = upload(&mut archive, &mut bucket, 3).unwrap();
    let first = commit(&mut archive, &uploaded, 3).unwrap();
    let counter = archive.journal.next_counter();
    let again = commit(&mut archive, &uploaded, 3).unwrap();
    assert_eq!(again, first);
    assert_eq!(archive.journal.next_counter(), counter);
    assert_eq!(archive.store.start(), 128);
}

#[test]
fn a_segment_whose_seals_cross_its_boundary_is_not_eligible() {
    let mut archive = fresh();
    let records = archive.journal.records().unwrap();
    let seal = records
        .iter()
        .find(|record| record.kind.is_range() && record.start == 0)
        .copied()
        .unwrap();
    let crossing = SealRecord { end: 192, ..seal };
    let segment = LocalSegment {
        recording: RECORDING,
        base: 0,
        start: 0,
        end: 128,
        seals: &[crossing],
        data: &[0; 192],
        index: &[],
    };
    assert!(matches!(
        tiering().upload_segment(
            &segment,
            copies(1),
            0,
            &archive.copies,
            &mut Bucket::default()
        ),
        Err(TieringError::NotEligible { base: 0, .. })
    ));
}

#[test]
fn an_upload_is_committed_only_through_the_tiering_that_made_it() {
    let mut archive = fresh();
    let uploaded = upload(&mut archive, &mut Bucket::default(), 3).unwrap();
    let counter = archive.journal.next_counter();
    for other in [
        Tiering {
            local: ARCHIVE,
            remote: [41; 32],
        },
        Tiering {
            local: [8; 32],
            remote: BUCKET,
        },
    ] {
        assert!(matches!(
            other.commit_segment(
                &uploaded,
                copies(3),
                0,
                &mut archive.copies,
                &mut archive.journal,
                &mut archive.store,
                &mut NoRelease,
            ),
            Err(TieringError::NotEligible { .. })
        ));
    }
    assert_eq!(archive.journal.next_counter(), counter);
    assert_eq!(archive.store.start(), 0);
    assert_eq!(segment_names(&archive.disk, 0), 2);
}

#[test]
fn a_range_the_destination_already_holds_still_gets_its_copy_record() {
    let mut archive = fresh();
    let seal = archive
        .journal
        .records()
        .unwrap()
        .into_iter()
        .find(|record| record.kind.is_range() && record.start == 0)
        .unwrap();
    archive
        .copies
        .record(
            super::copies::CopyRecord {
                sequence: 0,
                recording: RECORDING,
                start: 0,
                end: 128,
                location: BUCKET,
                digest: seal.content,
                retain_until_ns: 0,
                state: CopyState::Verified,
                enforcement: Enforcement::ObjectLock,
                profile: crate::integrity::copies::ArrivalProfile::Local,
            },
            &mut archive.journal,
        )
        .unwrap();
    let before = archive.copies.records().len();
    let counter = archive.journal.next_counter();
    let record = offload(&mut archive, &mut Bucket::default(), 3);
    let after = archive.copies.records()[before..]
        .iter()
        .filter(|copy| copy.location == BUCKET)
        .count();
    assert_eq!(after, 1);
    // That copy record lies between the seal and the offload record.
    let records = archive.journal.records().unwrap();
    assert!(records.iter().any(|chained| chained.kind == SealKind::Copy
        && chained.counter >= counter
        && chained.counter < record.counter));
}

/// Records the files released.
#[derive(Default)]
struct Released(Vec<std::path::PathBuf>);

impl super::tiering::Release for Released {
    fn release(&mut self, path: &Path) -> io::Result<()> {
        self.0.push(path.to_path_buf());
        Ok(())
    }
}

#[test]
fn a_crashed_offload_is_released_and_uncounted_before_its_files_go() {
    let mut archive = fresh();
    // A local verified copy of the segment, as karyosd records one.
    let seal = archive
        .journal
        .records()
        .unwrap()
        .into_iter()
        .find(|record| record.kind.is_range() && record.start == 0)
        .unwrap();
    archive
        .copies
        .record(
            super::copies::CopyRecord {
                sequence: 0,
                recording: RECORDING,
                start: 0,
                end: 128,
                location: ARCHIVE,
                digest: seal.content,
                retain_until_ns: 0,
                state: CopyState::Verified,
                enforcement: Enforcement::Unsupported,
                profile: crate::integrity::copies::ArrivalProfile::Local,
            },
            &mut archive.journal,
        )
        .unwrap();
    let uploaded = upload(&mut archive, &mut Bucket::default(), 3).unwrap();
    let _ = archive
        .journal
        .record_offload(RECORDING, 0, 128, uploaded.index_digest())
        .unwrap();
    let mut released = Released::default();
    tiering()
        .reconcile(
            &mut archive.copies,
            &mut archive.journal,
            &mut archive.store,
            &mut released,
        )
        .unwrap();
    assert_eq!(released.0, vec![archive.store.segment_paths(0).0]);
    assert_eq!(segment_names(&archive.disk, 0), 0);
    assert!(
        !archive
            .copies
            .current()
            .unwrap()
            .iter()
            .any(|copy| copy.location == ARCHIVE
                && copy.state == CopyState::Verified
                && copy.start < 128)
    );
}

fn restore(archive: &mut Archive, bucket: &mut Bucket) -> Result<SealRecord, TieringError> {
    tiering().restore_segment(
        &mut archive.copies,
        &mut archive.journal,
        &mut archive.store,
        bucket,
    )
}

fn read_range(archive: &mut Archive, start: u64, end: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; usize::try_from(end - start).unwrap()];
    archive.store.read(start, &mut bytes).unwrap();
    bytes
}

#[test]
fn an_offloaded_segment_is_restored_byte_for_byte_with_its_original_index() {
    let mut archive = fresh();
    let original = read_range(&mut archive, 0, 384);
    let (data, index) = archive.store.segment_paths(0);
    let (data, index) = (
        read_all(&archive.disk, &data),
        read_all(&archive.disk, &index),
    );
    let mut bucket = Bucket::default();
    let _ = offload(&mut archive, &mut bucket, 3);
    let _ = offload(&mut archive, &mut bucket, 3);
    assert_eq!(archive.store.start(), 256);

    // From the segment just below the start downward.
    let second = restore(&mut archive, &mut bucket).unwrap();
    assert_eq!(second.kind, SealKind::Restore);
    assert_eq!((second.start, second.end), (128, 256));
    assert_eq!(archive.store.start(), 128);
    let first = restore(&mut archive, &mut bucket).unwrap();
    assert_eq!((first.start, first.end), (0, 128));
    assert_eq!(archive.store.start(), 0);
    assert_eq!(archive.store.lowest_retained(), 0);
    // Nothing is below the offload floor: the next restore is refused.
    assert!(matches!(
        restore(&mut archive, &mut bucket),
        Err(TieringError::NotEligible { .. })
    ));
    let (restored_data, restored_index) = archive.store.segment_paths(0);
    assert_eq!(read_all(&archive.disk, &restored_index), index);
    assert_eq!(read_all(&archive.disk, &restored_data), data);
    assert_eq!(read_range(&mut archive, 0, 384), original);
    assert!(offloaded(&archive.journal.records().unwrap()).is_empty());
    // The local copies count again, only with the restore record.
    let local: Vec<_> = archive
        .copies
        .current()
        .unwrap()
        .into_iter()
        .filter(|copy| copy.location == ARCHIVE && copy.state == CopyState::Verified)
        .map(|copy| (copy.start, copy.end))
        .collect();
    let mut local = local;
    local.sort_unstable();
    assert_eq!(local, vec![(0, 128), (128, 256)]);

    // After a restart the restored recording recovers as any other.
    let disk = archive.disk.clone();
    drop(archive);
    let mut archive = open(disk);
    assert_eq!(archive.store.start(), 0);
    assert_eq!(read_range(&mut archive, 0, 384), original);

    // A restored segment is ordinary: it offloads again, its objects
    // already there.
    let objects = bucket.objects.len();
    let _ = offload(&mut archive, &mut bucket, 3);
    assert_eq!(archive.store.start(), 128);
    assert_eq!(bucket.objects.len(), objects);
}

#[test]
fn a_restore_whose_objects_do_not_verify_changes_nothing() {
    let mut archive = fresh();
    let mut bucket = Bucket::default();
    let _ = offload(&mut archive, &mut bucket, 3);
    let counter = archive.journal.next_counter();
    let before = names(&archive.disk);
    // A corrupt index object.
    let key = ObjectKey::index(ARCHIVE, RECORDING, 0);
    let good = bucket.objects.get(&key).cloned().unwrap();
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    bucket.objects.insert(key, bad);
    assert!(matches!(
        restore(&mut archive, &mut bucket),
        Err(TieringError::IndexMismatch)
    ));
    // A corrupt range object.
    bucket.objects.insert(key, good);
    bucket.corrupt_on_read = true;
    assert!(restore(&mut archive, &mut bucket).is_err());
    assert_eq!(archive.journal.next_counter(), counter);
    assert_eq!(names(&archive.disk), before);
    assert_eq!(archive.store.start(), 128);
}

#[test]
fn files_that_do_not_scan_whole_are_never_restored() {
    let mut archive = fresh();
    let (data, index) = archive.store.segment_paths(0);
    let (data, index) = (
        read_all(&archive.disk, &data),
        read_all(&archive.disk, &index),
    );
    let _ = offload(&mut archive, &mut Bucket::default(), 3);
    let before = names(&archive.disk);
    // An index missing its last entry does not reach the start.
    let short = &index[..index.len() - 32];
    assert!(matches!(
        archive.store.restore_below(&data, short),
        Err(crate::segment::SegmentError::InvalidRestore { .. })
    ));
    let mut torn = data.clone();
    torn[3] ^= 1;
    assert!(matches!(
        archive.store.restore_below(&torn, &index),
        Err(crate::segment::SegmentError::InvalidRestore { .. })
    ));
    assert_eq!(names(&archive.disk), before, "temporary files removed");
    assert_eq!(archive.store.start(), 128);
}

#[test]
fn a_crash_after_the_start_was_lowered_gets_its_restore_record_on_open() {
    let mut archive = fresh();
    let (data, index) = archive.store.segment_paths(0);
    let (data, index) = (
        read_all(&archive.disk, &data),
        read_all(&archive.disk, &index),
    );
    let _ = offload(&mut archive, &mut Bucket::default(), 3);
    // The crash: the start is lowered, the restore record never chained.
    assert_eq!(archive.store.restore_below(&data, &index).unwrap(), 0);
    let disk = archive.disk.clone();
    drop(archive);
    let mut journal = super::journal::IntegrityJournal::open(disk.clone(), Path::new(DIR))
        .unwrap()
        .journal;
    let records = journal.records().unwrap();
    drop(journal);
    // The offload record at the lowered start is not raised over.
    assert!(
        reconcile_floors(&mut disk.clone(), Path::new(DIR), &records)
            .unwrap()
            .is_empty()
    );
    let mut archive = open(disk);
    assert_eq!(archive.store.start(), 0);
    tiering()
        .reconcile(
            &mut archive.copies,
            &mut archive.journal,
            &mut archive.store,
            &mut NoRelease,
        )
        .unwrap();
    assert!(offloaded(&archive.journal.records().unwrap()).is_empty());
    assert_eq!(segment_names(&archive.disk, 0), 2);
    assert_eq!(archive.store.start(), 0);
}

#[test]
fn a_restore_cut_short_before_its_rename_leaves_only_files_recovery_removes() {
    let mut archive = fresh();
    let _ = offload(&mut archive, &mut Bucket::default(), 3);
    let before = names(&archive.disk);
    let mut disk = archive.disk.clone();
    drop(archive);
    for name in [
        format!("{RECORDING:016x}-{:016x}.seg.restoring", 0),
        format!("{RECORDING:016x}-{:016x}.idx.restoring", 0),
    ] {
        let file = disk.create(&Path::new(DIR).join(name)).unwrap();
        disk.write_at(&file, 0, b"partial").unwrap();
    }
    let archive = open(disk);
    assert_eq!(names(&archive.disk), before);
    assert_eq!(archive.store.start(), 128);
}

#[test]
fn a_restore_recorded_without_its_copy_records_is_counted_on_reconcile() {
    let mut archive = fresh();
    let (data, index) = archive.store.segment_paths(0);
    let (data, index) = (
        read_all(&archive.disk, &data),
        read_all(&archive.disk, &index),
    );
    let record = offload(&mut archive, &mut Bucket::default(), 3);
    // The crash: the start lowered and the restore record chained, no
    // copy record yet.
    assert_eq!(archive.store.restore_below(&data, &index).unwrap(), 0);
    let _ = archive
        .journal
        .record_restore(RECORDING, record.start, record.end, record.content)
        .unwrap();
    let local = |archive: &Archive| {
        archive
            .copies
            .current()
            .unwrap()
            .into_iter()
            .filter(|copy| {
                copy.location == ARCHIVE
                    && copy.state == CopyState::Verified
                    && (copy.start, copy.end) == (0, 128)
            })
            .count()
    };
    assert_eq!(local(&archive), 0);
    for _ in 0..2 {
        tiering()
            .reconcile(
                &mut archive.copies,
                &mut archive.journal,
                &mut archive.store,
                &mut NoRelease,
            )
            .unwrap();
        assert_eq!(local(&archive), 1, "counted once, idempotently");
    }
}

#[test]
fn a_segment_a_purge_cut_is_never_offloaded() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    {
        let geometry = super::retention_tests::geometry();
        let mut store = crate::segment::SegmentStore::create(
            disk.clone(),
            dir,
            RECORDING,
            geometry,
            crate::segment::SyncPolicy::None,
            0,
        )
        .unwrap();
        let mut journal = super::journal::IntegrityJournal::open(disk.clone(), dir)
            .unwrap()
            .journal;
        for index in 0..6u8 {
            let bytes = [index; 64];
            store.append(u64::from(index) * 64, &bytes).unwrap();
            let _ = journal
                .seal_segment(RECORDING, u64::from(index) * 64, &bytes, false)
                .unwrap();
        }
        store.close_synced().unwrap();
        let mut copies = super::copies::CopyCatalog::open(disk.clone(), dir, &mut journal).unwrap();
        for location in [[30; 32], [31; 32]] {
            copies
                .record(
                    super::copies::CopyRecord {
                        sequence: 0,
                        recording: RECORDING,
                        start: 0,
                        end: 384,
                        location,
                        digest: [1; 32],
                        retain_until_ns: 0,
                        state: CopyState::Verified,
                        enforcement: Enforcement::ObjectLock,
                        profile: crate::integrity::copies::ArrivalProfile::Local,
                    },
                    &mut journal,
                )
                .unwrap();
        }
        // A purge to a seal boundary inside the first segment.
        let mut store = crate::segment::SegmentStore::recover(
            disk.clone(),
            dir,
            RECORDING,
            geometry,
            crate::segment::SyncPolicy::None,
        )
        .unwrap()
        .store;
        let _ = store.sync().unwrap();
        assert_eq!(store.purge_before(64).unwrap(), 64);
        let _ = journal.record_purge(RECORDING, 0, 64, [2; 32]).unwrap();
    }
    let mut archive = open(disk);
    assert_eq!(archive.store.lowest_finished_segment(), Some((64, 128)));
    let mut bucket = Bucket::default();
    let uploaded = upload(&mut archive, &mut bucket, 3).unwrap();
    let counter = archive.journal.next_counter();
    assert!(matches!(
        commit(&mut archive, &uploaded, 3),
        Err(TieringError::NotEligible {
            why: "a purge cut the segment",
            ..
        })
    ));
    assert_eq!(archive.journal.next_counter(), counter);
    assert_eq!(archive.store.start(), 64);
}

/// karyos#1398: a recording purged to its written end on a segment
/// boundary holds only the end's segment, the one being written: nothing
/// is offloadable, and an upload made before the purge is refused at its
/// commit, the store left as the purge left it.
#[test]
fn a_recording_purged_to_its_end_offloads_nothing() {
    use super::retention::PurgeContext;

    let mut archive = fresh();
    let mut bucket = Bucket::default();
    let uploaded = upload(&mut archive, &mut bucket, 3).unwrap();
    let policy = policy(1_000, 2);
    let context = PurgeContext {
        policy: Some(&policy),
        copies: &archive.copies,
        local: ARCHIVE,
        now_ns: 5_000,
    };
    let mut at_end = super::retention_tests::request();
    at_end.before = 384;
    let _ = archive
        .retention
        .purge(&at_end, &context, &mut archive.store, &mut archive.journal)
        .unwrap();
    assert_eq!((archive.store.start(), archive.store.written()), (384, 384));
    assert_eq!(archive.store.lowest_finished_segment(), None);
    assert!(matches!(
        commit(&mut archive, &uploaded, 3),
        Err(TieringError::NotEligible { base: 0, .. })
    ));
    assert_eq!(archive.store.start(), 384);
    assert_eq!(archive.store.offload_floor(), None);
}
