// SPDX-License-Identifier: Apache-2.0

//! A run that ends without an orderly stop seals nothing past its last
//! interval, and its recordings are stopped as recovered by the next
//! start. That start seals their tails as it finds them (ADR-0132;
//! karyos#1391): here a crash with some, none or all of a recording
//! sealed, a start cut during the sealing at every point, a torn seal
//! record, a recovered recording with a recorded loss, one whose store
//! no longer serves its tail, and the recordings that are not sealed at a
//! start (SPEC.md §8.4, "Sealing and tamper evidence").

use std::path::Path;

use super::unchained::Dying;
use super::*;
use crate::catalog::{Catalog, NewRecording};
use crate::disk::ReadOnly;
use crate::integrity::journal::{IntegrityJournal, JOURNAL_FILE, read_records};
use crate::integrity::sealer::{SealedAtRecovery, SealingStop, SealingStopped};
use crate::integrity::{SEAL_RECORD_LENGTH, SealKind, SealRecord, digest};

/// The bytes of write `index` of a recording made here.
fn write(index: u8) -> Vec<u8> {
    vec![index + 1; 4096]
}

/// A recording a crash left open in `dir`: `writes` writes of 4096 bytes
/// in segments of two, the first `sealed` of them sealed, as a run that
/// died after its last interval leaves it. Returns its id.
fn crashed(dir: &Path, writes: u8, sealed: u8) -> u64 {
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut catalog = Catalog::open(StdDisk, dir).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: format(),
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, dir).unwrap().journal;
    for index in 0..writes {
        let at = u64::from(index) * 4096;
        store.append(at, &write(index)).unwrap();
        if index < sealed {
            journal.seal_segment(id, at, &write(index), false).unwrap();
        }
    }
    store.sync().unwrap();
    id
}

/// The journal of `dir`, as a verifier reads it.
fn records(dir: &Path) -> Vec<SealRecord> {
    let (records, inconsistency) = read_records(&mut ReadOnly(StdDisk), dir).unwrap();
    assert!(inconsistency.is_none(), "{inconsistency:?}");
    records
}

/// The segment seals of `id`, in chain order: kind, start, end.
fn seals(dir: &Path, id: u64) -> Vec<(SealKind, u64, u64)> {
    records(dir)
        .iter()
        .filter(|record| {
            record.subject == id
                && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
        })
        .map(|record| (record.kind, record.start, record.end))
        .collect()
}

/// The seals of a recording of three writes sealed whole, the first
/// `run` of them by its run and the rest at recovery.
fn whole(run: u64) -> Vec<(SealKind, u64, u64)> {
    (0..3)
        .map(|index| {
            let kind = if index == 2 && run < 3 {
                SealKind::ClosedSegment
            } else {
                SealKind::OpenSegment
            };
            (kind, index * 4096, (index + 1) * 4096)
        })
        .collect()
}

/// What a start reports having sealed.
fn sealed(recordings: u64, seals: u64, unread: u64) -> SealedAtRecovery {
    SealedAtRecovery {
        recordings,
        seals,
        bytes: seals * 4096,
        unread,
        left_recordings: 0,
        left_bytes: 0,
        over_at: None,
        over_at_seals: 0,
    }
}

/// What a start reports when its time for the sealing ended at recording
/// `at` with `left_recordings` recordings, of `left_bytes` at most, still
/// to seal.
fn left(
    recordings: u64,
    seals: u64,
    left_recordings: u64,
    left_bytes: u64,
    at: u64,
) -> SealedAtRecovery {
    SealedAtRecovery {
        left_recordings,
        left_bytes,
        over_at: Some(at),
        over_at_seals: 0,
        ..sealed(recordings, seals, 0)
    }
}

/// [`start`], with `budget` as the time the start may have run when it
/// stops sealing at recovery (karyos#1420).
fn start_within(dir: &Path, budget: Option<Duration>) -> (SealedAtRecovery, Vec<SealingStopped>) {
    let config = sealing().with_recovery_seal_budget(budget);
    let agent = ArchiveHandle::spawn(StdDisk, dir, config).unwrap();
    let found = (agent.sealed_at_recovery(), agent.sealing_stopped_at_start());
    agent.shutdown().unwrap();
    found
}

/// The segment seals of `id`, in chain order, each with the digest it
/// holds.
fn sealed_ranges(dir: &Path, id: u64) -> Vec<(SealKind, u64, u64, crate::integrity::Digest)> {
    records(dir)
        .iter()
        .filter(|record| {
            record.subject == id
                && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
        })
        .map(|record| (record.kind, record.start, record.end, record.content))
        .collect()
}

/// Starts the Archive on `dir`, sealing, and returns what it sealed at
/// recovery and the recordings it lists unsealed past a loss.
fn start(dir: &Path) -> (SealedAtRecovery, Vec<SealingStopped>) {
    let agent = ArchiveHandle::spawn(StdDisk, dir, sealing()).unwrap();
    let found = (agent.sealed_at_recovery(), agent.sealing_stopped_at_start());
    agent.shutdown().unwrap();
    found
}

/// The start that settles a crashed recording seals what its run did not:
/// from its last seal, or from its start when it has none, to where it
/// was recovered, in ranges of at most the bound, the last one closing.
/// Each seal holds the digest of the bytes the directory holds, and
/// follows the chain record of the recording's stop record, which a
/// run's seals never do. A crashed recording sealed to its end gets no
/// seal. The next start seals nothing.
#[test]
fn a_start_seals_the_tails_a_crash_left_unsealed() {
    let dir = temp_dir("recovered-tails");
    let partly = crashed(&dir, 3, 1);
    let unsealed = crashed(&dir, 3, 0);
    let wholly = crashed(&dir, 3, 3);
    assert_eq!(start(&dir), (sealed(2, 5, 0), Vec::new()));
    assert_eq!(seals(&dir, partly), whole(1));
    assert_eq!(seals(&dir, unsealed), whole(0));
    assert_eq!(seals(&dir, wholly), whole(3));
    let chain = records(&dir);
    for record in &chain {
        if matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment) {
            let index = u8::try_from(record.start / 4096).unwrap();
            assert_eq!(record.content, digest(&write(index)), "{record:?}");
        }
    }
    // The chain's order tells a seal made at recovery from a run's: it
    // follows the chain record made over its recording's stop record.
    let stops = crate::catalog::list(ReadOnly(StdDisk), &dir).unwrap().stops;
    for (id, run) in [(partly, 1), (unsealed, 0), (wholly, 3)] {
        let stop = stops.iter().find(|stop| stop.recording == id).unwrap();
        let stopped = chain
            .iter()
            .position(|record| {
                record.kind == SealKind::Catalog
                    && record.subject == id
                    && record.content == digest(&stop.bytes)
            })
            .unwrap();
        let of_recording = |record: &&SealRecord| {
            record.subject == id
                && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
        };
        let before = chain[..stopped].iter().filter(of_recording).count();
        let after = chain[stopped..].iter().filter(of_recording).count();
        assert_eq!((before, after), (run, 3 - run), "{id}");
    }
    let length = chain.len();
    assert_eq!(start(&dir), (sealed(0, 0, 0), Vec::new()));
    assert_eq!(records(&dir).len(), length);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A sealing that every start is cut out of, as by a start deadline,
/// converges: a start keeps each seal it made, so one cut after `SHARE`
/// journal records leaves `SHARE` more of them, and the start that is not
/// cut seals the rest and counts it. Every tail ends sealed once, in
/// order, and a later start seals nothing.
#[test]
fn a_recovery_sealing_cut_at_every_start_finishes_over_restarts() {
    const RECORDINGS: u64 = 10;
    /// The catalog's records, which the start chains first: a start and
    /// a stop of each recording.
    const CHAINED: usize = 20;
    /// Three seals of each recording.
    const SEALS: usize = 30;
    const SHARE: usize = 13;
    let dir = temp_dir("recovered-cut");
    for expected in 1..=RECORDINGS {
        assert_eq!(crashed(&dir, 3, 0), expected);
    }
    let made = |dir: &Path| -> usize { (1..=RECORDINGS).map(|id| seals(dir, id).len()).sum() };

    let mut done = 0;
    let mut cut = 0;
    while CHAINED + SEALS - done > SHARE {
        let disk = Dying::default();
        disk.die_at_journal_write(SHARE as u64);
        assert!(
            ArchiveHandle::spawn(disk.clone(), &dir, sealing()).is_err(),
            "{done}"
        );
        assert!(disk.is_dead(), "{done}");
        done += SHARE;
        cut += 1;
        assert_eq!(records(&dir).len(), done, "{done}");
        assert_eq!(made(&dir), done.saturating_sub(CHAINED), "{done}");
        // What is sealed is a prefix of what will be, in catalog order.
        let mut left = made(&dir);
        for id in 1..=RECORDINGS {
            let of_this = left.min(3);
            assert_eq!(seals(&dir, id), whole(0)[..of_this], "{done}: {id}");
            left -= of_this;
        }
    }
    assert_eq!((cut, CHAINED + SEALS - done), (3, 11));

    let (first, _) = start(&dir);
    // The cut fell inside recording 7, after its first seal.
    assert_eq!(first, sealed(4, 11, 0));
    for id in 1..=RECORDINGS {
        assert_eq!(seals(&dir, id), whole(0), "{id}");
    }
    assert_eq!(start(&dir), (sealed(0, 0, 0), Vec::new()));
    assert_eq!(records(&dir).len(), CHAINED + SEALS);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A death inside the append of a seal made at recovery leaves a torn
/// record, which the journal cuts when it opens: the next start makes
/// that seal again, and only that one.
#[test]
fn a_torn_seal_of_a_recovery_is_made_again() {
    let dir = temp_dir("recovered-torn");
    let id = crashed(&dir, 3, 0);
    assert_eq!(start(&dir).0, sealed(1, 3, 0));
    let journal = dir.join(JOURNAL_FILE);
    let length = std::fs::metadata(&journal).unwrap().len();
    assert_eq!(length, 5 * SEAL_RECORD_LENGTH as u64);
    for torn in [
        1,
        SEAL_RECORD_LENGTH as u64 / 2,
        SEAL_RECORD_LENGTH as u64 - 1,
    ] {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&journal)
            .unwrap();
        file.set_len(length - torn).unwrap();
        drop(file);
        assert_eq!(start(&dir).0, sealed(1, 1, 0), "{torn}");
        assert_eq!(seals(&dir, id), whole(0), "{torn}");
        assert_eq!(std::fs::metadata(&journal).unwrap().len(), length, "{torn}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recovered recording that recorded a loss is sealed up to the loss
/// and no further: no range holds a recorded loss, and whether the bytes
/// after one are sealed is not decided (karyos#1381). The start lists it
/// with the loss, at every start.
#[test]
fn a_recovered_recording_is_sealed_up_to_a_loss_it_recorded() {
    let dir = temp_dir("recovered-loss");
    let id = recorded_loss(&dir);
    let loss = SealingStopped::new(
        id,
        8192,
        10112,
        SealingStop::RecordedLoss {
            from: 8192,
            to: 9152,
        },
    );
    assert_eq!(start(&dir), (sealed(1, 2, 0), vec![loss]));
    assert_eq!(seals(&dir, id), whole(0)[..2]);
    assert_eq!(start(&dir), (sealed(0, 0, 0), vec![loss]));
    assert_eq!(seals(&dir, id), whole(0)[..2]);
    // A start whose time for the sealing is over before it reaches this
    // recording counts it as left, to its stop: it has not opened the
    // store, which alone says where the loss is. So what a start reports
    // as left is an upper bound (karyos#1420); no start seals more of
    // this recording.
    assert_eq!(
        start_within(&dir, Some(Duration::ZERO)),
        (left(0, 0, 1, 10112 - 8192, id), vec![loss])
    );
    assert_eq!(seals(&dir, id), whole(0)[..2]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recording whose time for the sealing ends after its first range, of
/// two before the loss it recorded, is counted left up to the loss, not
/// to its stop: once its store is open the start knows where its sealing
/// would end (karyos#1420).
#[test]
fn a_recording_cut_before_its_loss_is_left_up_to_the_loss() {
    // Asked before the open, inside the index scan and before each range:
    // the first answer "over" after one seal is the cut sought. Each cut
    // before it keeps no seal and names the recording.
    let mut cut_after_one = false;
    for over_at in 1..=16 {
        let dir = temp_dir(&format!("recovered-loss-cut-{over_at}"));
        let id = recorded_loss(&dir);
        // Settled, stopped as recovered, nothing sealed: left from 0 to
        // its stop, the store unopened.
        assert_eq!(
            start_within(&dir, Some(Duration::ZERO)).0,
            left(0, 0, 1, 10112, id)
        );
        let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        let mut asked = 0u32;
        let cut = crate::agent::seal_recovered(&StdDisk, &dir, &catalog, &mut journal, || {
            asked += 1;
            asked >= over_at
        })
        .unwrap();
        drop((journal, catalog));
        let seals = seals(&dir, id);
        std::fs::remove_dir_all(&dir).unwrap();
        if cut.seals == 1 {
            assert_eq!(seals, whole(0)[..1]);
            // The loss starts at 8192 and the seal ends at 4096; the one
            // seal kept is of the recording its time was over at.
            assert_eq!(
                cut,
                SealedAtRecovery {
                    over_at_seals: 1,
                    ..left(1, 1, 1, 8192 - 4096, id)
                }
            );
            cut_after_one = true;
            break;
        }
        assert_eq!(cut.seals, 0, "{over_at}: {cut:?}");
        assert_eq!(
            (cut.over_at, cut.over_at_seals),
            (Some(id), 0),
            "{over_at}: {cut:?}"
        );
    }
    assert!(cut_after_one);
}

/// Records, in `dir`, a recording stopped as recovered at 10112 whose
/// store holds two writes, a loss it recorded from 8192 to 9152, and a
/// write after it. Returns its id.
fn recorded_loss(dir: &Path) -> u64 {
    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut catalog = Catalog::open(StdDisk, dir).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: format(),
            required: false,
        })
        .unwrap();
    let mut store =
        SegmentStore::create(StdDisk, dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    store.append(0, &write(0)).unwrap();
    store.append(4096, &write(1)).unwrap();
    assert_eq!(store.append_gap(8192, 9152).unwrap(), 9152);
    store.append(9152, &vec![9u8; 960]).unwrap();
    store.sync().unwrap();
    drop((store, catalog));
    id
}

/// Only a recording stopped as recovered is sealed at a start: one that
/// a run stopped with an unsealed tail, for whatever reason, is left as
/// it is. And an Archive that does not seal seals nothing at recovery;
/// the first start that seals then does, the recording being stopped as
/// recovered by then.
#[test]
fn only_recovered_recordings_are_sealed_and_only_by_a_sealing_archive() {
    let dir = temp_dir("recovered-only");
    let stopped = crashed(&dir, 3, 1);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog
        .stop(stopped, 12288, 0, StopReason::Stopped, false)
        .unwrap();
    drop(catalog);
    let recovered = crashed(&dir, 3, 0);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    assert_eq!(agent.sealed_at_recovery(), sealed(0, 0, 0));
    agent.shutdown().unwrap();
    assert!(seals(&dir, recovered).is_empty());

    assert_eq!(start(&dir), (sealed(1, 3, 0), Vec::new()));
    assert_eq!(seals(&dir, recovered), whole(0));
    assert_eq!(seals(&dir, stopped), whole(3)[..1]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recovered recording whose directory no longer holds its tail is
/// left as found and counted: the start seals what the store still
/// serves, goes on, and says the same at every start.
#[test]
fn a_tail_the_directory_no_longer_holds_is_left_and_counted() {
    let dir = temp_dir("recovered-gone");
    let id = crashed(&dir, 3, 0);
    // Stopped as recovered and chained, and the process dies before its
    // first seal.
    let disk = Dying::default();
    disk.die_at_journal_write(2);
    assert!(ArchiveHandle::spawn(disk.clone(), &dir, sealing()).is_err());
    assert!(disk.is_dead());
    assert!(seals(&dir, id).is_empty());
    for extension in ["seg", "idx"] {
        std::fs::remove_file(dir.join(format!("{id:016x}-{:016x}.{extension}", 8192))).unwrap();
    }
    // The first start seals the segment the directory still holds and
    // counts the recording once for the range it could not read; every
    // later start finds the same range and counts it again.
    for (pass, made) in [(1, 2), (0, 0), (0, 0)].into_iter().enumerate() {
        let (found, _) = start(&dir);
        assert_eq!(found, sealed(made.0, made.1, 1), "{pass}");
        assert_eq!(seals(&dir, id), whole(3)[..2], "{pass}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// No seal made at recovery attests bytes the recording's own index
/// contradicts: each range is checked against the checksums the index
/// holds of its writes before it is sealed. A byte changed between the
/// start that stopped the recording and the one that seals it leaves its
/// range, and what follows, unsealed and the recording counted unread,
/// at that start and at every later one; the range before it is sealed.
#[test]
fn a_range_its_index_contradicts_is_not_sealed() {
    let dir = temp_dir("recovered-contradicted");
    let id = crashed(&dir, 3, 1);
    // Stopped as recovered by an Archive that does not seal.
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    agent.shutdown().unwrap();
    assert_eq!(seals(&dir, id), whole(1)[..1]);
    let path = dir.join(format!("{id:016x}-{:016x}.seg", 8192));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] = !bytes[10];
    std::fs::write(&path, &bytes).unwrap();

    for (pass, made) in [(1, 1), (0, 0), (0, 0)].into_iter().enumerate() {
        assert_eq!(
            start(&dir),
            (sealed(made.0, made.1, 1), Vec::new()),
            "{pass}"
        );
        assert_eq!(seals(&dir, id), whole(3)[..2], "{pass}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A write may be longer than a range a start seals: here one write
/// fills a segment, which is two ranges. It is sealed in those two
/// ranges; and with a byte of its second half changed, neither half is
/// sealed, though the bytes of the first are as written: the checksum
/// the index holds is of the whole write, and no part of a write it
/// contradicts is attested (the second review of karyos#1403).
#[test]
fn a_write_longer_than_a_range_is_sealed_whole_or_not_at_all() {
    for damaged in [false, true] {
        let dir = temp_dir("recovered-long-write");
        let geometry = Geometry::new(4096, 8192).unwrap();
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let id = catalog
            .start(NewRecording {
                stream_id: 10,
                session_id: 3,
                channel: b"karyos:ipc",
                start: 0,
                start_time_ns: 0,
                geometry,
                policy: SyncPolicy::PerSegment,
                format: format(),
                required: false,
            })
            .unwrap();
        drop(catalog);
        let mut store =
            SegmentStore::create(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
        let long: Vec<u8> = (0..8192u32).map(|index| index.to_le_bytes()[0]).collect();
        store.append(0, &long).unwrap();
        store.append(8192, &write(2)).unwrap();
        store.sync().unwrap();
        drop(store);
        // Stopped as recovered by an Archive that does not seal.
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        agent.shutdown().unwrap();
        assert_eq!(seals(&dir, id), Vec::new());
        if damaged {
            let path = dir.join(format!("{id:016x}-{:016x}.seg", 0));
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[5000] = !bytes[5000];
            std::fs::write(&path, &bytes).unwrap();
            for pass in 0..2 {
                assert_eq!(start(&dir), (sealed(0, 0, 1), Vec::new()), "{pass}");
                assert_eq!(seals(&dir, id), Vec::new(), "{pass}");
            }
        } else {
            assert_eq!(start(&dir), (sealed(1, 3, 0), Vec::new()));
            assert_eq!(seals(&dir, id), whole(0));
            let chain = records(&dir);
            let of = |start: u64| {
                chain
                    .iter()
                    .find(|record| {
                        record.subject == id
                            && record.start == start
                            && matches!(
                                record.kind,
                                SealKind::OpenSegment | SealKind::ClosedSegment
                            )
                    })
                    .unwrap()
                    .content
            };
            assert_eq!(of(0), digest(&long[..4096]));
            assert_eq!(of(4096), digest(&long[4096..]));
            assert_eq!(of(8192), digest(&write(2)));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// The operating system's files, with one read that differs: a read of
/// 4096 bytes at offset 4096 of a segment's data file comes back with a
/// byte changed, every time, while every other read, the one of the
/// whole write among them, gives what the file holds.
#[derive(Debug, Clone, Default)]
struct OneReadDiffers(std::sync::Arc<std::sync::atomic::AtomicU64>);

/// The operating system's files, with reads of a segment's data file
/// that fail: the next `n` of them once [`ReadsFail::fail_next`] says
/// so, each with an error of the operating system's kind, and none
/// otherwise. Nothing else fails, and a read that fails changes nothing.
#[derive(Debug, Clone, Default)]
pub(super) struct ReadsFail(std::sync::Arc<std::sync::atomic::AtomicU64>);

impl ReadsFail {
    /// The next `reads` reads of a segment's data file fail.
    pub(super) fn fail_next(&self, reads: u64) {
        self.0.store(reads, std::sync::atomic::Ordering::Release);
    }

    /// The reads still to fail.
    pub(super) fn left(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Disk for ReadsFail {
    type File = MarkedFile;

    fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
        StdDisk.modified(path)
    }

    fn create(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(OneReadDiffers::file(StdDisk.create(path)?, path))
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(OneReadDiffers::file(StdDisk.create_new(path)?, path))
    }

    fn open(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(OneReadDiffers::file(StdDisk.open(path)?, path))
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(OneReadDiffers::file(StdDisk.open_read(path)?, path))
    }

    fn write_at(&mut self, file: &MarkedFile, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        StdDisk.write_at(&file.file, offset, bytes)
    }

    fn read_at(&mut self, file: &MarkedFile, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        use std::sync::atomic::Ordering;

        if file.data
            && self
                .0
                .try_update(Ordering::AcqRel, Ordering::Acquire, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
        {
            return Err(std::io::Error::other("the read failed"));
        }
        StdDisk.read_at(&file.file, offset, buf)
    }

    fn len(&mut self, file: &MarkedFile) -> std::io::Result<u64> {
        StdDisk.len(&file.file)
    }

    fn set_len(&mut self, file: &MarkedFile, len: u64) -> std::io::Result<()> {
        StdDisk.set_len(&file.file, len)
    }

    fn sync(&mut self, file: &MarkedFile) -> std::io::Result<()> {
        StdDisk.sync(&file.file)
    }

    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> std::io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &MarkedFile) -> std::io::Result<()> {
        StdDisk.lock(&file.file)
    }
}

#[derive(Debug)]
pub(super) struct MarkedFile {
    file: std::fs::File,
    data: bool,
}

impl OneReadDiffers {
    fn file(file: std::fs::File, path: &Path) -> MarkedFile {
        let data = path.extension().is_some_and(|extension| extension == "seg");
        MarkedFile { file, data }
    }

    /// The reads that differed so far.
    fn differed(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Disk for OneReadDiffers {
    type File = MarkedFile;

    fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
        StdDisk.modified(path)
    }

    fn create(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(Self::file(StdDisk.create(path)?, path))
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(Self::file(StdDisk.create_new(path)?, path))
    }

    fn open(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(Self::file(StdDisk.open(path)?, path))
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<MarkedFile> {
        Ok(Self::file(StdDisk.open_read(path)?, path))
    }

    fn write_at(&mut self, file: &MarkedFile, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        StdDisk.write_at(&file.file, offset, bytes)
    }

    fn read_at(&mut self, file: &MarkedFile, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        StdDisk.read_at(&file.file, offset, buf)?;
        if file.data && offset == 4096 && buf.len() == 4096 {
            buf[10] = !buf[10];
            let _ = self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        Ok(())
    }

    fn len(&mut self, file: &MarkedFile) -> std::io::Result<u64> {
        StdDisk.len(&file.file)
    }

    fn set_len(&mut self, file: &MarkedFile, len: u64) -> std::io::Result<()> {
        StdDisk.set_len(&file.file, len)
    }

    fn sync(&mut self, file: &MarkedFile) -> std::io::Result<()> {
        StdDisk.sync(&file.file)
    }

    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> std::io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &MarkedFile) -> std::io::Result<()> {
        StdDisk.lock(&file.file)
    }
}

/// A range of a long write is sealed only when its bytes are those the
/// check of the whole write read (the second review of karyos#1403, its
/// second finding). One write fills a segment of four ranges; the check
/// of the whole write, made when its first range is read, passes; the
/// read of its second range then comes back different. That range is
/// refused before its seal, not when the write ends: the first range is
/// sealed, and neither the second nor any after it, the two whose bytes
/// read as written among them. The next start, with the same read, meets
/// the write at that range and seals nothing more. A start whose reads
/// all give what the file holds seals the rest.
#[test]
fn a_range_read_that_differs_from_the_checked_write_is_not_sealed() {
    let dir = temp_dir("recovered-read-differs");
    let geometry = Geometry::new(4096, 16384).unwrap();
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let id = catalog
        .start(NewRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry,
            policy: SyncPolicy::PerSegment,
            format: format(),
            required: false,
        })
        .unwrap();
    drop(catalog);
    let mut store =
        SegmentStore::create(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
    let long: Vec<u8> = (0..16384u32).map(|index| index.to_le_bytes()[0]).collect();
    store.append(0, &long).unwrap();
    store.sync().unwrap();
    drop(store);
    // Stopped as recovered by an Archive that does not seal.
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    agent.shutdown().unwrap();
    assert_eq!(seals(&dir, id), Vec::new());

    let disk = OneReadDiffers::default();
    let first = vec![(SealKind::OpenSegment, 0, 4096)];
    for pass in 0..2 {
        let agent = ArchiveHandle::spawn(disk.clone(), &dir, sealing()).unwrap();
        let found = agent.sealed_at_recovery();
        agent.shutdown().unwrap();
        let expected = SealedAtRecovery {
            recordings: 1 - pass,
            seals: 1 - pass,
            bytes: 4096 * (1 - pass),
            unread: 1,
            left_recordings: 0,
            left_bytes: 0,
            over_at: None,
            over_at_seals: 0,
        };
        assert_eq!(found, expected, "{pass}");
        assert_eq!(seals(&dir, id), first, "{pass}");
        // One read differed in each start: that of the second range.
        assert_eq!(disk.differed(), pass + 1, "{pass}");
    }
    let sealed_first = records(&dir)
        .into_iter()
        .find(|record| record.subject == id && record.kind == SealKind::OpenSegment)
        .unwrap();
    assert_eq!(sealed_first.content, digest(&long[..4096]));

    assert_eq!(
        start(&dir),
        (
            SealedAtRecovery {
                recordings: 1,
                seals: 3,
                bytes: 3 * 4096,
                unread: 0,
                left_recordings: 0,
                left_bytes: 0,
                over_at: None,
                over_at_seals: 0,
            },
            Vec::new()
        )
    );
    let rest: Vec<_> = records(&dir)
        .into_iter()
        .filter(|record| {
            record.subject == id
                && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
        })
        .map(|record| (record.kind, record.start, record.content))
        .collect();
    assert_eq!(
        rest,
        vec![
            (SealKind::OpenSegment, 0, digest(&long[..4096])),
            (SealKind::OpenSegment, 4096, digest(&long[4096..8192])),
            (SealKind::OpenSegment, 8192, digest(&long[8192..12288])),
            (SealKind::ClosedSegment, 12288, digest(&long[12288..])),
        ]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recording sealed at recovery replicates like any other stopped
/// recording: its bytes in order, each range's seal after its bytes, the
/// run's and those made at recovery alike, to its end. A replica that
/// held the prefix the run sealed, which is all a source served before it
/// sealed at recovery, asks from there and gets the rest.
#[test]
fn a_recording_sealed_at_recovery_replicates_to_its_end() {
    use crate::replication::transport::Outgoing;
    use crate::replication::{MAX_CHUNK, Mode, ReplicateRecording, State};

    let dir = temp_dir("recovered-replicate");
    let id = crashed(&dir, 3, 1);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.sealed_at_recovery(), sealed(1, 2, 0));
    for first in [0u8, 1] {
        let from = u64::from(first) * 4096;
        let messages = answer(agent.post_replicate(
            ReplicateRecording {
                correlation_id: 7 + from,
                recording_id: id,
                from,
                until: u64::MAX,
                mode: Mode::OnDemand,
            },
            MAX_CHUNK,
        ))
        .unwrap();
        let mut bytes = Vec::new();
        let mut ranges = Vec::new();
        let mut last = None;
        while let Ok(message) = messages.recv_timeout(Duration::from_secs(5)) {
            match message {
                Outgoing::Bytes {
                    start,
                    bytes: chunk,
                } => {
                    assert_eq!(start, from + bytes.len() as u64, "{from}");
                    bytes.extend_from_slice(&chunk);
                }
                Outgoing::Seal(seal) => {
                    assert_eq!(seal.end, from + bytes.len() as u64, "{from}");
                    ranges.push((seal.kind, seal.start, seal.end));
                }
                Outgoing::Status(status) => last = Some(status),
            }
        }
        let expected: Vec<u8> = (first..3).flat_map(write).collect();
        assert_eq!(bytes, expected, "{from}");
        assert_eq!(ranges, whole(1)[usize::from(first)..], "{from}");
        let last = last.unwrap();
        assert!(
            matches!(last.state, State::CaughtUp | State::Ended),
            "{from}: {last:?}"
        );
        assert_eq!(last.sealed_end, 12288, "{from}");
    }
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A copy another location verified before the tail was sealed covers
/// the prefix the run sealed, and it backs a purge of that prefix after
/// the recovery seals exist exactly as before them: the digest of the
/// prefix's seals is unchanged by seals appended past it. A purge of
/// more than the copy covers is refused, as before; with a copy of the
/// whole, made after the recovery, it passes.
#[test]
fn a_purge_after_a_recovery_seal_is_backed_by_its_copies_as_before() {
    use crate::server::RetentionAnswer;

    let dir = temp_dir("recovered-purge");
    // Five writes: the recording ends inside its third segment.
    let id = crashed(&dir, 5, 2);
    if !copy_elsewhere(&dir, id, 8192) {
        // The local copy took the immutable attribute, which this host's
        // process may not release: not expected under test.
        // One write of the line `scripts/linux-gate.sh` counts
        // (karyos#1401), on standard error directly: libtest keeps what a
        // passing test prints to itself.
        use std::io::Write as _;
        let thread = std::thread::current();
        let line = format!(
            "KARYOS-SKIP host: {}: the local copy took the immutable attribute, which this process may not release\n",
            thread.name().unwrap_or("?")
        );
        let _ = std::io::stderr().write_all(line.as_bytes());
        return;
    }
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.sealed_at_recovery(), sealed(1, 3, 0));
    assert_eq!(
        answered(agent.post_purge(id, 20480, 1, 9)),
        RetentionAnswer::Refused("below_min_copies".to_owned())
    );
    assert_eq!(
        answered(agent.post_purge(id, 8192, 2, 9)),
        RetentionAnswer::Done
    );
    agent.shutdown().unwrap();
    let purged = |dir: &Path| -> Vec<(u64, u64)> {
        records(dir)
            .iter()
            .filter(|record| record.kind == SealKind::Purge && record.subject == id)
            .map(|record| (record.start, record.end))
            .collect()
    };
    assert_eq!(purged(&dir), [(0, 8192)]);

    assert!(copy_elsewhere(&dir, id, 20480));
    let agent = ArchiveHandle::spawn(StdDisk, &dir, purge_config(0)).unwrap();
    assert_eq!(agent.sealed_at_recovery(), sealed(0, 0, 0));
    assert_eq!(
        answered(agent.post_purge(id, 20480, 3, 9)),
        RetentionAnswer::Done
    );
    agent.shutdown().unwrap();
    assert_eq!(purged(&dir), [(0, 8192), (8192, 20480)]);
    // The seals stay in the chain: two of the run, three made at
    // recovery.
    assert_eq!(seals(&dir, id).len(), 5);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Object storage in memory.
#[derive(Default)]
struct Bucket(std::collections::HashMap<crate::integrity::tiering::ObjectKey, Vec<u8>>);

impl crate::integrity::tiering::ObjectStore for Bucket {
    fn put(
        &mut self,
        key: &crate::integrity::tiering::ObjectKey,
        bytes: &[u8],
        _retain_until_ns: u64,
    ) -> std::io::Result<crate::integrity::copies::Enforcement> {
        let _ = self.0.insert(*key, bytes.to_vec());
        Ok(crate::integrity::copies::Enforcement::Unsupported)
    }

    fn get(&mut self, key: &crate::integrity::tiering::ObjectKey) -> std::io::Result<Vec<u8>> {
        self.0
            .get(key)
            .cloned()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
    }
}

/// A segment sealed at recovery is offloaded like any other (ADR-0104):
/// no seal made at recovery crosses a segment's boundary, so the seals
/// of the recording's first segment, one of its run and one made at
/// recovery, cover it and lie inside it, which is what an offload asks.
#[test]
fn a_segment_sealed_at_recovery_is_offloaded() {
    use crate::integrity::copies::CopyCatalog;
    use crate::integrity::tiering::{LocalSegment, NoRelease, Tiering};

    let dir = temp_dir("recovered-offload");
    let id = crashed(&dir, 4, 1);
    assert_eq!(start(&dir), (sealed(1, 3, 0), Vec::new()));

    let geometry = Geometry::new(4096, 8192).unwrap();
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let mut copies = CopyCatalog::open(StdDisk, &dir, &mut journal).unwrap();
    let mut store = SegmentStore::recover(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment)
        .unwrap()
        .store;
    let (from, end) = store.lowest_finished_segment().unwrap();
    assert_eq!((from, end), (0, 8192));
    let of_segment: Vec<SealRecord> = journal
        .records()
        .unwrap()
        .into_iter()
        .filter(|record| {
            record.kind.is_range()
                && record.subject == id
                && record.start < end
                && record.end > from
        })
        .collect();
    let ranges: Vec<(u64, u64)> = of_segment
        .iter()
        .map(|record| (record.start, record.end))
        .collect();
    assert_eq!(ranges, [(0, 4096), (4096, 8192)]);
    let (data, index) = store.segment_paths(0);
    let (data, index) = (std::fs::read(data).unwrap(), std::fs::read(index).unwrap());
    let tiering = Tiering {
        local: [5; 32],
        remote: [6; 32],
    };
    let min = std::num::NonZeroU32::MIN;
    let mut bucket = Bucket::default();
    let uploaded = tiering
        .upload_segment(
            &LocalSegment {
                recording: id,
                base: 0,
                start: from,
                end,
                seals: &of_segment,
                data: &data,
                index: &index,
            },
            min,
            0,
            &copies,
            &mut bucket,
        )
        .unwrap();
    let record = tiering
        .commit_segment(
            &uploaded,
            min,
            0,
            &mut copies,
            &mut journal,
            &mut store,
            &mut NoRelease,
        )
        .unwrap();
    assert_eq!(
        (record.kind, record.subject, record.start, record.end),
        (SealKind::Offload, id, 0, 8192)
    );
    assert_eq!(store.start(), 8192);
    drop((store, copies, journal));
    // The next start seals nothing and reports nothing missing.
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.sealed_at_recovery(), sealed(0, 0, 0));
    assert!(agent.sealed_ranges_missing_at_start().is_empty());
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recovered tail that holds a padding block, which the recorder
/// writes in ordinary recordings: the block is checked by its 32 byte
/// record, the one part of it the index holds a checksum of (found by
/// the review of karyos#1403: no test reached that arm of the check).
/// Here the record straddles a range boundary, the padding holds a whole
/// range, and a write longer than a range follows. Intact, the tail is
/// sealed in four ranges whose digests are the file's bytes. A byte of
/// the fill record changed after the recording was stopped leaves it
/// unsealed and counted `unread`. A byte of the padding past the record
/// is under no checksum of the index: the tail is sealed as found, which
/// is all ADR-0132 decision 2 promises.
#[test]
fn a_recovered_tail_with_a_padding_block_is_checked_by_its_fill_record() {
    let run = vec![(SealKind::OpenSegment, 0, 100)];
    let whole = vec![
        (SealKind::OpenSegment, 0, 100),
        (SealKind::OpenSegment, 100, 4196),
        (SealKind::OpenSegment, 4196, 8292),
        (SealKind::OpenSegment, 8292, 12388),
        (SealKind::ClosedSegment, 12388, 16384),
    ];
    // No damage; a byte of the fill record, at [4180, 4212); a byte of
    // its padding.
    for (damage, sealed) in [(None, true), (Some(4200_usize), false), (Some(5000), true)] {
        let dir = temp_dir("recovered-fill");
        let geometry = Geometry::new(4096, 16384).unwrap();
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let id = catalog
            .start(NewRecording {
                stream_id: 10,
                session_id: 3,
                channel: b"karyos:ipc",
                start: 0,
                start_time_ns: 0,
                geometry,
                policy: SyncPolicy::PerSegment,
                format: format(),
                required: false,
            })
            .unwrap();
        let mut store =
            SegmentStore::create(StdDisk, &dir, id, geometry, SyncPolicy::PerSegment, 0).unwrap();
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        let first = [1_u8; 100];
        store.append(0, &first).unwrap();
        journal.seal_segment(id, 0, &first, false).unwrap();
        store.append(100, &[2_u8; 4080]).unwrap();
        assert_eq!(store.append_fill(4180, &[7_u8; 32], 6000).unwrap(), 10180);
        store.append(10180, &[3_u8; 6204]).unwrap();
        store.sync().unwrap();
        drop((store, journal, catalog));
        // Stopped as recovered by an Archive that does not seal, before
        // any damage.
        let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
        agent.shutdown().unwrap();
        let path = dir.join(format!("{id:016x}-{:016x}.seg", 0));
        if let Some(at) = damage {
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[at] = !bytes[at];
            std::fs::write(&path, &bytes).unwrap();
        }
        let file = std::fs::read(&path).unwrap();
        let (found, _) = start(&dir);
        if sealed {
            assert_eq!(
                (found.recordings, found.seals, found.bytes, found.unread),
                (1, 4, 16284, 0),
                "{damage:?}"
            );
            assert_eq!(seals(&dir, id), whole, "{damage:?}");
            for record in records(&dir).iter().filter(|record| {
                record.subject == id
                    && matches!(record.kind, SealKind::OpenSegment | SealKind::ClosedSegment)
            }) {
                let range =
                    usize::try_from(record.start).unwrap()..usize::try_from(record.end).unwrap();
                assert_eq!(
                    record.content,
                    digest(&file[range]),
                    "{damage:?} {record:?}"
                );
            }
        } else {
            assert_eq!(
                (found.recordings, found.seals, found.bytes, found.unread),
                (0, 0, 0, 1),
                "{damage:?}"
            );
            assert_eq!(seals(&dir, id), run, "{damage:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// What [`StepsSeen`] noted: a file's name, whether it was a read of a
/// segment's data (or else an open), and the step the start was in.
type Seen = Vec<(String, bool, Option<StartStep>)>;

/// A disk that notes, at each file it opens and each read of a segment's
/// data, the step the agent's start was in ([`StartProgress`]).
#[derive(Debug, Clone, Default)]
struct StepsSeen {
    progress: StartProgress,
    seen: std::sync::Arc<std::sync::Mutex<Seen>>,
}

/// A file of [`StepsSeen`], with its name.
#[derive(Debug)]
struct NamedFile {
    file: std::fs::File,
    name: String,
}

impl StepsSeen {
    fn note(&self, name: &str, read: bool) {
        self.seen
            .lock()
            .unwrap()
            .push((name.to_owned(), read, self.progress.step()));
    }

    fn named(&self, file: std::fs::File, path: &Path) -> NamedFile {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.note(&name, false);
        NamedFile { file, name }
    }

    fn seen(&self) -> Seen {
        self.seen.lock().unwrap().clone()
    }
}

impl Disk for StepsSeen {
    type File = NamedFile;

    fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
        StdDisk.modified(path)
    }

    fn create(&mut self, path: &Path) -> std::io::Result<NamedFile> {
        Ok(self.named(StdDisk.create(path)?, path))
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<NamedFile> {
        Ok(self.named(StdDisk.create_new(path)?, path))
    }

    fn open(&mut self, path: &Path) -> std::io::Result<NamedFile> {
        Ok(self.named(StdDisk.open(path)?, path))
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<NamedFile> {
        Ok(self.named(StdDisk.open_read(path)?, path))
    }

    fn write_at(&mut self, file: &NamedFile, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        StdDisk.write_at(&file.file, offset, bytes)
    }

    fn read_at(&mut self, file: &NamedFile, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        if file.name.ends_with(".seg") {
            self.note(&file.name, true);
        }
        StdDisk.read_at(&file.file, offset, buf)
    }

    fn len(&mut self, file: &NamedFile) -> std::io::Result<u64> {
        StdDisk.len(&file.file)
    }

    fn set_len(&mut self, file: &NamedFile, len: u64) -> std::io::Result<()> {
        StdDisk.set_len(&file.file, len)
    }

    fn sync(&mut self, file: &NamedFile) -> std::io::Result<()> {
        StdDisk.sync(&file.file)
    }

    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> std::io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &NamedFile) -> std::io::Result<()> {
        StdDisk.lock(&file.file)
    }
}

/// karyos#1422 (ADR-0134, decision 6): the agent sets each step of its
/// start before the step touches the files, so a caller that stops waiting
/// names the step under way. Over a disk that notes the step at each file
/// it opens and each read of a segment's data, a sealing start after a
/// crash opens the catalog, the retention log and the integrity journal
/// first each in its own step; the settle
/// reads data only of the crashed recording's last segment (the sync
/// policy's bound), under `Settle` with its id and policy; and the sealing
/// at recovery reads data under `SealRecovered`.
#[test]
fn the_start_sets_each_step_before_it_touches_the_files() {
    let dir = temp_dir("recovered-steps");
    let id = crashed(&dir, 3, 1);
    let mut segments: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".seg"))
        .collect();
    segments.sort();
    assert_eq!(segments.len(), 2, "{segments:?}");
    let disk = StepsSeen::default();
    let agent =
        ArchiveHandle::spawn_observed(disk.clone(), &dir, sealing(), None, disk.progress.clone())
            .unwrap();
    assert_eq!(agent.sealed_at_recovery(), sealed(1, 2, 0));
    agent.shutdown().unwrap();
    let seen = disk.seen();
    let journal = seen
        .iter()
        .find(|(name, _, _)| name == JOURNAL_FILE)
        .unwrap();
    assert_eq!(journal.2, Some(StartStep::IntegrityJournal), "{seen:#?}");
    // The catalog's and the retention log's first opens, each in its step.
    let first_open = |file: &str| {
        seen.iter()
            .find(|(name, read, _)| name == file && !*read)
            .and_then(|(_, _, during)| *during)
    };
    assert_eq!(
        first_open(crate::catalog::CATALOG),
        Some(StartStep::Catalog),
        "{seen:#?}"
    );
    assert_eq!(
        first_open(crate::integrity::retention::OPERATIONS_FILE),
        Some(StartStep::Retention),
        "{seen:#?}"
    );
    let read_in = |step: StartStep| {
        let mut names: Vec<&str> = seen
            .iter()
            .filter(|(_, read, during)| *read && *during == Some(step))
            .map(|(name, _, _)| name.as_str())
            .collect();
        names.dedup();
        names
    };
    let settle = StartStep::Settle {
        recording: id,
        policy: SyncPolicy::PerSegment,
    };
    assert_eq!(read_in(settle), [segments[1].as_str()], "{seen:#?}");
    assert!(!read_in(StartStep::SealRecovered).is_empty(), "{seen:#?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A start whose time for the sealing is over stops sealing, completes
/// and reports what it left, and later starts go on from there: between
/// them they write the seals one start with no bound writes
/// (karyos#1420). Here the time is over before the sealing begins, then
/// after two ranges, between two ranges of one recording's tail, and
/// then it has no bound.
#[test]
fn a_sealing_out_of_time_leaves_the_rest_to_later_starts_and_says_so() {
    let dir = temp_dir("recovered-budget");
    let twin = temp_dir("recovered-budget-twin");
    let (long, short) = (crashed(&dir, 5, 1), crashed(&dir, 3, 0));
    assert_eq!((crashed(&twin, 5, 1), crashed(&twin, 3, 0)), (long, short));
    let run = vec![(SealKind::OpenSegment, 0, 4096)];

    // Out of time before the sealing begins: the start settles the two
    // recordings, seals nothing and completes. Seven ranges are left.
    assert_eq!(
        start_within(&dir, Some(Duration::ZERO)),
        (left(0, 0, 2, 7 * 4096, long), Vec::new())
    );
    assert_eq!(seals(&dir, long), run);
    assert_eq!(seals(&dir, short), Vec::new());

    // Out of time once two seals are written: after the second of the
    // four ranges of the first recording's tail.
    let journal_file = dir.join(JOURNAL_FILE);
    let two_more = std::fs::metadata(&journal_file).unwrap().len() + 2 * SEAL_RECORD_LENGTH as u64;
    let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let cut = crate::agent::seal_recovered(&StdDisk, &dir, &catalog, &mut journal, || {
        std::fs::metadata(&journal_file).unwrap().len() >= two_more
    })
    .unwrap();
    drop((journal, catalog));
    assert_eq!(
        cut,
        SealedAtRecovery {
            over_at_seals: 2,
            ..left(1, 2, 2, 5 * 4096, long)
        }
    );
    assert_eq!(
        seals(&dir, long),
        vec![
            (SealKind::OpenSegment, 0, 4096),
            (SealKind::OpenSegment, 4096, 8192),
            (SealKind::OpenSegment, 8192, 12288),
        ]
    );
    assert_eq!(seals(&dir, short), Vec::new());

    // No bound: the rest, and then nothing.
    assert_eq!(start(&dir), (sealed(2, 5, 0), Vec::new()));
    assert_eq!(start(&dir), (sealed(0, 0, 0), Vec::new()));

    // One start with no bound, on the same recordings: the same seals,
    // 0 + 2 + 5 of them, over the same ranges and the same bytes.
    assert_eq!(start(&twin), (sealed(2, 7, 0), Vec::new()));
    for id in [long, short] {
        let ranges = sealed_ranges(&dir, id);
        assert_eq!(ranges, sealed_ranges(&twin, id), "{id}");
        assert_eq!(ranges.last().unwrap().0, SealKind::ClosedSegment, "{id}");
    }
    assert_eq!(sealed_ranges(&dir, long).len(), 5);
    assert_eq!(sealed_ranges(&dir, short).len(), 3);
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&twin).unwrap();
}

/// A start that is within its time when the sealing ends seals every
/// tail, as one with no bound does, and leaves nothing (karyos#1420).
#[test]
fn a_sealing_within_its_time_seals_every_tail() {
    let dir = temp_dir("recovered-in-time");
    let id = crashed(&dir, 3, 1);
    assert_eq!(
        start_within(&dir, Some(Duration::from_secs(3600))),
        (sealed(1, 2, 0), Vec::new())
    );
    assert_eq!(seals(&dir, id), whole(1));
    assert_eq!(start_within(&dir, None), (sealed(0, 0, 0), Vec::new()));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A start whose time for the sealing is over once it has sealed one
/// recording whole is at the next when it stops, and has kept no seal of
/// that one: what it says of the next start goes by that recording, not
/// by the seals of the start (karyos#1420).
#[test]
fn a_sealing_over_after_one_recording_kept_no_seal_of_the_next() {
    let dir = temp_dir("recovered-budget-next");
    let (first, next) = (crashed(&dir, 1, 0), crashed(&dir, 3, 0));
    // Settled, nothing sealed.
    assert_eq!(
        start_within(&dir, Some(Duration::ZERO)),
        (left(0, 0, 2, 4 * 4096, first), Vec::new())
    );
    let journal_file = dir.join(JOURNAL_FILE);
    let one_more = std::fs::metadata(&journal_file).unwrap().len() + SEAL_RECORD_LENGTH as u64;
    let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let cut = crate::agent::seal_recovered(&StdDisk, &dir, &catalog, &mut journal, || {
        std::fs::metadata(&journal_file).unwrap().len() >= one_more
    })
    .unwrap();
    drop((journal, catalog));
    assert_eq!(cut, left(1, 1, 1, 3 * 4096, next));
    assert_eq!(
        sealed_ranges(&dir, first)
            .into_iter()
            .map(|(kind, start, end, _)| (kind, start, end))
            .collect::<Vec<_>>(),
        vec![(SealKind::ClosedSegment, 0, 4096)]
    );
    assert_eq!(seals(&dir, next), Vec::new());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A start whose time for the sealing runs out while it reads a
/// recording's index files to open it stops there: the recording is not
/// opened, nothing of it is sealed, and it is counted left to its stop;
/// nothing is asked after the answer. A start with no bound then seals it
/// whole (karyos#1420).
#[test]
fn a_sealing_out_of_time_inside_a_recordings_index_leaves_it_whole() {
    let dir = temp_dir("recovered-budget-index");
    let id = crashed(&dir, 3, 0);
    // A start out of time settles the recording, stopping it as
    // recovered, and seals nothing.
    assert_eq!(
        start_within(&dir, Some(Duration::ZERO)),
        (left(0, 0, 1, 3 * 4096, id), Vec::new())
    );
    let catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    // Asked before the open (1), before the first segment's index (2),
    // and before its second entry (3): over there.
    let mut asked = 0u64;
    let cut = crate::agent::seal_recovered(&StdDisk, &dir, &catalog, &mut journal, || {
        asked += 1;
        asked >= 3
    })
    .unwrap();
    drop((journal, catalog));
    assert_eq!(asked, 3);
    assert_eq!(cut, left(0, 0, 1, 3 * 4096, id));
    assert_eq!(seals(&dir, id), Vec::new());
    assert_eq!(start(&dir), (sealed(1, 3, 0), Vec::new()));
    std::fs::remove_dir_all(&dir).unwrap();
}
