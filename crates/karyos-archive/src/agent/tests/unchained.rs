// SPDX-License-Identifier: Apache-2.0

//! A catalog record is durable before its chain record is appended, so a
//! process that dies between the two leaves the record out of the
//! integrity journal (karyos#1365). Each start chains what the catalog
//! holds and the journal does not: here the process dies in that window at
//! a start's settle, at a recording's start and at its stop, and during
//! the repair itself, and the start after it finds every catalog record
//! chained once (SPEC.md §8.4, "Sealing and tamper evidence"; ADR-0093,
//! decision 2).

use std::path::Path;
use std::sync::atomic::AtomicU64;

use super::*;
use crate::catalog::{CATALOG, Catalog, NewRecording};
use crate::disk::{Disk, ReadOnly};
use crate::integrity::catalog_chain::CatalogRepair as Repair;
use crate::integrity::journal::{JOURNAL_FILE, read_records};
use crate::integrity::{Digest, SEAL_RECORD_LENGTH, SealKind, digest, verify_chain};

/// The catalog's record kinds (ADR-0093, decision 0).
const STARTED: u16 = 1;
const STOPPED: u16 = 2;
const NEXT_ID: u16 = 3;

/// The file a handle is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    Catalog,
    Journal,
    Other,
}

#[derive(Debug)]
pub(super) struct DyingFile {
    file: std::fs::File,
    which: Which,
}

/// When the process dies.
#[derive(Debug, Default)]
struct Death {
    /// Writes to the integrity journal are counted.
    armed: AtomicBool,
    /// They are counted only once the catalog was written.
    after_catalog: AtomicBool,
    catalog_written: AtomicBool,
    /// The counted journal writes still let through.
    left: AtomicU64,
    dead: AtomicBool,
}

/// The operating system's files under a process that dies: at the journal
/// write it is armed for, or when the test kills it. Nothing changes a
/// file or a directory from then on, as nothing does once a process is
/// killed; what was written before stays, whole.
#[derive(Debug, Clone, Default)]
pub(super) struct Dying(Arc<Death>);

impl Dying {
    /// Dies at the first write to the integrity journal after
    /// `journal_writes` more of them, counted once the catalog is written
    /// from now on: between a catalog record and its chain record.
    fn die_after_catalog(&self, journal_writes: u64) {
        self.0.catalog_written.store(false, Ordering::Release);
        self.0.after_catalog.store(true, Ordering::Release);
        self.0.left.store(journal_writes, Ordering::Release);
        self.0.armed.store(true, Ordering::Release);
    }

    /// Dies at the first write to the integrity journal after
    /// `journal_writes` more of them.
    pub(super) fn die_at_journal_write(&self, journal_writes: u64) {
        self.0.after_catalog.store(false, Ordering::Release);
        self.0.left.store(journal_writes, Ordering::Release);
        self.0.armed.store(true, Ordering::Release);
    }

    /// Dies now.
    fn kill(&self) {
        self.0.dead.store(true, Ordering::Release);
    }

    pub(super) fn is_dead(&self) -> bool {
        self.0.dead.load(Ordering::Acquire)
    }

    fn alive(&self) -> std::io::Result<()> {
        if self.is_dead() {
            Err(std::io::Error::other("the process is dead"))
        } else {
            Ok(())
        }
    }

    fn file(file: std::fs::File, path: &Path) -> DyingFile {
        let which = match path.file_name().and_then(|name| name.to_str()) {
            Some(CATALOG) => Which::Catalog,
            Some(JOURNAL_FILE) => Which::Journal,
            _ => Which::Other,
        };
        DyingFile { file, which }
    }
}

impl Disk for Dying {
    type File = DyingFile;

    fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
        StdDisk.modified(path)
    }

    fn create(&mut self, path: &Path) -> std::io::Result<DyingFile> {
        self.alive()?;
        Ok(Self::file(StdDisk.create(path)?, path))
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<DyingFile> {
        self.alive()?;
        Ok(Self::file(StdDisk.create_new(path)?, path))
    }

    fn open(&mut self, path: &Path) -> std::io::Result<DyingFile> {
        Ok(Self::file(StdDisk.open(path)?, path))
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<DyingFile> {
        Ok(Self::file(StdDisk.open_read(path)?, path))
    }

    fn write_at(&mut self, file: &DyingFile, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        self.alive()?;
        let death = &self.0;
        let counted = death.armed.load(Ordering::Acquire)
            && (!death.after_catalog.load(Ordering::Acquire)
                || death.catalog_written.load(Ordering::Acquire));
        match file.which {
            Which::Catalog => death.catalog_written.store(true, Ordering::Release),
            Which::Journal if counted => {
                let left = death.left.load(Ordering::Acquire);
                if left == 0 {
                    self.kill();
                    return self.alive();
                }
                death.left.store(left - 1, Ordering::Release);
            }
            Which::Journal | Which::Other => {}
        }
        StdDisk.write_at(&file.file, offset, bytes)
    }

    fn read_at(&mut self, file: &DyingFile, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        StdDisk.read_at(&file.file, offset, buf)
    }

    fn len(&mut self, file: &DyingFile) -> std::io::Result<u64> {
        StdDisk.len(&file.file)
    }

    fn set_len(&mut self, file: &DyingFile, len: u64) -> std::io::Result<()> {
        self.alive()?;
        StdDisk.set_len(&file.file, len)
    }

    fn sync(&mut self, file: &DyingFile) -> std::io::Result<()> {
        self.alive()?;
        StdDisk.sync(&file.file)
    }

    fn sync_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        self.alive()?;
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> std::io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> std::io::Result<()> {
        self.alive()?;
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.alive()?;
        StdDisk.rename(from, to)
    }

    fn lock(&mut self, file: &DyingFile) -> std::io::Result<()> {
        StdDisk.lock(&file.file)
    }
}

/// Waits until `done`, at most five seconds.
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..5000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("{what}");
}

/// Every record of the catalog log in `dir`, read from the file by the
/// envelope of ADR-0093, decision 0: its kind, the recording it is about (0
/// for the id watermark), its offset and the digest of its bytes.
fn catalog_records(dir: &Path) -> Vec<(u16, u64, u64, Digest)> {
    let bytes = std::fs::read(dir.join(CATALOG)).unwrap();
    let mut records = Vec::new();
    let mut at = 16;
    while at < bytes.len() {
        let kind = u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
        let length = usize::from(u16::from_le_bytes(
            bytes[at + 2..at + 4].try_into().unwrap(),
        ));
        let end = at + 4 + length + 4;
        let recording = if kind == NEXT_ID {
            0
        } else {
            u64::from_le_bytes(bytes[at + 4..at + 12].try_into().unwrap())
        };
        records.push((kind, recording, at as u64, digest(&bytes[at..end])));
        at = end;
    }
    records
}

/// The catalog seals of the journal in `dir`, in chain order, the chain
/// checked: each one's recording, generation and content digest.
fn catalog_seals(dir: &Path) -> Vec<(u64, u64, Digest)> {
    let (seals, damage) = read_records(&mut StdDisk, dir).unwrap();
    assert_eq!(damage, None);
    assert!(verify_chain(seals.iter()).is_ok());
    seals
        .iter()
        .filter(|seal| seal.kind == SealKind::Catalog)
        .map(|seal| (seal.subject, seal.start, seal.content))
        .collect()
}

/// How often the journal in `dir` chains each record of its catalog, in
/// log order: the record's kind, its recording and the times.
fn chained(dir: &Path) -> Vec<(u16, u64, usize)> {
    let seals = catalog_seals(dir);
    catalog_records(dir)
        .into_iter()
        .map(|(kind, recording, _, content)| {
            let times = seals
                .iter()
                .filter(|seal| seal.0 == recording && seal.2 == content)
                .count();
            (kind, recording, times)
        })
        .collect()
}

/// Whether the catalog in `dir` lists `id` as still recording.
fn open_in_catalog(dir: &Path, id: u64) -> bool {
    let listing = crate::catalog::list(ReadOnly(StdDisk), dir).unwrap();
    listing
        .recordings
        .iter()
        .any(|recording| recording.id == id && recording.stop.is_none())
}

/// A recording of three frames on `agent`, its start chained.
fn chained_recording(agent: &ArchiveHandle, dir: &Path) -> u64 {
    let drained = Arc::new(AtomicBool::new(false));
    let id = agent
        .start(start(Chunks {
            chunks: vec![frames(3, 1)].into(),
            drained: Arc::clone(&drained),
            ..Chunks::default()
        }))
        .unwrap();
    wait(&drained);
    wait_until("the start was not chained", || {
        read_records(&mut StdDisk, dir)
            .unwrap()
            .0
            .iter()
            .any(|seal| seal.kind == SealKind::Catalog && seal.subject == id)
    });
    id
}

/// The window of the issue, at a start: the process dies after the settle
/// wrote a recording's stop and before the stop's chain record. The start
/// after it settles nothing (the recording is stopped), so only a repair
/// chains the stop.
#[test]
fn a_stop_settled_right_before_a_death_is_chained_by_the_next_start() {
    let dir = temp_dir("unchained-settle");
    // A recording a death leaves open, its start chained.
    let disk = Dying::default();
    let agent = ArchiveHandle::spawn(disk.clone(), &dir, sealing()).unwrap();
    let id = chained_recording(&agent, &dir);
    disk.kill();
    drop(agent);
    assert!(open_in_catalog(&dir, id));
    assert_eq!(chained(&dir), [(STARTED, id, 1)]);

    // The next start settles it and dies before it chains the stop.
    let disk = Dying::default();
    disk.die_after_catalog(0);
    assert!(ArchiveHandle::spawn(disk.clone(), &dir, sealing()).is_err());
    assert!(disk.is_dead());
    assert!(!open_in_catalog(&dir, id));
    assert_eq!(chained(&dir), [(STARTED, id, 1), (STOPPED, id, 0)]);

    // The start after it chains the stop, once, and says so; a later one
    // adds nothing.
    for repaired in [1, 0] {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.catalog_records_chained_at_start(), repaired);
        assert_eq!(agent.catalog_records_in_conflict_at_start(), 0);
        assert!(agent.recordings_in_conflict_at_start().is_empty());
        agent.shutdown().unwrap();
        assert_eq!(chained(&dir), [(STARTED, id, 1), (STOPPED, id, 1)]);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same window in steady state, at a recording's start: its `Started`
/// is durable and the process dies before the chain record.
#[test]
fn a_start_right_before_a_death_is_chained_by_the_next_start() {
    let dir = temp_dir("unchained-start");
    let disk = Dying::default();
    let agent = ArchiveHandle::spawn(disk.clone(), &dir, sealing()).unwrap();
    disk.die_after_catalog(0);
    let id = agent.start(start(Chunks::default())).unwrap();
    wait_until("the process did not die", || disk.is_dead());
    drop(agent);
    assert!(open_in_catalog(&dir, id));
    assert_eq!(chained(&dir), [(STARTED, id, 0)]);

    // The start after it chains the start, then the stop it settles: the
    // repair counts the first only, the second was never left unchained.
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.catalog_records_chained_at_start(), 1);
    agent.shutdown().unwrap();
    assert_eq!(chained(&dir), [(STARTED, id, 1), (STOPPED, id, 1)]);
    let order: Vec<_> = catalog_seals(&dir)
        .iter()
        .map(|seal| (seal.0, seal.1))
        .collect();
    let logged: Vec<_> = catalog_records(&dir)
        .iter()
        .map(|record| (record.1, record.2))
        .collect();
    assert_eq!(order, logged, "chained in log order, at their offsets");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The same window in steady state, at a recording's stop.
#[test]
fn a_stop_right_before_a_death_is_chained_by_the_next_start() {
    let dir = temp_dir("unchained-stop");
    let disk = Dying::default();
    let agent = ArchiveHandle::spawn(disk.clone(), &dir, sealing()).unwrap();
    let id = chained_recording(&agent, &dir);
    disk.die_after_catalog(0);
    let _ = agent.stop(id);
    wait_until("the process did not die", || disk.is_dead());
    drop(agent);
    assert!(!open_in_catalog(&dir, id));
    assert_eq!(chained(&dir), [(STARTED, id, 1), (STOPPED, id, 0)]);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.catalog_records_chained_at_start(), 1);
    agent.shutdown().unwrap();
    assert_eq!(chained(&dir), [(STARTED, id, 1), (STOPPED, id, 1)]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A directory whose catalog no journal chains, as an Archive that ran
/// without a `seal_interval`, or one whose journal failed, leaves it:
/// recordings 1 and 2 stopped empty, and 3 still open when `open`.
fn unchained_catalog(name: &str, open: bool) -> PathBuf {
    unchained_catalog_of(name, if open { 3 } else { 2 }, 2)
}

/// A directory whose catalog no journal chains: `started` recordings, the
/// first `stopped` of them stopped empty, after all the starts.
fn unchained_catalog_of(name: &str, started: u64, stopped: u64) -> PathBuf {
    let streams = vec![10; usize::try_from(started).unwrap()];
    unchained_catalog_on(name, &streams, stopped)
}

/// A repair that chained `chained` records and found none in conflict.
fn chained_only(chained: u64) -> Repair {
    Repair {
        chained,
        conflicting: 0,
        contradicted: Vec::new(),
    }
}

/// A directory whose catalog no journal chains: a recording of each of
/// `streams`, the first `stopped` of them stopped empty, after all the
/// starts.
fn unchained_catalog_on(name: &str, streams: &[i32], stopped: u64) -> PathBuf {
    let dir = temp_dir(name);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    for stream_id in streams.iter().copied() {
        start_on(&mut catalog, stream_id);
    }
    for id in 1..=stopped {
        catalog.stop(id, 0, 0, StopReason::Empty, false).unwrap();
    }
    dir
}

/// Starts a recording of `stream_id` in `catalog`.
fn start_on(catalog: &mut Catalog<StdDisk>, stream_id: i32) {
    catalog
        .start(NewRecording {
            stream_id,
            session_id: 3,
            channel: b"karyos:ipc",
            start: 0,
            start_time_ns: 0,
            geometry: Geometry::new(4096, 8192).unwrap(),
            policy: SyncPolicy::PerSegment,
            format: format(),
            required: false,
        })
        .unwrap();
}

/// A long repair that every start is cut out of, as by a start deadline,
/// converges: a start keeps each record it chained, so one cut after
/// `SHARE` records leaves `SHARE` more of the log chained, and the start
/// that is not cut chains the rest and counts them. Every record ends
/// chained once, in log order, and a later start chains nothing.
#[test]
fn a_long_repair_cut_at_every_start_finishes_over_restarts() {
    const RECORDINGS: u64 = 60;
    const RECORDS: usize = 120;
    const SHARE: usize = 37;
    let dir = unchained_catalog_of("unchained-long", RECORDINGS, RECORDINGS);
    assert_eq!(catalog_records(&dir).len(), RECORDS);

    let mut done = 0;
    let mut cut = 0;
    while RECORDS - done > SHARE {
        let disk = Dying::default();
        disk.die_at_journal_write(SHARE as u64);
        assert!(
            ArchiveHandle::spawn(disk.clone(), &dir, sealing()).is_err(),
            "{done}"
        );
        assert!(disk.is_dead(), "{done}");
        done += SHARE;
        cut += 1;
        let times: Vec<usize> = chained(&dir).iter().map(|record| record.2).collect();
        let mut expected = vec![0; RECORDS];
        expected[..done].fill(1);
        assert_eq!(times, expected, "{done}");
    }
    assert_eq!((cut, RECORDS - done), (3, 9));

    for repaired in [9, 0] {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.catalog_records_chained_at_start(), repaired);
        agent.shutdown().unwrap();
        assert!(chained(&dir).iter().all(|record| record.2 == 1));
        let order: Vec<_> = catalog_seals(&dir)
            .iter()
            .map(|seal| (seal.0, seal.1))
            .collect();
        let logged: Vec<_> = catalog_records(&dir)
            .iter()
            .map(|record| (record.1, record.2))
            .collect();
        assert_eq!(order.len(), RECORDS);
        assert_eq!(order, logged);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A second death, during the repair, is recovered too: at every chain
/// record of the repair, the start that dies leaves the records before it
/// chained, and the start after it chains the rest, each once, in log
/// order.
#[test]
fn a_death_at_any_point_of_the_repair_is_recovered_by_the_next_start() {
    // Three starts and two stops, none chained.
    const UNCHAINED: usize = 5;
    for writes in 0..UNCHAINED {
        let dir = unchained_catalog("unchained-repair", true);
        let disk = Dying::default();
        disk.die_at_journal_write(writes as u64);
        assert!(
            ArchiveHandle::spawn(disk.clone(), &dir, sealing()).is_err(),
            "{writes}"
        );
        assert!(disk.is_dead(), "{writes}");
        let times: Vec<usize> = chained(&dir).iter().map(|record| record.2).collect();
        let mut expected = vec![0; UNCHAINED];
        expected[..writes].fill(1);
        assert_eq!(times, expected, "{writes}");

        // The start after it chains the rest, and the stop it settles for
        // the recording left open; one more start chains nothing.
        for _ in 0..2 {
            let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
            agent.shutdown().unwrap();
            assert_eq!(
                chained(&dir),
                [
                    (STARTED, 1, 1),
                    (STARTED, 2, 1),
                    (STARTED, 3, 1),
                    (STOPPED, 1, 1),
                    (STOPPED, 2, 1),
                    (STOPPED, 3, 1),
                ],
                "{writes}"
            );
            let order: Vec<_> = catalog_seals(&dir)
                .iter()
                .map(|seal| (seal.0, seal.1))
                .collect();
            let logged: Vec<_> = catalog_records(&dir)
                .iter()
                .map(|record| (record.1, record.2))
                .collect();
            assert_eq!(order, logged, "{writes}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// A chain record a death tore is cut when the journal opens, and its
/// catalog record is chained again by the same start.
#[test]
fn a_torn_chain_record_is_chained_again() {
    let dir = unchained_catalog("unchained-torn", false);
    let all = [
        (STARTED, 1, 1),
        (STARTED, 2, 1),
        (STOPPED, 1, 1),
        (STOPPED, 2, 1),
    ];
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    agent.shutdown().unwrap();
    assert_eq!(chained(&dir), all);
    // The journal holds the four chain records; the last is torn.
    let journal = dir.join(JOURNAL_FILE);
    let length = std::fs::metadata(&journal).unwrap().len();
    assert_eq!(length, 4 * SEAL_RECORD_LENGTH as u64);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&journal)
        .unwrap();
    file.set_len(length - 40).unwrap();
    drop(file);

    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    agent.shutdown().unwrap();
    assert_eq!(chained(&dir), all);
    assert_eq!(
        std::fs::metadata(&journal).unwrap().len(),
        4 * SEAL_RECORD_LENGTH as u64
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A compaction moves the live records in the log and keeps their bytes:
/// a record chained before it is not chained again at its new offset, and
/// the id watermark the compaction wrote is chained once. A recording
/// forgotten before it has no record left in the log, and is not named as
/// contradicted by the chain records the journal keeps of it.
#[test]
fn a_compacted_catalog_chains_only_what_the_compaction_wrote() {
    let dir = unchained_catalog("unchained-compacted", false);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    agent.shutdown().unwrap();
    assert_eq!(catalog_seals(&dir).len(), 4);

    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog.forget(1).unwrap();
    catalog.compact().unwrap();
    drop(catalog);
    let compacted = [(NEXT_ID, 0, 0), (STARTED, 2, 1), (STOPPED, 2, 1)];
    assert_eq!(chained(&dir), compacted);

    for _ in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        // The journal still chains the two records of recording 1, which
        // the log no longer holds at all: no conflict.
        assert_eq!(agent.catalog_records_in_conflict_at_start(), 0);
        assert!(agent.recordings_in_conflict_at_start().is_empty());
        agent.shutdown().unwrap();
        assert_eq!(
            chained(&dir),
            [(NEXT_ID, 0, 1), (STARTED, 2, 1), (STOPPED, 2, 1)]
        );
        // The four from before the compaction, and the watermark.
        assert_eq!(catalog_seals(&dir).len(), 5);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without a `seal_interval` nothing is chained, and no journal is made.
#[test]
fn without_a_seal_interval_no_catalog_record_is_chained() {
    let dir = unchained_catalog("unchained-unsealed", true);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, AgentConfig::default()).unwrap();
    assert_eq!(agent.catalog_records_chained_at_start(), 0);
    agent.shutdown().unwrap();
    assert!(!dir.join(JOURNAL_FILE).exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The repair says how many records it chained: all of an unchained
/// catalog's, none when run again, and one for one more record.
#[test]
fn the_repair_counts_what_it_chains() {
    let dir = unchained_catalog("unchained-count", false);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(4)
    );
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(0)
    );
    catalog.forget(1).unwrap();
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(1)
    );
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(0)
    );
    drop((catalog, journal));
    assert!(chained(&dir).iter().all(|record| record.2 == 1));
    assert_eq!(catalog_seals(&dir).len(), 5);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Records of the same bytes are matched one for one: of two id
/// watermarks that are equal, one chained already, the repair chains the
/// other, at its own offset, and then nothing.
#[test]
fn records_of_the_same_bytes_are_each_chained_once() {
    let dir = temp_dir("unchained-twins");
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog.compact().unwrap();
    drop(catalog);
    // The log holds the watermark; the test appends the same record again.
    let path = dir.join(CATALOG);
    let mut bytes = std::fs::read(&path).unwrap();
    let watermark = bytes[16..].to_vec();
    bytes.extend_from_slice(&watermark);
    std::fs::write(&path, &bytes).unwrap();
    let second = 16 + watermark.len() as u64;
    assert_eq!(
        catalog_records(&dir)
            .iter()
            .map(|record| (record.0, record.2))
            .collect::<Vec<_>>(),
        [(NEXT_ID, 16), (NEXT_ID, second)]
    );

    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    journal.record_catalog_change(0, 16, &watermark).unwrap();
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(1)
    );
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(0)
    );
    drop((catalog, journal));
    assert_eq!(
        catalog_seals(&dir)
            .iter()
            .map(|seal| (seal.0, seal.1))
            .collect::<Vec<_>>(),
        [(0, 16), (0, second)]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Only a catalog record of the journal counts as a record's chain record:
/// a segment seal of the same recording over the very bytes of its
/// `Started`, which has the subject and the digest of the chain record the
/// catalog record lacks, does not, and the repair chains the record.
#[test]
fn a_segment_seal_of_a_records_bytes_is_not_its_chain_record() {
    let dir = unchained_catalog("unchained-kind", false);
    let records = catalog_records(&dir);
    let (first, second) = (records[0], records[1]);
    assert_eq!((first.0, first.1), (STARTED, 1));
    let log = std::fs::read(dir.join(CATALOG)).unwrap();
    let started = &log[usize::try_from(first.2).unwrap()..usize::try_from(second.2).unwrap()];
    assert_eq!(digest(started), first.3);

    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    let seal = journal.seal_segment(1, 0, started, false).unwrap();
    assert_eq!((seal.subject, seal.content), (first.1, first.3));
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(4)
    );
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(0)
    );
    drop((catalog, journal));
    assert!(chained(&dir).iter().all(|record| record.2 == 1));
    assert_eq!(catalog_seals(&dir).len(), 4);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The byte range of each record of the catalog log in `dir`, in log
/// order.
fn record_ranges(dir: &Path) -> Vec<core::ops::Range<usize>> {
    let length = std::fs::read(dir.join(CATALOG)).unwrap().len();
    let starts: Vec<usize> = catalog_records(dir)
        .iter()
        .map(|record| usize::try_from(record.2).unwrap())
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(index, start)| *start..starts.get(index + 1).copied().unwrap_or(length))
        .collect()
}

/// A catalog changed under its journal is no leftover of a death. The
/// journal chains recording 1's `Started`; that record is then replaced
/// in the log by the `Started` of a recording 1 on another stream, which
/// has other bytes, and a recording 3 the journal knows nothing of is
/// appended. The repair chains recording 3's start, which is a leftover,
/// and leaves recording 1's unchained: the journal holds a catalog record
/// of recording 1 that no log record matches. It counts that record
/// apart, with its recording, at every start, and the journal keeps the
/// record it had.
#[test]
fn a_record_the_journal_contradicts_is_left_unchained_and_counted() {
    let dir = unchained_catalog("unchained-conflict", false);
    {
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        assert_eq!(
            chain_unchained(&mut catalog, &mut journal).unwrap(),
            chained_only(4)
        );
    }
    let before = catalog_seals(&dir);
    // The log's own records but the first, which comes from another
    // catalog, as does a third recording's start.
    let other = unchained_catalog_on("unchained-conflict-other", &[11, 10, 10], 0);
    let (mine, theirs) = (
        std::fs::read(dir.join(CATALOG)).unwrap(),
        std::fs::read(other.join(CATALOG)).unwrap(),
    );
    let (own, others) = (record_ranges(&dir), record_ranges(&other));
    let mut changed = mine[..own[0].start].to_vec();
    changed.extend_from_slice(&theirs[others[0].clone()]);
    changed.extend_from_slice(&mine[own[1].start..]);
    changed.extend_from_slice(&theirs[others[2].clone()]);
    std::fs::write(dir.join(CATALOG), &changed).unwrap();
    std::fs::remove_dir_all(&other).unwrap();
    assert_eq!(
        chained(&dir),
        [
            (STARTED, 1, 0),
            (STARTED, 2, 1),
            (STOPPED, 1, 1),
            (STOPPED, 2, 1),
            (STARTED, 3, 0),
        ]
    );

    for chained_now in [1, 0] {
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        assert_eq!(
            chain_unchained(&mut catalog, &mut journal).unwrap(),
            Repair {
                chained: chained_now,
                conflicting: 1,
                contradicted: vec![1],
            }
        );
        drop((catalog, journal));
        assert_eq!(
            chained(&dir),
            [
                (STARTED, 1, 0),
                (STARTED, 2, 1),
                (STOPPED, 1, 1),
                (STOPPED, 2, 1),
                (STARTED, 3, 1),
            ]
        );
    }
    let seals = catalog_seals(&dir);
    assert_eq!(seals[..before.len()], before[..]);
    assert_eq!(seals.len(), before.len() + 1);

    // A start reports it, each time, and chains the stop it settles for
    // recording 3.
    for _ in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.catalog_records_chained_at_start(), 0);
        assert_eq!(agent.catalog_records_in_conflict_at_start(), 1);
        assert_eq!(agent.recordings_in_conflict_at_start(), [1]);
        agent.shutdown().unwrap();
        assert_eq!(
            chained(&dir),
            [
                (STARTED, 1, 0),
                (STARTED, 2, 1),
                (STOPPED, 1, 1),
                (STOPPED, 2, 1),
                (STARTED, 3, 1),
                (STOPPED, 3, 1),
            ]
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A recording is named as contradicted whether or not any of its records
/// lacks a chain record. The stop of recording 2 is cut from a log the
/// journal chains whole: every record the log still holds is chained, so
/// nothing is left unchained or counted, and only the journal's record of
/// the stop tells. The repair names recording 2, with nothing to chain and
/// when it chains another recording's leftover in the same call. A start
/// reports it, settles the recording it finds open with a new stop, which
/// it chains as any record it writes, and the next start reports it again:
/// the journal still holds the stop that was cut.
#[test]
fn a_recording_with_a_record_gone_is_named_though_all_it_has_left_is_chained() {
    let dir = unchained_catalog("unchained-cut", false);
    {
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        assert_eq!(
            chain_unchained(&mut catalog, &mut journal).unwrap(),
            chained_only(4)
        );
    }
    let before = catalog_seals(&dir);
    let named = |chained: u64| Repair {
        chained,
        conflicting: 0,
        contradicted: vec![2],
    };
    let repair = || {
        let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
        let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
        chain_unchained(&mut catalog, &mut journal).unwrap()
    };

    // The log without its last record, the stop of recording 2.
    let whole = std::fs::read(dir.join(CATALOG)).unwrap();
    let own = record_ranges(&dir);
    let cut = whole[..own[3].start].to_vec();
    std::fs::write(dir.join(CATALOG), &cut).unwrap();
    assert_eq!(
        chained(&dir),
        [(STARTED, 1, 1), (STARTED, 2, 1), (STOPPED, 1, 1)]
    );
    for _ in 0..2 {
        assert_eq!(repair(), named(0));
        assert_eq!(catalog_seals(&dir), before);
    }

    // With the start of a recording 3 the journal knows nothing of.
    let other = unchained_catalog_on("unchained-cut-other", &[10, 10, 10], 0);
    let theirs = std::fs::read(other.join(CATALOG)).unwrap();
    let mut more = cut;
    more.extend_from_slice(&theirs[record_ranges(&other)[2].clone()]);
    std::fs::write(dir.join(CATALOG), &more).unwrap();
    std::fs::remove_dir_all(&other).unwrap();
    assert_eq!(repair(), named(1));
    assert_eq!(repair(), named(0));
    assert_eq!(
        chained(&dir),
        [
            (STARTED, 1, 1),
            (STARTED, 2, 1),
            (STOPPED, 1, 1),
            (STARTED, 3, 1),
        ]
    );

    for _ in 0..2 {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.catalog_records_chained_at_start(), 0);
        assert_eq!(agent.catalog_records_in_conflict_at_start(), 0);
        assert_eq!(agent.recordings_in_conflict_at_start(), [2]);
        agent.shutdown().unwrap();
        let mut now = chained(&dir);
        now.sort_unstable();
        assert_eq!(
            now,
            [
                (STARTED, 1, 1),
                (STARTED, 2, 1),
                (STARTED, 3, 1),
                (STOPPED, 1, 1),
                (STOPPED, 2, 1),
                (STOPPED, 3, 1),
            ]
        );
        // The four from before the cut, the start of recording 3, and
        // the two stops the first of these starts settled.
        let seals = catalog_seals(&dir);
        assert_eq!(seals[..before.len()], before[..]);
        assert_eq!(seals.len(), before.len() + 3);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Recording 0, the id watermark, is not held to its chain records: each
/// compaction replaces it. After a second compaction, with another
/// watermark, the journal chains a watermark the log no longer holds; the
/// repair chains the new one and finds nothing in conflict.
#[test]
fn a_second_compaction_chains_its_new_watermark() {
    let dir = unchained_catalog("unchained-watermarks", false);
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    catalog.compact().unwrap();
    drop(catalog);
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    assert_eq!(agent.catalog_records_chained_at_start(), 5);
    agent.shutdown().unwrap();
    let first: Vec<Digest> = catalog_records(&dir)
        .iter()
        .filter(|record| record.0 == NEXT_ID)
        .map(|record| record.3)
        .collect();

    // A third recording moves the watermark.
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    start_on(&mut catalog, 10);
    catalog.stop(3, 0, 0, StopReason::Empty, false).unwrap();
    catalog.compact().unwrap();
    drop(catalog);
    let second: Vec<Digest> = catalog_records(&dir)
        .iter()
        .filter(|record| record.0 == NEXT_ID)
        .map(|record| record.3)
        .collect();
    assert_eq!((first.len(), second.len()), (1, 1));
    assert_ne!(first, second);

    for chained_now in [3, 0] {
        let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
        assert_eq!(agent.catalog_records_chained_at_start(), chained_now);
        assert_eq!(agent.catalog_records_in_conflict_at_start(), 0);
        assert!(agent.recordings_in_conflict_at_start().is_empty());
        agent.shutdown().unwrap();
        assert_eq!(
            chained(&dir),
            [
                (NEXT_ID, 0, 1),
                (STARTED, 1, 1),
                (STOPPED, 1, 1),
                (STARTED, 2, 1),
                (STOPPED, 2, 1),
                (STARTED, 3, 1),
                (STOPPED, 3, 1),
            ]
        );
        // The five of the first start, then the new watermark and the
        // third recording's two.
        assert_eq!(catalog_seals(&dir).len(), 8);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The stated limit of the conflict report: a compaction writes every
/// record anew from what it decoded, so a `Started` in the older encoding,
/// without its mode, gets other bytes, and the journal then holds a chain
/// record of its recording that no log record matches. The start after
/// such a compaction reports that recording as a conflict and leaves its
/// new `Started` unchained, while it chains the new id watermark. Nothing
/// in the Archive compacts a catalog; whoever wires a compaction in meets
/// this test.
#[test]
fn a_compaction_over_an_older_encoding_reads_as_a_conflict() {
    let dir = unchained_catalog("unchained-older", false);
    // Recording 1's `Started` as written before the mode: without its
    // last payload byte, its length and CRC made anew.
    let path = dir.join(CATALOG);
    let log = std::fs::read(&path).unwrap();
    let records = catalog_records(&dir);
    let (at, end) = (
        usize::try_from(records[0].2).unwrap(),
        usize::try_from(records[1].2).unwrap(),
    );
    let mut older = log[at..end - 5].to_vec();
    let length = u16::from_le_bytes([older[2], older[3]]) - 1;
    older[2..4].copy_from_slice(&length.to_le_bytes());
    let crc = crate::crc32c::crc32c(&older).to_le_bytes();
    older.extend_from_slice(&crc);
    let mut rewritten = log[..at].to_vec();
    rewritten.extend_from_slice(&older);
    rewritten.extend_from_slice(&log[end..]);
    std::fs::write(&path, &rewritten).unwrap();
    assert_eq!(catalog_records(&dir)[0].3, digest(&older));

    // Chained as it is: nothing contradicts.
    let mut catalog = Catalog::open(StdDisk, &dir).unwrap().catalog;
    let mut journal = IntegrityJournal::open(StdDisk, &dir).unwrap().journal;
    assert_eq!(
        chain_unchained(&mut catalog, &mut journal).unwrap(),
        chained_only(4)
    );
    // The compaction writes the watermark, and recording 1's `Started` in
    // the current encoding.
    catalog.compact().unwrap();
    for chained_now in [1, 0] {
        assert_eq!(
            chain_unchained(&mut catalog, &mut journal).unwrap(),
            Repair {
                chained: chained_now,
                conflicting: 1,
                contradicted: vec![1],
            }
        );
    }
    drop((catalog, journal));
    assert_eq!(
        chained(&dir),
        [
            (NEXT_ID, 0, 1),
            (STARTED, 1, 0),
            (STOPPED, 1, 1),
            (STARTED, 2, 1),
            (STOPPED, 2, 1),
        ]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
