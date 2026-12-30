// SPDX-License-Identifier: Apache-2.0

//! The durable Raft log and its hard state over the standard disk, in a
//! temporary directory (C4; the crash cases wait for C2's simulated disk,
//! listed in the `log` module):
//!
//! - round trips, across a reopen and across segments;
//! - written and durable positions, before and after a sync;
//! - suffix truncation and re-append, refused out-of-order appends;
//! - the hard state's round trip, a torn or damaged record refused, a
//!   commit above the durable index refused, a failed flush poisoning;
//! - a frame that breaks the chain refused at recovery, a torn tail cut.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use karyos_archive::crc32c::crc32c;
use karyos_archive::disk::{Disk, StdDisk};
use karyos_archive::segment::{Geometry, SegmentStore, SyncPolicy};
use karyos_cluster::hard_state::{HARD_STATE_FILE, HARD_STATE_LEN, HardStateProblem};
use karyos_cluster::log::{FIRST_INDEX_FILE, FRAME_HEADER, LOG_RECORDING};
use karyos_cluster::mark::{MARK_FILE, MARK_LEN, SLOT_LEN, Slot, newest};
use karyos_cluster::service::SessionBounds;
use karyos_cluster::{ChainProblem, Corruption, DedupConfig, Entry, HardState, LogError, RaftLog};

/// A test's directory, removed when it ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("karyos-c4-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn geometry() -> Geometry {
    Geometry::with_default_length(65_536).unwrap()
}

/// One term per segment of 4 KiB: frames of a few KiB span segments.
fn small() -> Geometry {
    Geometry::new(4096, 4096).unwrap()
}

fn entry(index: u64, term: u64, payload: &[u8]) -> Entry {
    Entry {
        index,
        term,
        event_time: index * 1_000,
        payload: payload.to_vec(),
    }
}

fn entries(range: std::ops::Range<u64>, term: u64) -> Vec<Entry> {
    range
        .map(|index| entry(index, term, format!("command {index}").as_bytes()))
        .collect()
}

fn open<D: Disk + Clone>(disk: D, dir: &Path, geometry: Geometry) -> RaftLog<D> {
    let opened = RaftLog::open(disk, dir, geometry).unwrap();
    assert_eq!(opened.cut, None);
    opened.log
}

#[test]
fn entries_round_trip_across_a_reopen() {
    let dir = TempDir::new("round-trip");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    assert_eq!((log.first_index(), log.last_index()), (1, None));
    let mut written = entries(1..4, 1);
    written.extend(entries(4..6, 3));
    assert_eq!(log.append(&written).unwrap(), Some(5));
    assert_eq!(log.entries(1..6, u64::MAX).unwrap(), written);
    assert_eq!(log.entries(2..4, u64::MAX).unwrap(), written[1..3].to_vec());
    assert_eq!(
        (log.term(3), log.term(4), log.term(6), log.term(0)),
        (Some(1), Some(3), None, None)
    );
    log.sync().unwrap();
    drop(log);
    let mut log = open(StdDisk, &dir.0, geometry());
    assert_eq!(
        (log.first_index(), log.last_index(), log.durable_index()),
        (1, Some(5), Some(5))
    );
    assert_eq!(log.entries(1..6, u64::MAX).unwrap(), written);
}

#[test]
fn a_log_may_start_at_any_index() {
    let dir = TempDir::new("start");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 100).unwrap();
    assert_eq!(log.last_index(), None);
    assert!(matches!(
        log.append(&entries(1..2, 1)),
        Err(LogError::NotNext {
            expected: 100,
            got: 1
        })
    ));
    assert_eq!(log.append(&entries(100..103, 1)).unwrap(), Some(102));
    log.truncate_suffix(100).unwrap();
    drop(log);
    // Emptied, it keeps its first index.
    let log = open(StdDisk, &dir.0, geometry());
    assert_eq!((log.first_index(), log.last_index()), (100, None));
}

#[test]
fn entries_spanning_segments_round_trip_and_truncate() {
    let dir = TempDir::new("segments");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let big: Vec<Entry> = (1..8)
        .map(|index| entry(index, 1, &[index as u8; 3000]))
        .collect();
    log.append(&big).unwrap();
    log.sync().unwrap();
    assert_eq!(log.entries(1..8, u64::MAX).unwrap(), big);
    log.truncate_suffix(4).unwrap();
    assert_eq!(log.last_index(), Some(3));
    log.append(&[entry(4, 2, &[9; 3000])]).unwrap();
    log.sync().unwrap();
    drop(log);
    let mut log = open(StdDisk, &dir.0, small());
    let mut expected = big[..3].to_vec();
    expected.push(entry(4, 2, &[9; 3000]));
    assert_eq!(log.entries(1..5, u64::MAX).unwrap(), expected);
}

/// `append` advances only the written position, `sync` the durable one,
/// each exactly to the frames' end.
#[test]
fn written_and_durable_positions_are_separate() {
    let dir = TempDir::new("positions");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    let written = entries(1..4, 1);
    let bytes: u64 = written
        .iter()
        .map(|entry| (FRAME_HEADER + entry.payload.len()) as u64)
        .sum();
    log.append(&written).unwrap();
    assert_eq!((log.written(), log.durable()), (bytes, 0));
    assert_eq!((log.last_index(), log.durable_index()), (Some(3), None));
    assert_eq!(log.sync().unwrap(), Some(3));
    assert_eq!((log.written(), log.durable()), (bytes, bytes));
    assert_eq!(log.durable_index(), Some(3));
    log.append(&entries(4..5, 1)).unwrap();
    assert_eq!((log.last_index(), log.durable_index()), (Some(4), Some(3)));
}

#[test]
fn a_truncated_suffix_is_appended_again() {
    let dir = TempDir::new("truncate");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..6, 1)).unwrap();
    log.truncate_suffix(3).unwrap();
    assert_eq!((log.last_index(), log.term(3)), (Some(2), None));
    assert_eq!(log.durable_index(), Some(2), "what is kept is durable");
    assert!(matches!(
        log.append(&entries(5..6, 2)),
        Err(LogError::NotNext {
            expected: 3,
            got: 5
        })
    ));
    let rewritten = entries(3..5, 2);
    log.append(&rewritten).unwrap();
    log.sync().unwrap();
    assert!(matches!(
        log.truncate_suffix(9),
        Err(LogError::OutOfRange {
            index: 9,
            first: 1,
            last: Some(4)
        })
    ));
    assert!(matches!(
        log.truncate_suffix(0),
        Err(LogError::OutOfRange { index: 0, .. })
    ));
    // At last_index + 1: nothing to remove.
    log.truncate_suffix(5).unwrap();
    drop(log);
    let mut log = open(StdDisk, &dir.0, geometry());
    let mut expected = entries(1..3, 1);
    expected.extend(rewritten);
    assert_eq!(log.entries(1..10, u64::MAX).unwrap(), expected);
}

#[test]
fn out_of_order_appends_are_refused_before_anything_is_written() {
    let dir = TempDir::new("order");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 2)).unwrap();
    let written = log.written();
    // A gap after a valid entry: nothing of the batch is written.
    let mut batch = entries(3..4, 2);
    batch.extend(entries(5..6, 2));
    assert!(matches!(
        log.append(&batch),
        Err(LogError::NotNext {
            expected: 4,
            got: 5
        })
    ));
    assert!(matches!(
        log.append(&entries(3..4, 1)),
        Err(LogError::TermBack {
            index: 3,
            last: 2,
            got: 1
        })
    ));
    assert!(matches!(
        log.append(&entries(2..3, 2)),
        Err(LogError::NotNext {
            expected: 3,
            got: 2
        })
    ));
    assert_eq!((log.written(), log.last_index()), (written, Some(2)));
    // Nothing is committed: no purge.
    assert!(matches!(
        log.purge_prefix(2),
        Err(LogError::PurgeBeyondCommit {
            below: 2,
            commit: None
        })
    ));
}

#[test]
fn entries_stop_at_max_bytes_but_always_return_one() {
    let dir = TempDir::new("max-bytes");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    let written: Vec<Entry> = (1..5).map(|index| entry(index, 1, &[0; 100])).collect();
    log.append(&written).unwrap();
    // Each entry is 136 bytes encoded: 36 of header, 100 of payload.
    assert_eq!(written[0].encoded_len(), Some(136));
    assert_eq!(log.entries(1..5, 272).unwrap(), written[..2].to_vec());
    assert_eq!(log.entries(1..5, 271).unwrap(), written[..1].to_vec());
    assert_eq!(log.entries(1..5, 0).unwrap(), written[..1].to_vec());
    assert!(log.entries(5..9, u64::MAX).unwrap().is_empty());
    // Empty payloads count their header too.
    let empty: Vec<Entry> = (5..1005).map(|index| entry(index, 1, b"")).collect();
    log.append(&empty).unwrap();
    assert_eq!(log.entries(5..1005, 1).unwrap().len(), 1);
    assert_eq!(log.entries(5..1005, 360).unwrap().len(), 10);
}

/// A frame's span comes from the index, without a read: frames lie back
/// to back, so each spans exactly its header and payload, and an index the
/// log does not hold has none (karyos#899).
#[test]
fn frame_spans_tile_the_log() {
    let dir = TempDir::new("spans");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    let written = entries(1..6, 1);
    let _ = log.append(&written).unwrap();
    for entry in &written {
        assert_eq!(log.frame_span(entry.index), entry.encoded_len());
    }
    assert_eq!(log.frame_span(6), None);
    assert_eq!(log.frame_span(0), None);
}

#[test]
fn the_hard_state_round_trips() {
    let dir = TempDir::new("hard-state");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    assert_eq!(log.hard_state(), None);
    log.append(&entries(1..4, 1)).unwrap();
    log.sync().unwrap();
    let state = HardState {
        current_term: 7,
        voted_for: Some(3),
        commit: Some(2),
    };
    log.save_hard_state(state).unwrap();
    assert_eq!(log.hard_state(), Some(state));
    drop(log);
    let log = open(StdDisk, &dir.0, geometry());
    assert_eq!(log.hard_state(), Some(state));
    let none = HardState {
        current_term: 8,
        voted_for: None,
        commit: None,
    };
    assert_eq!(HardState::decode(&none.encode()), Ok(none));
}

/// A record the test writes torn, or damages, is refused at open, never
/// defaulted.
#[test]
fn a_torn_or_damaged_hard_state_is_refused() {
    let dir = TempDir::new("torn");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.save_hard_state(HardState {
        current_term: 4,
        voted_for: Some(1),
        commit: None,
    })
    .unwrap();
    drop(log);
    let path = dir.0.join(HARD_STATE_FILE);
    let whole = std::fs::read(&path).unwrap();
    std::fs::write(&path, &whole[..20]).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::HardState(HardStateProblem::Length(20)))
    ));
    let mut damaged = whole.clone();
    damaged[9] ^= 1;
    std::fs::write(&path, &damaged).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::HardState(HardStateProblem::Checksum))
    ));
    std::fs::write(&path, &whole).unwrap();
    assert!(RaftLog::open(StdDisk, &dir.0, geometry()).is_ok());
}

#[test]
fn a_commit_above_the_durable_index_is_refused() {
    let dir = TempDir::new("commit");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..4, 1)).unwrap();
    let state = HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(2),
    };
    assert!(matches!(
        log.save_hard_state(state),
        Err(LogError::CommitBeyondDurable {
            commit: 2,
            durable: None
        })
    ));
    assert_eq!(log.hard_state(), None, "nothing saved");
    log.sync().unwrap();
    log.save_hard_state(state).unwrap();
    assert!(matches!(
        log.save_hard_state(HardState {
            commit: Some(4),
            ..state
        }),
        Err(LogError::CommitBeyondDurable {
            commit: 4,
            durable: Some(3)
        })
    ));
    // A stored commit above the log found at open is refused too: the
    // record is replaced behind the log's back.
    drop(log);
    let higher = HardState {
        commit: Some(9),
        ..state
    };
    std::fs::write(dir.0.join(HARD_STATE_FILE), higher.encode()).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::CommitBeyondDurable {
            commit: 9,
            durable: Some(3)
        })
    ));
}

/// Committed entries are never removed: a truncation at or below the
/// stored commit is refused, with nothing changed.
#[test]
fn a_truncation_below_the_commit_is_refused() {
    let dir = TempDir::new("below-commit");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..6, 1)).unwrap();
    log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(3),
    })
    .unwrap();
    let written = log.written();
    for from in [1, 3] {
        assert!(matches!(
            log.truncate_suffix(from),
            Err(LogError::TruncateBelowCommit { from: f, commit: 3 }) if f == from
        ));
    }
    assert_eq!((log.last_index(), log.written()), (Some(5), written));
    log.truncate_suffix(4).unwrap();
    assert_eq!(log.last_index(), Some(3));
    assert_eq!(
        LogError::TruncateBelowCommit { from: 2, commit: 3 }.to_string(),
        "truncating from 2 would remove committed entries up to 3"
    );
}

/// The standard disk, whose syncs fail while `fail` is set, after
/// `skip` more syncs succeed.
#[derive(Debug, Clone, Default)]
struct FlakyDisk {
    fail: Arc<AtomicBool>,
    skip: Arc<AtomicU64>,
}

impl FlakyDisk {
    /// Fails every sync after the next `skip`.
    fn fail_after(&self, skip: u64) {
        self.skip.store(skip, Ordering::Relaxed);
        self.fail.store(true, Ordering::Relaxed);
    }

    fn check(&self) -> io::Result<()> {
        if self.fail.load(Ordering::Relaxed) {
            let skip = self.skip.load(Ordering::Relaxed);
            if skip > 0 {
                self.skip.store(skip - 1, Ordering::Relaxed);
                return Ok(());
            }
            return Err(io::Error::other("sync failed"));
        }
        Ok(())
    }
}

impl Disk for FlakyDisk {
    type File = std::fs::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.create(path)
    }

    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open_read(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        StdDisk.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        StdDisk.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        StdDisk.len(file)
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        StdDisk.set_len(file, len)
    }

    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        self.check()?;
        StdDisk.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        self.check()?;
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        StdDisk.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        StdDisk.rename(from, to)
    }
}

/// A failed flush of a hard-state save returns the error and poisons the
/// log: every later write is refused until it is reopened. A failed log
/// sync fails the store the same way.
#[test]
fn a_failed_flush_poisons_until_reopened() {
    let dir = TempDir::new("poison");
    let disk = FlakyDisk::default();
    let mut log = RaftLog::create(disk.clone(), &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 1)).unwrap();
    log.sync().unwrap();
    let state = HardState {
        current_term: 2,
        voted_for: Some(1),
        commit: Some(1),
    };
    disk.fail.store(true, Ordering::Relaxed);
    assert!(matches!(log.save_hard_state(state), Err(LogError::Io(_))));
    disk.fail.store(false, Ordering::Relaxed);
    assert!(matches!(
        log.save_hard_state(state),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(
        log.append(&entries(3..4, 1)),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(log.truncate_suffix(2), Err(LogError::Poisoned)));
    assert_eq!(log.hard_state(), None);
    drop(log);
    let mut log = open(disk.clone(), &dir.0, geometry());
    log.save_hard_state(state).unwrap();
    // A failed log sync poisons the same way.
    log.append(&entries(3..4, 1)).unwrap();
    disk.fail.store(true, Ordering::Relaxed);
    assert!(matches!(log.sync(), Err(LogError::Store(_))));
    disk.fail.store(false, Ordering::Relaxed);
    assert!(matches!(
        log.append(&entries(4..5, 1)),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(log.truncate_suffix(3), Err(LogError::Poisoned)));
    assert!(matches!(
        log.save_hard_state(state),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(log.sync(), Err(LogError::Poisoned)));
    drop(log);
    let mut log = open(disk.clone(), &dir.0, geometry());
    let next = log.next_index().unwrap();
    log.append(&entries(next..next + 1, 1)).unwrap();
    log.sync().unwrap();
}

/// Appends raw frames after the log's end through the segment store.
fn append_raw(dir: &Path, frames: &[Vec<u8>]) -> Vec<u64> {
    let mut store = SegmentStore::recover(
        StdDisk,
        dir,
        LOG_RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    let mut at = Vec::new();
    for frame in frames {
        let position = store.written();
        at.push(position);
        store.append(position, frame).unwrap();
    }
    store.sync().unwrap();
    at
}

fn three_entries(name: &str) -> TempDir {
    let dir = TempDir::new(name);
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..4, 2)).unwrap();
    log.sync().unwrap();
    dir
}

/// A frame in the middle of the chain with the wrong index is refused at
/// open, with its position: never cut silently.
#[test]
fn a_mid_chain_index_gap_is_refused() {
    let dir = three_entries("gap");
    let frames = [
        entry(5, 2, b"skips 4").frame().unwrap(),
        entry(6, 2, b"after").frame().unwrap(),
    ];
    let at = append_raw(&dir.0, &frames);
    match RaftLog::open(StdDisk, &dir.0, geometry()) {
        Err(LogError::Chain { position, problem }) => {
            assert_eq!(position, at[0]);
            assert_eq!(
                problem,
                ChainProblem::Index {
                    expected: 4,
                    got: 5
                }
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_mid_chain_term_going_back_is_refused() {
    let dir = three_entries("term-back");
    let frames = [
        entry(4, 1, b"older term").frame().unwrap(),
        entry(5, 2, b"after").frame().unwrap(),
    ];
    let at = append_raw(&dir.0, &frames);
    match RaftLog::open(StdDisk, &dir.0, geometry()) {
        Err(LogError::Chain { position, problem }) => {
            assert_eq!(position, at[0]);
            assert_eq!(problem, ChainProblem::TermBack { last: 2, got: 1 });
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_damaged_frame_is_refused() {
    let dir = three_entries("damaged");
    let mut frame = entry(4, 2, b"payload").frame().unwrap();
    let last = frame.len() - 1;
    frame[last] ^= 1;
    let at = append_raw(
        &dir.0,
        &[
            frame,
            b"not a frame at all, longer than a header....".to_vec(),
        ],
    );
    match RaftLog::open(StdDisk, &dir.0, geometry()) {
        Err(LogError::Chain { position, problem }) => {
            assert_eq!((position, problem), (at[0], ChainProblem::Checksum));
        }
        other => panic!("{other:?}"),
    }
}

/// The name of segment `base`'s index file.
fn index_file(dir: &Path, base: u64) -> PathBuf {
    dir.join(format!("{LOG_RECORDING:016x}-{base:016x}.idx"))
}

fn data_file(dir: &Path, base: u64) -> PathBuf {
    dir.join(format!("{LOG_RECORDING:016x}-{base:016x}.seg"))
}

/// Two 3000-byte entries over 4 KiB segments: the second spans the
/// segment at 4096, its second chunk the last A2 write. Returns the
/// second's start.
fn spanning(name: &str) -> (TempDir, u64) {
    let dir = TempDir::new(name);
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    log.append(&[entry(1, 1, &[1; 3000])]).unwrap();
    log.sync().unwrap();
    let second = log.written();
    // Never synced: a crash may tear it.
    log.append(&[entry(2, 1, &[2; 3000])]).unwrap();
    (dir, second)
}

/// Tears the last A2 write, as a crash inside it does: the second chunk
/// of the spanning entry keeps only its first 500 bytes.
fn tear_last_write(dir: &Path) {
    let data = std::fs::OpenOptions::new()
        .write(true)
        .open(data_file(dir, 4096))
        .unwrap();
    data.set_len(500).unwrap();
}

/// The real torn tail: a crash inside the last A2 write, the second chunk
/// of an entry spanning two segments. A2 cuts the torn write, and the log
/// cuts the entry whose first chunk is left, at its start; the entries
/// before it are kept.
#[test]
fn a_torn_tail_is_cut() {
    let (dir, second) = spanning("tail");
    tear_last_write(&dir.0);
    let opened = RaftLog::open(StdDisk, &dir.0, small()).unwrap();
    assert_eq!(opened.cut, Some(second));
    let mut log = opened.log;
    assert_eq!((log.last_index(), log.written()), (Some(1), second));
    log.append(&[entry(2, 2, b"again")]).unwrap();
}

/// A torn tail holding a committed entry is refused before anything is
/// removed: once the stored commit is gone, the same files open and cut.
#[test]
fn a_torn_tail_below_the_commit_is_refused() {
    let (dir, second) = spanning("tail-commit");
    tear_last_write(&dir.0);
    let committed = HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(2),
    };
    std::fs::write(dir.0.join(HARD_STATE_FILE), committed.encode()).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, small()),
        Err(LogError::TornBelowCommit {
            index: 2,
            commit: 2
        })
    ));
    std::fs::remove_file(dir.0.join(HARD_STATE_FILE)).unwrap();
    let opened = RaftLog::open(StdDisk, &dir.0, small()).unwrap();
    assert_eq!(opened.cut, Some(second));
}

/// A complete write whose frame claims a length past the end, followed by
/// valid frames, is not a torn tail: Chain, with nothing removed.
#[test]
fn a_length_past_the_end_mid_chain_is_refused() {
    let dir = three_entries("past-end");
    let mut bad = entry(4, 2, b"payload").frame().unwrap();
    bad[4..8].copy_from_slice(&10_000u32.to_le_bytes());
    let frames = [bad, entry(5, 2, b"e").frame().unwrap()];
    let at = append_raw(&dir.0, &frames);
    let written = std::fs::metadata(data_file(&dir.0, 0)).unwrap().len();
    for _ in 0..2 {
        match RaftLog::open(StdDisk, &dir.0, geometry()) {
            Err(LogError::Chain { position, problem }) => {
                assert_eq!((position, problem), (at[0], ChainProblem::PastEnd));
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        std::fs::metadata(data_file(&dir.0, 0)).unwrap().len(),
        written
    );
}

/// A bit flip in a middle segment of a synced log: A2's recovery cuts
/// there, below the watermark: Corruption.
#[test]
fn a_flip_in_a_middle_segment_is_corruption() {
    let dir = TempDir::new("flip-middle");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let batch: Vec<Entry> = (1..=8)
        .map(|index| entry(index, 1, &[index as u8; 2012]))
        .collect();
    log.append(&batch).unwrap();
    log.sync().unwrap();
    drop(log);
    let segment = data_file(&dir.0, 4096);
    let mut bytes = std::fs::read(&segment).unwrap();
    bytes[100] ^= 1;
    std::fs::write(&segment, &bytes).unwrap();
    let before = listing(&dir.0);
    for _ in 0..2 {
        match RaftLog::open(StdDisk, &dir.0, small()) {
            Err(LogError::Corruption(corruption)) => assert_eq!(
                corruption,
                Corruption::BelowMark {
                    last: Some(2),
                    mark: 8
                }
            ),
            other => panic!("{other:?}"),
        }
    }
    // Refused before anything was cut: every file as it was.
    assert_eq!(listing(&dir.0), before);
}

/// Every file of `dir`, sorted, with its length.
fn listing(dir: &Path) -> Vec<(String, u64)> {
    let mut files: Vec<(String, u64)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().into_string().unwrap(),
                entry.metadata().unwrap().len(),
            )
        })
        .collect();
    files.sort();
    files
}

/// A flip inside one segment of a synced log: below the watermark too.
#[test]
fn a_flip_mid_segment_is_corruption() {
    let dir = TempDir::new("flip-mid");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..6, 1)).unwrap();
    log.sync().unwrap();
    let second = log.entries(1..2, u64::MAX).unwrap()[0]
        .encoded_len()
        .unwrap();
    drop(log);
    let segment = data_file(&dir.0, 0);
    let mut bytes = std::fs::read(&segment).unwrap();
    bytes[usize::try_from(second).unwrap() + FRAME_HEADER] ^= 1;
    std::fs::write(&segment, &bytes).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::Corruption(Corruption::BelowMark {
            last: Some(1),
            mark: 5
        }))
    ));
}

/// A lost middle segment: A2 recovers up to it, below the watermark.
#[test]
fn a_lost_segment_is_corruption() {
    let dir = TempDir::new("lost-segment");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let batch: Vec<Entry> = (1..=8)
        .map(|index| entry(index, 1, &[index as u8; 2012]))
        .collect();
    log.append(&batch).unwrap();
    log.sync().unwrap();
    drop(log);
    std::fs::remove_file(data_file(&dir.0, 4096)).unwrap();
    std::fs::remove_file(index_file(&dir.0, 4096)).unwrap();
    match RaftLog::open(StdDisk, &dir.0, small()) {
        Err(LogError::Corruption(corruption)) => assert_eq!(
            corruption,
            Corruption::BelowMark {
                last: Some(2),
                mark: 8
            }
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_foreign_frame_mid_chain_is_refused() {
    let dir = three_entries("foreign");
    let mut foreign = entry(4, 2, b"payload").frame().unwrap();
    foreign[..4].copy_from_slice(b"XXXX");
    let at = append_raw(&dir.0, &[foreign, entry(5, 2, b"e").frame().unwrap()]);
    match RaftLog::open(StdDisk, &dir.0, geometry()) {
        Err(LogError::Chain { position, problem }) => {
            assert_eq!((position, problem), (at[0], ChainProblem::Foreign));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_damaged_first_index_file_is_refused() {
    let dir = three_entries("first-index");
    let path = dir.0.join(FIRST_INDEX_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::FirstIndex)
    ));
    std::fs::write(&path, vec![0u8; 4096]).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::FirstIndex)
    ));
}

/// A record whose CRC holds but whose flags, unset values or reserved
/// bytes are not as written: Malformed.
#[test]
fn malformed_hard_state_flags_are_refused() {
    let state = HardState {
        current_term: 3,
        voted_for: None,
        commit: None,
    };
    let sealed = |mut bytes: [u8; HARD_STATE_LEN]| {
        let crc = crc32c(&bytes[..40]);
        bytes[40..].copy_from_slice(&crc.to_le_bytes());
        bytes
    };
    let mut flag = state.encode();
    flag[16] = 2;
    let mut unset = state.encode();
    unset[17] = 5;
    let mut reserved = state.encode();
    reserved[35] = 1;
    for bytes in [flag, unset, reserved] {
        assert_eq!(
            HardState::decode(&sealed(bytes)),
            Err(HardStateProblem::Malformed)
        );
    }
    let mut foreign = state.encode();
    foreign[0] = b'X';
    assert_eq!(
        HardState::decode(&sealed(foreign)),
        Err(HardStateProblem::Foreign)
    );
    // Too long a file is refused by its length, unread.
    let dir = three_entries("long-hard-state");
    std::fs::write(dir.0.join(HARD_STATE_FILE), vec![0u8; 1 << 20]).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::HardState(HardStateProblem::Length(1_048_576)))
    ));
}

/// Logs from index 0 and from 1: empty, appended, emptied by a
/// truncation, and reopened at each step.
#[test]
fn logs_start_at_zero_or_one() {
    for first in [0u64, 1] {
        let dir = TempDir::new(&format!("first-{first}"));
        let log = RaftLog::create(StdDisk, &dir.0, geometry(), first).unwrap();
        assert_eq!(
            (log.last_index(), log.next_index(), log.term(first)),
            (None, Some(first), None)
        );
        drop(log);
        let mut log = open(StdDisk, &dir.0, geometry());
        assert_eq!(log.last_index(), None);
        assert!(matches!(
            log.append(&entries(first + 1..first + 2, 1)),
            Err(LogError::NotNext { expected, got }) if expected == first && got == first + 1
        ));
        assert_eq!(
            log.append(&entries(first..first + 3, 1)).unwrap(),
            Some(first + 2)
        );
        assert!(matches!(
            log.append(&entries(first..first + 1, 1)),
            Err(LogError::NotNext { expected, .. }) if expected == first + 3
        ));
        assert_eq!(log.sync().unwrap(), Some(first + 2));
        assert_eq!((log.term(first), log.term(first + 3)), (Some(1), None));
        drop(log);
        let mut log = open(StdDisk, &dir.0, geometry());
        assert_eq!(
            log.entries(first..first + 3, u64::MAX).unwrap(),
            entries(first..first + 3, 1)
        );
        log.truncate_suffix(first).unwrap();
        assert_eq!((log.last_index(), log.durable_index()), (None, None));
        drop(log);
        let mut log = open(StdDisk, &dir.0, geometry());
        assert_eq!((log.first_index(), log.last_index()), (first, None));
        assert_eq!(
            log.append(&entries(first..first + 1, 2)).unwrap(),
            Some(first)
        );
    }
}

#[test]
fn the_stored_commit_only_moves_forward() {
    let dir = three_entries("commit-forward");
    let mut log = open(StdDisk, &dir.0, geometry());
    let state = HardState {
        current_term: 2,
        voted_for: Some(1),
        commit: Some(2),
    };
    log.save_hard_state(state).unwrap();
    assert!(matches!(
        log.save_hard_state(HardState {
            commit: Some(1),
            ..state
        }),
        Err(LogError::CommitBack {
            stored: 2,
            got: Some(1)
        })
    ));
    assert!(matches!(
        log.save_hard_state(HardState {
            commit: None,
            ..state
        }),
        Err(LogError::CommitBack {
            stored: 2,
            got: None
        })
    ));
    assert_eq!(log.hard_state(), Some(state));
    // A new vote carries the stored commit.
    log.save_hard_state(HardState {
        current_term: 3,
        voted_for: Some(2),
        commit: Some(2),
    })
    .unwrap();
    log.save_hard_state(HardState {
        commit: Some(3),
        ..state
    })
    .unwrap();
}

/// A sync that fails inside an append's segment roll poisons the log; the
/// index keeps what A2 still holds, and reads still work.
#[test]
fn a_failed_roll_sync_poisons() {
    let dir = TempDir::new("roll-sync");
    let disk = FlakyDisk::default();
    let mut log = RaftLog::create(disk.clone(), &dir.0, small(), 1).unwrap();
    log.append(&[entry(1, 1, &[1; 3000])]).unwrap();
    disk.fail_after(0);
    assert!(matches!(
        log.append(&[entry(2, 1, &[2; 3000])]),
        Err(LogError::Store(_))
    ));
    disk.fail.store(false, Ordering::Relaxed);
    assert!(matches!(
        log.append(&[entry(2, 1, b"x")]),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(log.sync(), Err(LogError::Poisoned)));
    assert!(matches!(
        log.save_hard_state(HardState::default()),
        Err(LogError::Poisoned)
    ));
    assert_eq!((log.last_index(), log.term(1)), (Some(1), Some(1)));
    assert_eq!(log.entries(1..3, u64::MAX).unwrap().len(), 1);
}

/// A sync that fails inside a truncation poisons the log, and the index
/// agrees with what A2 holds.
#[test]
fn a_failed_truncation_poisons() {
    let dir = TempDir::new("truncate-sync");
    let disk = FlakyDisk::default();
    let mut log = RaftLog::create(disk.clone(), &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..4, 1)).unwrap();
    log.sync().unwrap();
    disk.fail_after(1);
    assert!(matches!(log.truncate_suffix(2), Err(LogError::Store(_))));
    disk.fail.store(false, Ordering::Relaxed);
    assert!(matches!(
        log.append(&entries(2..3, 2)),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(log.truncate_suffix(2), Err(LogError::Poisoned)));
    let held = log.entries(1..4, u64::MAX).unwrap();
    assert_eq!(held.len() as u64, log.last_index().unwrap());
    let end: u64 = held.iter().filter_map(Entry::encoded_len).sum();
    assert!(end <= log.written(), "{end} {}", log.written());
}

/// A creation stopped after its first-index file opens as an empty log,
/// and can also be created again.
#[test]
fn a_creation_cut_short_is_finished() {
    let dir = TempDir::new("create-cut");
    let log = RaftLog::create(StdDisk, &dir.0, geometry(), 5).unwrap();
    drop(log);
    for name in std::fs::read_dir(&dir.0).unwrap() {
        let name = name.unwrap().path();
        if name
            .extension()
            .is_some_and(|ext| ext == "seg" || ext == "idx")
        {
            std::fs::remove_file(name).unwrap();
        }
    }
    let mut log = open(StdDisk, &dir.0, geometry());
    assert_eq!((log.first_index(), log.last_index()), (5, None));
    assert_eq!(log.append(&entries(5..6, 1)).unwrap(), Some(5));
    drop(log);
    // A log there: create refuses and changes nothing.
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 9),
        Err(LogError::Exists)
    ));
    assert_eq!(open(StdDisk, &dir.0, geometry()).first_index(), 5);
}

/// A damaged index header of a middle segment: A2 refuses it, and so does
/// the log, naming the segment.
#[test]
fn a_damaged_segment_header_is_corruption() {
    let dir = TempDir::new("bad-header");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let batch: Vec<Entry> = (1..=8)
        .map(|index| entry(index, 1, &[index as u8; 2012]))
        .collect();
    log.append(&batch).unwrap();
    log.sync().unwrap();
    drop(log);
    let index = index_file(&dir.0, 4096);
    let mut bytes = std::fs::read(&index).unwrap();
    bytes[10] ^= 1;
    std::fs::write(&index, &bytes).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, small()),
        Err(LogError::Corruption(Corruption::Segment { base: 4096 }))
    ));
}

/// Each sync records its durable index in the watermark, alternating
/// slots; a torn newest slot falls back to the older one, which is still
/// safe.
#[test]
fn the_watermark_follows_syncs_and_survives_a_torn_slot() {
    let dir = TempDir::new("mark");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    assert_eq!(log.mark(), None);
    log.append(&entries(1..3, 1)).unwrap();
    assert_eq!(log.mark(), None, "an append records nothing");
    log.sync().unwrap();
    assert_eq!(log.mark(), Some(2));
    log.append(&entries(3..5, 1)).unwrap();
    log.sync().unwrap();
    assert_eq!(log.mark(), Some(4));
    drop(log);
    let path = dir.0.join(MARK_FILE);
    let bytes = std::fs::read(&path).unwrap();
    let (newest, slot) = newest(&bytes).unwrap();
    assert_eq!(slot.durable, Some(4));
    // Tear the newest slot: the older one, 2, is the mark.
    let mut torn = bytes.clone();
    torn[newest * SLOT_LEN + 5] ^= 1;
    std::fs::write(&path, &torn).unwrap();
    let log = open(StdDisk, &dir.0, geometry());
    // Reopened, the mark follows the recovered log.
    assert_eq!((log.last_index(), log.mark()), (Some(4), Some(4)));
}

/// With no valid slot beside a first-index file, the watermark is
/// damaged: open refuses, so corruption detection is never switched off.
#[test]
fn no_valid_watermark_slot_is_refused() {
    let dir = three_entries("no-mark");
    std::fs::write(dir.0.join(MARK_FILE), [0xA5u8; MARK_LEN]).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::Mark)
    ));
    std::fs::remove_file(dir.0.join(MARK_FILE)).unwrap();
    assert!(matches!(
        RaftLog::open(StdDisk, &dir.0, geometry()),
        Err(LogError::Mark)
    ));
}

/// A segment roll syncs A2 ahead of the mark: the durable index reported
/// stays at the mark until a sync records it.
#[test]
fn the_durable_index_never_passes_the_watermark() {
    let dir = TempDir::new("mark-cap");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    log.append(&[entry(1, 1, &[0; 3000])]).unwrap();
    assert_eq!(log.sync().unwrap(), Some(1));
    let synced = log.durable();
    let batch: Vec<Entry> = (2..=5).map(|index| entry(index, 1, &[0; 3000])).collect();
    log.append(&batch).unwrap();
    assert!(
        log.durable() > synced,
        "the rolls synced A2's finished segments"
    );
    assert_eq!(log.durable_index(), Some(1));
    assert_eq!(log.sync().unwrap(), Some(5));
}

/// A truncation brings the mark down to what it keeps, and a reopen finds
/// it there.
#[test]
fn a_truncation_lowers_the_watermark() {
    let dir = TempDir::new("mark-truncate");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..6, 1)).unwrap();
    log.sync().unwrap();
    log.truncate_suffix(3).unwrap();
    assert_eq!(log.mark(), Some(2));
    log.truncate_suffix(1).unwrap();
    assert_eq!((log.mark(), log.durable_index()), (None, None));
    drop(log);
    let log = open(StdDisk, &dir.0, geometry());
    assert_eq!((log.last_index(), log.mark()), (None, None));
}

#[test]
fn watermark_slots_round_trip_and_refuse_damage() {
    for durable in [None, Some(0), Some(u64::MAX)] {
        let slot = Slot {
            sequence: 9,
            durable,
        };
        assert_eq!(Slot::decode(&slot.encode()), Some(slot));
    }
    let mut flag = Slot {
        sequence: 1,
        durable: None,
    }
    .encode();
    flag[12] = 2;
    let crc = crc32c(&flag[..28]);
    flag[28..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(Slot::decode(&flag), None);
    // Two valid slots: the higher sequence wins, whichever slot it is in.
    let older = Slot {
        sequence: 3,
        durable: Some(1),
    };
    let newer = Slot {
        sequence: 4,
        durable: Some(2),
    };
    let both = [newer.encode(), older.encode()].concat();
    assert_eq!(newest(&both), Some((0, newer)));
    assert_eq!(newest(&[0u8; MARK_LEN]), None);
}

/// A disk that panics on any change: a refused open must write nothing.
#[derive(Debug, Clone, Copy, Default)]
struct NoWrite;

impl Disk for NoWrite {
    type File = std::fs::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        panic!("create {path:?} during a refused open")
    }

    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        StdDisk.open_read(path)
    }

    fn write_at(&mut self, _: &Self::File, offset: u64, _: &[u8]) -> io::Result<()> {
        panic!("write_at {offset} during a refused open")
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        StdDisk.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        StdDisk.len(file)
    }

    fn set_len(&mut self, _: &Self::File, len: u64) -> io::Result<()> {
        panic!("set_len {len} during a refused open")
    }

    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        StdDisk.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        StdDisk.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        StdDisk.list(dir)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        panic!("remove {path:?} during a refused open")
    }

    fn rename(&mut self, from: &Path, _: &Path) -> io::Result<()> {
        panic!("rename {from:?} during a refused open")
    }
}

/// An empty log that voted, whose only segment's index header was torn
/// in its creation: the open takes A2's creation-cut-short path, and keeps
/// the stored term and vote, so no second vote in that term is possible.
#[test]
fn a_creation_cut_short_keeps_the_term_and_vote() {
    let dir = TempDir::new("kept-none-vote");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    let vote = HardState {
        current_term: 5,
        voted_for: Some(2),
        commit: None,
    };
    log.save_hard_state(vote).unwrap();
    drop(log);
    std::fs::write(index_file(&dir.0, 0), [0u8; 48]).unwrap();
    let opened = RaftLog::open(StdDisk, &dir.0, geometry()).unwrap();
    assert_eq!(opened.log.hard_state(), Some(vote));
    assert_eq!(opened.log.last_index(), None);
    drop(opened);
    // A stored commit there is above the (empty) log: refused, unwritten.
    std::fs::write(index_file(&dir.0, 0), [0u8; 48]).unwrap();
    let committed = HardState {
        commit: Some(1),
        ..vote
    };
    std::fs::write(dir.0.join(HARD_STATE_FILE), committed.encode()).unwrap();
    let before = listing(&dir.0);
    assert!(matches!(
        RaftLog::open(NoWrite, &dir.0, geometry()),
        Err(LogError::CommitBeyondDurable {
            commit: 1,
            durable: None
        })
    ));
    assert_eq!(listing(&dir.0), before);
}

/// A sync whose A2 part fails never advances the watermark, in memory or
/// on disk, and poisons the log.
#[test]
fn a_failed_store_sync_leaves_the_watermark() {
    for skip in 0..2 {
        let dir = TempDir::new(&format!("mark-a2-fail-{skip}"));
        let disk = FlakyDisk::default();
        let mut log = RaftLog::create(disk.clone(), &dir.0, geometry(), 1).unwrap();
        log.append(&entries(1..3, 1)).unwrap();
        log.sync().unwrap();
        log.append(&entries(3..5, 1)).unwrap();
        // The first `skip` syncs succeed, then A2's data or index sync
        // fails.
        disk.fail_after(skip);
        let result = log.sync();
        disk.fail.store(false, Ordering::Relaxed);
        assert!(matches!(result, Err(LogError::Store(_))), "{result:?}");
        assert_eq!(log.mark(), Some(2), "skip {skip}: in memory");
        let (_, slot) = newest(&std::fs::read(dir.0.join(MARK_FILE)).unwrap()).unwrap();
        assert_eq!(slot.durable, Some(2), "skip {skip}: on disk");
        assert!(matches!(
            log.append(&entries(5..6, 1)),
            Err(LogError::Poisoned)
        ));
    }
}

/// A failed sync of the watermark itself, in a sync or in a truncation's
/// lowering, poisons the log; the truncation cuts nothing.
#[test]
fn a_failed_watermark_sync_poisons() {
    let dir = TempDir::new("mark-fail");
    let disk = FlakyDisk::default();
    let mut log = RaftLog::create(disk.clone(), &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..2, 1)).unwrap();
    // A2's data and index syncs pass; the mark's fails.
    disk.fail_after(2);
    let result = log.sync();
    disk.fail.store(false, Ordering::Relaxed);
    assert!(matches!(result, Err(LogError::Io(_))), "{result:?}");
    assert!(matches!(
        log.append(&entries(2..3, 1)),
        Err(LogError::Poisoned)
    ));
    assert!(matches!(log.sync(), Err(LogError::Poisoned)));
    let dir = TempDir::new("mark-fail-truncate");
    let disk = FlakyDisk::default();
    let mut log = RaftLog::create(disk.clone(), &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 1)).unwrap();
    log.sync().unwrap();
    disk.fail_after(0);
    let result = log.truncate_suffix(2);
    disk.fail.store(false, Ordering::Relaxed);
    assert!(matches!(result, Err(LogError::Io(_))), "{result:?}");
    assert!(matches!(
        log.append(&entries(3..4, 1)),
        Err(LogError::Poisoned)
    ));
    assert_eq!(log.last_index(), Some(2), "nothing cut");
}

/// A newest slot torn in its index field fails its CRC: the older slot is
/// the mark, and the open is accepted instead of refused below a bogus
/// mark of 4 + 2^56.
#[test]
fn a_torn_newest_slot_falls_back_to_the_older() {
    let dir = TempDir::new("slot-fallback");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 1)).unwrap();
    log.sync().unwrap();
    log.append(&entries(3..5, 1)).unwrap();
    log.sync().unwrap();
    drop(log);
    let path = dir.0.join(MARK_FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let (at, slot) = newest(&bytes).unwrap();
    assert_eq!(slot.durable, Some(4));
    bytes[at * SLOT_LEN + 20] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(newest(&bytes).unwrap().1.durable, Some(2));
    let opened = RaftLog::open(StdDisk, &dir.0, geometry()).unwrap();
    assert_eq!(opened.log.last_index(), Some(4));
}

/// `create` over what is left of a log (its store lost, its first index,
/// watermark and hard state kept) is refused with nothing changed: the
/// loss stays for `open` to refuse.
#[test]
fn create_over_a_lost_store_is_refused() {
    let dir = TempDir::new("recreate");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 5)).unwrap();
    log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 5,
        voted_for: Some(2),
        commit: Some(1),
    })
    .unwrap();
    drop(log);
    for name in std::fs::read_dir(&dir.0).unwrap() {
        let path = name.unwrap().path();
        if path
            .extension()
            .is_some_and(|ext| ext == "seg" || ext == "idx")
        {
            std::fs::remove_file(path).unwrap();
        }
    }
    let before = listing(&dir.0);
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 1),
        Err(LogError::Exists)
    ));
    assert_eq!(listing(&dir.0), before);
    assert!(matches!(
        RaftLog::open(NoWrite, &dir.0, geometry()),
        Err(LogError::Corruption(Corruption::BelowMark {
            last: None,
            mark: 2
        }))
    ));
    // Only a mark left (a creation stopped before its first-index file):
    // create may run again.
    let dir = TempDir::new("recreate-mark");
    drop(RaftLog::create(StdDisk, &dir.0, geometry(), 7).unwrap());
    for (name, _) in listing(&dir.0) {
        if name != MARK_FILE {
            std::fs::remove_file(dir.0.join(name)).unwrap();
        }
    }
    assert_eq!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 7)
            .unwrap()
            .first_index(),
        7
    );
}

/// A log that voted (term 5, vote 2) and holds nothing reported durable.
fn voted(name: &str) -> TempDir {
    let dir = TempDir::new(name);
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.save_hard_state(HardState {
        current_term: 5,
        voted_for: Some(2),
        commit: None,
    })
    .unwrap();
    drop(log);
    dir
}

/// `create` refuses on each kind of leftover alone, beside an unset mark so
/// that nothing else tells, changing nothing: the hard state alone, the
/// store alone, the first index alone.
#[test]
fn create_refuses_on_each_leftover_alone() {
    // The hard state (and the mark) alone.
    let dir = voted("hard-state-alone");
    for (name, _) in listing(&dir.0) {
        if name != MARK_FILE && name != HARD_STATE_FILE {
            std::fs::remove_file(dir.0.join(name)).unwrap();
        }
    }
    let before = listing(&dir.0);
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 1),
        Err(LogError::Exists)
    ));
    assert_eq!(listing(&dir.0), before);
    // The store alone: its first index lost, no hard state, the mark
    // unset (nothing synced), so only the store tells.
    let dir = TempDir::new("store-alone");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..2, 5)).unwrap();
    drop(log);
    std::fs::remove_file(dir.0.join(FIRST_INDEX_FILE)).unwrap();
    let mark = std::fs::read(dir.0.join(MARK_FILE)).unwrap();
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 1),
        Err(LogError::Exists)
    ));
    assert_eq!(std::fs::read(dir.0.join(MARK_FILE)).unwrap(), mark);
    // The first index alone (with an unset mark): the store lost, no
    // hard state.
    let dir = TempDir::new("first-alone");
    drop(RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap());
    std::fs::remove_file(index_file(&dir.0, 0)).unwrap();
    std::fs::remove_file(data_file(&dir.0, 0)).unwrap();
    let mark = std::fs::read(dir.0.join(MARK_FILE)).unwrap();
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 1),
        Err(LogError::Exists)
    ));
    assert_eq!(std::fs::read(dir.0.join(MARK_FILE)).unwrap(), mark);
}

/// A lone watermark that says entries were durable is a log's evidence:
/// `create` refuses it and leaves it as it was. Only the unset mark a
/// creation cut short leaves (sequence 1) may be created over.
#[test]
fn create_refuses_over_a_lone_set_watermark() {
    let dir = TempDir::new("lone-mark");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 5)).unwrap();
    log.sync().unwrap();
    drop(log);
    for (name, _) in listing(&dir.0) {
        if name != MARK_FILE {
            std::fs::remove_file(dir.0.join(name)).unwrap();
        }
    }
    let mark = std::fs::read(dir.0.join(MARK_FILE)).unwrap();
    assert_eq!(
        newest(&mark).unwrap().1,
        Slot {
            sequence: 2,
            durable: Some(2)
        }
    );
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 1),
        Err(LogError::Exists)
    ));
    assert_eq!(std::fs::read(dir.0.join(MARK_FILE)).unwrap(), mark);
    // An unset mark at a later sequence is no creation cut short either.
    let unset_later = [
        Slot {
            sequence: 3,
            durable: None,
        }
        .encode(),
        [0u8; SLOT_LEN],
    ]
    .concat();
    std::fs::write(dir.0.join(MARK_FILE), &unset_later).unwrap();
    assert!(matches!(
        RaftLog::create(StdDisk, &dir.0, geometry(), 1),
        Err(LogError::Exists)
    ));
}

/// A watermark sequence at `u64::MAX`: the next mark cannot be numbered,
/// and that poisons the log.
#[test]
fn a_watermark_sequence_overflow_poisons() {
    let dir = TempDir::new("mark-sequence-max");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..2, 5)).unwrap();
    log.sync().unwrap();
    drop(log);
    let at_max = [
        Slot {
            sequence: u64::MAX,
            durable: Some(1),
        }
        .encode(),
        [0u8; SLOT_LEN],
    ]
    .concat();
    std::fs::write(dir.0.join(MARK_FILE), at_max).unwrap();
    let mut log = open(StdDisk, &dir.0, geometry());
    log.append(&entries(2..3, 5)).unwrap();
    assert!(matches!(log.sync(), Err(LogError::Poisoned)));
    assert!(matches!(
        log.append(&entries(3..4, 5)),
        Err(LogError::Poisoned)
    ));
}

/// `Store` and `Io` are transparent: their message is the cause's, once,
/// and the chain does not repeat it.
#[test]
fn store_and_io_errors_are_transparent() {
    use std::error::Error;

    let io = LogError::from(io::Error::other("boom"));
    assert_eq!(io.to_string(), "boom");
    let mut chain = vec![io.to_string()];
    let mut source = io.source();
    while let Some(error) = source {
        chain.push(error.to_string());
        source = error.source();
    }
    assert_eq!(chain.iter().filter(|line| line.contains("boom")).count(), 1);
    let store = LogError::from(karyos_archive::segment::SegmentError::Failed);
    assert_eq!(
        store.to_string(),
        karyos_archive::segment::SegmentError::Failed.to_string()
    );
    assert!(LogError::Exists.source().is_none());
}

// Prefix purge (C8b).

/// The log knows its first entry with session bounds: from an append, after
/// a truncation and after a reopen.
#[test]
fn a_log_knows_its_first_session_bounds() {
    let dir = TempDir::new("bounds");
    let bounds = SessionBounds::new(DedupConfig::default()).to_vec().unwrap();
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    log.append(&entries(1..3, 1)).unwrap();
    assert_eq!(log.first_bounds(), None);
    log.append(&[
        entry(3, 1, &bounds),
        entry(4, 1, b"x"),
        entry(5, 1, &bounds),
    ])
    .unwrap();
    assert_eq!(log.first_bounds(), Some(3));
    log.truncate_suffix(4).unwrap();
    assert_eq!(log.first_bounds(), Some(3));
    log.sync().unwrap();
    drop(log);
    let mut log = open(StdDisk, &dir.0, geometry());
    assert_eq!(log.first_bounds(), Some(3));
    log.truncate_suffix(3).unwrap();
    assert_eq!(log.first_bounds(), None);
    log.append(&[entry(3, 2, b"x"), entry(4, 2, &bounds)])
        .unwrap();
    assert_eq!(log.first_bounds(), Some(4));
}

/// A log of 40 entries of 300 bytes at 4 KiB segments, synced and
/// committed through `commit`.
fn purge_log(dir: &Path, commit: u64) -> RaftLog<StdDisk> {
    let mut log = RaftLog::create(StdDisk, dir, small(), 1).unwrap();
    let batch: Vec<Entry> = (1..=40).map(|index| entry(index, 1, &[7; 300])).collect();
    let _ = log.append(&batch).unwrap();
    let _ = log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(commit),
    })
    .unwrap();
    log
}

#[test]
fn a_purge_removes_whole_segments_below_the_kept_entries() {
    let dir = TempDir::new("purge");
    let mut log = purge_log(&dir.0, 40);
    let first = log.purge_prefix(30).unwrap();
    assert_eq!(first, 30);
    assert_eq!(log.first_index(), first);
    assert_eq!(log.last_index(), Some(40));
    assert!(log.term(first - 1).is_none());
    let kept = log.entries(first..41, u64::MAX).unwrap();
    assert_eq!(kept.first().map(|entry| entry.index), Some(first));
    assert_eq!(kept.len(), usize::try_from(41 - first).unwrap());
    // Reopened, it is the same log, and it goes on.
    drop(log);
    let mut log = open(StdDisk, &dir.0, small());
    assert_eq!((log.first_index(), log.last_index()), (first, Some(40)));
    let _ = log.append(&[entry(41, 1, b"next")]).unwrap();
    // Past the last index, the last entry is kept.
    let _ = log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(41),
    })
    .unwrap();
    assert_eq!(log.purge_prefix(42).unwrap(), 41);
    assert_eq!((log.first_index(), log.last_index()), (41, Some(41)));
    drop(log);
    let log = open(StdDisk, &dir.0, small());
    assert_eq!((log.first_index(), log.last_index()), (41, Some(41)));
}

#[test]
fn a_purge_past_the_commit_is_refused() {
    let dir = TempDir::new("purge-commit");
    let mut log = purge_log(&dir.0, 10);
    assert!(matches!(
        log.purge_prefix(12),
        Err(LogError::PurgeBeyondCommit {
            below: 12,
            commit: Some(10)
        })
    ));
    // Up to the commit plus one is allowed.
    let first = log.purge_prefix(11).unwrap();
    assert_eq!(first, 11);
    assert_eq!(log.last_index(), Some(40));
}

#[test]
fn a_purge_not_past_the_first_index_changes_nothing() {
    let dir = TempDir::new("purge-none");
    let mut log = purge_log(&dir.0, 40);
    assert_eq!(log.purge_prefix(0).unwrap(), 1);
    assert_eq!(log.purge_prefix(1).unwrap(), 1);
    assert_eq!(log.purge_prefix(10).unwrap(), 10);
    assert_eq!(log.purge_prefix(5).unwrap(), 10);
    assert_eq!(log.first_index(), 10);
}

/// A crash after A2's floor and before the first-index file: open takes
/// the first frame's index and rewrites the file.
#[test]
fn open_follows_a_purge_whose_first_index_file_is_stale() {
    let dir = TempDir::new("purge-stale");
    let mut log = purge_log(&dir.0, 40);
    let stale = std::fs::read(dir.0.join(FIRST_INDEX_FILE)).unwrap();
    let first = log.purge_prefix(30).unwrap();
    drop(log);
    std::fs::write(dir.0.join(FIRST_INDEX_FILE), &stale).unwrap();
    let log = open(StdDisk, &dir.0, small());
    assert_eq!(log.first_index(), first);
    drop(log);
    assert_ne!(std::fs::read(dir.0.join(FIRST_INDEX_FILE)).unwrap(), stale);
    assert_eq!(open(StdDisk, &dir.0, small()).first_index(), first);
}

/// Reads verify each frame against the index and its CRC (karyos#904): a
/// frame corrupted on disk after the open is a typed `LogError::Chain`,
/// never a short, long or wrong entry, and its claimed length is checked
/// before anything is allocated (a length of 4 GiB would abort the test
/// otherwise).
#[test]
fn a_corrupt_frame_is_refused_on_read() {
    use karyos_cluster::log::LOG_RECORDING;

    // Header: magic 4, length 4, index 8, term 8, event time 8, CRC 4.
    let cases: [(&str, usize, Vec<u8>); 7] = [
        ("longer", 4, 1024u32.to_le_bytes().to_vec()),
        ("shorter", 4, 100u32.to_le_bytes().to_vec()),
        ("huge", 4, u32::MAX.to_le_bytes().to_vec()),
        ("index", 8, 99u64.to_le_bytes().to_vec()),
        ("term", 16, 7u64.to_le_bytes().to_vec()),
        ("payload", FRAME_HEADER + 10, vec![0xAA]),
        ("crc", 32, vec![0, 0, 0, 0]),
    ];
    for (label, offset, bytes) in cases {
        for frame in [0u64, 2] {
            let dir = TempDir::new(&format!("corrupt-{label}-{frame}"));
            let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
            let written: Vec<Entry> = (1..=3).map(|index| entry(index, 1, &[5; 256])).collect();
            log.append(&written).unwrap();
            log.sync().unwrap();
            let span = 256 + FRAME_HEADER as u64;
            // Frame 0 (entry 1) and frame 2 (entry 3, the last).
            let at = frame * span + offset as u64;
            let segment = dir.0.join(format!("{LOG_RECORDING:016x}-{:016x}.seg", 0));
            let mut disk = StdDisk;
            let file = disk.open(&segment).unwrap();
            disk.write_at(&file, at, &bytes).unwrap();
            let index = frame + 1;
            let read = log.entries(index..index + 1, u64::MAX);
            let expected = match label {
                // The last frame may be shorter than the written end (a
                // failed append's bytes may follow it): its CRC refuses it.
                "shorter" if frame == 2 => matches!(
                    read,
                    Err(LogError::Chain {
                        problem: ChainProblem::Checksum,
                        ..
                    })
                ),
                "longer" | "shorter" | "huge" => matches!(
                    read,
                    Err(LogError::Chain {
                        problem: ChainProblem::Length { .. },
                        ..
                    })
                ),
                "index" => matches!(
                    read,
                    Err(LogError::Chain {
                        problem: ChainProblem::Index { got: 99, .. },
                        ..
                    })
                ),
                "term" => matches!(
                    read,
                    Err(LogError::Chain {
                        problem: ChainProblem::Term {
                            expected: 1,
                            got: 7
                        },
                        ..
                    })
                ),
                _ => matches!(
                    read,
                    Err(LogError::Chain {
                        problem: ChainProblem::Checksum,
                        ..
                    })
                ),
            };
            assert!(expected, "{label} at frame {frame}: {read:?}");
            // The others still read whole.
            let other = if frame == 0 { 2 } else { 1 };
            assert_eq!(
                log.entries(other..other + 1, u64::MAX).unwrap()[0].payload,
                vec![5; 256]
            );
        }
    }
}

/// karyos#990: the committed log is sealed through its integrity journal,
/// never past the commit's entry.
#[test]
fn the_committed_log_is_sealed_up_to_the_commit() {
    use karyos_archive::integrity::SealKind;
    use karyos_archive::integrity::journal::read_records;
    let dir = TempDir::new("sealed");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let batch: Vec<Entry> = (1..=4)
        .map(|index| entry(index, 1, &[index as u8; 2012]))
        .collect();
    log.append(&batch).unwrap();
    log.sync().unwrap();
    let third_end =
        log.frame_span(1).unwrap() + log.frame_span(2).unwrap() + log.frame_span(3).unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(3),
    })
    .unwrap();
    // Less than a chunk committed: nothing sealed until a seal is asked.
    let (records, _) = read_records(&mut StdDisk, &dir.0).unwrap();
    assert!(
        records
            .iter()
            .all(|record| record.kind != SealKind::ClusterLog || record.start == record.end)
    );
    log.seal().unwrap();
    let (records, fault) = read_records(&mut StdDisk, &dir.0).unwrap();
    assert_eq!(fault, None);
    let sealed: Vec<(u64, u64)> = records
        .iter()
        .filter(|record| record.kind == SealKind::ClusterLog)
        .map(|record| (record.start, record.end))
        .collect();
    assert_eq!(sealed, [(0, third_end)]);
    // The next commit seals on from there.
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(4),
    })
    .unwrap();
    log.seal().unwrap();
    let (records, _) = read_records(&mut StdDisk, &dir.0).unwrap();
    assert_eq!(
        records.last().map(|record| (record.start, record.end)),
        Some((third_end, log.written()))
    );
    drop(log);
    assert_eq!(open(StdDisk, &dir.0, small()).last_index(), Some(4));
}

/// karyos#990: a log whose recovered end falls below its seals, as when
/// media damage loses a sealed segment, is refused at the takeover,
/// naming the lost range, and nothing is written.
#[test]
fn a_log_recovered_below_its_seals_is_refused_naming_the_range() {
    let dir = TempDir::new("shortened");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let batch: Vec<Entry> = (1..=8)
        .map(|index| entry(index, 1, &[index as u8; 2012]))
        .collect();
    log.append(&batch).unwrap();
    log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(8),
    })
    .unwrap();
    log.seal().unwrap();
    let written = log.written();
    drop(log);
    std::fs::remove_file(data_file(&dir.0, 4096)).unwrap();
    std::fs::remove_file(index_file(&dir.0, 4096)).unwrap();
    let before = listing(&dir.0);
    match RaftLog::open(StdDisk, &dir.0, small()) {
        Err(LogError::ShortenedBelowSeal(damage)) => {
            assert_eq!(damage.lost(), (4096, written));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(listing(&dir.0), before);
}

/// karyos#1050: the seal journal grows by committed bytes per chunk, not
/// by commit advances: many small commits leave about one record per
/// `SEAL_CHUNK` of committed log.
#[test]
fn many_small_commits_leave_one_seal_per_chunk() {
    use karyos_archive::integrity::SealKind;
    use karyos_archive::integrity::journal::read_records;
    use karyos_cluster::log::SEAL_CHUNK;
    let dir = TempDir::new("chunks");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let commits = 1000u64;
    for index in 1..=commits {
        log.append(&[entry(index, 1, &[7; 4000])]).unwrap();
        log.sync().unwrap();
        log.save_hard_state(HardState {
            current_term: 1,
            voted_for: None,
            commit: Some(index),
        })
        .unwrap();
    }
    let (records, _) = read_records(&mut StdDisk, &dir.0).unwrap();
    let seals = records
        .iter()
        .filter(|record| record.kind == SealKind::ClusterLog && record.start < record.end)
        .count() as u64;
    // Each chunk ends on the last frame boundary within SEAL_CHUNK
    // (ADR-0120 decision 3), so it is up to one frame short of a chunk:
    // one more seal at most.
    let chunks = log.written() / SEAL_CHUNK;
    assert!(
        (chunks..=chunks + 1).contains(&seals),
        "{seals} seals for {} bytes",
        log.written()
    );
    assert!(seals < commits / 100);
    // The tail is sealed on request, and the log still opens.
    log.seal().unwrap();
    drop(log);
    assert_eq!(open(StdDisk, &dir.0, small()).last_index(), Some(commits));
}

/// The frame starts of `log`'s entries from `first`, the store's start,
/// with the end of the last frame: every boundary a seal may take.
fn frame_boundaries(log: &RaftLog<StdDisk>, first: u64) -> Vec<u64> {
    let mut boundaries = vec![first];
    let mut at = first;
    let mut index = log.first_index();
    while let Some(span) = log.frame_span(index) {
        at += span;
        boundaries.push(at);
        index += 1;
    }
    boundaries
}

/// ADR-0120 decision 3 (karyos#714): every Cluster log seal starts and
/// ends on a frame boundary, at most `SEAL_CHUNK` long unless one frame is
/// longer, so a replicated range is whole frames.
#[test]
fn every_seal_starts_and_ends_on_a_frame_boundary() {
    use karyos_cluster::log::SEAL_CHUNK;
    let dir = TempDir::new("frame-seals");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    // Frames of uneven sizes, so a fixed cut would land inside one.
    for index in 1..=900u64 {
        let size = 1_000 + (index * 37 % 3_000) as usize;
        let payload = vec![5; size];
        log.append(&[entry(index, 1, &payload)]).unwrap();
        log.sync().unwrap();
        log.save_hard_state(HardState {
            current_term: 1,
            voted_for: None,
            commit: Some(index),
        })
        .unwrap();
    }
    log.seal().unwrap();
    let seals = cluster_seals(&dir.0);
    assert!(seals.len() > 1, "{seals:?}");
    let boundaries = frame_boundaries(&log, seals[0].0);
    for &(start, end) in &seals {
        assert!(boundaries.binary_search(&start).is_ok(), "start {start}");
        assert!(boundaries.binary_search(&end).is_ok(), "end {end}");
        assert!(end - start <= SEAL_CHUNK, "{start}..{end}");
    }
    // Contiguous, and the last ends at the committed end.
    for pair in seals.windows(2) {
        assert_eq!(pair[0].1, pair[1].0);
    }
    assert_eq!(seals.last().unwrap().1, log.written());
}

/// ADR-0120 decision 3: a frame longer than `SEAL_CHUNK` is sealed whole,
/// in one seal ending at its end, never cut.
#[test]
fn a_frame_longer_than_a_chunk_is_sealed_whole() {
    use karyos_cluster::log::SEAL_CHUNK;
    let dir = TempDir::new("long-frame-seal");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    let big = usize::try_from(SEAL_CHUNK + SEAL_CHUNK / 2).unwrap();
    log.append(&[entry(1, 1, &[9; 200])]).unwrap();
    let payload = vec![9; big];
    log.append(&[entry(2, 1, &payload)]).unwrap();
    log.append(&[entry(3, 1, &[9; 200])]).unwrap();
    log.sync().unwrap();
    log.save_hard_state(HardState {
        current_term: 1,
        voted_for: None,
        commit: Some(3),
    })
    .unwrap();
    log.seal().unwrap();
    let seals = cluster_seals(&dir.0);
    let boundaries = frame_boundaries(&log, seals[0].0);
    // Entry 1's frame, then entry 2's alone (longer than a chunk), then
    // entry 3's: each a seal of whole frames.
    assert_eq!(
        seals,
        vec![
            (boundaries[0], boundaries[1]),
            (boundaries[1], boundaries[2]),
            (boundaries[2], boundaries[3]),
        ]
    );
    assert!(boundaries[2] - boundaries[1] > SEAL_CHUNK);
}

/// The committed ClusterLog seal ranges of the journal in `dir`.
fn cluster_seals(dir: &std::path::Path) -> Vec<(u64, u64)> {
    use karyos_archive::integrity::SealKind;
    use karyos_archive::integrity::journal::read_records;
    let (records, _) = read_records(&mut StdDisk, dir).unwrap();
    records
        .iter()
        .filter(|record| record.kind == SealKind::ClusterLog && record.start < record.end)
        .map(|record| (record.start, record.end))
        .collect()
}

fn commit_small(log: &mut RaftLog<StdDisk>, indexes: std::ops::RangeInclusive<u64>) {
    for index in indexes {
        log.append(&[entry(index, 1, &[3; 200])]).unwrap();
        log.sync().unwrap();
        log.save_hard_state(HardState {
            current_term: 1,
            voted_for: None,
            commit: Some(index),
        })
        .unwrap();
    }
}

/// karyos#1050 review: a few small commits, a clean shutdown, a reopen:
/// the committed tail, shorter than a chunk, is sealed by the close.
#[test]
fn a_clean_shutdown_seals_the_committed_tail() {
    let dir = TempDir::new("close-seals");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    commit_small(&mut log, 1..=5);
    assert!(cluster_seals(&dir.0).is_empty(), "no chunk yet");
    let written = log.written();
    log.close().unwrap();
    let reopened = open(StdDisk, &dir.0, small());
    assert_eq!(reopened.last_index(), Some(5));
    assert_eq!(
        cluster_seals(&dir.0).last().map(|range| range.1),
        Some(written)
    );
}

/// karyos#1050 review: a committed tail waits at most the seal interval
/// on the caller's clock; `tick` seals it then, and only then.
#[test]
fn a_slow_tail_is_sealed_within_the_seal_interval() {
    let dir = TempDir::new("tick-seals");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    log.set_seal_interval(1_000);
    commit_small(&mut log, 1..=2);
    log.tick(5_000).unwrap();
    log.tick(5_999).unwrap();
    assert!(cluster_seals(&dir.0).is_empty(), "inside the interval");
    log.tick(6_000).unwrap();
    assert_eq!(
        cluster_seals(&dir.0).last().map(|range| range.1),
        Some(log.written())
    );
    // Sealed: a later tick writes nothing.
    let seals = cluster_seals(&dir.0).len();
    log.tick(9_000).unwrap();
    assert_eq!(cluster_seals(&dir.0).len(), seals);
    // A new commit starts a new wait.
    commit_small(&mut log, 3..=3);
    log.tick(9_500).unwrap();
    assert_eq!(cluster_seals(&dir.0).len(), seals);
    log.tick(10_500).unwrap();
    assert_eq!(
        cluster_seals(&dir.0).last().map(|range| range.1),
        Some(log.written())
    );
}

/// The commit path's cost (karyos#1050): `save_hard_state` per commit
/// advance, one small entry each, on the real disk. Run by hand with
/// `--ignored --nocapture`; the numbers go in the PR.
#[test]
#[ignore = "a measurement, run by hand"]
#[allow(clippy::print_stderr, reason = "a measurement reports its numbers")]
fn measure_the_commit_path() {
    let dir = TempDir::new("commit-path");
    let geometry = Geometry::new(64 * 1024, 1024 * 1024).unwrap();
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry, 1).unwrap();
    let commits = 500u64;
    let mut saving = std::time::Duration::ZERO;
    for index in 1..=commits {
        log.append(&[entry(index, 1, &[7; 256])]).unwrap();
        log.sync().unwrap();
        let started = std::time::Instant::now();
        log.save_hard_state(HardState {
            current_term: 1,
            voted_for: None,
            commit: Some(index),
        })
        .unwrap();
        saving += started.elapsed();
    }
    eprintln!(
        "commit path: {commits} save_hard_state calls, {:?} each on average",
        saving / u32::try_from(commits).unwrap()
    );
}

/// karyos#1001: frames the index places back to back are read in windows
/// of up to 1 MiB, across many 4 KiB segments; a read past several windows returns
/// exactly what was written, stops at the budget as before, and still
/// refuses a damaged frame in the middle of a window at its own position.
#[test]
fn catch_up_reads_cross_windows_and_still_check_every_frame() {
    let dir = TempDir::new("windows");
    let mut log = RaftLog::create(StdDisk, &dir.0, small(), 1).unwrap();
    let written: Vec<Entry> = (1..=600)
        .map(|index| entry(index, 1, &[u8::try_from(index % 251).unwrap(); 4000]))
        .collect();
    log.append(&written).unwrap();
    log.sync().unwrap();
    assert_eq!(log.entries(1..601, u64::MAX).unwrap(), written);
    assert_eq!(log.entries(37..412, u64::MAX).unwrap(), written[36..411]);
    let span = 4000 + FRAME_HEADER as u64;
    assert_eq!(log.entries(1..601, span * 300).unwrap(), written[..300]);
    assert_eq!(log.entries(1..601, span * 300 - 1).unwrap(), written[..299]);
    // Entry 400's payload, in the middle of a window, damaged on disk.
    let at = 399 * span + FRAME_HEADER as u64 + 7;
    let segment_length = small().segment_length();
    let base = at - at % segment_length;
    let segment = dir.0.join(format!("{LOG_RECORDING:016x}-{base:016x}.seg"));
    let mut disk = StdDisk;
    let file = disk.open(&segment).unwrap();
    disk.write_at(&file, at - base, &[0xEE]).unwrap();
    match log.entries(1..601, u64::MAX) {
        Err(LogError::Chain { position, problem }) => {
            assert_eq!((position, problem), (399 * span, ChainProblem::Checksum));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(log.entries(1..400, u64::MAX).unwrap(), written[..399]);
}

/// karyos#1001 review: a frame larger than a read window is read alone,
/// and a read that stops at the budget still checks the next frame's
/// header, as before the windows.
#[test]
fn a_large_frame_is_read_alone_and_the_budget_still_checks_the_next_header() {
    let dir = TempDir::new("large-and-budget");
    let mut log = RaftLog::create(StdDisk, &dir.0, geometry(), 1).unwrap();
    let written = vec![
        entry(1, 1, &[1; 16]),
        entry(2, 1, &vec![2; 1 << 21]),
        entry(3, 1, &[3; 16]),
        entry(4, 1, &[4; 16]),
    ];
    log.append(&written).unwrap();
    log.sync().unwrap();
    assert_eq!(log.entries(1..5, u64::MAX).unwrap(), written);
    assert_eq!(log.entries(2..3, 0).unwrap(), written[1..2]);
    // Entry 4's header damaged: a read whose budget stops after entry 3
    // refuses it, as the reader did before the windows.
    let span = |payload: u64| payload + FRAME_HEADER as u64;
    let fourth = span(16) + span(1 << 21) + span(16);
    let segment_length = geometry().segment_length();
    let base = fourth - fourth % segment_length;
    let segment = dir.0.join(format!("{LOG_RECORDING:016x}-{base:016x}.seg"));
    let mut disk = StdDisk;
    let file = disk.open(&segment).unwrap();
    disk.write_at(&file, fourth - base + 9, &[0xEE]).unwrap();
    match log.entries(3..5, span(16)) {
        Err(LogError::Chain { position, .. }) => assert_eq!(position, fourth),
        other => panic!("{other:?}"),
    }
}

// Snapshot install and compaction never purge through an Archive hold
// (karyos#682; owner decisions 2026-10-21, item 35).

/// Every hold state but none refuses both a purge and an install, typed
/// and changing nothing, before and after a reopen under the same hold;
/// appends, syncs and the truncation of an uncommitted suffix go on; once
/// released, both go through.
#[test]
fn an_archive_hold_refuses_a_purge_and_an_install_until_released() {
    use karyos_archive::control::HoldState;
    use karyos_cluster::snapshot::{Section, SectionKind, SnapshotConfig, SnapshotStore};
    let dir = TempDir::new("held");
    let snapshots_dir = TempDir::new("held-snapshots");
    let mut log = purge_log(&dir.0, 30);
    let mut snapshots = SnapshotStore::open(
        StdDisk,
        &snapshots_dir.0,
        small(),
        SnapshotConfig::default(),
    )
    .unwrap()
    .store;
    let _ = snapshots
        .write(60, 2, &[Section::new(SectionKind::Service, 1, b"state")])
        .unwrap();
    let files = |dir: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = files(&dir.0);
    for state in [HoldState::Held, HoldState::Pending, HoldState::Unknown] {
        assert!(
            matches!(log.purge_prefix_under(20, &state), Err(LogError::ArchiveHeld { state: got }) if got == state),
            "{state:?}"
        );
        assert!(
            matches!(log.install_under(60, 2, &snapshots, &state), Err(LogError::ArchiveHeld { state: got }) if got == state),
            "{state:?}"
        );
        assert_eq!((log.first_index(), log.last_index()), (1, Some(40)));
        assert_eq!(files(&dir.0), before, "{state:?}: a file changed");
    }
    // Not retention: an uncommitted suffix is truncated, and the log goes on.
    log.truncate_suffix(36).unwrap();
    let bounds = SessionBounds::new(DedupConfig::default()).to_vec().unwrap();
    let _ = log.append(&[entry(36, 2, &bounds)]).unwrap();
    let _ = log.sync().unwrap();
    drop(log);
    // Reopened under the hold, with nothing half removed: it opens, and
    // still refuses.
    let mut log =
        RaftLog::open_with_under::<StdDisk>(StdDisk, &dir.0, small(), None, &HoldState::Held)
            .unwrap()
            .log;
    assert_eq!((log.first_index(), log.last_index()), (1, Some(36)));
    assert!(matches!(
        log.purge_prefix_under(20, &HoldState::Held),
        Err(LogError::ArchiveHeld { .. })
    ));
    assert_eq!(log.entries(1..37, u64::MAX).unwrap().len(), 36);
    // Released: the purge and the install go through.
    assert_eq!(log.purge_prefix_under(20, &HoldState::None).unwrap(), 20);
    assert_eq!(log.first_bounds(), Some(36));
    log.install_under(60, 2, &snapshots, &HoldState::None)
        .unwrap();
    assert_eq!((log.first_index(), log.first_bounds()), (61, None));
}
