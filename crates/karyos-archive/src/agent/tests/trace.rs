// SPDX-License-Identifier: Apache-2.0

//! A trace recording's time evidence, produced by the agent (ADR-0117,
//! points 5 to 9, Validation): the recording of a trace stream, sealed,
//! gets its entries in the Archive's own store, each observation an
//! interval of the clock's granularity; completeness needs both later
//! records in one snapshot; past the wait, at a stop too, a range is
//! `no_evidence`; a calibration of another epoch covers nothing; a record
//! out of session gets no clock.

use std::time::Instant;

use karyos_trace::clocks::utc::{Scale, Source, SyncState, UtcReference};
use karyos_trace::clocks::{CALIBRATION_WORDS, Calibration, ClockKey};
use karyos_trace::journal::ObserverId;
use karyos_trace::stream::StreamMessage;

use super::*;
use crate::integrity::time_evidence::{DIR, Entry, NO_BOUND, read_sealed};
use crate::integrity::time_producer::Snapshot;
use crate::integrity::trace_evidence::tests::{CLOCK, OWN, facts, frame, record};

/// A source of one chunk, then pending.
struct Once(VecDeque<Vec<u8>>, u64);

impl FrameSource for Once {
    fn position(&self) -> u64 {
        self.1
    }

    fn read(&mut self, out: &mut [u8]) -> Result<Frames, SourceError> {
        let Some(chunk) = self.0.pop_front() else {
            return Ok(Frames::Pending);
        };
        let position = self.1;
        out[..chunk.len()].copy_from_slice(&chunk);
        self.1 += chunk.len() as u64;
        Ok(Frames::Copied {
            position,
            len: chunk.len(),
            next: self.1,
        })
    }

    fn consumed(&mut self, _position: u64) -> Result<(), SourceError> {
        Ok(())
    }

    fn resume(&mut self, to: u64) -> Result<u64, SourceError> {
        self.1 = to;
        Ok(to)
    }
}

fn key(domain: u64, epoch: u64) -> ClockKey {
    ClockKey {
        observer: ObserverId {
            driver: [0, 0],
            journal: 0,
        },
        domain,
        epoch,
    }
}

/// A calibration of the trace clock (domain 5) of `epoch` into
/// `CLOCK_REALTIME` (domain 4), valid over `[from, to]`.
fn calibration(epoch: u64, from: u64, to: u64) -> [u64; CALIBRATION_WORDS] {
    Calibration {
        from: key(5, epoch),
        to: key(4, epoch),
        reference: from,
        offset: 10,
        offset_uncertainty: 2,
        drift: 0,
        drift_uncertainty: 0,
        valid_from: from,
        valid_to: to,
    }
    .encode()
    .unwrap()
}

/// A UTC reference record of `CLOCK_REALTIME` of `epoch` over `[from, to]`.
fn reference(epoch: u64, from: u64, to: u64) -> [u64; CALIBRATION_WORDS] {
    UtcReference {
        clock: key(4, epoch),
        source: Source::Gnss,
        sync_state: SyncState::Synchronised,
        bound: 100,
        valid_from: from,
        valid_to: to,
        tick_fs: 1_000_000,
        scale: Scale::Tai,
        origin: 0,
        origin_scale_ns: 2_000_000_000_000_000_000,
        leap_table: 69,
        transform_uncertainty_ns: 0,
    }
    .encode()
    .unwrap()
}

/// C1 and C2 across the boundary 10 000, C3 later, and UTC references
/// before and after: complete past every observation below 20 000.
fn chain(epoch: u64) -> Vec<[u64; CALIBRATION_WORDS]> {
    vec![
        calibration(epoch, 0, 9_999),
        calibration(epoch, 10_000, 19_999),
        calibration(epoch, 30_000, 40_000),
        reference(epoch, 0, 29_999),
        reference(epoch, 30_000, 40_000),
    ]
}

/// The trace stream: self, facts of journal 7 (`provenance`), and a
/// record at each time.
fn stream(provenance: u64, times: &[u64]) -> Vec<u8> {
    let mut bytes = frame(&StreamMessage::DriverSelf(OWN));
    bytes.extend(frame(&facts(7, 1, 1, provenance)));
    for &time in times {
        bytes.extend(frame(&record(7, 1, time, 500)));
    }
    bytes
}

/// Records `bytes` as the declared trace recording of an Archive with
/// `time-evidence/` and the fixed `snapshot`, waiting `wait`; shuts it
/// down once recorded. Returns the entries, the recording's length and how
/// long the shutdown took.
fn run(
    name: &str,
    bytes: Vec<u8>,
    snapshot: Snapshot,
    wait: Duration,
) -> (Vec<Entry>, u64, Duration) {
    let (entries, length, took, _) = run_counting(name, bytes, snapshot, wait);
    (entries, length, took)
}

/// [`run`], and what the agent reported of the records past the declared
/// granularity, read after its shutdown (karyos#1377).
fn run_counting(
    name: &str,
    bytes: Vec<u8>,
    snapshot: Snapshot,
    wait: Duration,
) -> (Vec<Entry>, u64, Duration, Vec<TracePastGranularity>) {
    run_on(StdDisk, name, bytes, snapshot, wait)
}

/// [`run_counting`], the agent on `disk`.
fn run_on<D>(
    disk: D,
    name: &str,
    bytes: Vec<u8>,
    snapshot: Snapshot,
    wait: Duration,
) -> (Vec<Entry>, u64, Duration, Vec<TracePastGranularity>)
where
    D: Disk + Clone + Send + 'static,
    D::File: Send,
{
    let dir = temp_dir(name);
    std::fs::create_dir(dir.join(DIR)).unwrap();
    let agent = ArchiveHandle::spawn(disk, &dir, sealing()).unwrap();
    agent.set_calibration_source(Box::new(snapshot)).unwrap();
    agent
        .declare_trace_recording(TraceRecording::new(
            10,
            3,
            b"karyos:ipc".to_vec(),
            CLOCK,
            wait,
        ))
        .unwrap();
    let length = bytes.len() as u64;
    let id = agent
        .start(StartRecording {
            stream_id: 10,
            session_id: 3,
            channel: b"karyos:ipc".to_vec(),
            geometry: Geometry::new(4096, 65536).unwrap(),
            policy: SyncPolicy::PerSegment,
            mode: Mode::Required,
            format: format(),
            source: Box::new(Once(vec![bytes].into(), 0)),
            origin: RecordedFrom::Local,
        })
        .unwrap();
    assert_eq!(id, 1);
    std::thread::sleep(Duration::from_millis(50));
    let past = agent.trace_past_reports();
    let stopped = Instant::now();
    agent.shutdown().unwrap();
    let took = stopped.elapsed();
    let entries = read_sealed(StdDisk, &dir).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    (entries, length, took, past.read())
}

/// The entries tile `[0, length)` of recording 1, in order.
fn assert_tiled(entries: &[Entry], length: u64) {
    assert!(!entries.is_empty());
    let mut at = 0;
    for entry in entries {
        assert_eq!((entry.recording, entry.start), (1, at), "{entries:?}");
        at = entry.end;
    }
    assert_eq!(at, length, "{entries:?}");
}

/// Point 5: observations across a calibration boundary get bounded
/// entries citing C1 and C2, each the interval of the granularity.
#[test]
fn a_trace_recording_gets_bounded_entries_across_a_calibration_boundary() {
    let (entries, length, _) = run(
        "trace-met",
        stream(2, &[5_000, 6_000, 15_000]),
        Snapshot::new(&chain(77), true),
        Duration::from_secs(5),
    );
    assert_tiled(&entries, length);
    let bounded: Vec<&Entry> = entries
        .iter()
        .filter(|entry| entry.bound_max_ns != NO_BOUND)
        .collect();
    assert_eq!(bounded.len(), 2, "{entries:?}");
    assert_ne!(bounded[0].calibration, bounded[1].calibration);
    for entry in &bounded {
        assert_eq!(entry.clock, CLOCK.clock);
        assert_eq!(entry.granularity, 1000);
        // Offset uncertainty 2 and the reference's 100, over the
        // interval of 1000 each side: at least the half-width.
        assert!(
            entry.bound_min_ns >= 1000 && entry.bound_min_ns < 1200,
            "{entry:?}"
        );
    }
    assert_eq!((bounded[0].min_time, bounded[0].max_time), (5_000, 6_000));
    assert_eq!((bounded[1].min_time, bounded[1].max_time), (15_000, 15_000));
}

/// Point 6: a later calibration without a later UTC reference, or the
/// other way round, never completes a range: past the wait (here at the
/// stop) the range is `no_evidence`, with the declared clock.
#[test]
fn completeness_needs_both_later_records_in_one_snapshot() {
    let mut no_reference = chain(77);
    no_reference.remove(4);
    let mut no_calibration = chain(77);
    no_calibration.remove(2);
    for (name, records) in [
        ("trace-noref", no_reference),
        ("trace-nocal", no_calibration),
    ] {
        let wait = Duration::from_millis(200);
        let (entries, length, took) = run(
            name,
            stream(2, &[5_000, 15_000]),
            Snapshot::new(&records, true),
            wait,
        );
        assert_tiled(&entries, length);
        assert!(
            entries
                .iter()
                .all(|entry| entry.bound_max_ns == NO_BOUND && entry.clock == CLOCK.clock),
            "{entries:?}"
        );
        // Point 7: the stop waited for the calibrations first.
        assert!(took >= wait, "{took:?}");
    }
}

/// Point 3: a calibration of another epoch (another boot or namespace)
/// covers nothing.
#[test]
fn a_calibration_of_another_epoch_does_not_cover_the_run() {
    let (entries, length, _) = run(
        "trace-epoch",
        stream(2, &[5_000]),
        Snapshot::new(&chain(78), true),
        Duration::from_millis(50),
    );
    assert_tiled(&entries, length);
    assert!(entries.iter().all(|entry| entry.bound_max_ns == NO_BOUND));
}

/// Point 2: records out of session get the zero identity, never the
/// declared clock, and never a bound.
#[test]
fn a_record_out_of_session_gets_no_clock() {
    let (entries, length, _) = run(
        "trace-opaque",
        stream(0, &[5_000, 6_000]),
        Snapshot::new(&chain(77), true),
        Duration::from_millis(50),
    );
    assert_tiled(&entries, length);
    assert!(
        entries
            .iter()
            .all(|entry| entry.clock == [0; 5] && entry.bound_max_ns == NO_BOUND),
        "{entries:?}"
    );
}

/// The declaration is refused without a store, or for the zero clock.
#[test]
fn a_trace_declaration_needs_a_store_and_a_clock() {
    let dir = temp_dir("trace-refused");
    let agent = ArchiveHandle::spawn(StdDisk, &dir, sealing()).unwrap();
    let declared =
        |clock| TraceRecording::new(10, 3, b"karyos:ipc".to_vec(), clock, Duration::ZERO);
    assert!(matches!(
        agent.declare_trace_recording(declared(CLOCK)),
        Err(AgentError::NoTimeEvidence)
    ));
    let zero = crate::integrity::time_producer::EventClock {
        clock: [0; 5],
        granularity: 1,
    };
    assert!(matches!(
        agent.declare_trace_recording(declared(zero)),
        Err(AgentError::ZeroEventClock)
    ));
    agent.shutdown().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

/// karyos#1377: the records only their own uncertainty put out of session
/// are counted on the handle, per recording, with the declared clock's
/// domain and granularity, the first and the largest uncertainty, and
/// final once the recording stopped; a recording whose records are within
/// the granularity, or out of session by another rule, reports nothing.
#[test]
fn the_records_past_the_granularity_are_counted_on_the_handle() {
    let mut bytes = frame(&StreamMessage::DriverSelf(OWN));
    bytes.extend(frame(&facts(7, 1, 1, 2)));
    for (time, uncertainty) in [(5_000, 1000), (6_000, 1001), (7_000, 1956), (8_000, 1200)] {
        bytes.extend(frame(&record(7, 1, time, uncertainty)));
    }
    let (entries, length, _, past) = run_counting(
        "trace-past",
        bytes,
        Snapshot::new(&chain(77), true),
        Duration::from_millis(50),
    );
    assert_tiled(&entries, length);
    // The record within it has the declared clock; the three past it none.
    assert!(
        entries.iter().any(|entry| entry.clock == CLOCK.clock)
            && entries.iter().any(|entry| entry.clock == [0; 5]),
        "{entries:?}"
    );
    let [past] = past[..] else {
        panic!("{past:?}");
    };
    assert_eq!(
        (past.recording, past.domain, past.granularity),
        (1, 5, 1000)
    );
    assert_eq!(
        (past.records, past.first, past.largest, past.stopped),
        (3, 1001, 1956, true)
    );
    // Within the granularity: nothing.
    let (_, _, _, past) = run_counting(
        "trace-past-within",
        stream(2, &[5_000, 6_000]),
        Snapshot::new(&chain(77), true),
        Duration::from_millis(50),
    );
    assert!(past.is_empty(), "{past:?}");
    // Out of session for its provenance: not this count.
    let (entries, _, _, past) = run_counting(
        "trace-past-opaque",
        stream(0, &[5_000, 6_000]),
        Snapshot::new(&chain(77), true),
        Duration::from_millis(50),
    );
    assert!(entries.iter().all(|entry| entry.clock == [0; 5]));
    assert!(past.is_empty(), "{past:?}");
}

/// The operating system's files, where the entries' store takes only so
/// many entries: a write of one entry to its segment fails once `left`
/// is 0. Everything else, the entries' own journal included, is written.
#[derive(Debug, Clone)]
struct EntriesFull {
    left: Arc<AtomicU64>,
}

#[derive(Debug)]
struct EntriesFile {
    file: std::fs::File,
    /// Whether it is a segment of the entries' store.
    entries: bool,
}

impl EntriesFull {
    fn file(file: std::fs::File, path: &Path) -> EntriesFile {
        let in_entries = path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == DIR);
        let segment = path.extension().is_some_and(|extension| extension == "seg");
        EntriesFile {
            file,
            entries: in_entries && segment,
        }
    }
}

impl Disk for EntriesFull {
    type File = EntriesFile;

    fn modified(&mut self, path: &Path) -> std::io::Result<u64> {
        StdDisk.modified(path)
    }

    fn create(&mut self, path: &Path) -> std::io::Result<EntriesFile> {
        Ok(Self::file(StdDisk.create(path)?, path))
    }

    fn create_new(&mut self, path: &Path) -> std::io::Result<EntriesFile> {
        Ok(Self::file(StdDisk.create_new(path)?, path))
    }

    fn open(&mut self, path: &Path) -> std::io::Result<EntriesFile> {
        Ok(Self::file(StdDisk.open(path)?, path))
    }

    fn open_read(&mut self, path: &Path) -> std::io::Result<EntriesFile> {
        Ok(Self::file(StdDisk.open_read(path)?, path))
    }

    fn write_at(&mut self, file: &EntriesFile, offset: u64, bytes: &[u8]) -> std::io::Result<()> {
        if file.entries && bytes.len() == crate::integrity::time_evidence::ENTRY_LENGTH {
            let left = self.left.load(Ordering::Acquire);
            if left == 0 {
                return Err(std::io::Error::other("the entries' store is full"));
            }
            self.left.store(left - 1, Ordering::Release);
        }
        StdDisk.write_at(&file.file, offset, bytes)
    }

    fn read_at(&mut self, file: &EntriesFile, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        StdDisk.read_at(&file.file, offset, buf)
    }

    fn len(&mut self, file: &EntriesFile) -> std::io::Result<u64> {
        StdDisk.len(&file.file)
    }

    fn set_len(&mut self, file: &EntriesFile, len: u64) -> std::io::Result<()> {
        StdDisk.set_len(&file.file, len)
    }

    fn sync(&mut self, file: &EntriesFile) -> std::io::Result<()> {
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

    fn lock(&mut self, file: &EntriesFile) -> std::io::Result<()> {
        StdDisk.lock(&file.file)
    }
}

/// karyos#1377 review: a batch whose production fails after an entry was
/// appended keeps the count of the records that entry covers, and the
/// report is still marked final at the stop. Two records past the
/// granularity, one within it, one more past it: three entries, and the
/// store takes the first only. That entry stays, its two records are
/// reported with the first and the largest of them, final; the third
/// record past the granularity has no entry and is not counted.
#[test]
fn a_production_that_fails_keeps_the_count_of_the_entries_it_appended() {
    let mut bytes = frame(&StreamMessage::DriverSelf(OWN));
    bytes.extend(frame(&facts(7, 1, 1, 2)));
    for (time, uncertainty) in [(5_000, 1001), (6_000, 1956), (7_000, 1000), (8_000, 3000)] {
        bytes.extend(frame(&record(7, 1, time, uncertainty)));
    }
    // Unfailed, the same recording: three entries, three records past.
    let (entries, _, _, past) = run_counting(
        "trace-past-whole",
        bytes.clone(),
        Snapshot::new(&chain(77), true),
        Duration::from_millis(50),
    );
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert_eq!(
        past.iter()
            .map(|past| (past.records, past.largest))
            .collect::<Vec<_>>(),
        [(3, 3000)]
    );
    let disk = EntriesFull {
        left: Arc::new(AtomicU64::new(1)),
    };
    let (entries, _, _, past) = run_on(
        disk,
        "trace-past-failed",
        bytes,
        Snapshot::new(&chain(77), true),
        Duration::from_millis(50),
    );
    let [entry] = entries[..] else {
        panic!("{entries:?}");
    };
    assert_eq!((entry.clock, entry.bound_max_ns), ([0; 5], NO_BOUND));
    let [past] = past[..] else {
        panic!("{past:?}");
    };
    assert_eq!(
        (past.recording, past.domain, past.granularity),
        (1, 5, 1000)
    );
    assert_eq!(
        (past.records, past.first, past.largest, past.stopped),
        (2, 1001, 1956, true)
    );
}
