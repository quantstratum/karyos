// SPDX-License-Identifier: Apache-2.0

// The A2 gate: torn-write and restart tests. A workload runs on a disk that
// crashes after every possible amount of work; for each crash, under both
// crash models, recovery must keep at least what was reported durable,
// read back exactly the stream up to its written position, and continue.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers, as ADR-0007 allows in tests"
)]

use std::io;
use std::path::Path;

use proptest::prelude::*;

use super::*;
use crate::fault::{FaultDisk, Survives};

const DIR: &str = "/archive";
const RECORDING: u64 = 7;

fn geometry() -> Geometry {
    Geometry::new(64, 128).unwrap()
}

/// Recovers through [`SegmentStore::recover`], checking it against
/// [`SegmentStore::verify`] first: verify leaves every byte, name and
/// sync of the disk as it was, and recover then does exactly what its
/// plan said, or refuses with the same error and changes nothing.
fn recover_checked(
    disk: FaultDisk,
    dir: &Path,
    recording: u64,
    geometry: Geometry,
    policy: SyncPolicy,
) -> Result<Recovered<FaultDisk>, SegmentError> {
    let before = disk.snapshot();
    let plan = SegmentStore::verify(disk.clone(), dir, recording, geometry);
    assert_eq!(disk.snapshot(), before, "verify changed the disk");
    let recovered = SegmentStore::recover(disk.clone(), dir, recording, geometry, policy);
    let mut probe = disk.clone();
    let exists = |probe: &mut FaultDisk, name: String| probe.open(&dir.join(name)).is_ok();
    match (&plan, &recovered) {
        (Ok(plan), Ok(recovered)) => {
            let kept = plan.kept.expect("a kept segment");
            assert_eq!(plan.cut, recovered.cut);
            assert_eq!(
                plan.dropped.len(),
                usize::try_from(recovered.dropped_segments).unwrap()
            );
            assert_eq!(
                (kept.start, kept.written, kept.written),
                (
                    recovered.store.start(),
                    recovered.store.written(),
                    recovered.store.durable()
                )
            );
            let data = probe
                .open(&dir.join(data_name(recording, kept.base)))
                .unwrap();
            let index = probe
                .open(&dir.join(index_name(recording, kept.base)))
                .unwrap();
            assert!(probe.len(&data).unwrap() <= kept.written - kept.base);
            // The kept index ends at its last kept entry, cut or not.
            let entries_end = entry_offset(kept.entries).unwrap();
            assert_eq!(probe.len(&index).unwrap(), entries_end);
            assert!(kept.index_length.is_none_or(|length| length == entries_end));
        }
        (Ok(plan), Err(SegmentError::NotFound { .. })) => assert!(plan.kept.is_none()),
        (Err(planned), Err(refused)) => {
            assert_eq!(planned.to_string(), refused.to_string());
            assert_eq!(disk.snapshot(), before, "a refusal changed the disk");
        }
        (plan, recovered) => panic!(
            "verify {plan:?} disagrees with recover {:?}",
            recovered.as_ref().map(|recovered| recovered.cut)
        ),
    }
    if let Ok(plan) = &plan {
        for dropped in &plan.dropped {
            assert!(!exists(&mut probe, data_name(recording, dropped.base)));
            assert!(!exists(&mut probe, index_name(recording, dropped.base)));
        }
    }
    recovered
}

/// The recorded stream: byte `i` of the recording.
fn stream(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 7 + 3) % 251).unwrap())
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Append(usize),
    Sync,
    Tick(u64),
    /// Truncates to the start plus this many bytes.
    Truncate(u64),
}

/// What a workload reported before it stopped.
#[derive(Debug, Clone, Copy)]
struct Reported {
    created: bool,
    durable: u64,
}

/// Runs `steps` from `start` on `disk` until done or crashed.
fn run(
    disk: FaultDisk,
    steps: &[Step],
    policy: SyncPolicy,
    start: u64,
    skip_index_sync: bool,
) -> Reported {
    let dir = Path::new(DIR);
    let Ok(mut store) = SegmentStore::create(disk, dir, RECORDING, geometry(), policy, start)
    else {
        return Reported {
            created: false,
            durable: start,
        };
    };
    store.skip_index_sync = skip_index_sync;
    let total: usize = steps
        .iter()
        .map(|step| match step {
            Step::Append(length) => *length,
            _ => 0,
        })
        .sum();
    let bytes = stream(total);
    let mut reported = Reported {
        created: true,
        durable: store.durable(),
    };
    let mut position = start;
    for step in steps {
        let result = match *step {
            Step::Append(length) => {
                let from = usize::try_from(position - start).unwrap();
                match store.append(position, &bytes[from..from + length]) {
                    Ok(written) => {
                        position = written;
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            Step::Sync => store.sync().map(drop),
            Step::Tick(now) => store.tick(now).map(drop),
            Step::Truncate(offset) => store.truncate(start + offset).map(|_| {
                position = start + offset;
            }),
        };
        // What the store claims, failures included: a claim made before a
        // failure must hold too.
        reported.durable = store.durable();
        if result.is_err() {
            return reported;
        }
    }
    let durable = store.durable();
    if let Ok(closed) = store.close() {
        reported.durable = closed;
    } else {
        reported.durable = durable;
    }
    reported
}

/// Recovers what `crashed` left under `survives` and checks the gate's
/// properties; `Err` names the first one that fails.
fn check(
    crashed: &FaultDisk,
    survives: Survives,
    reported: Reported,
    policy: SyncPolicy,
    start: u64,
    total: usize,
) -> Result<(), String> {
    check_with(
        crashed,
        survives,
        reported,
        policy,
        start,
        total,
        Recovery::Whole,
    )
}

/// How [`check_with`] recovers.
#[derive(Clone, Copy, Debug)]
enum Recovery {
    /// [`SegmentStore::recover`], every segment read whole.
    Whole,
    /// The settle's bounded recovery ([`SegmentStore::recover_settling`]),
    /// after a stray segment is added past the last one the crash left
    /// when `stray` is set ([`add_stray`]).
    Settle { stray: bool },
}

/// Adds a stray segment to [`RECORDING`] after the last one in [`DIR`],
/// an empty data file and an empty index file, durable: a segment whose
/// files were created and never written. It is added by hand. The store
/// makes that shape only at a roll, after it has synced the segment
/// before, so this checks how the settle counts its window, not a path of
/// the store. None where the crash left no segment, or left one with a
/// file missing or an index header that is not whole: that one is the
/// stray already, and a store refuses those anywhere but in the last
/// segment.
fn add_stray(disk: &mut FaultDisk) {
    let dir = Path::new(DIR);
    let Some(last) = bases(RECORDING, &disk.list(dir).unwrap()).last().copied() else {
        return;
    };
    let (Ok(_), Ok(index)) = (
        disk.open(&dir.join(data_name(RECORDING, last))),
        disk.open(&dir.join(index_name(RECORDING, last))),
    ) else {
        return;
    };
    if disk.len(&index).unwrap() < HEADER {
        return;
    }
    let base = last + 128;
    disk.create(&dir.join(data_name(RECORDING, base))).unwrap();
    disk.create(&dir.join(index_name(RECORDING, base))).unwrap();
    disk.sync_dir(dir).unwrap();
}

/// [`check`], recovering as `recovery` says.
fn check_with(
    crashed: &FaultDisk,
    survives: Survives,
    reported: Reported,
    policy: SyncPolicy,
    start: u64,
    total: usize,
    recovery: Recovery,
) -> Result<(), String> {
    let mut disk = crashed.after_crash(survives);
    let dir = Path::new(DIR);
    let recovered = match recovery {
        Recovery::Whole => recover_checked(disk, dir, RECORDING, geometry(), policy),
        Recovery::Settle { stray } => {
            if stray {
                add_stray(&mut disk);
            }
            SegmentStore::recover_settling(disk, dir, RECORDING, geometry(), policy)
                .map_err(|failure| failure.error)
        }
    };
    let recovered = match recovered {
        Ok(recovered) => recovered,
        Err(SegmentError::NotFound { .. }) if !reported.created => return Ok(()),
        Err(error) => return Err(format!("recovery failed: {error}")),
    };
    let mut store = recovered.store;
    if store.start() != start {
        return Err(format!("start {} != {start}", store.start()));
    }
    let written = store.written();
    if written < reported.durable {
        return Err(format!(
            "written {written} below the reported durable {}",
            reported.durable
        ));
    }
    let bytes = stream(total);
    let kept = usize::try_from(written - start).unwrap();
    if kept > total {
        return Err(format!("written {written} beyond the stream"));
    }
    let mut read = vec![0u8; kept];
    store
        .read(start, &mut read)
        .map_err(|error| error.to_string())?;
    if read != bytes[..kept] {
        return Err("the kept bytes differ from the stream".to_owned());
    }
    if store.durable() != written {
        return Err("recovery left something not durable".to_owned());
    }
    // Restart and continue: the rest of the stream, then every byte back.
    store
        .append(written, &bytes[kept..])
        .map_err(|error| error.to_string())?;
    let mut all = vec![0u8; total];
    store
        .read(start, &mut all)
        .map_err(|error| error.to_string())?;
    if all != bytes {
        return Err("the continued stream differs".to_owned());
    }
    Ok(())
}

/// Crashes the workload after every amount of work from zero to all of it
/// and checks both crash models; returns the failures.
fn crash_everywhere(
    steps: &[Step],
    policy: SyncPolicy,
    start: u64,
    skip_index_sync: bool,
) -> Vec<String> {
    crash_everywhere_with(steps, policy, start, skip_index_sync, Recovery::Whole)
}

/// [`crash_everywhere`], recovering as `recovery` says ([`check_with`]).
fn crash_everywhere_with(
    steps: &[Step],
    policy: SyncPolicy,
    start: u64,
    skip_index_sync: bool,
    recovery: Recovery,
) -> Vec<String> {
    let total: usize = steps
        .iter()
        .map(|step| match step {
            Step::Append(length) => *length,
            _ => 0,
        })
        .sum();
    let free = FaultDisk::default();
    let _ = run(free.clone(), steps, policy, start, skip_index_sync);
    let mut failures = Vec::new();
    for budget in 0..=free.used() {
        let disk = FaultDisk::with_budget(budget);
        let reported = run(disk.clone(), steps, policy, start, skip_index_sync);
        for survives in [
            Survives::Everything,
            Survives::Synced,
            Survives::TornData,
            Survives::ZeroedData,
        ] {
            if let Err(failure) =
                check_with(&disk, survives, reported, policy, start, total, recovery)
            {
                failures.push(format!("budget {budget}, {survives:?}: {failure}"));
            }
        }
    }
    failures
}

/// The workload: appends across three segments (one starting mid
/// segment), explicit syncs, and an append that spans a roll.
fn workload() -> Vec<Step> {
    vec![
        Step::Append(50),
        Step::Append(100),
        Step::Sync,
        Step::Append(30),
        Step::Append(120),
        Step::Tick(5),
        Step::Append(10),
        Step::Sync,
        Step::Append(90),
    ]
}

/// The gate: for every crash point and both crash models, recovery keeps
/// at least the reported durable position, reads the stream back exactly
/// and continues it.
#[test]
fn every_crash_point_recovers_the_durable_prefix() {
    for (policy, start) in [
        (SyncPolicy::PerSegment, 0),
        (SyncPolicy::PerSegment, 200),
        (SyncPolicy::None, 0),
        (SyncPolicy::Every { interval_ns: 1 }, 64),
    ] {
        let failures = crash_everywhere(&workload(), policy, start, false);
        assert!(
            failures.is_empty(),
            "{policy:?} from {start}: {failures:#?}"
        );
    }
}

/// Negative control: without the index sync, a crash that keeps only what
/// was synced loses writes reported durable, and the gate sees it.
#[test]
fn an_unsynced_index_fails_the_gate() {
    let failures = crash_everywhere(&workload(), SyncPolicy::PerSegment, 0, true);
    assert!(
        failures
            .iter()
            .any(|failure| failure.contains("Synced") && failure.contains("below the reported")),
        "{failures:#?}"
    );
}

/// A crash between a segment's creation and its directory sync loses the
/// segment under the synced model; recovery keeps the previous one whole.
#[test]
fn a_crash_mid_roll_keeps_the_previous_segment() {
    let steps = [Step::Append(128), Step::Sync, Step::Append(1)];
    let free = FaultDisk::default();
    let _ = run(free.clone(), &steps, SyncPolicy::PerSegment, 0, false);
    // Every crash inside the roll's creation of segment 128.
    for budget in 0..=free.used() {
        let disk = FaultDisk::with_budget(budget);
        let reported = run(disk.clone(), &steps, SyncPolicy::PerSegment, 0, false);
        if !disk.has_crashed() {
            continue;
        }
        let recovered = recover_checked(
            disk.after_crash(Survives::Synced),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        );
        let Ok(recovered) = recovered else {
            assert!(!reported.created, "budget {budget}");
            continue;
        };
        assert!(
            recovered.store.written() >= reported.durable,
            "budget {budget}"
        );
        assert!(recovered.store.written() <= 129, "budget {budget}");
    }
}

/// An empty last segment (a header and no entry) is kept as the open one.
#[test]
fn an_empty_last_segment_recovers() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    store.append(0, &stream(128)).unwrap();
    // Roll by hand: the segment at 128 exists with its header only.
    store.roll(128).unwrap();
    assert_eq!(store.close().unwrap(), 128);
    let recovered =
        recover_checked(disk, dir, RECORDING, geometry(), SyncPolicy::PerSegment).unwrap();
    assert_eq!(recovered.cut, None);
    assert_eq!(recovered.store.written(), 128);
}

/// A torn last entry is cut and reported; the data before it is kept.
#[test]
fn a_torn_entry_is_cut_and_reported() {
    let free = FaultDisk::default();
    let steps = [Step::Append(40), Step::Append(40)];
    let _ = run(free.clone(), &steps, SyncPolicy::None, 0, false);
    let used = free.used();
    // The last write is the second entry: stop 5 bytes into it.
    let disk = FaultDisk::with_budget(used - 27);
    let _ = run(disk.clone(), &steps, SyncPolicy::None, 0, false);
    let recovered = recover_checked(
        disk.after_crash(Survives::Everything),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::None,
    )
    .unwrap();
    assert_eq!(
        recovered.cut,
        Some(Cut {
            position: 40,
            reason: CutReason::TornEntry
        })
    );
    assert_eq!(recovered.store.written(), 40);
}

/// Appends are contiguous; a bad position changes nothing.
#[test]
fn appends_are_contiguous() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::None,
        10,
    )
    .unwrap();
    assert!(matches!(
        store.append(11, &[1]),
        Err(SegmentError::NotContiguous {
            expected: 10,
            got: 11
        })
    ));
    assert_eq!(store.append(10, &[1, 2]).unwrap(), 12);
    let mut out = [0u8; 2];
    store.read(10, &mut out).unwrap();
    assert_eq!(out, [1, 2]);
    assert!(store.read(9, &mut out).is_err());
    assert!(store.read(11, &mut out).is_err());
}

/// An existing recording is not created again.
#[test]
fn an_existing_recording_is_refused() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let _store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    assert!(matches!(
        SegmentStore::create(disk, dir, RECORDING, geometry(), SyncPolicy::None, 0),
        Err(SegmentError::Exists {
            recording: RECORDING
        })
    ));
}

/// The geometry is checked.
#[test]
fn the_geometry_is_checked() {
    assert!(Geometry::new(0, 128).is_err());
    assert!(Geometry::new(64, 0).is_err());
    assert!(Geometry::new(64, 100).is_err());
    assert!(Geometry::new(64, 1 << 33).is_err());
    let default = Geometry::with_default_length(1 << 16).unwrap();
    assert_eq!(default.segment_length(), DEFAULT_SEGMENT_LENGTH);
    let large = Geometry::with_default_length(1 << 30).unwrap();
    assert_eq!(large.segment_length(), 1 << 30);
}

/// The every-interval policy syncs when its interval passed, not before.
#[test]
fn the_interval_policy_syncs_on_time() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::Every { interval_ns: 100 },
        0,
    )
    .unwrap();
    store.append(0, &[1; 10]).unwrap();
    assert_eq!(store.tick(50).unwrap(), 0);
    assert_eq!(store.tick(100).unwrap(), 10);
    store.append(10, &[2; 10]).unwrap();
    assert_eq!(store.tick(150).unwrap(), 10);
    assert_eq!(store.tick(200).unwrap(), 20);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Random workloads crashed at a random point keep the gate's
    /// properties under both models.
    #[test]
    fn random_workloads_recover(
        appends in prop::collection::vec((1usize..300, any::<bool>()), 1..6),
        start in 0u64..300,
        at in 0.0f64..=1.0,
    ) {
        let mut steps = Vec::new();
        for (length, sync) in appends {
            steps.push(Step::Append(length));
            if sync {
                steps.push(Step::Sync);
            }
        }
        let total: usize = steps.iter().map(|step| match step {
            Step::Append(length) => *length,
            _ => 0,
        }).sum();
        let free = FaultDisk::default();
        let _ = run(free.clone(), &steps, SyncPolicy::PerSegment, start, false);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
        let budget = (free.used() as f64 * at) as u64;
        let disk = FaultDisk::with_budget(budget);
        let reported = run(disk.clone(), &steps, SyncPolicy::PerSegment, start, false);
        for survives in [Survives::Everything, Survives::Synced, Survives::TornData] {
            let result = check(&disk, survives, reported, SyncPolicy::PerSegment, start, total);
            prop_assert!(result.is_ok(), "{survives:?}: {result:?}");
        }
    }
}

/// A temporary directory removed when dropped, a failing test included.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "karyos-archive-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The real disk: a recording written, closed, recovered and read back.
#[test]
fn a_recording_survives_a_close_on_disk() {
    let temp = TempDir::new("close");
    let dir = temp.0.clone();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let bytes = stream(20_000);
    let mut store =
        SegmentStore::create(StdDisk, &dir, 3, geometry, SyncPolicy::PerSegment, 100).unwrap();
    for chunk in bytes.chunks(3000) {
        store.append(store.written(), chunk).unwrap();
    }
    assert_eq!(store.close().unwrap(), 20_100);
    let recovered =
        SegmentStore::recover(StdDisk, &dir, 3, geometry, SyncPolicy::PerSegment).unwrap();
    assert_eq!(recovered.cut, None);
    let mut store = recovered.store;
    let mut read = vec![0u8; bytes.len()];
    store.read(100, &mut read).unwrap();
    assert_eq!(read, bytes);
}

/// The real disk: a finished segment's cached read handle (karyos#1001)
/// never serves bytes a truncation replaced.
#[test]
fn a_cached_read_handle_follows_a_truncation_on_disk() {
    let temp = TempDir::new("reader");
    let dir = temp.0.clone();
    let geometry = Geometry::new(4096, 8192).unwrap();
    let bytes = stream(20_000);
    let mut store =
        SegmentStore::create(StdDisk, &dir, 3, geometry, SyncPolicy::PerSegment, 100).unwrap();
    for chunk in bytes.chunks(3000) {
        store.append(store.written(), chunk).unwrap();
    }
    store.sync().unwrap();
    // Two reads in the first, finished segment: the second through the
    // cached handle.
    let mut head = [0u8; 16];
    store.read(100, &mut head).unwrap();
    assert_eq!(head[..], bytes[..16]);
    store.read(1000, &mut head).unwrap();
    assert_eq!(head[..], bytes[900..916]);
    // Cut inside it, at a write's start, and write different bytes
    // across the next segment.
    assert_eq!(store.truncate(3100).unwrap(), 3100);
    let fresh = vec![0xAA; 9000];
    store.append(3100, &fresh).unwrap();
    let mut read = vec![0u8; 12_000];
    store.read(100, &mut read).unwrap();
    assert_eq!(read[..3000], bytes[..3000]);
    assert_eq!(read[3000..], fresh[..]);
}

/// The cost of a sync on the real disk (`F_FULLFSYNC` on Apple targets,
/// `fdatasync` on Linux), beside a write: run by hand with `--ignored
/// --nocapture`; the numbers go in the PR, a bench workload follows.
#[test]
#[ignore = "a measurement, run by hand"]
#[allow(clippy::print_stderr, reason = "a measurement reports its numbers")]
fn measure_the_sync_cost() {
    let temp = TempDir::new("sync");
    let dir = temp.0.clone();
    let geometry = Geometry::new(1 << 16, 1 << 26).unwrap();
    let mut store = SegmentStore::create(StdDisk, &dir, 1, geometry, SyncPolicy::None, 0).unwrap();
    let chunk = stream(4096);
    let rounds = 200u32;
    let mut write = std::time::Duration::ZERO;
    let mut sync = std::time::Duration::ZERO;
    for _ in 0..rounds {
        let begin = std::time::Instant::now();
        store.append(store.written(), &chunk).unwrap();
        let written = std::time::Instant::now();
        store.sync().unwrap();
        write += written - begin;
        sync += written.elapsed();
    }
    eprintln!(
        "4 KiB append: {:?} mean; sync (data then index): {:?} mean, over {rounds}",
        write / rounds,
        sync / rounds
    );
}

/// #339 review P1: a valid header naming another geometry is a typed
/// error, and recovery removes nothing.
#[test]
fn a_geometry_mismatch_is_refused_and_removes_nothing() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    store.append(0, &stream(300)).unwrap();
    store.close().unwrap();
    let mut raw = disk.clone();
    let before = raw.list(dir).unwrap().len();
    let other = Geometry::new(64, 256).unwrap();
    assert!(matches!(
        recover_checked(disk.clone(), dir, RECORDING, other, SyncPolicy::PerSegment),
        Err(SegmentError::BadHeader {
            problem: HeaderProblem::Mismatch,
            ..
        })
    ));
    assert_eq!(raw.list(dir).unwrap().len(), before, "nothing removed");
    // With its own geometry it recovers whole.
    let recovered =
        recover_checked(disk, dir, RECORDING, geometry(), SyncPolicy::PerSegment).unwrap();
    assert_eq!(recovered.store.written(), 300);
}

/// Writes `bytes` over the index header of the segment at `base`.
fn overwrite_header(disk: &FaultDisk, base: u64, bytes: &[u8]) {
    let mut raw = disk.clone();
    let index = raw
        .open(&Path::new(DIR).join(index_name(RECORDING, base)))
        .unwrap();
    raw.write_at(&index, 0, bytes).unwrap();
}

/// #339 review P1: a torn header before the last segment, another version
/// under a valid CRC, and a start outside the segment are typed errors;
/// only the last segment's torn header is a segment being created.
#[test]
fn bad_headers_are_typed_errors() {
    let written = |disk: &FaultDisk| {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(300)).unwrap();
        store.close().unwrap();
    };
    let recover = |disk: &FaultDisk| {
        recover_checked(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        )
    };
    // A torn first header, with later segments and data behind it:
    // corruption, not a new start.
    let disk = FaultDisk::default();
    written(&disk);
    overwrite_header(&disk, 0, &[0xFF; 8]);
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 0,
            problem: HeaderProblem::Corrupt
        })
    ));
    // A torn header on the last segment that holds data: corruption too,
    // and its files stay.
    let disk = FaultDisk::default();
    written(&disk);
    overwrite_header(&disk, 256, &[0xFF; 8]);
    let mut raw = disk.clone();
    let before = raw.list(Path::new(DIR)).unwrap().len();
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 256,
            problem: HeaderProblem::Corrupt
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), before);
    // The same with entries but no data behind the torn header: the
    // entries alone make it corruption.
    let disk = FaultDisk::default();
    written(&disk);
    let mut raw = disk.clone();
    let data = raw
        .open(&Path::new(DIR).join(data_name(RECORDING, 256)))
        .unwrap();
    raw.set_len(&data, 0).unwrap();
    overwrite_header(&disk, 256, &[0xFF; 8]);
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 256,
            problem: HeaderProblem::Corrupt
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), before);
    // A zeroed header on the last segment with data behind it: the header
    // was durable before the data, so it is corruption, and no cut hides
    // it (the previous segment ends at its base).
    let disk = FaultDisk::default();
    written(&disk);
    overwrite_header(&disk, 256, &[0u8; 48]);
    let mut raw = disk.clone();
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 256,
            problem: HeaderProblem::Corrupt
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), before);
    // The last index gone while its data file holds data.
    let disk = FaultDisk::default();
    written(&disk);
    let mut raw = disk.clone();
    raw.remove(&Path::new(DIR).join(index_name(RECORDING, 256)))
        .unwrap();
    let kept = raw.list(Path::new(DIR)).unwrap().len();
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 256,
            problem: HeaderProblem::Incomplete
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), kept);
    // A missing (zeroed) header before the last segment, with data behind
    // it: corruption.
    let disk = FaultDisk::default();
    written(&disk);
    overwrite_header(&disk, 128, &[0u8; 48]);
    let mut raw = disk.clone();
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 128,
            problem: HeaderProblem::Corrupt
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), before);
    // A missing header before the last segment with nothing behind it is
    // still never a segment being created.
    let disk = FaultDisk::default();
    written(&disk);
    let mut raw = disk.clone();
    for name in [data_name(RECORDING, 128), index_name(RECORDING, 128)] {
        let file = raw.open(&Path::new(DIR).join(name)).unwrap();
        raw.set_len(&file, 0).unwrap();
    }
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 128,
            problem: HeaderProblem::Incomplete
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), before);
    // An index whose data file is gone.
    let disk = FaultDisk::default();
    written(&disk);
    let mut raw = disk.clone();
    raw.remove(&Path::new(DIR).join(data_name(RECORDING, 128)))
        .unwrap();
    let before = raw.list(Path::new(DIR)).unwrap().len();
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 128,
            problem: HeaderProblem::Incomplete
        })
    ));
    assert_eq!(raw.list(Path::new(DIR)).unwrap().len(), before);
    // Another version under a valid CRC.
    let disk = FaultDisk::default();
    written(&disk);
    let mut header = Header {
        recording: RECORDING,
        base: 128,
        start: 128,
        segment_length: 128,
        term_length: 64,
    }
    .encode();
    header[4..8].copy_from_slice(&3u32.to_le_bytes());
    let crc = crc32c(&header[..44]);
    header[44..].copy_from_slice(&crc.to_le_bytes());
    overwrite_header(&disk, 128, &header);
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 128,
            problem: HeaderProblem::Foreign
        })
    ));
    // A start outside its segment.
    let disk = FaultDisk::default();
    written(&disk);
    let header = Header {
        recording: RECORDING,
        base: 128,
        start: 500,
        segment_length: 128,
        term_length: 64,
    }
    .encode();
    overwrite_header(&disk, 128, &header);
    assert!(matches!(
        recover(&disk),
        Err(SegmentError::BadHeader {
            base: 128,
            problem: HeaderProblem::OutOfRange
        })
    ));
    // The last segment's zeroed header with nothing behind it: being
    // created, removed, and the recording ends where the previous segment
    // does.
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(256)).unwrap();
        store.roll(256).unwrap();
        store.close().unwrap();
    }
    overwrite_header(&disk, 256, &[0u8; 48]);
    let recovered = recover(&disk).unwrap();
    assert_eq!(recovered.store.written(), 256);
    assert_eq!(recovered.dropped_segments, 1);
}

/// The creation gap: a last segment with a valid index header, no entry
/// and no data file is a creation cut short (the data file's directory
/// entry did not survive the crash, the index's did). Recovery removes it,
/// as `verify` reports first, and the recording ends where the previous
/// segment does.
#[test]
fn a_last_segment_without_its_data_file_is_a_creation_cut_short() {
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(256)).unwrap();
        store.roll(256).unwrap();
        store.close().unwrap();
    }
    let mut raw = disk.clone();
    raw.remove(&Path::new(DIR).join(data_name(RECORDING, 256)))
        .unwrap();
    let plan = SegmentStore::verify(disk.clone(), Path::new(DIR), RECORDING, geometry()).unwrap();
    assert_eq!(
        plan.dropped,
        [DroppedSegment {
            base: 256,
            reason: DropReason::CreationGap
        }]
    );
    assert_eq!(plan.cut, None);
    assert_eq!(
        plan.kept.map(|kept| (kept.base, kept.written)),
        Some((128, 256))
    );
    let recovered = recover_checked(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(recovered.store.written(), 256);
    assert_eq!(recovered.dropped_segments, 1);
    assert!(
        raw.open(&Path::new(DIR).join(index_name(RECORDING, 256)))
            .is_err()
    );
}

/// A disk that refuses every open for writing, to show a scan opens only
/// for reading; everything else goes to the disk it wraps.
struct NoWritableOpen<D>(D);

impl<D: Disk> Disk for NoWritableOpen<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.create(path)
    }

    fn open(&mut self, _path: &Path) -> io::Result<Self::File> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "opened for writing",
        ))
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.open_read(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.0.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        self.0.len(file)
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        self.0.set_len(file, len)
    }

    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        self.0.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        self.0.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        self.0.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.0.rename(from, to)
    }
}

/// #427 review P2-2: `verify` runs over a read-only disk
/// (`disk::ReadOnly`) and never opens a file for writing: its plan there
/// is the one it reports over the writable disk, and the disk is as it
/// was.
#[test]
fn verify_opens_only_for_reading() {
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(300)).unwrap();
        store.close().unwrap();
    }
    // A torn entry on the last segment: the plan cuts its index.
    let mut raw = disk.clone();
    let index = raw
        .open(&Path::new(DIR).join(index_name(RECORDING, 256)))
        .unwrap();
    let length = raw.len(&index).unwrap();
    raw.set_len(&index, length - 1).unwrap();
    let before = disk.snapshot();
    let planned =
        SegmentStore::verify(disk.clone(), Path::new(DIR), RECORDING, geometry()).unwrap();
    let read_only = SegmentStore::verify(
        NoWritableOpen(crate::disk::ReadOnly(disk.clone())),
        Path::new(DIR),
        RECORDING,
        geometry(),
    )
    .unwrap();
    assert_eq!(read_only, planned);
    assert!(planned.cut.is_some());
    assert_eq!(disk.snapshot(), before);
}

/// #427 review P2-1: a last segment whose data file is gone but whose
/// index holds entries is no creation: it is refused, typed, and the disk
/// stays byte for byte as it was.
#[test]
fn a_last_segment_with_entries_and_no_data_file_is_refused() {
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(300)).unwrap();
        store.close().unwrap();
    }
    let mut raw = disk.clone();
    raw.remove(&Path::new(DIR).join(data_name(RECORDING, 256)))
        .unwrap();
    let before = disk.snapshot();
    assert!(matches!(
        recover_checked(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        ),
        Err(SegmentError::BadHeader {
            base: 256,
            problem: HeaderProblem::Incomplete
        })
    ));
    assert_eq!(disk.snapshot(), before);
}

/// #427 review P3: a creation gap that does not start where the recording
/// ends (the segment before it is gone) cuts the recording at its end as
/// `NotContiguous`, and the gap is removed.
#[test]
fn a_creation_gap_after_a_missing_segment_cuts_at_the_recording_end() {
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(384)).unwrap();
        store.close().unwrap();
    }
    let mut raw = disk.clone();
    for name in [data_name(RECORDING, 128), index_name(RECORDING, 128)] {
        raw.remove(&Path::new(DIR).join(name)).unwrap();
    }
    raw.remove(&Path::new(DIR).join(data_name(RECORDING, 256)))
        .unwrap();
    let index = raw
        .open(&Path::new(DIR).join(index_name(RECORDING, 256)))
        .unwrap();
    raw.set_len(&index, HEADER).unwrap();
    let plan = SegmentStore::verify(disk.clone(), Path::new(DIR), RECORDING, geometry()).unwrap();
    assert_eq!(
        plan.cut,
        Some(Cut {
            position: 128,
            reason: CutReason::NotContiguous
        })
    );
    assert_eq!(
        plan.dropped,
        [DroppedSegment {
            base: 256,
            reason: DropReason::CreationGap
        }]
    );
    let recovered = recover_checked(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(recovered.store.written(), 128);
    assert_eq!(recovered.cut, plan.cut);
}

/// The same state before the last segment is never a creation: a middle
/// segment with a valid header, no entry and no data file lost its data
/// file, and recovery refuses it and removes nothing.
#[test]
fn a_middle_segment_without_its_data_file_is_refused() {
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(384)).unwrap();
        store.close().unwrap();
    }
    let mut raw = disk.clone();
    raw.remove(&Path::new(DIR).join(data_name(RECORDING, 128)))
        .unwrap();
    let index = raw
        .open(&Path::new(DIR).join(index_name(RECORDING, 128)))
        .unwrap();
    raw.set_len(&index, HEADER).unwrap();
    let before = disk.snapshot();
    assert!(matches!(
        recover_checked(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        ),
        Err(SegmentError::BadHeader {
            base: 128,
            problem: HeaderProblem::Incomplete
        })
    ));
    assert_eq!(disk.snapshot(), before);
}

/// #339 review P2: the interval policy does not sync at a roll; its next
/// tick syncs the finished segment and the open one.
#[test]
fn the_interval_policy_syncs_a_roll_at_its_tick() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::Every { interval_ns: 100 },
        0,
    )
    .unwrap();
    store.append(0, &stream(200)).unwrap();
    assert_eq!(store.durable(), 0, "no sync on the write path");
    assert_eq!(store.finished.len(), 1);
    assert_eq!(store.tick(100).unwrap(), 200);
    assert!(store.finished.is_empty());
}

/// #339 review P3: a store under the interval policy that is never ticked
/// keeps at most `MAX_FINISHED` finished segments open; the roll past
/// them syncs them inline.
#[test]
fn the_interval_policy_bounds_the_finished_segments() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::Every { interval_ns: 100 },
        0,
    )
    .unwrap();
    let length = u64::try_from(MAX_FINISHED).unwrap() * 128;
    store
        .append(0, &stream(usize::try_from(length).unwrap() + 1))
        .unwrap();
    assert_eq!(store.finished.len(), MAX_FINISHED);
    assert_eq!(store.durable(), 0, "no sync up to the cap");
    store.append(length + 1, &stream(128)).unwrap();
    assert!(store.finished.len() <= MAX_FINISHED);
    assert!(store.durable() > length, "the roll past the cap synced");
}

/// #339 review P3: an explicit sync restarts the interval at the next
/// tick.
#[test]
fn an_explicit_sync_restarts_the_interval() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::Every { interval_ns: 100 },
        0,
    )
    .unwrap();
    store.append(0, &[1; 10]).unwrap();
    assert_eq!(store.sync().unwrap(), 10);
    assert_eq!(store.tick(500).unwrap(), 10);
    store.append(10, &[2; 10]).unwrap();
    assert_eq!(
        store.tick(550).unwrap(),
        10,
        "within the restarted interval"
    );
    assert_eq!(store.tick(600).unwrap(), 20);
}

/// #339 review P2: a data range torn under a valid entry (its bytes
/// changed, the file long enough) and a short data file are both cut at
/// that entry, never read back.
#[test]
fn a_torn_range_under_a_valid_entry_is_cut() {
    for short in [false, true] {
        let disk = FaultDisk::default();
        let dir = Path::new(DIR);
        let mut store = SegmentStore::create(
            disk.clone(),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::None,
            0,
        )
        .unwrap();
        store.append(0, &stream(40)).unwrap();
        store.append(40, &stream(80)[40..]).unwrap();
        drop(store);
        let mut raw = disk.clone();
        let data = raw.open(&dir.join(data_name(RECORDING, 0))).unwrap();
        if short {
            raw.set_len(&data, 60).unwrap();
        } else {
            raw.write_at(&data, 50, &[0xEE; 4]).unwrap();
        }
        let recovered =
            recover_checked(disk, dir, RECORDING, geometry(), SyncPolicy::None).unwrap();
        assert_eq!(
            recovered.cut,
            Some(Cut {
                position: 40,
                reason: CutReason::DataChecksum
            }),
            "short {short}"
        );
        assert_eq!(recovered.store.written(), 40);
    }
}

/// A piece of a recording, for the workloads with fills and gaps.
#[derive(Debug, Clone, Copy)]
enum Piece {
    /// `n` stream bytes.
    Data(usize),
    /// A fill of this extent.
    Fill(u32),
    /// A lost range of this length.
    Gap(u64),
    /// A sync.
    Sync,
}

/// The canonical record a fill at `position` stores.
fn fill_record(position: u64) -> [u8; FILL_RECORD] {
    let mut record = [0u8; FILL_RECORD];
    record[..8].copy_from_slice(&position.to_le_bytes());
    record[8] = 0xAB;
    record
}

/// Appends `piece` from `position` (the written one), or its rest from
/// `position` when a crash cut it there; returns the new written position.
fn apply_piece<D: Disk>(
    store: &mut SegmentStore<D>,
    piece_start: u64,
    piece: Piece,
    position: u64,
) -> Result<u64, SegmentError> {
    match piece {
        Piece::Data(length) => {
            let from = usize::try_from(position - piece_start).unwrap();
            let bytes = piece_bytes(piece_start, length);
            store.append(position, &bytes[from..])
        }
        Piece::Fill(extent) => store.append_fill(position, &fill_record(piece_start), extent),
        Piece::Gap(length) => store.append_gap(position, piece_start + length),
        Piece::Sync => store.sync(),
    }
}

/// The bytes of a data piece at `start`.
fn piece_bytes(start: u64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((start as usize + index * 13 + 1) % 253).unwrap())
        .collect()
}

/// Each piece with its start position.
fn layout(start: u64, pieces: &[Piece]) -> Vec<(u64, Piece)> {
    let mut position = start;
    pieces
        .iter()
        .map(|&piece| {
            let at = position;
            position += match piece {
                Piece::Data(length) => length as u64,
                Piece::Fill(extent) => u64::from(extent),
                Piece::Gap(length) => length,
                Piece::Sync => 0,
            };
            (at, piece)
        })
        .collect()
}

/// Runs `pieces` on `disk`; returns whether the store was created and the
/// last durable position reported.
fn run_pieces(disk: FaultDisk, pieces: &[Piece], start: u64) -> Reported {
    let dir = Path::new(DIR);
    let Ok(mut store) = SegmentStore::create(
        disk,
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        start,
    ) else {
        return Reported {
            created: false,
            durable: start,
        };
    };
    let mut reported = Reported {
        created: true,
        durable: store.durable(),
    };
    for (at, piece) in layout(start, pieces) {
        match apply_piece(&mut store, at, piece, at) {
            Ok(_) => reported.durable = store.durable(),
            Err(_) => return reported,
        }
    }
    if let Ok(durable) = store.close() {
        reported.durable = durable;
    }
    reported
}

/// Checks a recovery of `pieces` against the gate, then continues it.
fn check_pieces(
    crashed: &FaultDisk,
    survives: Survives,
    reported: Reported,
    pieces: &[Piece],
    start: u64,
) -> Result<(), String> {
    let recovered = match recover_checked(
        crashed.after_crash(survives),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    ) {
        Ok(recovered) => recovered,
        Err(SegmentError::NotFound { .. }) if !reported.created => return Ok(()),
        Err(error) => return Err(format!("recovery failed: {error}")),
    };
    let mut store = recovered.store;
    let written = store.written();
    if written < reported.durable {
        return Err(format!(
            "written {written} below durable {}",
            reported.durable
        ));
    }
    let pieces = layout(start, pieces);
    // Every whole or partly kept piece reads back as written.
    for &(at, piece) in &pieces {
        let end = at
            + match piece {
                Piece::Data(length) => length as u64,
                Piece::Fill(extent) => u64::from(extent),
                Piece::Gap(length) => length,
                Piece::Sync => 0,
            };
        let kept = end.min(written);
        if kept <= at {
            continue;
        }
        let mut read = vec![0u8; usize::try_from(kept - at).unwrap()];
        match piece {
            Piece::Data(length) => {
                store
                    .read(at, &mut read)
                    .map_err(|error| error.to_string())?;
                if read != piece_bytes(at, length)[..read.len()] {
                    return Err(format!("data at {at} differs"));
                }
            }
            Piece::Fill(_) => {
                if kept != end {
                    return Err(format!("fill at {at} kept in part"));
                }
                store
                    .read(at, &mut read)
                    .map_err(|error| error.to_string())?;
                if read[..FILL_RECORD] != fill_record(at)
                    || read[FILL_RECORD..].iter().any(|b| *b != 0)
                {
                    return Err(format!("fill at {at} differs"));
                }
            }
            Piece::Gap(_) => {
                if !matches!(store.read(at, &mut read), Err(SegmentError::Gap { .. })) {
                    return Err(format!("gap at {at} was readable"));
                }
            }
            Piece::Sync => {}
        }
    }
    // Restart and continue: the rest of the cut piece, then every later one.
    let mut position = written;
    for &(at, piece) in &pieces {
        let end = at
            + match piece {
                Piece::Data(length) => length as u64,
                Piece::Fill(extent) => u64::from(extent),
                Piece::Gap(length) => length,
                Piece::Sync => 0,
            };
        if end <= position && !matches!(piece, Piece::Sync) {
            continue;
        }
        if matches!(piece, Piece::Sync) {
            continue;
        }
        position =
            apply_piece(&mut store, at, piece, position).map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// A workload of data, fills (padding to a term end) and gaps, crossing
/// segments; one gap spans a roll.
fn pieces() -> Vec<Piece> {
    vec![
        Piece::Data(40),
        Piece::Fill(24 + 64),
        Piece::Sync,
        Piece::Data(30),
        Piece::Gap(150),
        Piece::Data(20),
        Piece::Sync,
        Piece::Fill(32),
        Piece::Data(10),
    ]
}

/// A4: fills and gaps keep the gate's properties at every crash point.
#[test]
fn every_crash_point_keeps_fills_and_gaps() {
    let free = FaultDisk::default();
    let _ = run_pieces(free.clone(), &pieces(), 0);
    let mut failures = Vec::new();
    for budget in 0..=free.used() {
        let disk = FaultDisk::with_budget(budget);
        let reported = run_pieces(disk.clone(), &pieces(), 0);
        for survives in [Survives::Everything, Survives::Synced, Survives::TornData] {
            if let Err(failure) = check_pieces(&disk, survives, reported, &pieces(), 0) {
                failures.push(format!("budget {budget}, {survives:?}: {failure}"));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A fill must hold its record and fit its segment; a gap is refused to
/// reads and reported by `gaps`.
#[test]
fn fills_and_gaps_are_checked() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    assert!(matches!(
        store.append_fill(0, &fill_record(0), 31),
        Err(SegmentError::InvalidFill { extent: 31 })
    ));
    assert!(matches!(
        store.append_fill(0, &fill_record(0), 129),
        Err(SegmentError::InvalidFill { extent: 129 })
    ));
    assert_eq!(store.append_fill(0, &fill_record(0), 64).unwrap(), 64);
    assert_eq!(store.append_gap(64, 100).unwrap(), 100);
    assert_eq!(store.append_gap(100, 300).unwrap(), 300);
    assert_eq!(store.gaps(), [(64, 300)]);
    let mut out = [0u8; 8];
    assert!(matches!(
        store.read(90, &mut out),
        Err(SegmentError::Gap { from: 64, to: 300 })
    ));
    let mut fill = [1u8; 64];
    store.read(0, &mut fill).unwrap();
    assert_eq!(fill[..FILL_RECORD], fill_record(0));
}

/// An index entry of an unknown kind is refused at recovery, not cut.
#[test]
fn an_unknown_entry_kind_is_refused() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    store.append(0, &[1; 10]).unwrap();
    drop(store);
    let entry = Entry {
        start: 10,
        length: 4,
        data_crc: 0,
        kind: EntryKind::Gap,
        time_ns: 0,
    };
    let mut bytes = entry.encode();
    bytes[16] = 9;
    let crc = crc32c(&bytes[..28]);
    bytes[28..].copy_from_slice(&crc.to_le_bytes());
    let mut raw = disk.clone();
    let index = raw.open(&dir.join(index_name(RECORDING, 0))).unwrap();
    raw.write_at(&index, HEADER + ENTRY, &bytes).unwrap();
    assert!(matches!(
        recover_checked(disk, dir, RECORDING, geometry(), SyncPolicy::None),
        Err(SegmentError::UnknownEntryKind {
            position: 10,
            kind: 9
        })
    ));
}

/// #341 review P3: a fill's extent lies in the data file before its entry
/// is written; a data file shorter than the extent is cut at the fill.
#[test]
fn a_fill_whose_extent_is_not_in_the_file_is_cut() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    store.append(0, &[1; 10]).unwrap();
    store.append_fill(10, &fill_record(10), 64).unwrap();
    store.close().unwrap();
    // The record is whole, but the extent's end is not in the file.
    let mut raw = disk.clone();
    let data = raw.open(&dir.join(data_name(RECORDING, 0))).unwrap();
    raw.set_len(&data, 10 + 40).unwrap();
    let recovered =
        recover_checked(disk, dir, RECORDING, geometry(), SyncPolicy::PerSegment).unwrap();
    assert_eq!(recovered.store.written(), 10);
    assert_eq!(
        recovered.cut,
        Some(Cut {
            position: 10,
            reason: CutReason::DataChecksum
        })
    );
}

/// #341 review P3: a store records at most `MAX_GAPS` lost ranges; one
/// more is refused before anything is written, and one that joins the
/// last still fits.
#[test]
fn the_gaps_are_bounded() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        Geometry::new(64, 64 * 1024).unwrap(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let mut position = 0;
    for _ in 0..MAX_GAPS {
        position = store.append(position, &[1]).unwrap();
        position = store.append_gap(position, position + 1).unwrap();
    }
    assert_eq!(store.gaps().len(), MAX_GAPS);
    assert!(store.gap_fits(), "joining the last gap still fits");
    position = store.append_gap(position, position + 1).unwrap();
    position = store.append(position, &[1]).unwrap();
    assert!(!store.gap_fits());
    assert!(matches!(
        store.append_gap(position, position + 1),
        Err(SegmentError::TooManyGaps)
    ));
    assert_eq!(store.written(), position, "nothing was written");
    assert!(store.append(position, &[1]).is_ok(), "the store is whole");
}

/// #341 review P3: an index holding more lost ranges than a store records
/// (only a crafted one can) is refused at recovery.
#[test]
fn an_index_with_too_many_gaps_is_refused() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let geometry = Geometry::new(64, 64 * 1024).unwrap();
    let mut store =
        SegmentStore::create(disk.clone(), dir, RECORDING, geometry, SyncPolicy::None, 0).unwrap();
    let mut position = 0;
    for _ in 0..MAX_GAPS {
        position = store.append(position, &[1]).unwrap();
        position = store.append_gap(position, position + 1).unwrap();
    }
    position = store.append(position, &[1]).unwrap();
    drop(store);
    // One more gap entry after the last, as no store writes it.
    let entries = u64::try_from(2 * MAX_GAPS + 1).unwrap();
    let entry = Entry {
        start: position,
        length: 1,
        data_crc: 0,
        kind: EntryKind::Gap,
        time_ns: 0,
    };
    let mut raw = disk.clone();
    let index = raw.open(&dir.join(index_name(RECORDING, 0))).unwrap();
    raw.write_at(&index, HEADER + entries * ENTRY, &entry.encode())
        .unwrap();
    assert!(matches!(
        recover_checked(disk, dir, RECORDING, geometry, SyncPolicy::None),
        Err(SegmentError::TooManyGaps)
    ));
}

/// The truncation gate: appends, truncations inside a segment, at a
/// segment's end and back to the start, each followed by more appends. At
/// every crash point and under the three crash models, recovery keeps at
/// least what was reported durable (a truncation lowers it), reads the
/// stream back exactly, and continues.
#[test]
fn every_crash_point_survives_a_truncation() {
    let steps = [
        Step::Append(50),
        Step::Append(100),
        Step::Sync,
        Step::Append(30),
        // Inside the third segment, at the end of a write.
        Step::Truncate(150),
        Step::Append(40),
        Step::Append(90),
        // At the end of the first segment: a write ends there.
        Step::Truncate(128),
        Step::Append(20),
        // Back to the start.
        Step::Truncate(0),
        Step::Append(70),
    ];
    for (policy, start) in [
        (SyncPolicy::PerSegment, 0),
        (SyncPolicy::None, 0),
        (SyncPolicy::Every { interval_ns: 1 }, 0),
    ] {
        let failures = crash_everywhere(&steps, policy, start, false);
        assert!(
            failures.is_empty(),
            "{policy:?} from {start}: {failures:#?}"
        );
    }
}

/// Once `truncate` returns, a crash recovers exactly to its position,
/// whatever survives.
#[test]
fn a_truncation_holds_once_it_returns() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let bytes = stream(300);
    store.append(0, &bytes[..100]).unwrap();
    store.append(100, &bytes[100..300]).unwrap();
    assert_eq!(store.truncate(100).unwrap(), 100);
    assert_eq!((store.written(), store.durable()), (100, 100));
    // No stale byte lingers past the written position.
    let mut files = disk.clone();
    let data = files.open(&dir.join(data_name(RECORDING, 0))).unwrap();
    assert_eq!(files.len(&data).unwrap(), 100);
    let mut beyond = [0u8; 1];
    assert!(matches!(
        store.read(100, &mut beyond),
        Err(SegmentError::OutOfRange { .. })
    ));
    for survives in [Survives::Everything, Survives::Synced, Survives::TornData] {
        let recovered = recover_checked(
            disk.after_crash(survives),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::None,
        )
        .unwrap();
        assert_eq!(recovered.store.written(), 100, "{survives:?}");
        assert_eq!(recovered.cut, None, "{survives:?}");
        assert_eq!(recovered.dropped_segments, 0, "{survives:?}");
    }
}

/// A position outside the recording, or inside a write, is refused with
/// nothing changed; truncating to the written position changes nothing.
#[test]
fn an_invalid_truncation_changes_nothing() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store =
        SegmentStore::create(disk, dir, RECORDING, geometry(), SyncPolicy::None, 10).unwrap();
    let bytes = stream(100);
    store.append(10, &bytes[..40]).unwrap();
    store.append(50, &bytes[40..100]).unwrap();
    for position in [9, 111, 30, 64 + 10] {
        assert!(
            matches!(
                store.truncate(position),
                Err(SegmentError::InvalidTruncate { .. })
            ),
            "{position}"
        );
        assert_eq!(store.written(), 110);
    }
    assert_eq!(store.truncate(110).unwrap(), 110);
    store.append(110, &bytes[..1]).unwrap();
    assert_eq!(store.truncate(10).unwrap(), 10);
    assert_eq!(store.written(), 10);
}

/// The truncation's terminator never decodes as an entry: its own CRC
/// fails, so recovery cuts there.
#[test]
fn the_terminator_is_never_an_entry() {
    assert_eq!(Entry::decode(&[0u8; 32]), None);
}

/// A truncation to a segment's end keeps that segment whole, also when the
/// next segment was never created (nothing written past the end).
#[test]
fn a_truncation_to_a_segment_end_keeps_it() {
    let disk = FaultDisk::default();
    let dir = Path::new(DIR);
    let mut store =
        SegmentStore::create(disk, dir, RECORDING, geometry(), SyncPolicy::None, 0).unwrap();
    let bytes = stream(200);
    store.append(0, &bytes[..128]).unwrap();
    assert_eq!(store.truncate(128).unwrap(), 128);
    store.append(128, &bytes[128..200]).unwrap();
    assert_eq!(store.truncate(128).unwrap(), 128);
    store.append(128, &bytes[128..200]).unwrap();
    let mut all = vec![0u8; 200];
    store.read(0, &mut all).unwrap();
    assert_eq!(all, bytes);
}

/// A clock read before the last sync (it stepped back) is no interval: the
/// interval policy does not sync on it.
#[test]
fn a_backward_clock_does_not_sync() {
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::Every { interval_ns: 10 },
        0,
    )
    .unwrap();
    let bytes = stream(20);
    store.append(0, &bytes[..10]).unwrap();
    assert_eq!(store.tick(100).unwrap(), 10);
    store.append(10, &bytes[10..20]).unwrap();
    assert_eq!(store.tick(50).unwrap(), 10, "no sync on a backward step");
    assert_eq!(store.tick(110).unwrap(), 20);
}

/// #430 re-check: `open_verified` opens only for reading, never writes,
/// and reads what `recover` then keeps, older segments included.
#[test]
fn open_verified_opens_only_for_reading_and_reads_what_recover_keeps() {
    let disk = FaultDisk::default();
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &stream(300)).unwrap();
        store.close().unwrap();
    }
    // A torn entry on the last segment: recovery cuts its index.
    let mut raw = disk.clone();
    let index = raw
        .open(&Path::new(DIR).join(index_name(RECORDING, 256)))
        .unwrap();
    let length = raw.len(&index).unwrap();
    raw.set_len(&index, length - 1).unwrap();
    let before = disk.snapshot();
    let mut verified = SegmentStore::open_verified(
        NoWritableOpen(crate::disk::ReadOnly(disk.clone())),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    let written = verified.written();
    let mut seen = vec![0u8; usize::try_from(written).unwrap()];
    verified.read(0, &mut seen).unwrap();
    assert!(verified.append(written, b"x").is_err());
    assert_eq!(disk.snapshot(), before);
    let mut recovered = SegmentStore::recover(
        disk,
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    assert_eq!(recovered.written(), written);
    // The torn entry was the last segment's only one; the first is read.
    assert_eq!(written, 256);
    let mut kept = vec![0u8; seen.len()];
    recovered.read(0, &mut kept).unwrap();
    assert_eq!(seen, kept);
}

/// A disk that counts the bytes read through it; everything goes to the
/// disk it wraps.
struct CountingReads<D>(
    D,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The longest single read.
    std::sync::Arc<std::sync::atomic::AtomicU64>,
);

impl<D: Disk> Disk for CountingReads<D> {
    type File = D::File;

    fn create(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.create(path)
    }

    fn open(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.open(path)
    }

    fn open_read(&mut self, path: &Path) -> io::Result<Self::File> {
        self.0.open_read(path)
    }

    fn write_at(&mut self, file: &Self::File, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.0.write_at(file, offset, bytes)
    }

    fn read_at(&mut self, file: &Self::File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let length = u64::try_from(buf.len()).unwrap();
        let _ = self
            .1
            .fetch_add(length, std::sync::atomic::Ordering::AcqRel);
        let _ = self
            .2
            .fetch_max(length, std::sync::atomic::Ordering::AcqRel);
        self.0.read_at(file, offset, buf)
    }

    fn len(&mut self, file: &Self::File) -> io::Result<u64> {
        self.0.len(file)
    }

    fn set_len(&mut self, file: &Self::File, len: u64) -> io::Result<()> {
        self.0.set_len(file, len)
    }

    fn sync(&mut self, file: &Self::File) -> io::Result<()> {
        self.0.sync(file)
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        self.0.sync_dir(dir)
    }

    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        self.0.remove(path)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.0.rename(from, to)
    }
}

/// karyos#1391 (the second review of karyos#1403): a write may be as
/// long as its segment, so longer than the ranges a start seals. Checked
/// range by range in order, such a write is read from its file once, in
/// pieces of bounded size, whatever the number of ranges, and not once a
/// range; a walk that starts inside it, as a start resumed after a cut
/// does, costs the same. A byte of it changed in its file refuses the
/// first range that meets it, wherever the byte is; a byte changed only
/// in what a range holds, as a later read that differs from the one that
/// checked the write gives, refuses that range itself, first of the
/// write or not, and never a later one in its place.
#[test]
fn a_write_longer_than_the_ranges_is_checked_once_in_bounded_pieces() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    const WRITE: usize = 300_000;
    const RANGE: usize = 40_000;
    let geometry = Geometry::new(4096, 1 << 20).unwrap();
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let bytes = stream(WRITE + 1000);
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            dir,
            RECORDING,
            geometry,
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &bytes[..1000]).unwrap();
        store.append(1000, &bytes[1000..]).unwrap();
        store.close().unwrap();
    }
    let open = || {
        let read = Arc::new(AtomicU64::new(0));
        let longest = Arc::new(AtomicU64::new(0));
        let counting = CountingReads(
            crate::disk::ReadOnly(disk.clone()),
            Arc::clone(&read),
            Arc::clone(&longest),
        );
        let store =
            SegmentStore::open_indexed(counting, dir, RECORDING, geometry, SyncPolicy::None)
                .unwrap();
        read.store(0, Ordering::Release);
        longest.store(0, Ordering::Release);
        (store, read, longest)
    };
    // The ranges from `from` to the end, each checked as read, with
    // `change` applied to what a range holds before its check: which of
    // them matched.
    let walk = |store: &mut SegmentStore<CountingReads<crate::disk::ReadOnly<FaultDisk>>>,
                from: usize,
                change: Option<usize>| {
        let mut matched = Vec::new();
        let mut at = from;
        while at < bytes.len() {
            let end = (at + RANGE).min(bytes.len());
            let mut held = vec![0u8; end - at];
            store.read(u64::try_from(at).unwrap(), &mut held).unwrap();
            if let Some(position) = change
                && (at..end).contains(&position)
            {
                held[position - at] = !held[position - at];
            }
            matched.push(
                store
                    .matches_index(u64::try_from(at).unwrap(), &held)
                    .unwrap(),
            );
            at = end;
        }
        matched
    };
    let total = u64::try_from(bytes.len()).unwrap();
    let ranges = bytes.len().div_ceil(RANGE);
    for from in [0, 120_000] {
        let (mut store, read, longest) = open();
        let matched = walk(&mut store, from, None);
        assert!(
            matched.iter().all(|matched| *matched),
            "{from}: {matched:?}"
        );
        // The walk's own reads, the long write once, and the index: not
        // the long write once a range.
        let walked = total - u64::try_from(from).unwrap();
        let cost = read.load(Ordering::Acquire);
        let long = u64::try_from(WRITE).unwrap();
        assert!(cost >= walked + long, "{from}: {cost}");
        assert!(cost < walked + long + 20_000, "{from}: {cost}");
        assert!(longest.load(Ordering::Acquire) <= 64 << 10, "{from}");
    }
    // A byte changed in a range's bytes only, which is what a later
    // read that differs from the checked one gives: that range is
    // refused, whether it is the first of the write, one in its middle
    // or its last, and the others match.
    for (position, refused) in [(20_000, 0), (130_000, 3), (300_500, ranges - 1)] {
        let (mut store, read, _) = open();
        let mut expected = vec![true; ranges];
        expected[refused] = false;
        assert_eq!(walk(&mut store, 0, Some(position)), expected, "{position}");
        // The range after a refused one meets the write anew: the write
        // is read once more for it, and not once a range.
        let cost = read.load(Ordering::Acquire);
        let long = u64::try_from(WRITE).unwrap();
        let again = if refused + 1 < ranges { 2 } else { 1 };
        assert!(cost < total + again * long + 20_000, "{position}: {cost}");
    }
    // A byte changed in the file, near the write's end: no range of the
    // write matches, from the first that meets it.
    let name = data_name(RECORDING, 0);
    let mut byte = [0u8; 1];
    let mut raw = disk.clone();
    let file = raw.open(&dir.join(&name)).unwrap();
    raw.read_at(&file, 290_000, &mut byte).unwrap();
    raw.write_at(&file, 290_000, &[!byte[0]]).unwrap();
    for from in [0, 120_000] {
        let (mut store, ..) = open();
        let matched = walk(&mut store, from, None);
        assert!(
            matched.iter().all(|matched| !*matched),
            "{from}: {matched:?}"
        );
    }
}

/// karyos#1380, karyos#1391: `open_indexed` opens what `open_verified`
/// opens, from the index alone: the same start, end and recorded loss
/// and the same bytes, without reading the data to open, and changing
/// nothing. So damage inside a data file, which `open_verified` cuts the
/// recording at, is not seen by that open, and a read returns the bytes
/// as the file holds them; `matches_index` is the check of a range read:
/// it holds for whole writes, parts of one and ranges over two segments,
/// and fails for a changed byte, in the buffer or in the file, of any
/// write the range touches. A data file too short for an entry is cut
/// at, by its length.
#[test]
fn open_indexed_opens_from_the_index_alone() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    let geometry = Geometry::new(4096, 8192).unwrap();
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let bytes = stream(9000);
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            dir,
            RECORDING,
            geometry,
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        store.append(0, &bytes[..3000]).unwrap();
        store.append_gap(3000, 5000).unwrap();
        store.append(5000, &bytes[3000..]).unwrap();
        store.close().unwrap();
    }
    // The store, and the bytes read to open it.
    let open = |indexed: bool| {
        let read = Arc::new(AtomicU64::new(0));
        let counting = CountingReads(
            crate::disk::ReadOnly(disk.clone()),
            Arc::clone(&read),
            Arc::new(AtomicU64::new(0)),
        );
        let store = if indexed {
            SegmentStore::open_indexed(counting, dir, RECORDING, geometry, SyncPolicy::None)
        } else {
            SegmentStore::open_verified(counting, dir, RECORDING, geometry, SyncPolicy::None)
        }
        .unwrap();
        (store, read.load(Ordering::Acquire))
    };
    let view = |store: &SegmentStore<CountingReads<crate::disk::ReadOnly<FaultDisk>>>| {
        (store.start(), store.written(), store.gaps().to_vec())
    };
    let before = disk.snapshot();
    {
        let (verified, verified_cost) = open(false);
        let (mut indexed, indexed_cost) = open(true);
        assert_eq!(view(&indexed), (0, 11000, vec![(3000, 5000)]));
        assert_eq!(view(&indexed), view(&verified));
        // The verified open read every data byte, the indexed one none.
        assert!(verified_cost >= 9000, "{verified_cost}");
        assert!(indexed_cost < 1000, "{indexed_cost}");
        let mut seen = vec![0u8; 6000];
        indexed.read(5000, &mut seen).unwrap();
        assert_eq!(seen, bytes[3000..]);
        // Whole writes, a part of one, and a range over both segments.
        assert!(indexed.matches_index(5000, &seen).unwrap());
        assert!(indexed.matches_index(0, &bytes[..3000]).unwrap());
        assert!(indexed.matches_index(5500, &seen[500..1500]).unwrap());
        assert!(indexed.matches_index(8000, &seen[3000..3400]).unwrap());
        assert!(indexed.matches_index(9000, &seen[4000..4001]).unwrap());
        // One byte of the buffer changed, in a whole write and in a part.
        let mut changed = seen.clone();
        changed[3300] = !changed[3300];
        assert!(!indexed.matches_index(5000, &changed).unwrap());
        assert!(!indexed.matches_index(8000, &changed[3000..3400]).unwrap());
        assert!(indexed.matches_index(5000, &changed[..3000]).unwrap());
        // Nothing is written across the recorded loss, or past the end.
        assert!(matches!(
            indexed.matches_index(2000, &seen[..2000]),
            Ok(false)
        ));
        assert!(matches!(
            indexed.matches_index(10000, &seen[..2000]),
            Err(SegmentError::OutOfRange { .. })
        ));
        assert!(matches!(
            indexed.read(2000, &mut seen),
            Err(SegmentError::Gap {
                from: 3000,
                to: 5000
            })
        ));
        assert!(indexed.append(11000, b"x").is_err());
    }
    assert_eq!(disk.snapshot(), before);

    // One data byte of the last segment changed: the verified open ends
    // the recording before the write that holds it; the indexed one does
    // not see it and reads the byte as the file holds it.
    let mut raw = disk.clone();
    let data = raw.open(&dir.join(data_name(RECORDING, 8192))).unwrap();
    let mut byte = [0u8; 1];
    raw.read_at(&data, 10, &mut byte).unwrap();
    raw.write_at(&data, 10, &[!byte[0]]).unwrap();
    raw.sync(&data).unwrap();
    {
        let (verified, _) = open(false);
        let (mut indexed, _) = open(true);
        assert_eq!(verified.written(), 8192);
        assert_eq!(indexed.written(), 11000);
        let mut seen = vec![0u8; 2808];
        indexed.read(8192, &mut seen).unwrap();
        assert_eq!(seen[10], !byte[0]);
        assert_eq!(seen[..10], bytes[6192..6202]);
        assert_eq!(seen[11..], bytes[6203..]);
        // The check of the range finds it, for the whole write and for
        // a part of it that does not hold the changed byte; the writes
        // of the segment before still match.
        assert!(!indexed.matches_index(8192, &seen).unwrap());
        assert!(!indexed.matches_index(9000, &seen[808..908]).unwrap());
        let mut before = vec![0u8; 3192];
        indexed.read(5000, &mut before).unwrap();
        assert!(indexed.matches_index(5000, &before).unwrap());
    }

    // The data file shorter than its entry: both end the recording there.
    raw.set_len(&data, 100).unwrap();
    raw.sync(&data).unwrap();
    assert_eq!(open(false).0.written(), 8192);
    assert_eq!(open(true).0.written(), 8192);
}

/// #437: a plan counts the index entries it drops past its cut, a torn
/// one too: none when nothing is cut, one for a torn last entry, and
/// every later whole entry when an earlier write's data fails.
#[test]
fn a_plan_counts_the_entries_it_drops() {
    let dir = Path::new(DIR);
    let dropped = |disk: &FaultDisk| {
        SegmentStore::verify(disk.clone(), dir, RECORDING, geometry())
            .unwrap()
            .kept
            .unwrap()
            .dropped_entries
    };
    let written = |disk: &FaultDisk| {
        let mut store = SegmentStore::create(
            disk.clone(),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::None,
            0,
        )
        .unwrap();
        for at in [0u64, 10, 20, 30] {
            let start = usize::try_from(at).unwrap();
            store.append(at, &stream(40)[start..start + 10]).unwrap();
        }
    };
    // Nothing cut.
    let disk = FaultDisk::default();
    written(&disk);
    assert_eq!(dropped(&disk), 0);
    // A torn last entry: one.
    let free = FaultDisk::default();
    let steps = [Step::Append(40), Step::Append(40)];
    let _ = run(free.clone(), &steps, SyncPolicy::None, 0, false);
    let disk = FaultDisk::with_budget(free.used() - 27);
    let _ = run(disk.clone(), &steps, SyncPolicy::None, 0, false);
    assert_eq!(dropped(&disk.after_crash(Survives::Everything)), 1);
    // The second write's data fails: it and the two after it, three.
    let disk = FaultDisk::default();
    written(&disk);
    let mut raw = disk.clone();
    let data = raw.open(&dir.join(data_name(RECORDING, 0))).unwrap();
    raw.write_at(&data, 12, &[0xEE; 2]).unwrap();
    let plan = SegmentStore::verify(disk.clone(), dir, RECORDING, geometry()).unwrap();
    assert_eq!(plan.cut.map(|cut| cut.position), Some(10));
    assert_eq!(dropped(&disk), 3);
}

// Prefix purge (C8b): the floor record, then the segments below it.

/// A recording of `length` bytes from 0, synced: segments of 128 bytes.
fn purgeable(disk: FaultDisk, length: usize) -> SegmentStore<FaultDisk> {
    let mut store = SegmentStore::create(
        disk,
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    let bytes = stream(length);
    let mut at = 0;
    for chunk in bytes.chunks(40) {
        at = store.append(at, chunk).unwrap();
    }
    let _ = store.sync().unwrap();
    store
}

#[test]
fn a_purge_drops_whole_leading_segments() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    // Position 300 lies in the segment at 256.
    assert_eq!(store.purge_before(300).unwrap(), 300);
    assert_eq!(store.start(), 300);
    let mut out = [0u8; 10];
    assert!(matches!(
        store.read(290, &mut out),
        Err(SegmentError::OutOfRange { .. })
    ));
    store.read(300, &mut out).unwrap();
    assert_eq!(out.as_slice(), &stream(500)[300..310]);
    // Only the segments from 256 on remain.
    let mut probe = disk.clone();
    assert_eq!(
        bases(RECORDING, &probe.list(Path::new(DIR)).unwrap()),
        vec![256, 384]
    );
    // The recording recovers at the floor and goes on.
    drop(store);
    let recovered = recover_checked(
        disk,
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    let mut store = recovered.store;
    assert_eq!((store.start(), store.written()), (300, 500));
    assert_eq!(store.append(500, &[1, 2, 3]).unwrap(), 503);
}

#[test]
fn a_purge_inside_the_first_segment_moves_only_the_start() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    assert_eq!(store.purge_before(0).unwrap(), 0);
    assert_eq!(store.purge_before(100).unwrap(), 100);
    assert_eq!(store.purge_before(100).unwrap(), 100);
    assert_eq!(store.start(), 100);
    let mut probe = disk.clone();
    assert_eq!(
        bases(RECORDING, &probe.list(Path::new(DIR)).unwrap()),
        vec![0, 128, 256, 384]
    );
    drop(store);
    let recovered = recover_checked(
        disk,
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(recovered.store.start(), 100);
}

#[test]
fn a_purge_outside_the_durable_range_is_refused() {
    let mut store = purgeable(FaultDisk::default(), 500);
    let _ = store.append(500, &[0; 5]).unwrap();
    // 504 is written, not durable.
    assert_eq!(store.durable(), 500);
    assert!(matches!(
        store.purge_before(504),
        Err(SegmentError::InvalidPurge { .. })
    ));
    let _ = store.purge_before(300).unwrap();
    assert!(matches!(
        store.purge_before(200),
        Err(SegmentError::InvalidPurge { .. })
    ));
    // A refusal does not fail the store.
    assert_eq!(store.append(505, &[1]).unwrap(), 506);
}

/// karyos#1398: a purge to the written end on a segment boundary, where
/// no segment holds it yet, creates that segment empty and durable, then
/// moves the floor there and drops every segment below. The recording
/// recovers empty at the floor and appends on from it. Refused at main:
/// the floor's segment did not exist.
#[test]
fn a_purge_to_the_written_end_on_a_boundary_creates_its_segment() {
    let disk = FaultDisk::default();
    // Exactly two segments, synced: the third is not created yet.
    let mut store = purgeable(disk.clone(), 256);
    assert_eq!((store.written(), store.durable()), (256, 256));
    assert!(store.can_purge_to(256));
    // Past the written end, or on a later boundary: still refused.
    assert!(!store.can_purge_to(257));
    assert!(!store.can_purge_to(384));
    assert_eq!(store.purge_before(256).unwrap(), 256);
    assert_eq!(
        (store.start(), store.written(), store.durable()),
        (256, 256, 256)
    );
    let mut probe = disk.clone();
    assert_eq!(
        bases(RECORDING, &probe.list(Path::new(DIR)).unwrap()),
        vec![256]
    );
    // Purged again to the same end: nothing changes.
    assert_eq!(store.purge_before(256).unwrap(), 256);
    drop(store);
    for survives in [Survives::Everything, Survives::Synced] {
        let recovered = recover_checked(
            disk.after_crash(survives),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        )
        .unwrap();
        let mut store = recovered.store;
        assert_eq!((store.start(), store.written()), (256, 256), "{survives:?}");
        assert_eq!(store.append(256, &[7, 8, 9]).unwrap(), 259, "{survives:?}");
        let _ = store.sync().unwrap();
        let mut out = [0u8; 3];
        store.read(256, &mut out).unwrap();
        assert_eq!(out, [7, 8, 9], "{survives:?}");
    }
}

/// karyos#1398: the written end on a boundary is purged to only once it
/// is durable; a store whose written end is past its durable position
/// refuses it and is not failed by the refusal.
#[test]
fn a_purge_to_an_unsynced_written_end_on_a_boundary_is_refused() {
    let mut store = SegmentStore::create(
        FaultDisk::default(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let bytes = stream(256);
    let mut at = 0;
    for chunk in bytes.chunks(64) {
        at = store.append(at, chunk).unwrap();
    }
    assert_eq!((store.written(), store.durable()), (256, 0));
    assert!(!store.can_purge_to(256));
    assert!(matches!(
        store.purge_before(256),
        Err(SegmentError::InvalidPurge { .. })
    ));
    assert_eq!(store.append(256, &[1]).unwrap(), 257);
}

/// karyos#1398's crash cases: a crash at every disk operation of a purge
/// to the written end on a boundary, under every crash model, recovers as
/// before it, or with the floor's segment created and empty (a roll's
/// state), or at the floor; every byte from the recovered start reads
/// back, and the recording appends on at its end.
#[test]
fn every_crash_point_of_a_purge_to_the_written_end_recovers() {
    let free = FaultDisk::default();
    drop(purgeable(free.clone(), 256));
    let set_up = free.used();
    let mut store = SegmentStore::recover(
        free.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    let _ = store.purge_before(256).unwrap();
    let total = free.used();
    let bytes = stream(256);
    let mut failures = Vec::new();
    for budget in set_up..=total {
        let disk = FaultDisk::with_budget(budget);
        drop(purgeable(disk.clone(), 256));
        if let Ok(recovered) = SegmentStore::recover(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        ) {
            let mut store = recovered.store;
            let _ = store.purge_before(256);
        }
        for survives in [Survives::Everything, Survives::Synced, Survives::TornData] {
            match recover_checked(
                disk.after_crash(survives),
                Path::new(DIR),
                RECORDING,
                geometry(),
                SyncPolicy::PerSegment,
            ) {
                Ok(recovered) => {
                    let mut store = recovered.store;
                    let start = store.start();
                    if !(start == 0 || start == 256) || store.written() != 256 {
                        failures.push(format!(
                            "budget {budget}, {survives:?}: [{start}, {})",
                            store.written()
                        ));
                        continue;
                    }
                    let length = usize::try_from(256 - start).unwrap();
                    if length > 0 {
                        let mut out = vec![0u8; length];
                        store.read(start, &mut out).unwrap();
                        if out.as_slice() != &bytes[usize::try_from(start).unwrap()..] {
                            failures.push(format!("budget {budget}, {survives:?}: bytes differ"));
                        }
                    }
                    match store.append(256, &[1, 2, 3]) {
                        Ok(259) => {}
                        other => failures.push(format!(
                            "budget {budget}, {survives:?}: append at the end: {other:?}"
                        )),
                    }
                }
                Err(error) => failures.push(format!("budget {budget}, {survives:?}: {error}")),
            }
        }
    }
    // The segment's creation (data, index, header, three syncs), the
    // floor's replacement and the removals.
    assert!(
        total > set_up + 8,
        "the purge took {} operations",
        total - set_up
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_floor_whose_segment_is_missing_is_refused() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    let _ = store.purge_before(300).unwrap();
    drop(store);
    let mut probe = disk.clone();
    remove_segment(&mut probe, Path::new(DIR), RECORDING, 256).unwrap();
    assert!(matches!(
        SegmentStore::verify(disk, Path::new(DIR), RECORDING, geometry()),
        Err(SegmentError::FloorMissing { floor: 300 })
    ));
}

#[test]
fn a_damaged_floor_is_refused() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    let _ = store.purge_before(300).unwrap();
    drop(store);
    let mut probe = disk.clone();
    let path = Path::new(DIR).join(floor_name(RECORDING));
    let file = probe.open(&path).unwrap();
    probe.write_at(&file, 12, &[0xFF]).unwrap();
    assert!(matches!(
        SegmentStore::verify(disk, Path::new(DIR), RECORDING, geometry()),
        Err(SegmentError::FloorDamaged {
            recording: RECORDING
        })
    ));
}

#[test]
fn a_new_recording_removes_a_stale_floor() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    let _ = store.purge_before(300).unwrap();
    drop(store);
    let mut probe = disk.clone();
    for base in [256, 384] {
        remove_segment(&mut probe, Path::new(DIR), RECORDING, base).unwrap();
    }
    let store = purgeable(disk.clone(), 200);
    drop(store);
    let recovered = recover_checked(
        disk,
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(
        (recovered.store.start(), recovered.store.written()),
        (0, 200)
    );
}

/// The purge's crash cases: a crash at every disk operation of a purge,
/// under every crash model, recovers as before it or at the floor, and
/// every byte from the recovered start reads back.
#[test]
fn every_crash_point_of_a_purge_recovers_before_or_at_the_floor() {
    let free = FaultDisk::default();
    let before = purgeable(free.clone(), 500);
    drop(before);
    let set_up = free.used();
    let mut store = SegmentStore::recover(
        free.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    let _ = store.purge_before(300).unwrap();
    let total = free.used();
    let bytes = stream(500);
    let mut failures = Vec::new();
    for budget in set_up..=total {
        let disk = FaultDisk::with_budget(budget);
        let store = purgeable(disk.clone(), 500);
        drop(store);
        if let Ok(recovered) = SegmentStore::recover(
            disk.clone(),
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        ) {
            let mut store = recovered.store;
            let _ = store.purge_before(300);
        }
        for survives in [Survives::Everything, Survives::Synced, Survives::TornData] {
            let restarted = disk.after_crash(survives);
            match recover_checked(
                restarted,
                Path::new(DIR),
                RECORDING,
                geometry(),
                SyncPolicy::PerSegment,
            ) {
                Ok(recovered) => {
                    let mut store = recovered.store;
                    let start = store.start();
                    if !(start == 0 || start == 300) || store.written() != 500 {
                        failures.push(format!(
                            "budget {budget}, {survives:?}: [{start}, {})",
                            store.written()
                        ));
                        continue;
                    }
                    let length = usize::try_from(500 - start).unwrap();
                    let mut out = vec![0u8; length];
                    store.read(start, &mut out).unwrap();
                    if out.as_slice() != &bytes[usize::try_from(start).unwrap()..] {
                        failures.push(format!("budget {budget}, {survives:?}: bytes differ"));
                    }
                }
                Err(error) => failures.push(format!("budget {budget}, {survives:?}: {error}")),
            }
        }
    }
    assert!(
        total > set_up + 4,
        "the purge took {} operations",
        total - set_up
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A purge into a segment, then damage below the floor in that segment:
/// recovery cuts there, below the floor, and refuses rather than start the
/// recording past what it holds (REVIEWER-02's P2 on #465).
#[test]
fn a_cut_below_the_floor_is_refused() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    let _ = store.purge_before(300).unwrap();
    drop(store);
    // A byte of the write at [280, 320), below the floor at 300.
    let mut probe = disk.clone();
    let data = probe
        .open(&Path::new(DIR).join(data_name(RECORDING, 256)))
        .unwrap();
    probe.write_at(&data, 30, &[0xFF]).unwrap();
    assert!(matches!(
        SegmentStore::verify(disk.clone(), Path::new(DIR), RECORDING, geometry()),
        Err(SegmentError::FloorMissing { floor: 300 })
    ));
    assert!(matches!(
        SegmentStore::recover(
            disk,
            Path::new(DIR),
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment
        ),
        Err(SegmentError::FloorMissing { floor: 300 })
    ));
}

/// A purge's floor record a crash left before its rename: recovery
/// removes it, and the recording is as before the purge.
#[test]
fn a_leftover_floor_temporary_is_removed_at_recovery() {
    let disk = FaultDisk::default();
    let store = purgeable(disk.clone(), 500);
    drop(store);
    let mut probe = disk.clone();
    let temporary = Path::new(DIR).join(format!("{}.tmp", floor_name(RECORDING)));
    let file = probe.create(&temporary).unwrap();
    probe
        .write_at(
            &file,
            0,
            &encode_floor(
                RECORDING,
                Floor {
                    start: 300,
                    offloaded: None,
                    restored: false,
                },
            ),
        )
        .unwrap();
    let recovered = recover_checked(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(recovered.store.start(), 0);
    assert!(probe.open(&temporary).is_err());
}

#[test]
fn a_floor_record_with_an_offload_floor_round_trips_and_an_inverted_one_is_damaged() {
    let plain = Floor {
        start: 300,
        offloaded: None,
        restored: false,
    };
    let tiered = Floor {
        start: 256,
        offloaded: Some(0),
        restored: false,
    };
    assert_eq!(encode_floor(RECORDING, plain).len(), FLOOR_LEN);
    assert_eq!(encode_floor(RECORDING, tiered).len(), OFFLOAD_FLOOR_LEN);
    for floor in [plain, tiered] {
        assert_eq!(
            decode_floor(RECORDING, &encode_floor(RECORDING, floor)),
            Some(floor)
        );
        assert_eq!(
            decode_floor(RECORDING + 1, &encode_floor(RECORDING, floor)),
            None
        );
    }
    // An offload floor above the start is never written whole.
    let inverted = Floor {
        start: 0,
        offloaded: Some(128),
        restored: false,
    };
    assert_eq!(
        decode_floor(RECORDING, &encode_floor(RECORDING, inverted)),
        None
    );
    let mut torn = encode_floor(RECORDING, tiered);
    torn[20] ^= 1;
    assert_eq!(decode_floor(RECORDING, &torn), None);
}

/// karyos#1389: a purge above an offload keeps the floor record's offload
/// floor. The record a purge writes carries the store's offload floor, so
/// the lowest retained position still shows the offloaded segment, which
/// is what the check of offloaded segments reads, and recovery reads the
/// same.
#[test]
fn a_purge_above_an_offload_keeps_the_offload_floor() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    assert_eq!(store.raise_start_for_offload().unwrap(), 128);
    assert_eq!((store.start(), store.offload_floor()), (128, Some(0)));
    // 280, a write start in the segment at 256.
    assert_eq!(store.purge_before(280).unwrap(), 280);
    assert_eq!((store.start(), store.offload_floor()), (280, Some(0)));
    assert_eq!(store.lowest_retained(), 0);
    assert_eq!(
        floor_of(&mut disk.clone(), Path::new(DIR), RECORDING).unwrap(),
        Some((280, Some(0), false))
    );
    drop(store);
    let recovered = recover_checked(
        disk,
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(
        (
            recovered.store.start(),
            recovered.store.offload_floor(),
            recovered.store.lowest_retained()
        ),
        (280, Some(0), 0)
    );
}

#[test]
fn an_offload_raises_the_start_and_recovery_keeps_the_offload_floor() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    // Segments at 0, 128 and 256 are finished; 384 is being written.
    assert_eq!(store.lowest_finished_segment(), Some((0, 128)));
    assert_eq!(store.raise_start_for_offload().unwrap(), 128);
    assert_eq!(store.raise_start_for_offload().unwrap(), 256);
    assert_eq!((store.start(), store.offload_floor()), (256, Some(0)));
    assert_eq!(store.lowest_retained(), 0);
    // The files stay until the caller removes them; recovery drops them.
    let left = store.files_left_below_floor().unwrap();
    assert_eq!(left.len(), 4);
    drop(store);
    let recovered = recover_checked(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(recovered.store.start(), 256);
    assert_eq!(recovered.store.offload_floor(), Some(0));
    assert_eq!(recovered.store.lowest_retained(), 0);
    let mut store = recovered.store;
    // The segment being written is never offloaded.
    assert_eq!(store.raise_start_for_offload().unwrap(), 384);
    assert_eq!(store.lowest_finished_segment(), None);
    assert!(matches!(
        store.raise_start_for_offload(),
        Err(SegmentError::InvalidPurge { .. })
    ));
}

#[test]
fn raising_a_floor_before_a_scan_never_lowers_it() {
    let disk = FaultDisk::default();
    let mut store = purgeable(disk.clone(), 500);
    let _ = store.sync().unwrap();
    drop(store);
    let mut probe = disk.clone();
    assert!(raise_floor(&mut probe, Path::new(DIR), RECORDING, 128, 0).unwrap());
    assert!(!raise_floor(&mut probe, Path::new(DIR), RECORDING, 128, 0).unwrap());
    assert!(!raise_floor(&mut probe, Path::new(DIR), RECORDING, 64, 0).unwrap());
    assert_eq!(
        read_floor(&mut probe, Path::new(DIR), RECORDING).unwrap(),
        Some(Floor {
            start: 128,
            offloaded: Some(0),
            restored: false
        })
    );
}

#[test]
fn a_restore_whose_lost_ranges_would_exceed_the_bound_is_refused() {
    let disk = FaultDisk::default();
    let mut store = SegmentStore::create(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    // Segment 0 holds a lost range; the recording goes on past segment 1.
    let mut at = store.append(0, &stream(40)).unwrap();
    at = store.append_gap(at, 80).unwrap();
    for chunk in stream(420).chunks(40) {
        at = store.append(at, chunk).unwrap();
    }
    let _ = store.sync().unwrap();
    let (data, index) = store.segment_paths(0);
    let mut probe = disk.clone();
    let read = |probe: &mut FaultDisk, path: &Path| {
        let file = probe.open_read(path).unwrap();
        let mut bytes = vec![0u8; usize::try_from(probe.len(&file).unwrap()).unwrap()];
        probe.read_at(&file, 0, &mut bytes).unwrap();
        bytes
    };
    let (data, index) = (read(&mut probe, &data), read(&mut probe, &index));
    assert_eq!(store.raise_start_for_offload().unwrap(), 128);
    let left = store.files_left_below_floor().unwrap();
    let bases: Vec<u64> = left.iter().map(|(base, _, _)| *base).collect();
    store.remove_left_below_floor(&bases).unwrap();
    // The recording's own lost ranges, at the bound already.
    let fake: Vec<(u64, u64)> = (0..MAX_GAPS as u64)
        .map(|index| ((1 << 40) | (index * 2), (1 << 40) | (index * 2 + 1)))
        .collect();
    store.gaps = fake.clone();
    let before = probe.list(Path::new(DIR)).unwrap();
    assert!(matches!(
        store.restore_below(&data, &index),
        Err(SegmentError::InvalidRestore { .. })
    ));
    assert_eq!(probe.list(Path::new(DIR)).unwrap(), before);
    assert_eq!(store.start(), 128);
    // One fewer: the restored range fits, merged in order.
    store.gaps = fake[1..].to_vec();
    assert_eq!(store.restore_below(&data, &index).unwrap(), 0);
    assert_eq!(store.gaps.len(), MAX_GAPS);
    assert_eq!(store.gaps.first(), Some(&(40, 80)));
}

/// karyos#1376: a segment is listed when both its files are, under the
/// names a store gives them; anything else in the directory is not one.
#[test]
fn a_listing_holds_the_segments_whose_two_files_are_listed() {
    let names: Vec<String> = [
        "0000000000000003-0000000000002000.seg",
        "0000000000000003-0000000000002000.idx",
        "0000000000000003-0000000000000000.idx",
        "0000000000000003-0000000000000000.seg",
        // One file of the two.
        "0000000000000003-0000000000004000.seg",
        "0000000000000003-0000000000006000.idx",
        "000000000000000a-0000000000000000.seg",
        "000000000000000a-0000000000000000.idx",
        // Not a store's names.
        "0000000000000003.floor",
        "0000000000000003-0000000000002000.seg.restoring",
        "3-2000.seg",
        "3-2000.idx",
        "000000000000000g-0000000000000000.seg",
        "000000000000000g-0000000000000000.idx",
        "catalog.kyc",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let listed = listed_segments(&names);
    assert_eq!(
        listed.into_iter().collect::<Vec<_>>(),
        [(3, vec![0, 0x2000]), (10, vec![0])]
    );
}

/// A stopped recording of three segments on `disk`, closed synced: its
/// stream.
fn stopped_recording(disk: &FaultDisk) -> Vec<u8> {
    let dir = Path::new(DIR);
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::None,
        0,
    )
    .unwrap();
    let bytes = stream(320);
    for (index, chunk) in bytes.chunks(64).enumerate() {
        store
            .append(u64::try_from(index * 64).unwrap(), chunk)
            .unwrap();
    }
    store.close_synced().unwrap();
    bytes
}

/// The stopped recording's segment files on an [`Immutable`] disk.
fn immutable(disk: &FaultDisk, reads: crate::fault::Reads) -> crate::fault::Immutable<FaultDisk> {
    crate::fault::Immutable {
        disk: disk.clone(),
        reads,
        refused_removal: None,
    }
}

/// karyos#1407: a stopped recording that needs no recovery write opens
/// with its segment files read-only, where recovery's read-write open is
/// refused, and changes nothing on the disk.
#[test]
fn a_stopped_recording_that_needs_no_recovery_opens_read_only() {
    use crate::fault::Reads;
    let disk = FaultDisk::default();
    let bytes = stopped_recording(&disk);
    let dir = Path::new(DIR);
    // The control: recovery opens the files for writing.
    let refused = SegmentStore::recover(
        immutable(&disk, Reads::Set),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .err()
    .unwrap();
    assert!(
        matches!(&refused, SegmentError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied),
        "{refused:?}"
    );
    let before = disk.snapshot();
    let mut store = SegmentStore::open_stopped(
        immutable(&disk, Reads::Set),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert_eq!(
        (store.start(), store.written(), store.durable()),
        (0, 320, 320)
    );
    let mut read = vec![0u8; bytes.len()];
    store.read(0, &mut read).unwrap();
    assert_eq!(read, bytes);
    drop(store);
    assert!(
        disk.snapshot().same_files(&before),
        "the open changed the disk"
    );
}

/// karyos#1407 condition 1: a store opened read-only by
/// [`SegmentStore::open_stopped`] refuses every write with the named
/// error, and the disk is as it was.
#[test]
fn a_store_opened_stopped_refuses_every_write() {
    let disk = FaultDisk::default();
    let _ = stopped_recording(&disk);
    let before = disk.snapshot();
    // On the fault disk a read handle writes too: only the mark refuses.
    let mut store = SegmentStore::open_stopped(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    let stopped = |result: Result<u64, SegmentError>| {
        matches!(
            result,
            Err(SegmentError::Stopped {
                recording: RECORDING
            })
        )
    };
    assert!(stopped(store.append(320, &[1u8; 16])), "append");
    assert!(stopped(store.append_gap(320, 336)), "append_gap");
    assert!(
        stopped(store.append_fill(320, &[0u8; FILL_RECORD], 64)),
        "append_fill"
    );
    assert!(stopped(store.truncate(256)), "truncate");
    assert!(stopped(store.purge_before(128)), "purge_before");
    assert_eq!(store.written(), 320);
    drop(store);
    assert!(
        disk.snapshot().same_files(&before),
        "the open or a refused write changed the disk"
    );
    assert_eq!(
        SegmentError::Stopped {
            recording: RECORDING
        }
        .to_string(),
        "recording 7 was opened stopped, for reading: it takes no write"
    );
    // A store recovery opened takes the same write.
    let mut recovered = SegmentStore::recover(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    assert_eq!(recovered.append(320, &[1u8; 16]).unwrap(), 336);
}

/// karyos#1407: a stopped recording that needs a recovery write (bytes
/// past its last write in the data file) falls back to recovery, whose
/// refused open is named with what was read of the attribute, and
/// nothing on the disk changes. Each answer of the attribute is named.
#[test]
fn a_stopped_recording_that_needs_a_recovery_write_is_refused_with_the_attribute_read() {
    use crate::fault::Reads;
    let dir = Path::new(DIR);
    for (reads, attribute) in [
        (
            Reads::Set,
            "the immutable attribute is set on /archive/0000000000000007-0000000000000000.seg and 5 other segment files",
        ),
        (
            Reads::NotSet,
            "the immutable attribute is set on none of its segment files",
        ),
        (
            Reads::Unreadable,
            "the immutable attribute of /archive/0000000000000007-0000000000000000.seg could not be read: flags unreadable",
        ),
        (
            Reads::NotRead,
            "the immutable attribute was not read: this disk has none",
        ),
    ] {
        let disk = FaultDisk::default();
        let _ = stopped_recording(&disk);
        // Bytes past the last write: recovery shortens the data file.
        let mut raw = disk.clone();
        let last = dir.join(format!("{RECORDING:016x}-{:016x}.seg", 256));
        let file = raw.open(&last).unwrap();
        let length = raw.len(&file).unwrap();
        raw.write_at(&file, length, &[9u8; 8]).unwrap();
        raw.sync(&file).unwrap();
        let before = disk.snapshot();
        let refused = SegmentStore::open_stopped(
            immutable(&disk, reads),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        )
        .err()
        .unwrap();
        assert!(
            matches!(
                &refused,
                SegmentError::NotWritable {
                    recording: RECORDING,
                    changed: false,
                    ..
                }
            ),
            "{reads:?}: {refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "recording 7 needs a recovery write, which was refused (Operation not permitted (os error 1)): {attribute}; nothing was changed"
            ),
            "{reads:?}"
        );
        assert_eq!(
            disk.snapshot(),
            before,
            "{reads:?}: the refusal changed the disk"
        );
        // Writable, the same open recovers it.
        let store = SegmentStore::open_stopped(
            disk.clone(),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        )
        .unwrap();
        assert_eq!(store.written(), 320, "{reads:?}");
        assert_ne!(disk.snapshot(), before, "{reads:?}: nothing was recovered");
    }
}

/// karyos#1407 review: each plan that changes a segment file falls back
/// to recovery, whose open for writing the immutable disk refuses: a torn
/// index tail (a cut, which shortens the index) and, with no cut, a
/// segment being created where the recording ends (a segment dropped
/// above the floor, which recovery removes). Nothing on the disk
/// changes.
#[test]
fn every_recovery_write_a_stopped_recording_needs_is_refused_where_its_files_are_immutable() {
    use crate::fault::Reads;
    let dir = Path::new(DIR);
    for case in ["a torn index tail", "a segment being created"] {
        let disk = FaultDisk::default();
        let _ = stopped_recording(&disk);
        let mut raw = disk.clone();
        match case {
            "a torn index tail" => {
                let path = dir.join(format!("{RECORDING:016x}-{:016x}.idx", 256));
                let file = raw.open(&path).unwrap();
                let length = raw.len(&file).unwrap();
                raw.write_at(&file, length, &[7u8; 5]).unwrap();
                raw.sync(&file).unwrap();
            }
            _ => {
                // The recording ends at 384, the new segment's base: its
                // creation cut short is dropped without a cut.
                let mut store = SegmentStore::recover(
                    disk.clone(),
                    dir,
                    RECORDING,
                    geometry(),
                    SyncPolicy::None,
                )
                .unwrap()
                .store;
                store.append(320, &stream(384)[320..]).unwrap();
                store.close_synced().unwrap();
                let path = dir.join(format!("{RECORDING:016x}-{:016x}.idx", 384));
                let file = raw.create(&path).unwrap();
                raw.write_at(&file, 0, &[0u8; 5]).unwrap();
                raw.sync(&file).unwrap();
                raw.sync_dir(dir).unwrap();
            }
        }
        let plan = SegmentStore::verify(disk.clone(), dir, RECORDING, geometry()).unwrap();
        if case == "a torn index tail" {
            assert!(plan.cut.is_some(), "{case}: {plan:?}");
        } else {
            assert!(plan.cut.is_none(), "{case}: {plan:?}");
            assert!(
                plan.dropped
                    .iter()
                    .any(|dropped| dropped.reason != DropReason::Purged),
                "{case}: {plan:?}"
            );
        }
        let before = disk.snapshot();
        let refused = SegmentStore::open_stopped(
            immutable(&disk, Reads::Set),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        )
        .err()
        .unwrap();
        assert!(
            matches!(
                refused,
                SegmentError::NotWritable {
                    recording: RECORDING,
                    changed: false,
                    ..
                }
            ),
            "{case}: {refused:?}"
        );
        assert_eq!(
            disk.snapshot(),
            before,
            "{case}: the refusal changed the disk"
        );
    }
}

/// karyos#1407 review: a purge's floor record and a restore's files a
/// crash left under their temporary names are removed by the read-only
/// open, as recovery removes them; they are new files, never immutable.
#[test]
fn a_read_only_open_removes_what_a_purge_or_a_restore_left_unrenamed() {
    use crate::fault::Reads;
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let bytes = stopped_recording(&disk);
    let mut raw = disk.clone();
    let leftovers = [
        dir.join(format!("{RECORDING:016x}.floor.tmp")),
        dir.join(format!("{RECORDING:016x}-{:016x}.seg.restoring", 384)),
    ];
    for path in &leftovers {
        let file = raw.create(path).unwrap();
        raw.write_at(&file, 0, &[1u8; 4]).unwrap();
        raw.sync(&file).unwrap();
    }
    raw.sync_dir(dir).unwrap();
    let mut store = SegmentStore::open_stopped(
        immutable(&disk, Reads::Set),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    let mut read = vec![0u8; bytes.len()];
    store.read(0, &mut read).unwrap();
    assert_eq!(read, bytes);
    drop(store);
    for path in &leftovers {
        assert!(raw.open_read(path).is_err(), "{} is left", path.display());
    }
}

/// karyos#1407 review: a refusal on the read-only path after a leftover
/// was removed is named as recovery's refusal is, saying the files had
/// changed. The restore's leftover sorts first and is removed; the
/// removal of the purge's floor record is then refused.
#[test]
fn a_refusal_after_a_leftover_was_removed_says_the_files_changed() {
    use crate::fault::Reads;
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let _ = stopped_recording(&disk);
    let mut raw = disk.clone();
    let restoring = dir.join(format!("{RECORDING:016x}-{:016x}.seg.restoring", 384));
    let floor = dir.join(format!("{RECORDING:016x}.floor.tmp"));
    for path in [&restoring, &floor] {
        let file = raw.create(path).unwrap();
        raw.write_at(&file, 0, &[1u8; 4]).unwrap();
        raw.sync(&file).unwrap();
    }
    raw.sync_dir(dir).unwrap();
    let refused = SegmentStore::open_stopped(
        crate::fault::Immutable {
            disk: disk.clone(),
            reads: Reads::Set,
            refused_removal: Some(floor.clone()),
        },
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .err()
    .unwrap();
    assert!(
        matches!(
            &refused,
            SegmentError::NotWritable {
                recording: RECORDING,
                changed: true,
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(
        refused
            .to_string()
            .ends_with("; the recovery had begun changing its files"),
        "{refused}"
    );
    assert!(
        raw.open_read(&restoring).is_err(),
        "the restore's leftover is left"
    );
    assert!(
        raw.open_read(&floor).is_ok(),
        "the floor record was removed"
    );
}

/// karyos#1407 with karyos#1398: [`SegmentStore::can_purge_to`] agrees
/// with [`SegmentStore::purge_before`] on a store opened stopped: no
/// position, though a store recovery opens takes the same ones.
#[test]
fn can_purge_to_agrees_with_purge_before_on_a_store_opened_stopped() {
    let disk = FaultDisk::default();
    let _ = stopped_recording(&disk);
    let mut store = SegmentStore::open_stopped(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    for position in [0, 128, 256, 320] {
        assert!(!store.can_purge_to(position), "{position}");
        assert!(
            matches!(
                store.purge_before(position),
                Err(SegmentError::Stopped {
                    recording: RECORDING
                })
            ),
            "{position}"
        );
    }
    drop(store);
    let recovered = SegmentStore::recover(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap()
    .store;
    for position in [128, 256] {
        assert!(recovered.can_purge_to(position), "{position}");
    }
}

/// karyos#1407 review: the read-only open syncs the directory after the
/// kept files, as recovery does, so it claims durable only what it has
/// made durable itself. No path of the store was found that leaves a name
/// of the recording not yet durable there: every create, rename and
/// remove of segment.rs is followed by a directory sync, whatever the
/// sync policy, and a restore's renames that a crash cuts short before
/// theirs lie below a floor not yet lowered. This test makes such a name
/// by hand (a rename without its directory sync): it is durable once the
/// store is returned, and a crash right after keeps every segment.
#[test]
fn a_read_only_open_makes_the_segment_names_durable() {
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let bytes = stopped_recording(&disk);
    let mut raw = disk.clone();
    // The last segment's files renamed aside durably, then back without
    // the directory's sync: visible under their names, not durable there.
    for extension in ["seg", "idx"] {
        let name = dir.join(format!("{RECORDING:016x}-{:016x}.{extension}", 256));
        let aside = dir.join(format!("{RECORDING:016x}-{:016x}.{extension}.aside", 256));
        raw.rename(&name, &aside).unwrap();
        raw.sync_dir(dir).unwrap();
        raw.rename(&aside, &name).unwrap();
    }
    let before = disk.snapshot();
    assert!(
        !before.names_durable(),
        "a name not yet durable is this test's premise"
    );
    let mut store = SegmentStore::open_stopped(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .unwrap();
    assert!(
        matches!(
            store.append(320, &[1u8; 16]),
            Err(SegmentError::Stopped { .. })
        ),
        "the read-only path, not a recovery"
    );
    drop(store);
    let after = disk.after_crash(Survives::Synced);
    let mut store =
        SegmentStore::open_stopped(after, dir, RECORDING, geometry(), SyncPolicy::PerSegment)
            .unwrap();
    assert_eq!(store.written(), 320);
    let mut read = vec![0u8; bytes.len()];
    store.read(0, &mut read).unwrap();
    assert_eq!(read, bytes);
}

/// A workload of seven segments and more, so the settle's bound leaves
/// segments to be checked from their index under every policy that has
/// one: appends that span rolls, an explicit sync, and a tick.
fn long_workload() -> Vec<Step> {
    vec![
        Step::Append(50),
        Step::Append(100),
        Step::Sync,
        Step::Append(130),
        Step::Append(120),
        Step::Tick(5),
        Step::Append(200),
        Step::Append(150),
        Step::Append(90),
        Step::Append(60),
    ]
}

/// karyos#1422 (ADR-0134): the settle's recovery, which reads whole only
/// the segments the sync policy can have left unsynced, keeps the gate's
/// properties at every crash point and under every crash model: at least
/// the reported durable position, the stream read back exactly, and
/// continued. Under [`Survives::ZeroedData`] an unsynced segment keeps its
/// length and reads zeros, which its index does not show: a window one
/// segment short of the policy's keeps those zeros, and this test fails.
#[test]
fn every_crash_point_settles_the_durable_prefix_within_the_sync_policy() {
    for (policy, start) in [
        (SyncPolicy::PerSegment, 0),
        (SyncPolicy::PerSegment, 200),
        (SyncPolicy::None, 0),
        (SyncPolicy::Every { interval_ns: 1 }, 64),
        // Never ticked in time: the finished segments wait for the cap.
        (
            SyncPolicy::Every {
                interval_ns: u64::MAX,
            },
            0,
        ),
    ] {
        let failures = crash_everywhere_with(
            &long_workload(),
            policy,
            start,
            false,
            Recovery::Settle { stray: false },
        );
        assert!(
            failures.is_empty(),
            "{policy:?} from {start}: {failures:#?}"
        );
    }
}

/// karyos#1422 (ADR-0134, decision 1): the settle's window counts the
/// recording's own segments, those a scan from the index keeps. After
/// every crash a stray segment, an empty data file and an empty index
/// file, is added by hand after the last segment ([`add_stray`]). It takes
/// no place in the window: under [`Survives::ZeroedData`], a window that
/// counted it would check the recording's last segment, which can hold
/// zeros under valid entries, from its index alone and keep the zeros,
/// and this test fails.
#[test]
fn strays_after_the_end_take_no_place_in_the_settles_window() {
    for (policy, start) in [
        (SyncPolicy::PerSegment, 0),
        (SyncPolicy::PerSegment, 200),
        (SyncPolicy::Every { interval_ns: 1 }, 64),
        (
            SyncPolicy::Every {
                interval_ns: u64::MAX,
            },
            0,
        ),
    ] {
        let failures = crash_everywhere_with(
            &long_workload(),
            policy,
            start,
            false,
            Recovery::Settle { stray: true },
        );
        assert!(
            failures.is_empty(),
            "{policy:?} from {start}: {failures:#?}"
        );
    }
}

/// A closed recording of `segments` whole segments and half of one more,
/// written in 64-byte appends under `policy`: its length.
fn closed_recording(disk: &FaultDisk, policy: SyncPolicy, segments: u64) -> u64 {
    let mut store = SegmentStore::create(
        disk.clone(),
        Path::new(DIR),
        RECORDING,
        geometry(),
        policy,
        0,
    )
    .unwrap();
    let length = segments * 128 + 64;
    let bytes = stream(usize::try_from(length).unwrap());
    for (at, chunk) in (0u64..).step_by(64).zip(bytes.chunks(64)) {
        store.append(at, chunk).unwrap();
    }
    drop(store);
    length
}

/// Changes one byte of segment `base`'s data, under its first entry,
/// which stays valid: damage only a read of the data finds.
fn damage_data(disk: &FaultDisk, base: u64) {
    let mut raw = disk.clone();
    let data = raw
        .open(&Path::new(DIR).join(data_name(RECORDING, base)))
        .unwrap();
    let mut byte = [0u8; 1];
    raw.read_at(&data, 10, &mut byte).unwrap();
    raw.write_at(&data, 10, &[!byte[0]]).unwrap();
}

/// karyos#1422 (ADR-0134, decisions 1 to 3): the settle finds damage in
/// the segments the sync policy can have left unsynced (the last under
/// per segment, the last five under the interval policy, every one under
/// no sync) and cuts there. In a segment before those, synced before the
/// crash, it is not found by the settle, which keeps the whole recording,
/// and a verification finds it.
#[test]
fn the_settle_reads_whole_only_what_the_sync_policy_can_have_left_unsynced() {
    let dir = Path::new(DIR);
    let never_ticked = SyncPolicy::Every {
        interval_ns: u64::MAX,
    };
    // (policy, whole segments, the damaged segment's base, found by the settle)
    let cases = [
        (SyncPolicy::PerSegment, 6, 6 * 128, true),
        (SyncPolicy::PerSegment, 6, 5 * 128, false),
        (SyncPolicy::PerSegment, 6, 0, false),
        (never_ticked, 8, 8 * 128, true),
        (never_ticked, 8, 4 * 128, true),
        (never_ticked, 8, 3 * 128, false),
        (never_ticked, 8, 0, false),
        (SyncPolicy::None, 6, 0, true),
        (SyncPolicy::None, 6, 3 * 128, true),
    ];
    for (policy, segments, damaged, found) in cases {
        let case = format!("{policy:?}, segment {damaged}");
        let disk = FaultDisk::default();
        let length = closed_recording(&disk, policy, segments);
        damage_data(&disk, damaged);
        let at_damage = Some(Cut {
            position: damaged,
            reason: CutReason::DataChecksum,
        });
        // A verification reads every byte: it finds the damage wherever.
        let plan = SegmentStore::verify(disk.clone(), dir, RECORDING, geometry()).unwrap();
        assert_eq!(plan.cut, at_damage, "{case}");
        let settled =
            SegmentStore::recover_settling(disk.clone(), dir, RECORDING, geometry(), policy)
                .map_err(|failure| failure.error)
                .unwrap();
        if found {
            assert_eq!(settled.cut, at_damage, "{case}");
            assert_eq!(settled.store.written(), damaged, "{case}");
        } else {
            assert_eq!(settled.cut, None, "{case}");
            assert_eq!(settled.store.written(), length, "{case}");
            assert_eq!(settled.dropped_segments, 0, "{case}");
        }
    }
}

/// karyos#1422 (ADR-0134, decision 2): a segment before the bound is
/// still checked from its index. A short data file there, and a torn
/// entry, are found and cut as before.
#[test]
fn the_settle_checks_older_segments_from_their_index() {
    let dir = Path::new(DIR);
    for short in [true, false] {
        let disk = FaultDisk::default();
        let length = closed_recording(&disk, SyncPolicy::PerSegment, 6);
        let mut raw = disk.clone();
        if short {
            let data = raw.open(&dir.join(data_name(RECORDING, 128))).unwrap();
            raw.set_len(&data, 100).unwrap();
        } else {
            let index = raw.open(&dir.join(index_name(RECORDING, 128))).unwrap();
            let entries = raw.len(&index).unwrap();
            raw.set_len(&index, entries - 1).unwrap();
        }
        let settled = SegmentStore::recover_settling(
            disk.clone(),
            dir,
            RECORDING,
            geometry(),
            SyncPolicy::PerSegment,
        )
        .map_err(|failure| failure.error)
        .unwrap();
        let cut = settled.cut.expect("a cut");
        assert_eq!(cut.position, 128 + 64, "short {short}");
        assert_eq!(
            cut.reason,
            if short {
                CutReason::DataChecksum
            } else {
                CutReason::TornEntry
            },
            "short {short}"
        );
        assert!(settled.store.written() < length, "short {short}");
    }
}

/// karyos#1422 (ADR-0134, decision 4; ADR-0104, decision 6): a restore
/// still reads its segment's data whole and refuses it damaged under a
/// valid entry, where the settle would check that segment from its index
/// alone. Restored whole, the segment settles as any other older one, and
/// the recording reads back as it was written.
#[test]
fn a_restore_still_reads_its_segment_whole_and_a_restored_one_settles_as_any_other() {
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let mut store = SegmentStore::create(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
        0,
    )
    .unwrap();
    let bytes = stream(6 * 128 + 64);
    for (at, chunk) in (0u64..).step_by(64).zip(bytes.chunks(64)) {
        store.append(at, chunk).unwrap();
    }
    let _ = store.sync().unwrap();
    let (data_path, index_path) = store.segment_paths(0);
    let mut probe = disk.clone();
    let read = |probe: &mut FaultDisk, path: &Path| {
        let file = probe.open_read(path).unwrap();
        let mut bytes = vec![0u8; usize::try_from(probe.len(&file).unwrap()).unwrap()];
        probe.read_at(&file, 0, &mut bytes).unwrap();
        bytes
    };
    let (data, index) = (read(&mut probe, &data_path), read(&mut probe, &index_path));
    assert_eq!(store.raise_start_for_offload().unwrap(), 128);
    let left = store.files_left_below_floor().unwrap();
    let bases: Vec<u64> = left.iter().map(|(base, _, _)| *base).collect();
    store.remove_left_below_floor(&bases).unwrap();

    let mut damaged = data.clone();
    damaged[10] ^= 1;
    let before = probe.list(dir).unwrap();
    assert!(matches!(
        store.restore_below(&damaged, &index),
        Err(SegmentError::InvalidRestore { .. })
    ));
    assert_eq!(probe.list(dir).unwrap(), before);
    assert_eq!(store.start(), 128);
    assert_eq!(store.restore_below(&data, &index).unwrap(), 0);
    drop(store);

    let settled = SegmentStore::recover_settling(
        disk.clone(),
        dir,
        RECORDING,
        geometry(),
        SyncPolicy::PerSegment,
    )
    .map_err(|failure| failure.error)
    .unwrap();
    assert_eq!(settled.cut, None);
    let mut store = settled.store;
    assert_eq!(
        (store.start(), store.written()),
        (0, u64::try_from(bytes.len()).unwrap())
    );
    let mut back = vec![0u8; bytes.len()];
    store.read(0, &mut back).unwrap();
    assert_eq!(back, bytes);
}

/// karyos#1420: `open_indexed_until` asks before each segment and, in
/// these tests, before each entry of an index after its first. The first
/// time it is told the time is over it opens nothing and asks no more,
/// wherever that falls; a scan never told so opens what `open_indexed`
/// opens.
#[test]
fn an_indexed_open_stops_where_its_time_is_over_inside_an_index() {
    let geometry = Geometry::new(4096, 8192).unwrap();
    let dir = Path::new(DIR);
    let disk = FaultDisk::default();
    let bytes = stream(22528);
    {
        let mut store = SegmentStore::create(
            disk.clone(),
            dir,
            RECORDING,
            geometry,
            SyncPolicy::PerSegment,
            0,
        )
        .unwrap();
        for at in (0..22528_usize).step_by(2048) {
            store
                .append(u64::try_from(at).unwrap(), &bytes[at..at + 2048])
                .unwrap();
        }
        store.close().unwrap();
    }
    let view =
        |store: &SegmentStore<FaultDisk>| (store.start(), store.written(), store.gaps().to_vec());
    let whole =
        SegmentStore::open_indexed(disk.clone(), dir, RECORDING, geometry, SyncPolicy::None)
            .unwrap();
    let mut asked = 0u64;
    let never = SegmentStore::open_indexed_until(
        disk.clone(),
        dir,
        RECORDING,
        geometry,
        SyncPolicy::None,
        &mut || {
            asked += 1;
            false
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(view(&never), view(&whole));
    assert_eq!(view(&never), (0, 22528, Vec::new()));
    // Three segments of 4, 4 and 3 entries: asked before each segment and
    // before every entry but each index's first.
    assert_eq!(asked, 3 + 3 + 3 + 2);
    for at in 1..=asked {
        let mut calls = 0u64;
        let stopped = SegmentStore::open_indexed_until(
            disk.clone(),
            dir,
            RECORDING,
            geometry,
            SyncPolicy::None,
            &mut || {
                calls += 1;
                calls >= at
            },
        )
        .unwrap();
        assert!(stopped.is_none(), "{at}");
        assert_eq!(calls, at, "{at}");
    }
}
